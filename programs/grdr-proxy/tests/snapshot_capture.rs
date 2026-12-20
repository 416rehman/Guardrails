// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#![allow(
    clippy::panic_in_result_fn,
    reason = "a failed assertion is how these tests fail"
)]

use std::error::Error;
use std::sync::{Arc, Mutex};

use grdr_core::policy::control_point_caps_without_hold;
use grdr_model::error::CODE_STORE_IO;
use grdr_model::eval::ObligationKind;
use grdr_model::{CodedError, ControlPoint, ObligationSupport, Verdict};
use grdr_ports::WorkspaceCapturePort;
use grdr_proxy::egress_controls::ProxyRuntimeControls;

#[derive(Debug, Default)]
struct RecordingCapture {
    calls: Mutex<Vec<(String, Vec<String>)>>,
    refuse: bool,
}

impl WorkspaceCapturePort for RecordingCapture {
    fn capture_before_write(&self, session_id: &str, targets: &[String]) -> Result<(), CodedError> {
        self.calls
            .lock()
            .map_err(|_| CodedError::new(CODE_STORE_IO, "calls lock poisoned", "none"))?
            .push((session_id.to_owned(), targets.to_vec()));
        if self.refuse {
            return Err(CodedError::new(CODE_STORE_IO, "no snapshot", "start one"));
        }
        Ok(())
    }
}

fn controls() -> Result<ProxyRuntimeControls, Box<dyn Error>> {
    let mut controls =
        ProxyRuntimeControls::try_new(control_point_caps_without_hold(ControlPoint::Proxy))?;
    controls.set_snapshot_support(ObligationSupport::Unsupported);
    Ok(controls)
}

fn enforce(controls: &ProxyRuntimeControls) -> Result<Verdict, (&'static str, String)> {
    controls.enforce_cow_snapshot_obligation(
        &[ObligationKind::Snapshot],
        Verdict::Allow,
        "sess-1",
        &["src/lib.rs".to_owned()],
    )
}

#[test]
fn snapshot_obligation_is_unmet_until_a_capture_capability_is_attached()
-> Result<(), Box<dyn Error>> {
    let mut controls = controls()?;
    let (rule, _) = enforce(&controls).unwrap_err();
    assert_eq!(rule, "policy.obligation-unmet");

    let capture = Arc::new(RecordingCapture::default());
    controls.attach_snapshot_capture(capture.clone());
    assert_eq!(enforce(&controls), Ok(Verdict::Allow));
    assert_eq!(
        *capture.calls.lock().unwrap(),
        [("sess-1".to_owned(), vec!["src/lib.rs".to_owned()])]
    );
    Ok(())
}

#[test]
fn a_refused_capture_keeps_the_obligation_unmet() -> Result<(), Box<dyn Error>> {
    let mut controls = controls()?;
    let capture = Arc::new(RecordingCapture {
        refuse: true,
        ..RecordingCapture::default()
    });
    controls.attach_snapshot_capture(capture);
    let (rule, detail) = enforce(&controls).unwrap_err();
    assert_eq!(rule, "policy.obligation-unmet");
    assert!(detail.contains(CODE_STORE_IO));
    Ok(())
}

#[test]
fn nothing_is_captured_when_the_action_carries_no_snapshot_obligation() -> Result<(), Box<dyn Error>>
{
    let mut controls = controls()?;
    let capture = Arc::new(RecordingCapture::default());
    controls.attach_snapshot_capture(capture.clone());
    let verdict = controls.enforce_cow_snapshot_obligation(&[], Verdict::Allow, "sess-1", &[]);
    assert_eq!(verdict, Ok(Verdict::Allow));
    assert!(capture.calls.lock().unwrap().is_empty());
    Ok(())
}

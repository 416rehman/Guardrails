// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! `grdr join` and `grdr leave` ask the Guardrails service to change the machine's enrolment. The
//! command proves the enrolment key to the server, checks the terms the server signed against a
//! fleet key pinned before it asked, shows them to the person joining, hands the service the
//! request and waits while the service gets the machine admitted. It writes no record itself.

use std::io::{BufRead as _, IsTerminal as _, Write as _};
use std::time::{Duration, Instant};

use grdr_egress::EnrolmentTlsTrust;
use grdr_model::TrustedKeyInfo;
use grdr_model::enrolment::{CaptureLevel, DeviceLifecycleState, FleetTrust};
use grdr_model::enrolment_join::{JoinAccepted, JoinProgress, JoinRequest, LeaveRequest};
use grdr_wire::enrolment_file::{EnrolmentOffer, SignedEnrolmentOffer, key_fingerprint};
use grdr_wire::messages::{LocalCommandKind, LocalResponseFrame};

use crate::egress::{NetworkMode, check_destination_allowed, parse_endpoint_host_port};
use crate::enrol::EnrolCliError;
use crate::enrol_credential::{
    JoinMaterial, JoinSources, delete_enrolment_file, load_join_material,
};
use crate::enrol_tls::fetch_offer;

#[derive(Debug, Clone)]
pub struct JoinOptions {
    pub server: String,
    pub sources: JoinSources,
    pub backfill: bool,
    pub network_mode: NetworkMode,
    pub allow_patterns: Vec<String>,
}

/// Where the join ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum JoinOutcome {
    /// The server admitted the machine.
    Joined,
    /// The machine is enrolled and waits for an administrator's approval.
    WaitingForApproval,
}

/// The join the service completed.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct Joined {
    pub server_url: String,
    pub server_org_id: String,
    pub deployment_id: String,
    pub outcome: JoinOutcome,
}

/// Asks the person at the terminal; never asks when nobody is there or `--yes` was given.
pub struct Prompt {
    interactive: bool,
}

impl Prompt {
    #[must_use]
    pub fn for_terminal(assume_yes: bool) -> Self {
        Self {
            interactive: !assume_yes
                && std::io::stdin().is_terminal()
                && std::io::stderr().is_terminal(),
        }
    }

    #[cfg(test)]
    pub(crate) const fn unattended() -> Self {
        Self { interactive: false }
    }

    fn ask(&self, question: &str) -> bool {
        eprint!("{question} [y/N] ");
        let _ = std::io::stderr().flush();
        let mut answer = String::new();
        std::io::stdin().lock().read_line(&mut answer).is_ok()
            && matches!(answer.trim().to_ascii_lowercase().as_str(), "y" | "yes")
    }
}

pub fn execute_join(opts: &JoinOptions, prompt: &Prompt) -> Result<Joined, EnrolCliError> {
    let limits = crate::brand::cli_limits().map_err(EnrolCliError::Invalid)?;
    let material = load_join_material(
        &opts.server,
        opts.sources.clone(),
        limits.enrolment_credential_max_bytes,
    )?;
    let (host, _) = parse_endpoint_host_port(&material.origin.origin().ascii_serialization())?;
    check_destination_allowed(
        opts.network_mode,
        &opts.allow_patterns,
        &host,
        "enrolment.server_url",
    )?;
    let signed = fetch_offer(
        &material.origin,
        &material.token,
        EnrolmentTlsTrust {
            anchors: material.tls_anchors(),
            spki_pins: &material.spki_pins,
        },
        material.origin_trust(),
    )?;
    let root = offer_root(&material, &signed, prompt)?;
    let offer = verified_offer(&material, &signed, &root)?;
    if prompt.interactive {
        eprintln!("{}", describe_terms(&material, offer));
        if !prompt.ask("Join this organisation?") {
            return Err(EnrolCliError::Invalid(
                "GRDR-ENROL-0002: the join was cancelled; nothing changed".into(),
            ));
        }
    }
    let request = join_request(&material, offer, opts.backfill);
    let mut joined = Joined {
        server_url: request.server_url.clone(),
        server_org_id: offer.org_id.clone(),
        deployment_id: offer.deployment_id.clone(),
        outcome: JoinOutcome::Joined,
    };
    joined.outcome = run_join(&request)?;
    if material.key_from_file
        && let Some(path) = opts.sources.enrol_file.as_deref()
    {
        delete_enrolment_file(path).map_err(|err| {
            EnrolCliError::Invalid(format!(
                "joined, but the enrolment file could not be removed ({err})"
            ))
        })?;
    }
    Ok(joined)
}

/// The fleet key the server's offer must be signed by, pinned before the server answered: the
/// key in the signed enrolment file, the key the server presented over a channel whose
/// certificate the person pinned, or a key whose fingerprint the person confirmed. A key the
/// offer carries is never trusted for itself.
pub(crate) fn offer_root(
    material: &JoinMaterial,
    signed: &SignedEnrolmentOffer,
    prompt: &Prompt,
) -> Result<TrustedKeyInfo, EnrolCliError> {
    if let Some(identity) = &material.identity {
        return Ok(identity.fleet_key.clone());
    }
    let presented = signed.signing_key().cloned().ok_or_else(|| {
        EnrolCliError::Invalid("GRDR-ENROL-0006: the server's offer names no signing key".into())
    })?;
    if !material.spki_pins.is_empty() {
        return Ok(presented);
    }
    if prompt.interactive {
        let fingerprint = key_fingerprint(&presented.public_key_b64)
            .map_err(|e| EnrolCliError::Invalid(format!("GRDR-ENROL-0006: {e}")))?;
        eprintln!("{}", fleet_key_prompt(&fingerprint));
        if prompt.ask("Does it match?") {
            return Ok(presented);
        }
    }
    Err(EnrolCliError::Invalid(
        "GRDR-ENROL-0002: nothing pins this server; pass the enrolment file from the console (--enrol-file) or its certificate fingerprint (--server-fingerprint)".into(),
    ))
}

/// The offer, once `root` signed it and, with an enrolment file, it names the same deployment.
pub(crate) fn verified_offer<'a>(
    material: &JoinMaterial,
    signed: &'a SignedEnrolmentOffer,
    root: &TrustedKeyInfo,
) -> Result<&'a EnrolmentOffer, EnrolCliError> {
    let offer = signed
        .verify(root)
        .map_err(|e| EnrolCliError::Invalid(format!("GRDR-ENROL-0006: {e}")))?;
    if let Some(identity) = &material.identity
        && identity.deployment_id != offer.deployment_id
    {
        return Err(EnrolCliError::Invalid(
            "GRDR-ENROL-0006: the server's offer names another deployment than its enrolment file"
                .into(),
        ));
    }
    Ok(offer)
}

/// What the person is agreeing to (D-48): who reads the machine's activity, what is recorded and
/// which rules the organisation locks.
pub(crate) fn describe_terms(material: &JoinMaterial, offer: &EnrolmentOffer) -> String {
    let list = |items: &[String]| {
        if items.is_empty() {
            "none".to_owned()
        } else {
            items.join(", ")
        }
    };
    let capture = match offer.capture_level {
        CaptureLevel::Metadata => "metadata only (which agent did what, never content)",
        CaptureLevel::RedactedArguments => {
            "metadata and redacted command arguments (secrets removed before they leave the machine)"
        }
        CaptureLevel::RedactedContent => {
            "metadata, redacted command arguments and redacted conversation text"
        }
        CaptureLevel::FullContent => "metadata and full content",
    };
    let approval = if offer.requires_approval {
        "\nAn administrator approves this machine before organisation rules apply."
    } else {
        ""
    };
    format!(
        "Joining {} (organisation {}).\nRecorded: {capture}\nReaders: {}\nLocked rules: {}{approval}",
        material.origin.origin().ascii_serialization(),
        offer.org_id,
        list(&offer.readers),
        list(&offer.locked_rules),
    )
}

/// The request the service runs: the fleet keys come from the verified offer, the private roots
/// and pins from the material the person handed over.
pub(crate) fn join_request(
    material: &JoinMaterial,
    offer: &EnrolmentOffer,
    backfill_audit: bool,
) -> JoinRequest {
    let identity = material.identity.as_ref();
    JoinRequest {
        server_url: material.origin.origin().ascii_serialization(),
        enrol_token: material.token.to_string(),
        backfill_audit,
        project_root_fingerprint: identity.and_then(|i| i.project_root_fingerprint.clone()),
        deployment_root_fingerprint: identity.and_then(|i| i.deployment_root_fingerprint.clone()),
        fleet_trust: FleetTrust {
            server_tls_anchors: material.tls_anchors().map(str::to_owned),
            deployment_id: Some(offer.deployment_id.clone()),
            spki_pins: material.spki_pins.clone(),
            pinned_keys: offer.fleet_keys.clone(),
        },
    }
}

pub fn execute_leave(force: bool) -> Result<DeviceLifecycleState, EnrolCliError> {
    let payload = serde_json::to_vec(&LeaveRequest { force })
        .map_err(|e| EnrolCliError::Invalid(format!("cannot encode leave: {e}")))?;
    let response = ask_service(LocalCommandKind::Leave, payload)?;
    serde_json::from_slice(&response.payload)
        .map_err(|_| EnrolCliError::Service("the service sent an unreadable record".into()))
}

/// Hands the join to the service, then follows it in `status` until it settles.
fn run_join(request: &JoinRequest) -> Result<JoinOutcome, EnrolCliError> {
    let limits = crate::brand::cli_limits().map_err(EnrolCliError::Invalid)?;
    let poll_interval = Duration::from_millis(limits.enrolment_join_poll_interval_ms);
    let service_wait = Duration::from_millis(limits.enrolment_service_wait_ms);
    let payload = zeroize::Zeroizing::new(
        serde_json::to_vec(request)
            .map_err(|e| EnrolCliError::Invalid(format!("cannot encode the join: {e}")))?,
    );
    let accepted: JoinAccepted = serde_json::from_slice(
        &wait_and_send(service_wait, poll_interval, || {
            crate::cli_term::send_daemon_ipc(
                LocalCommandKind::Join,
                String::new(),
                payload.to_vec(),
                0,
            )
        })?
        .payload,
    )
    .map_err(|_| EnrolCliError::Service("the service sent an unreadable answer".into()))?;
    let wait = Duration::from_millis(
        limits
            .enrolment_join_timeout_ms
            .saturating_add(limits.enrolment_verify_timeout_ms),
    );
    let started = Instant::now();
    loop {
        match join_progress(accepted.attempt)? {
            Some(JoinProgress::Joined { .. }) => return Ok(JoinOutcome::Joined),
            Some(JoinProgress::Pending { .. }) => return Ok(JoinOutcome::WaitingForApproval),
            Some(JoinProgress::Failed {
                code,
                reason,
                server_admitted,
                ..
            }) => {
                return Err(EnrolCliError::Service(failure_message(
                    &code,
                    &reason,
                    server_admitted,
                )));
            }
            Some(JoinProgress::Joining { .. }) | None if started.elapsed() < wait => {
                std::thread::sleep(poll_interval);
            }
            Some(JoinProgress::Joining { .. }) | None => {
                return Err(EnrolCliError::Service(
                    "the service is still joining; run `grdr status` to follow it".into(),
                ));
            }
        }
    }
}

/// What a failed join tells the person. When the server enrolled the machine before the join
/// failed here, the server keeps that enrolment and refuses a second one, so only an
/// administrator can clear the way.
fn failure_message(code: &str, reason: &str, server_admitted: bool) -> String {
    if server_admitted {
        format!(
            "{code}: {reason}. The server already enrolled this machine, so it cannot join again \
             until an administrator releases it or allows its re-enrolment from the console's \
             device list"
        )
    } else {
        format!("{code}: {reason}")
    }
}

fn join_progress(attempt: u64) -> Result<Option<JoinProgress>, EnrolCliError> {
    let status = ask_service(LocalCommandKind::Status, Vec::new())?;
    let doc: serde_json::Value = serde_json::from_slice(&status.payload)
        .map_err(|_| EnrolCliError::Service("the service sent an unreadable status".into()))?;
    Ok(doc
        .get("join")
        .cloned()
        .and_then(|join| serde_json::from_value::<JoinProgress>(join).ok())
        .filter(|progress| progress.attempt() == attempt))
}

fn fleet_key_prompt(fingerprint: &str) -> String {
    format!(
        "The server's fleet signing key fingerprint is {fingerprint}.\n\
         Compare it with \"Fleet signing key fingerprint\" from `grdr server init` or the \
         server startup log (not the TLS certificate `--server-fingerprint`)."
    )
}

fn is_service_not_listening(err: &str) -> bool {
    err.starts_with("daemon offline:") || err.starts_with("inspect Unix endpoint before connect:")
}

fn wait_and_send<F>(
    wait: Duration,
    poll: Duration,
    mut attempt: F,
) -> Result<LocalResponseFrame, EnrolCliError>
where
    F: FnMut() -> Result<LocalResponseFrame, String>,
{
    let started = Instant::now();
    loop {
        match attempt() {
            Ok(frame) if frame.ok => return Ok(frame),
            Ok(frame) => {
                return Err(EnrolCliError::Service(format!(
                    "{}: {}",
                    frame.error_code, frame.message
                )));
            }
            Err(err) if is_service_not_listening(&err) && started.elapsed() < wait => {
                let remaining = wait.saturating_sub(started.elapsed());
                if remaining.is_zero() {
                    return Err(service_unreachable(&err));
                }
                std::thread::sleep(poll.min(remaining));
            }
            Err(err) => {
                return Err(service_unreachable(&err));
            }
        }
    }
}

fn service_unreachable(err: &str) -> EnrolCliError {
    let brand = crate::brand::brand_short_name();
    EnrolCliError::Service(format!(
        "the {brand} service is not reachable ({err}); start it and try again"
    ))
}

fn ask_service(
    kind: LocalCommandKind,
    payload: Vec<u8>,
) -> Result<LocalResponseFrame, EnrolCliError> {
    let mut payload = zeroize::Zeroizing::new(payload);
    wait_and_send(Duration::ZERO, Duration::ZERO, || {
        crate::cli_term::send_daemon_ipc(kind, String::new(), std::mem::take(&mut *payload), 0)
    })
}

#[cfg(test)]
#[path = "enrol_join_tests.rs"]
mod tests;

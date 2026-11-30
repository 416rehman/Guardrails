// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

use std::collections::BTreeSet;
use std::sync::Mutex;

use zeroize::Zeroizing;

/// Starts and feeds the Linux guest helper through the WSL plugin API.
pub(crate) trait GuestHost {
    fn mount_guest_dir(&self, session: u32, plan: &EnrollmentPlan) -> bool;
    fn start_guest(&self, session: u32, argv: &[String]) -> Option<Box<dyn GuestStdin>>;
}

pub(crate) trait GuestStdin {
    fn send_all(&mut self, bytes: &[u8]) -> bool;
    /// Waits up to `timeout_ms` for the guest helper to report that the host accepted its
    /// enrolment.
    fn await_enrolled(&mut self, timeout_ms: u32) -> bool;
}

/// Source of single-use enrollment tokens, each bound to the WSL session that asks for it.
pub(crate) trait TokenSource {
    fn fetch_token(&self, session: u32) -> Option<Zeroizing<Vec<u8>>>;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct EnrollmentPlan {
    pub windows_guest_dir: String,
    pub linux_mount_dir: String,
    pub mount_name: String,
    pub guest_file: String,
    pub vsock_port: u32,
    pub io_timeout_ms: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum EnrollOutcome {
    Enrolled,
    AlreadyEnrolled,
    GuestUnavailable,
    TokenUnavailable,
    DeliveryFailed,
    NotAccepted,
}

pub(crate) struct Enroller<H, T> {
    host: H,
    tokens: T,
    plan: EnrollmentPlan,
    enrolled: Mutex<BTreeSet<u32>>,
}

impl EnrollmentPlan {
    pub(crate) fn guest_path(&self) -> String {
        format!("{}/{}", self.linux_mount_dir, self.guest_file)
    }

    fn guest_argv(&self, session: u32) -> Vec<String> {
        vec![
            self.guest_path(),
            "--enroll-stdin".to_string(),
            "--vsock-port".to_string(),
            self.vsock_port.to_string(),
            "--timeout-ms".to_string(),
            self.io_timeout_ms.to_string(),
            "--session-id".to_string(),
            session.to_string(),
        ]
    }

    fn is_well_formed(&self) -> bool {
        let clean = |text: &str| {
            !text.is_empty() && !text.contains("..") && text.chars().all(|c| c.is_ascii_graphic())
        };
        self.linux_mount_dir.starts_with('/')
            && clean(&self.linux_mount_dir)
            && clean(&self.guest_file)
            && !self.guest_file.contains('/')
    }
}

impl<H: GuestHost, T: TokenSource> Enroller<H, T> {
    pub(crate) fn new(host: H, tokens: T, plan: EnrollmentPlan) -> Self {
        Self {
            host,
            tokens,
            plan,
            enrolled: Mutex::new(BTreeSet::new()),
        }
    }

    /// Enrols one WSL session. Safe to call from both the VM and the distribution hook:
    /// a session the host accepted is left alone, and a failed or refused one is retried.
    pub(crate) fn enroll(&self, session: u32) -> EnrollOutcome {
        if session == 0 || !self.plan.is_well_formed() {
            return EnrollOutcome::GuestUnavailable;
        }
        if self.is_enrolled(session) {
            return EnrollOutcome::AlreadyEnrolled;
        }
        if !self.host.mount_guest_dir(session, &self.plan) {
            return EnrollOutcome::GuestUnavailable;
        }
        let Some(mut stdin) = self
            .host
            .start_guest(session, &self.plan.guest_argv(session))
        else {
            return EnrollOutcome::GuestUnavailable;
        };
        let Some(token) = self.tokens.fetch_token(session) else {
            return EnrollOutcome::TokenUnavailable;
        };
        if !stdin.send_all(&token) {
            return EnrollOutcome::DeliveryFailed;
        }
        if !stdin.await_enrolled(self.plan.io_timeout_ms) {
            return EnrollOutcome::NotAccepted;
        }
        self.mark_enrolled(session);
        EnrollOutcome::Enrolled
    }

    pub(crate) fn forget(&self, session: u32) {
        if let Ok(mut guard) = self.enrolled.lock() {
            guard.remove(&session);
        }
    }

    fn is_enrolled(&self, session: u32) -> bool {
        self.enrolled
            .lock()
            .map(|guard| guard.contains(&session))
            .unwrap_or(false)
    }

    fn mark_enrolled(&self, session: u32) {
        if let Ok(mut guard) = self.enrolled.lock() {
            guard.insert(session);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::rc::Rc;

    #[derive(Default)]
    struct Recorded {
        mounts: Vec<(u32, String)>,
        argv: Vec<Vec<String>>,
        sent: Vec<Vec<u8>>,
    }

    struct FakeHost {
        recorded: Rc<RefCell<Recorded>>,
        mount_ok: bool,
        start_ok: bool,
        send_ok: bool,
        accepted: bool,
    }

    struct FakeStdin {
        recorded: Rc<RefCell<Recorded>>,
        send_ok: bool,
        accepted: bool,
    }

    struct FakeTokens(Option<&'static [u8]>);

    impl GuestHost for FakeHost {
        fn mount_guest_dir(&self, session: u32, plan: &EnrollmentPlan) -> bool {
            self.recorded
                .borrow_mut()
                .mounts
                .push((session, plan.linux_mount_dir.clone()));
            self.mount_ok
        }

        fn start_guest(&self, _session: u32, argv: &[String]) -> Option<Box<dyn GuestStdin>> {
            self.recorded.borrow_mut().argv.push(argv.to_vec());
            self.start_ok.then(|| {
                Box::new(FakeStdin {
                    recorded: Rc::clone(&self.recorded),
                    send_ok: self.send_ok,
                    accepted: self.accepted,
                }) as Box<dyn GuestStdin>
            })
        }
    }

    impl GuestStdin for FakeStdin {
        fn send_all(&mut self, bytes: &[u8]) -> bool {
            self.recorded.borrow_mut().sent.push(bytes.to_vec());
            self.send_ok
        }

        fn await_enrolled(&mut self, _timeout_ms: u32) -> bool {
            self.accepted
        }
    }

    impl TokenSource for FakeTokens {
        fn fetch_token(&self, _session: u32) -> Option<Zeroizing<Vec<u8>>> {
            self.0.map(|bytes| Zeroizing::new(bytes.to_vec()))
        }
    }

    fn plan() -> EnrollmentPlan {
        EnrollmentPlan {
            windows_guest_dir: r"C:\Program Files\Product\wsl-guest".into(),
            linux_mount_dir: "/mnt/wsl/ns-guest".into(),
            mount_name: "ns-guest".into(),
            guest_file: "ns-wsl-guest".into(),
            vsock_port: 4242,
            io_timeout_ms: 1500,
        }
    }

    fn enroller(
        mount_ok: bool,
        start_ok: bool,
        send_ok: bool,
        token: Option<&'static [u8]>,
    ) -> (Enroller<FakeHost, FakeTokens>, Rc<RefCell<Recorded>>) {
        let recorded = Rc::new(RefCell::new(Recorded::default()));
        let host = FakeHost {
            recorded: Rc::clone(&recorded),
            mount_ok,
            start_ok,
            send_ok,
            accepted: true,
        };
        (Enroller::new(host, FakeTokens(token), plan()), recorded)
    }

    #[test]
    fn vm_start_enrols_once_and_passes_the_token_on_stdin_only() {
        let (enroller, recorded) = enroller(true, true, true, Some(b"tok-1"));
        assert_eq!(enroller.enroll(7), EnrollOutcome::Enrolled);
        assert_eq!(enroller.enroll(7), EnrollOutcome::AlreadyEnrolled);
        let rec = recorded.borrow();
        assert_eq!(rec.sent, vec![b"tok-1".to_vec()]);
        let argv = rec.argv.first().expect("argv");
        assert_eq!(
            argv.first().map(String::as_str),
            Some("/mnt/wsl/ns-guest/ns-wsl-guest")
        );
        assert!(argv.iter().all(|arg| !arg.contains("tok-1")));
        assert!(
            argv.ends_with(&["--session-id".to_string(), "7".to_string()]),
            "the real WSL session id reaches the guest"
        );
        assert_eq!(rec.mounts.len(), 1);
    }

    #[test]
    fn a_failed_vm_enrolment_is_retried_at_distribution_start() {
        let recorded = Rc::new(RefCell::new(Recorded::default()));
        let first = Enroller::new(
            FakeHost {
                recorded: Rc::clone(&recorded),
                mount_ok: true,
                start_ok: true,
                send_ok: true,
                accepted: true,
            },
            FakeTokens(None),
            plan(),
        );
        assert_eq!(first.enroll(9), EnrollOutcome::TokenUnavailable);
        assert!(recorded.borrow().sent.is_empty());
        let (retry, retry_rec) = enroller(true, true, true, Some(b"tok-2"));
        assert_eq!(retry.enroll(9), EnrollOutcome::Enrolled);
        assert_eq!(retry_rec.borrow().sent, vec![b"tok-2".to_vec()]);
    }

    #[test]
    fn a_host_that_refuses_the_enrolment_leaves_the_session_to_be_retried() {
        let recorded = Rc::new(RefCell::new(Recorded::default()));
        let refused = Enroller::new(
            FakeHost {
                recorded: Rc::clone(&recorded),
                mount_ok: true,
                start_ok: true,
                send_ok: true,
                accepted: false,
            },
            FakeTokens(Some(b"tok-refused")),
            plan(),
        );
        assert_eq!(refused.enroll(4), EnrollOutcome::NotAccepted);
        assert_eq!(
            refused.enroll(4),
            EnrollOutcome::NotAccepted,
            "a refused session is tried again, not remembered as enrolled"
        );
        assert_eq!(recorded.borrow().sent.len(), 2);

        let (accepted, _) = enroller(true, true, true, Some(b"tok-ok"));
        assert_eq!(accepted.enroll(4), EnrollOutcome::Enrolled);
    }

    #[test]
    fn missing_guest_or_failed_delivery_never_marks_the_session_enrolled() {
        let (no_mount, _) = enroller(false, true, true, Some(b"t"));
        assert_eq!(no_mount.enroll(3), EnrollOutcome::GuestUnavailable);
        let (no_start, _) = enroller(true, false, true, Some(b"t"));
        assert_eq!(no_start.enroll(3), EnrollOutcome::GuestUnavailable);
        let (bad_send, _) = enroller(true, true, false, Some(b"t"));
        assert_eq!(bad_send.enroll(3), EnrollOutcome::DeliveryFailed);
        assert_eq!(bad_send.enroll(3), EnrollOutcome::DeliveryFailed);
    }

    #[test]
    fn stopping_a_vm_allows_a_later_session_with_the_same_id_to_enrol() {
        let (enroller, _) = enroller(true, true, true, Some(b"tok"));
        assert_eq!(enroller.enroll(5), EnrollOutcome::Enrolled);
        enroller.forget(5);
        assert_eq!(enroller.enroll(5), EnrollOutcome::Enrolled);
    }

    #[test]
    fn malformed_plan_paths_are_refused() {
        let mut bad = plan();
        bad.guest_file = "../evil".into();
        assert!(!bad.is_well_formed());
        let mut relative = plan();
        relative.linux_mount_dir = "mnt/wsl".into();
        assert!(!relative.is_well_formed());
        assert!(plan().is_well_formed());
        assert_eq!(EnrollOutcome::GuestUnavailable, {
            let recorded = Rc::new(RefCell::new(Recorded::default()));
            let host = FakeHost {
                recorded,
                mount_ok: true,
                start_ok: true,
                send_ok: true,
                accepted: true,
            };
            Enroller::new(host, FakeTokens(Some(b"t")), bad).enroll(1)
        });
    }
}

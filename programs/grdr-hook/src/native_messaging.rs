// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! The persistent `grdr.browser` native messaging host: it reads the extension's length-prefixed
//! JSON messages from stdin, relays `hello`, `decide` and `event` to the daemon over the existing
//! `Decide` IPC, and writes the answers to stdout (`docs/design/17` section 4).

use std::borrow::Cow;
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::path::Path;
use std::process::ExitCode;
use std::time::Instant;

use grdr_crypto::sha256_hex;
use grdr_os_clock::{Clock, SystemClock};
use grdr_wire::browser_allowlist::BrowserCallerIdentity;
use grdr_wire::browser_frames::{BrowserFieldCheck, validate_browser_fields};
use grdr_wire::browser_native::{
    NATIVE_PROTOCOL_VERSION, NativeBrowserTarget, NativeClientMessage, NativeDecideRequest,
    NativeEventAckReply, NativeEventMessage, NativeHelloReply, NativeHelloRequest,
    NativeHostMessage, NativeVerdict, NativeVerdictReply, decode_native_payload,
};
use grdr_wire::limits::embedded_limits;
use grdr_wire::messages::{
    BrowserEventFrame, BrowserHelloRequestFrame, DecideRequestFrame, WireActionClass,
    WireControlPoint, WireVerdict,
};

use crate::dialect::PRE_ACTION_POINT;
use crate::floor_fallback::{FloorQuery, evaluate_floor_query};
use crate::ipc_transport::boot_mono_ms;
use crate::native_allowlist::{
    CODE_HOOK_UNLISTED_EXTENSION, load_verified_extension_allowlist,
    validate_caller_against_allowlist,
};
pub use crate::native_allowlist::{HookLaunchMode, classify_launch_mode};
use crate::native_ipc::{BrowserDaemonSession, NativeTimeouts};
pub use crate::native_messaging_io::CODE_HOOK_NATIVE_PROTOCOL;
use crate::native_messaging_io::{
    Incoming, deny_before_reply, offline_target_label, protocol_error, read_frame, refuse,
    sanitize_startup_error, user_locale, validate_decide_request, write_frame,
};
use crate::offline_spool::{
    OfflineSpoolEntry, enqueue_offline_entry_within, resolve_offline_spool_dir, shim_deadline_from,
};

const RULE_NO_HELLO: &str = "HOOK-BROWSER-NO-HELLO";
const RULE_INVALID_FIELDS: &str = "HOOK-BROWSER-INVALID-FIELDS";

pub struct NativeHostOptions<'a> {
    pub state_dir: &'a Path,
    pub socket_override: Option<&'a str>,
    pub protected: bool,
    pub caller: BrowserCallerIdentity,
}

/// What the daemon told the host in its `hello` reply; a decision before it carries neither.
enum Greeting {
    Pending,
    Received {
        device_id: String,
        ui_locale: Option<String>,
        host_version: String,
    },
}

struct HostSession {
    browser: NativeBrowserTarget,
    organization_id: String,
    caller_origin: String,
    greeting: Greeting,
    hook_seq: u64,
}

struct Host<'a> {
    opts: &'a NativeHostOptions<'a>,
    timeouts: NativeTimeouts,
    daemon: BrowserDaemonSession,
    session: HostSession,
}

impl HostSession {
    fn for_caller(caller: &BrowserCallerIdentity) -> Self {
        Self {
            browser: match caller {
                BrowserCallerIdentity::FirefoxExtension { .. } => NativeBrowserTarget::Firefox,
                BrowserCallerIdentity::ChromiumOrigin { .. } => NativeBrowserTarget::Chrome,
            },
            organization_id: String::new(),
            caller_origin: caller.origin_string(),
            greeting: Greeting::Pending,
            hook_seq: 0,
        }
    }

    fn agent(&self) -> String {
        self.browser.to_wire().agent_name()
    }

    /// The session of this browser on this machine, known once the daemon has said who it is.
    fn session_id(&self) -> Option<String> {
        match &self.greeting {
            Greeting::Pending => None,
            Greeting::Received { device_id, .. } => {
                Some(self.browser.to_wire().session_id(device_id))
            }
        }
    }
}

impl Host<'_> {
    fn serve<R: Read, W: Write>(mut self, reader: &mut R, writer: &mut W) -> ExitCode {
        loop {
            let payload = match read_frame(reader) {
                Ok(Incoming::EndOfInput) => return ExitCode::SUCCESS,
                Ok(Incoming::Message(bytes)) => bytes,
                Err(err) => return refuse(&protocol_error(&err)),
            };
            let Ok(message) = decode_native_payload::<NativeClientMessage>(&payload) else {
                return refuse(&protocol_error("malformed message from the extension"));
            };
            let reply = match message {
                NativeClientMessage::Hello(req) => match self.hello(req) {
                    Ok(reply) => reply,
                    Err(err) => return refuse(&err),
                },
                NativeClientMessage::Decide(req) => self.decide(req),
                NativeClientMessage::Event(req) => self.event(req),
            };
            if let Err(err) = write_frame(writer, &reply) {
                return refuse(&protocol_error(&format!(
                    "could not write the host reply: {err}"
                )));
            }
        }
    }

    fn hello(&mut self, req: NativeHelloRequest) -> Result<NativeHostMessage, String> {
        if matches!(self.session.greeting, Greeting::Received { .. }) {
            return Err(protocol_error("duplicate hello on an active session"));
        }
        let consistent = matches!(
            (&self.opts.caller, req.browser),
            (
                BrowserCallerIdentity::FirefoxExtension { .. },
                NativeBrowserTarget::Firefox
            ) | (
                BrowserCallerIdentity::ChromiumOrigin { .. },
                NativeBrowserTarget::Chrome | NativeBrowserTarget::Edge
            )
        );
        if !consistent {
            return Err(format!(
                "{CODE_HOOK_UNLISTED_EXTENSION}: the hello does not match the extension that launched the host"
            ));
        }
        if req.protocol_version != NATIVE_PROTOCOL_VERSION {
            return Err(protocol_error(&format!(
                "the extension speaks protocol {}, this host speaks {NATIVE_PROTOCOL_VERSION}",
                req.protocol_version
            )));
        }
        let limits = embedded_limits().map_err(|err| protocol_error(&err.to_string()))?;
        if req.organization_id.len() > limits.browser_field_max_bytes
            || req.organization_id.chars().any(char::is_control)
        {
            return Err(protocol_error("invalid organization_id in hello"));
        }
        self.session.browser = req.browser;
        self.session
            .organization_id
            .clone_from(&req.organization_id);
        let reply = self
            .daemon
            .send_hello(BrowserHelloRequestFrame {
                protocol_version: req.protocol_version,
                extension_version: req.extension_version,
                browser: req.browser.to_wire() as i32,
                organization_id: req.organization_id,
                caller_origin: self.session.caller_origin.clone(),
            })
            .map_err(|err| protocol_error(&format!("daemon hello failed: {err}")))?;
        if reply.protocol_version != NATIVE_PROTOCOL_VERSION {
            return Err(protocol_error(&format!(
                "daemon answered with protocol {}, expected {NATIVE_PROTOCOL_VERSION}",
                reply.protocol_version
            )));
        }
        let ui_locale = user_locale();
        self.session.greeting = Greeting::Received {
            device_id: reply.device_id.clone(),
            ui_locale: ui_locale.clone(),
            host_version: reply.daemon_version.clone(),
        };
        Ok(NativeHostMessage::Hello(NativeHelloReply {
            protocol_version: reply.protocol_version,
            host_version: reply.daemon_version,
            device_id: reply.device_id,
            policy_revision: reply.policy_revision,
            policy_epoch: reply.policy_epoch,
            floor_digest: reply.floor_digest,
            policy_digest: reply.policy_digest,
            floor_signer_key_id: reply.floor_signer_key_id,
            floor_signature_b64: reply.floor_signature_b64,
            fail_closed_on_degraded: reply.fail_closed_on_degraded,
            ui_locale,
        }))
    }

    fn decide(&mut self, req: NativeDecideRequest) -> NativeHostMessage {
        let Some(session_id) = self.session.session_id() else {
            return deny_before_reply(req.request_id, RULE_NO_HELLO, "decide before hello");
        };
        if let Err(detail) = validate_decide_request(&req, &self.session.organization_id) {
            return deny_before_reply(req.request_id, RULE_INVALID_FIELDS, &detail);
        }
        self.session.hook_seq = self.session.hook_seq.saturating_add(1);
        let started = Instant::now();
        let target = decision_target(&req);
        let action_class = req.action_class.to_fast();
        let frame = DecideRequestFrame {
            request_id: req.request_id.clone(),
            hook_seq: self.session.hook_seq,
            agent: self.session.agent(),
            control_point: WireControlPoint::Browser as i32,
            action_class: WireActionClass::from_fast(action_class) as i32,
            session_id: session_id.clone(),
            target: target.clone(),
            summary: req
                .tool_name
                .clone()
                .unwrap_or_else(|| req.transport.clone()),
            sha256: sha256_hex(target.as_bytes()),
            emitted_mono_ms: boot_mono_ms(&SystemClock::new()),
            tool_name: req.tool_name.clone().unwrap_or_default(),
            ..DecideRequestFrame::default()
        };
        let budget = self.timeouts.decide_budget(req.budget_ms);
        let (verdict, rule_id, reason) = match self.daemon.send_decide(frame, budget) {
            Ok(answer) => (
                WireVerdict::try_from(answer.verdict).unwrap_or(WireVerdict::Block),
                answer.rule_id,
                answer.reason,
            ),
            Err(daemon_error) => {
                let outcome = evaluate_floor_query(
                    &FloorQuery {
                        agent: &self.session.agent(),
                        control_point: PRE_ACTION_POINT,
                        action_class,
                        target: Cow::Borrowed(&target),
                    },
                    self.opts.state_dir,
                    self.opts.protected,
                    &daemon_error,
                );
                let offline_target = offline_target_label(&req);
                self.record_offline(
                    &session_id,
                    &offline_target,
                    outcome.verdict,
                    &outcome.reason,
                    started,
                );
                (outcome.verdict, outcome.rule_id, outcome.reason)
            }
        };
        let (ui_locale, host_version) = match &self.session.greeting {
            Greeting::Pending => (None, None),
            Greeting::Received {
                ui_locale,
                host_version,
                ..
            } => (ui_locale.clone(), Some(host_version.clone())),
        };
        NativeHostMessage::Verdict(NativeVerdictReply {
            request_id: req.request_id,
            verdict: to_native_verdict(verdict),
            rule_id,
            reason,
            ui_locale,
            host_version,
        })
    }

    fn event(&mut self, req: NativeEventMessage) -> NativeHostMessage {
        if self.session.session_id().is_none() {
            return NativeHostMessage::EventAck(NativeEventAckReply {
                event_id: req.event_id,
                accepted: false,
                attempt_id: None,
            });
        }
        let Ok(limits) = embedded_limits() else {
            return NativeHostMessage::EventAck(NativeEventAckReply {
                event_id: req.event_id,
                accepted: false,
                attempt_id: None,
            });
        };
        if validate_browser_fields(BrowserFieldCheck {
            hostname: &req.hostname,
            transport: &req.transport,
            tool_name: req.tool_name.as_deref().unwrap_or_default(),
            server_id: req.server_id.as_deref().unwrap_or_default(),
            organization_id: &self.session.organization_id,
            secret_rule_ids: &req.secret_rule_ids,
            file_extensions: &req.file_extensions,
            max_field_bytes: limits.browser_field_max_bytes,
            max_list_items: limits.browser_list_max_items,
        })
        .is_err()
        {
            return NativeHostMessage::EventAck(NativeEventAckReply {
                event_id: req.event_id,
                accepted: false,
                attempt_id: None,
            });
        }
        let frame = BrowserEventFrame {
            event_id: req.event_id.clone(),
            kind: req.kind.to_wire() as i32,
            hostname: req.hostname,
            transport: req.transport,
            tool_name: req.tool_name.unwrap_or_default(),
            server_id: req.server_id.unwrap_or_default(),
            secret_rule_ids: req.secret_rule_ids,
            file_extensions: req.file_extensions,
            browser: self.session.browser.to_wire() as i32,
            organization_id: self.session.organization_id.clone(),
        };
        let ack = self.daemon.send_event(frame).ok();
        NativeHostMessage::EventAck(NativeEventAckReply {
            event_id: req.event_id,
            accepted: ack.as_ref().is_some_and(|a| a.accepted),
            attempt_id: ack
                .map(|a| a.attempt_id)
                .filter(|attempt_id| !attempt_id.is_empty()),
        })
    }

    fn record_offline(
        &self,
        session_id: &str,
        target: &str,
        verdict: WireVerdict,
        reason: &str,
        started: Instant,
    ) {
        let spool_dir = resolve_offline_spool_dir(self.opts.protected, self.opts.state_dir);
        let agent = self.session.agent();
        let entry = OfflineSpoolEntry {
            agent: &agent,
            session_id,
            target,
            verdict: offline_verdict_label(verdict),
            reason,
            ts_unix_ms: SystemClock::new()
                .now_wall()
                .map_or(0, |now| now.as_millisecond()),
        };
        if let Err(err) = enqueue_offline_entry_within(
            self.opts.protected,
            &spool_dir,
            entry,
            shim_deadline_from(started),
        ) {
            eprintln!("browser offline spool write failed: {}", err.kind());
        }
    }
}

pub fn run_browser_native_host(opts: NativeHostOptions<'_>) -> ExitCode {
    if let Err(err) = load_verified_extension_allowlist(opts.state_dir, opts.protected)
        .and_then(|list| validate_caller_against_allowlist(&list, &opts.caller))
    {
        eprintln!("{err}");
        return ExitCode::from(2);
    }
    let timeouts = match NativeTimeouts::from_embedded_limits() {
        Ok(timeouts) => timeouts,
        Err(err) => {
            eprintln!(
                "{}",
                protocol_error(&format!("operational limits unavailable: {err}"))
            );
            return ExitCode::from(2);
        }
    };
    let daemon = match BrowserDaemonSession::new(opts.protected, opts.socket_override, timeouts) {
        Ok(daemon) => daemon,
        Err(err) => {
            eprintln!(
                "{}",
                protocol_error(&format!(
                    "browser daemon session unavailable: {}",
                    sanitize_startup_error(&err)
                ))
            );
            return ExitCode::from(2);
        }
    };
    let stdin = io::stdin();
    let stdout = io::stdout();
    let host = Host {
        opts: &opts,
        timeouts,
        daemon,
        session: HostSession::for_caller(&opts.caller),
    };
    host.serve(
        &mut BufReader::new(stdin.lock()),
        &mut BufWriter::new(stdout.lock()),
    )
}

fn decision_target(req: &NativeDecideRequest) -> String {
    if let Some(tool) = req
        .tool_name
        .as_deref()
        .filter(|tool| !tool.trim().is_empty())
    {
        return format!("webmcp:{}/{tool}", req.hostname);
    }
    let path = if req.url_path.is_empty() {
        "/"
    } else {
        req.url_path.as_str()
    };
    format!("https://{}{path}", req.hostname)
}

const fn to_native_verdict(verdict: WireVerdict) -> NativeVerdict {
    match verdict {
        WireVerdict::Allow => NativeVerdict::Allow,
        WireVerdict::Ask => NativeVerdict::StepUp,
        WireVerdict::Block | WireVerdict::Unspecified => NativeVerdict::Deny,
    }
}

const fn offline_verdict_label(verdict: WireVerdict) -> &'static str {
    match verdict {
        WireVerdict::Allow => "allow",
        WireVerdict::Ask => "ask",
        WireVerdict::Block | WireVerdict::Unspecified => "block",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decide(tool: Option<&str>, path: &str) -> NativeDecideRequest {
        NativeDecideRequest {
            request_id: "r1".into(),
            budget_ms: 0,
            action_class: grdr_wire::browser_native::NativeActionClass::NetRequest,
            hostname: "chat.example.test".into(),
            url_path: path.into(),
            transport: "fetch".into(),
            has_file_upload: false,
            file_extensions: Vec::new(),
            secret_rule_ids: Vec::new(),
            tool_name: tool.map(str::to_owned),
            server_id: None,
        }
    }

    #[test]
    fn a_tool_call_targets_the_tool_and_a_request_targets_the_url() {
        assert_eq!(
            decision_target(&decide(Some("search"), "/x")),
            "webmcp:chat.example.test/search"
        );
        assert_eq!(
            decision_target(&decide(None, "/api/chat")),
            "https://chat.example.test/api/chat"
        );
        assert_eq!(
            decision_target(&decide(None, "")),
            "https://chat.example.test/"
        );
    }

    #[test]
    fn event_and_duplicate_hello_enforce_greeting_state() {
        let opts = NativeHostOptions {
            state_dir: Path::new("."),
            socket_override: None,
            protected: false,
            caller: BrowserCallerIdentity::FirefoxExtension {
                extension_id: "adr@guardrails.dev".into(),
            },
        };
        let timeouts = NativeTimeouts::from_embedded_limits().expect("limits");
        let daemon = BrowserDaemonSession::new(false, None, timeouts).expect("daemon session");
        let mut host = Host {
            opts: &opts,
            timeouts,
            daemon,
            session: HostSession::for_caller(&opts.caller),
        };
        let ack = host.event(NativeEventMessage {
            event_id: "e1".into(),
            kind: grdr_wire::browser_native::NativeEventKind::Upload,
            hostname: "chat.example.test".into(),
            transport: "fetch".into(),
            tool_name: None,
            server_id: None,
            secret_rule_ids: Vec::new(),
            file_extensions: Vec::new(),
        });
        assert!(matches!(
            ack,
            NativeHostMessage::EventAck(NativeEventAckReply {
                accepted: false,
                ..
            })
        ));
        host.session.greeting = Greeting::Received {
            device_id: "dev-1".into(),
            ui_locale: None,
            host_version: "0.1.0".into(),
        };
        let dup = host.hello(NativeHelloRequest {
            protocol_version: NATIVE_PROTOCOL_VERSION,
            extension_version: "0.1.0".into(),
            browser: NativeBrowserTarget::Firefox,
            organization_id: String::new(),
        });
        assert!(dup.is_err());
        assert!(dup.unwrap_err().contains("duplicate hello"));
    }
}

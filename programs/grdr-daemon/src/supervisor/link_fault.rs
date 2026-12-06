// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Why a child's request channel stopped answering, and the health condition each cause reports.

use std::process::ExitStatus;

use crate::supervisor::{ChildRole, SupervisorError};

/// The health condition for a child that stopped answering, shared with the tamper table.
pub(crate) const CHILD_UNRESPONSIVE: &str = "child-unresponsive";

/// Why a link stopped answering. Every fault is final: the child is restarted. A fault is kept
/// unless a later one names its cause (see [`LinkFault::explains`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LinkFault {
    SendFailed,
    ReplyFailed,
    StreamDesync,
    UnexpectedFrame,
    /// A heartbeat went unanswered or a request stayed in flight past its budget.
    Unresponsive,
    /// The child process ended on its own.
    Exited(ExitStatus),
    /// Supervision stopped the child for crossing the named memory rung.
    MemoryLimit(&'static str),
    /// Repeated bundle or trust-key syncs failed on this child, so supervision restarts it.
    BundleSyncFailed,
    /// Supervision closed the link to stop or replace the child.
    Closed,
}

impl LinkFault {
    #[must_use]
    pub(crate) fn reason(self, role: ChildRole) -> String {
        let what = match self {
            Self::Unresponsive => return CHILD_UNRESPONSIVE.to_string(),
            Self::Exited(status) => return format!("{}-exited:{status}", role.label()),
            Self::MemoryLimit(rung) => return rung.to_string(),
            Self::BundleSyncFailed => "bundle-sync-failed",
            Self::SendFailed => "pipe-send-failed",
            Self::ReplyFailed => "reply-timeout-or-eof",
            Self::StreamDesync => "stream-desync",
            Self::UnexpectedFrame => "unexpected-frame",
            Self::Closed => "link-closed",
        };
        format!("{}-{what}", role.label())
    }

    /// Whether this fault names the cause of the `earlier` one: a pipe that failed because the
    /// child ended is reported as the exit, with its status.
    #[must_use]
    pub(crate) const fn explains(self, earlier: Self) -> bool {
        matches!(
            (self, earlier),
            (Self::Exited(_), Self::SendFailed | Self::ReplyFailed)
        )
    }

    pub(crate) fn error(self, role: ChildRole) -> SupervisorError {
        SupervisorError::LinkFailed {
            role: role.name(),
            reason: self.reason(role),
        }
    }
}

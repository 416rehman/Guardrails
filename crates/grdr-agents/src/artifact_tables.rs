// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The one table of artifact kinds and install scopes: each row's position is its sort rank and
//! its tag is the part of an artifact id that names it.

use grdr_model::{ArtifactKind, ArtifactScope};

const KINDS: [(ArtifactKind, &str); 6] = [
    (ArtifactKind::Skill, "skl"),
    (ArtifactKind::Plugin, "plg"),
    (ArtifactKind::Rule, "rul"),
    (ArtifactKind::Command, "cmd"),
    (ArtifactKind::Subagent, "sub"),
    (ArtifactKind::Other, "oth"),
];

const SCOPES: [(ArtifactScope, &str); 3] = [
    (ArtifactScope::User, "usr"),
    (ArtifactScope::Workspace, "ws"),
    (ArtifactScope::Managed, "mng"),
];

/// Sort rank and id tag of a kind.
pub(crate) fn kind_row(kind: ArtifactKind) -> Option<(usize, &'static str)> {
    KINDS
        .iter()
        .enumerate()
        .find(|(_, (row, _))| *row == kind)
        .map(|(rank, (_, tag))| (rank, *tag))
}

/// Sort rank and id tag of a scope.
pub(crate) fn scope_row(scope: ArtifactScope) -> Option<(usize, &'static str)> {
    SCOPES
        .iter()
        .enumerate()
        .find(|(_, (row, _))| *row == scope)
        .map(|(rank, (_, tag))| (rank, *tag))
}

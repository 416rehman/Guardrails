// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! Data classes, content kinds and the privacy order of commitments (`P8`).

use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DataClass {
    Identifier = 1,
    Structural = 2,
    Derived = 3,
    Content = 4,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContentKind {
    Argument = 1,
    Body = 2,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CommitmentClass {
    Identifier,
    Structural,
    Derived,
    ContentArgument,
    ContentBody,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditLane {
    Event,
    Decision,
    Spine,
    Evidence,
    Discovery,
    LocalDevice,
    Bulk,
}

#[derive(Clone, Debug, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FiveWayCommitments {
    pub d_identifier: String,
    pub d_structural: String,
    pub d_derived: String,
    pub d_argument: String,
    pub d_body: String,
    pub salt_identifier: Option<Vec<u8>>,
    pub salt_structural: Option<Vec<u8>>,
    pub salt_derived: Option<Vec<u8>>,
    pub salt_argument: Option<Vec<u8>>,
    pub salt_body: Option<Vec<u8>>,
}

impl DataClass {
    pub const fn sensitivity_rank(self) -> u8 {
        match self {
            Self::Structural => 0,
            Self::Derived => 1,
            Self::Identifier => 2,
            Self::Content => 3,
        }
    }

    pub const fn wire_name(&self) -> &'static str {
        match self {
            Self::Identifier => "identifier",
            Self::Structural => "structural",
            Self::Derived => "derived",
            Self::Content => "content",
        }
    }
}

impl PartialOrd for DataClass {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for DataClass {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.sensitivity_rank().cmp(&other.sensitivity_rank())
    }
}

impl ContentKind {
    pub const fn sensitivity_rank(self) -> u8 {
        match self {
            Self::Argument => 3,
            Self::Body => 4,
        }
    }

    pub const fn commitment_class(self) -> CommitmentClass {
        match self {
            Self::Argument => CommitmentClass::ContentArgument,
            Self::Body => CommitmentClass::ContentBody,
        }
    }

    pub const fn wire_name(&self) -> &'static str {
        match self {
            Self::Argument => "argument",
            Self::Body => "body",
        }
    }
}

impl PartialOrd for ContentKind {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for ContentKind {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.sensitivity_rank().cmp(&other.sensitivity_rank())
    }
}

impl CommitmentClass {
    pub const ALL: [Self; 5] = [
        Self::Identifier,
        Self::Structural,
        Self::Derived,
        Self::ContentArgument,
        Self::ContentBody,
    ];

    pub const fn sensitivity_rank(self) -> u8 {
        match self {
            Self::Structural => 0,
            Self::Derived => 1,
            Self::Identifier => 2,
            Self::ContentArgument => 3,
            Self::ContentBody => 4,
        }
    }

    pub const fn wire_name(&self) -> &'static str {
        match self {
            Self::Structural => "structural",
            Self::Derived => "derived",
            Self::Identifier => "identifier",
            Self::ContentArgument => "content.argument",
            Self::ContentBody => "content.body",
        }
    }
}

impl PartialOrd for CommitmentClass {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for CommitmentClass {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.sensitivity_rank().cmp(&other.sensitivity_rank())
    }
}

impl AuditLane {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "event" | "events" => Some(Self::Event),
            "decision" | "decisions" => Some(Self::Decision),
            "spine" => Some(Self::Spine),
            "evidence" => Some(Self::Evidence),
            "discovery" => Some(Self::Discovery),
            "local-device" | "local_device" | "local" => Some(Self::LocalDevice),
            "bulk" => Some(Self::Bulk),
            _ => None,
        }
    }

    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Event => "event",
            Self::Decision => "decision",
            Self::Spine => "spine",
            Self::Evidence => "evidence",
            Self::Discovery => "discovery",
            Self::LocalDevice => "local-device",
            Self::Bulk => "bulk",
        }
    }
}

impl FiveWayCommitments {
    pub fn slot(&self, cls: CommitmentClass) -> (&str, Option<&[u8]>) {
        match cls {
            CommitmentClass::Identifier => (&self.d_identifier, self.salt_identifier.as_deref()),
            CommitmentClass::Structural => (&self.d_structural, self.salt_structural.as_deref()),
            CommitmentClass::Derived => (&self.d_derived, self.salt_derived.as_deref()),
            CommitmentClass::ContentArgument => (&self.d_argument, self.salt_argument.as_deref()),
            CommitmentClass::ContentBody => (&self.d_body, self.salt_body.as_deref()),
        }
    }
}

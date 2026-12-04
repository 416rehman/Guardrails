// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use grdr_model::{ApprovalGrade, Grant};
use prost::Message as _;

pub const APPROVAL_BINDING_CODE_LENGTH: usize = 6;
const APPROVAL_ID_SUFFIX_LENGTH: usize = 32;
const RETRY_TOKEN_HEX_LENGTH: usize = 32;

#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct GetApprovalFrame {
    #[prost(string, tag = "1")]
    pub request_id: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, prost::Enumeration)]
#[repr(i32)]
pub enum ApprovalAnswer {
    Unspecified = 0,
    ApproveOnce = 1,
    Deny = 2,
}

#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct AnswerApprovalFrame {
    #[prost(string, tag = "1")]
    pub request_id: String,
    #[prost(enumeration = "ApprovalAnswer", tag = "2")]
    pub answer: i32,
    #[prost(bytes = "vec", tag = "3")]
    pub proof: Vec<u8>,
}

#[cfg(feature = "json-envelope")]
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QueuedApprovalProof {
    pub daemon_challenge: String,
    pub proof: crate::approval::StepUpProof,
}

#[cfg(feature = "json-envelope")]
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct QueuedApprovalChallenge {
    pub statement: crate::approval::ApprovalStatement,
    pub target: String,
}

impl GetApprovalFrame {
    #[must_use]
    pub fn request_payload(request_id: String) -> Vec<u8> {
        Self { request_id }.encode_to_vec()
    }
}

impl AnswerApprovalFrame {
    #[must_use]
    pub fn request_payload(request_id: String, answer: ApprovalAnswer) -> Vec<u8> {
        Self::request_payload_with_proof(request_id, answer, Vec::new())
    }

    #[must_use]
    pub fn request_payload_with_proof(
        request_id: String,
        answer: ApprovalAnswer,
        proof: Vec<u8>,
    ) -> Vec<u8> {
        Self {
            request_id,
            answer: answer as i32,
            proof,
        }
        .encode_to_vec()
    }
}

#[must_use]
pub fn is_local_approval_id(id: &str) -> bool {
    id.strip_prefix(Grant::LOCAL_APPROVAL_PREFIX)
        .is_some_and(|suffix| {
            suffix.len() == APPROVAL_ID_SUFFIX_LENGTH
                && suffix.bytes().all(|b| b.is_ascii_hexdigit())
        })
}

#[must_use]
pub fn is_retry_token(token: &str) -> bool {
    token.strip_prefix("rty_").is_some_and(|suffix| {
        suffix.len() == RETRY_TOKEN_HEX_LENGTH && suffix.bytes().all(|b| b.is_ascii_hexdigit())
    })
}

#[must_use]
pub fn grade_name(grade: ApprovalGrade) -> &'static str {
    match grade {
        ApprovalGrade::G0 => "G0",
        ApprovalGrade::G1 => "G1",
        ApprovalGrade::G2 => "G2",
        ApprovalGrade::G3 => "G3",
    }
}

#[must_use]
pub fn parse_grade(grade: &str) -> Option<ApprovalGrade> {
    match grade {
        "G0" => Some(ApprovalGrade::G0),
        "G1" => Some(ApprovalGrade::G1),
        "G2" => Some(ApprovalGrade::G2),
        "G3" => Some(ApprovalGrade::G3),
        _ => None,
    }
}

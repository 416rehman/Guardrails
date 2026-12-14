// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Refusal adapter for the one-time token ledger when reached through the operator store (`D-70`).

use grdr_model::CodedError;
use grdr_model::error::CODE_STORE_IO;

pub(super) struct OperatorTokenUseRepo;

fn operator_token_use_unavailable() -> CodedError {
    CodedError::new(
        CODE_STORE_IO,
        "The one-time token ledger belongs to tenant storage and is unavailable on the operator realm.",
        "Call federation token endpoints through a console listener with tenant storage.",
    )
}

impl grdr_ports::TokenUseRepo for OperatorTokenUseRepo {
    fn consume_token_use(
        &self,
        _ctx: &grdr_ports::SingleCtx,
        _kind: grdr_ports::TokenUseKind,
        _jti: &str,
        _expires_at_secs: i64,
        _now_secs: i64,
    ) -> Result<grdr_ports::TokenConsumeOutcome, CodedError> {
        Err(operator_token_use_unavailable())
    }

    fn release_token_use(
        &self,
        _ctx: &grdr_ports::SingleCtx,
        _kind: grdr_ports::TokenUseKind,
        _jti: &str,
        _expires_at_secs: i64,
    ) -> Result<bool, CodedError> {
        Err(operator_token_use_unavailable())
    }

    fn record_token_revocations(
        &self,
        _ctx: &grdr_ports::SingleCtx,
        _revocations: &[(grdr_ports::TokenUseKind, &str, i64)],
    ) -> Result<(), CodedError> {
        Err(operator_token_use_unavailable())
    }

    fn is_token_use_active(
        &self,
        _ctx: &grdr_ports::SingleCtx,
        _kind: grdr_ports::TokenUseKind,
        _jti: &str,
        _now_secs: i64,
    ) -> Result<bool, CodedError> {
        Err(operator_token_use_unavailable())
    }

    fn prune_expired_token_uses(&self, _now_secs: i64) -> Result<u64, CodedError> {
        Err(operator_token_use_unavailable())
    }
}

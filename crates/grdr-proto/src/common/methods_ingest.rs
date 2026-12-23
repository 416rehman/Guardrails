// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use super::methods::{IdempotencyLevel, MethodDescriptor};
use super::types::{AuditClass, ConfirmClass, RateClass};

const INGEST_SVC: &str = "grdr.ingest.v1alpha1.IngestService";

pub const PUSH_BATCH_METHOD: MethodDescriptor = MethodDescriptor {
    service: INGEST_SVC,
    method: "PushBatch",
    path: "/grdr.ingest.v1alpha1.IngestService/PushBatch",
    idempotency: IdempotencyLevel::Unknown,
    permission: "device.self.ingest",
    audit: AuditClass::None,
    rate_class: RateClass::Ingest,
    confirm: ConfirmClass::None,
    mcp_exposed: false,
    no_store: false,
    collection: None,
};

pub const INGEST_METHODS: &[MethodDescriptor] = &[PUSH_BATCH_METHOD];

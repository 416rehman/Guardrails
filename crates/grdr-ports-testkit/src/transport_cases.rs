// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! One table of back-end transport settings that server start-up and `grdr server preflight`
//! must judge identically.

use grdr_ports::ProfileKind;
use grdr_ports::transport::CODE_BACKEND_TLS;

/// Replaced by each caller with the path of a file holding [`TEST_CA_PEM`].
pub const SSLROOTCERT_PLACEHOLDER: &str = "{sslrootcert}";

/// Syntactically valid PEM bundle used as both the deployment CA and `sslrootcert`.
pub const TEST_CA_PEM: &str = "-----BEGIN CERTIFICATE-----\nMA==\n-----END CERTIFICATE-----\n";

#[derive(Debug, Clone, Copy)]
pub struct BackendTransportCase {
    pub profile: ProfileKind,
    pub postgres_dsn: &'static str,
    pub nats_url: Option<&'static str>,
    pub object_store_endpoint: Option<&'static str>,
    pub expected_code: Option<&'static str>,
}

const fn case(
    profile: ProfileKind,
    postgres_dsn: &'static str,
    nats_url: Option<&'static str>,
    object_store_endpoint: Option<&'static str>,
    expected_code: Option<&'static str>,
) -> BackendTransportCase {
    BackendTransportCase {
        profile,
        postgres_dsn,
        nats_url,
        object_store_endpoint,
        expected_code,
    }
}

const PG_VERIFY_FULL: &str = "postgres://grdr@127.0.0.1:1/guardrails?sslmode=verify-full";
const NATS_TLS: Option<&str> = Some("tls://127.0.0.1:1");
const REFUSED: Option<&str> = Some(CODE_BACKEND_TLS);

pub const BACKEND_TRANSPORT_CASES: &[BackendTransportCase] = &[
    case(ProfileKind::Ha, PG_VERIFY_FULL, None, None, None),
    case(
        ProfileKind::Ha,
        "postgres://grdr@127.0.0.1:1/guardrails?sslmode=verify-ca&sslrootcert={sslrootcert}",
        None,
        None,
        None,
    ),
    case(
        ProfileKind::Ha,
        "postgres://grdr@127.0.0.1:1/guardrails?sslmode=verify-ca",
        None,
        None,
        REFUSED,
    ),
    case(
        ProfileKind::Ha,
        "postgres://grdr@127.0.0.1:1/guardrails?sslmode=require",
        None,
        None,
        REFUSED,
    ),
    case(
        ProfileKind::Ha,
        "postgres://grdr@127.0.0.1:1/guardrails?sslmode=prefer",
        None,
        None,
        REFUSED,
    ),
    case(
        ProfileKind::Ha,
        "postgres://grdr@127.0.0.1:1/guardrails?sslmode=disable",
        None,
        None,
        REFUSED,
    ),
    case(
        ProfileKind::Ha,
        PG_VERIFY_FULL,
        None,
        Some("https://s3.example.test"),
        None,
    ),
    case(
        ProfileKind::Ha,
        PG_VERIFY_FULL,
        None,
        Some("http://127.0.0.1:9000"),
        REFUSED,
    ),
    case(
        ProfileKind::Distributed,
        PG_VERIFY_FULL,
        NATS_TLS,
        None,
        None,
    ),
    case(
        ProfileKind::Distributed,
        PG_VERIFY_FULL,
        Some("nats://127.0.0.1:4222"),
        None,
        REFUSED,
    ),
    case(
        ProfileKind::Distributed,
        "postgres://grdr@127.0.0.1:1/guardrails?sslmode=require",
        NATS_TLS,
        None,
        REFUSED,
    ),
    case(
        ProfileKind::Distributed,
        PG_VERIFY_FULL,
        NATS_TLS,
        Some("http://s3.example.test"),
        REFUSED,
    ),
];

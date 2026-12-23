// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! One table of back-end transport settings that server start-up and `grdr server preflight`
//! must judge identically.

use std::path::Path;

use grdr_ports::ProfileKind;
use grdr_ports::transport::CODE_BACKEND_TLS;

/// Self-signed CA certificate (key discarded) callers pass as the deployment CA (`tls.ca_file`).
pub const DEPLOYMENT_CA_PEM: &str = "-----BEGIN CERTIFICATE-----
MIIBnDCCAUGgAwIBAgIUIN4/VEx9+n7pMPeei2pMc5r0hdowCgYIKoZIzj0EAwIw
IjEgMB4GA1UEAwwXZ3JkciB0ZXN0IGRlcGxveW1lbnQgQ0EwIBcNMjYxMjA2MDA0
OTEyWhgPMjEyNjExMTIwMDQ5MTJaMCIxIDAeBgNVBAMMF2dyZHIgdGVzdCBkZXBs
b3ltZW50IENBMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE7cSElhJBTac+8GhR
1Ft0vwApvmGed/fzIwsjjR49/J5O7P+GGfvncTjGgGGAEXSZjb4tnYibqyIG/NUD
LOQzsKNTMFEwHQYDVR0OBBYEFIi5r/1c67qNdmnURrnIguAzKeovMB8GA1UdIwQY
MBaAFIi5r/1c67qNdmnURrnIguAzKeovMA8GA1UdEwEB/wQFMAMBAf8wCgYIKoZI
zj0EAwIDSQAwRgIhAM+mOnjCC5B8NY1R71mYYE85R6O4lnI3js/aO8Zy5HVmAiEA
uAZV+lM38EjCHU1MjdIibA+XdbXwul4P94g7mvD0IkA=
-----END CERTIFICATE-----
";

/// A different self-signed CA, pinned for PostgreSQL alone through `sslrootcert`.
const PINNED_CA_PEM: &str = "-----BEGIN CERTIFICATE-----
MIIBkjCCATmgAwIBAgIUHW6D/ZkA/7bHpMGz7yETJ4BdyPUwCgYIKoZIzj0EAwIw
HjEcMBoGA1UEAwwTZ3JkciB0ZXN0IHBpbm5lZCBDQTAgFw0yNjEyMDYwMDQ5MDha
GA8yMTI2MTExMjAwNDkwOFowHjEcMBoGA1UEAwwTZ3JkciB0ZXN0IHBpbm5lZCBD
QTBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABGLFzXHUpJYWH3HGX3+9WrW3YjQp
a9atTgdV8x4Z4fvrPfRiogiDucG1v3Soy4iFFf4Cz3i4niNSGI7ZrMT1+GajUzBR
MB0GA1UdDgQWBBQ7nPihJq5GGfy86PXItzT0Ux99zDAfBgNVHSMEGDAWgBQ7nPih
Jq5GGfy86PXItzT0Ux99zDAPBgNVHRMBAf8EBTADAQH/MAoGCCqGSM49BAMCA0cA
MEQCICKClCC9woG1gSAqRbqIKFHKAgCiRVpHjOyiSPKnXP1CAiAbalEDZIwea0kX
ZBz4oMp9NBacaV4n5vKnqaJCYqjrMg==
-----END CERTIFICATE-----
";

/// DSN placeholders, each replaced with the path of a file holding the named CA.
const PINNED_CA_FILE: &str = "{pinned_ca_file}";
const DEPLOYMENT_CA_FILE: &str = "{deployment_ca_file}";

#[derive(Debug, Clone, Copy)]
pub struct BackendTransportCase {
    pub profile: ProfileKind,
    pub postgres_dsn: &'static str,
    pub nats_url: Option<&'static str>,
    pub object_store_endpoint: Option<&'static str>,
    /// One code per refused back end, in check order: preflight reports them all, start-up
    /// stops at the first.
    pub refusals: &'static [&'static str],
}

const fn case(
    profile: ProfileKind,
    postgres_dsn: &'static str,
    nats_url: Option<&'static str>,
    object_store_endpoint: Option<&'static str>,
    refusals: &'static [&'static str],
) -> BackendTransportCase {
    BackendTransportCase {
        profile,
        postgres_dsn,
        nats_url,
        object_store_endpoint,
        refusals,
    }
}

impl BackendTransportCase {
    /// The case's PostgreSQL DSN, with its CA file placeholders written under `dir`.
    pub fn postgres_dsn_in(&self, dir: &Path) -> std::io::Result<String> {
        let pinned = dir.join("pinned-ca.pem");
        let deployment = dir.join("deployment-ca.pem");
        std::fs::write(&pinned, PINNED_CA_PEM)?;
        std::fs::write(&deployment, DEPLOYMENT_CA_PEM)?;
        Ok(self
            .postgres_dsn
            .replace(PINNED_CA_FILE, &pinned.to_string_lossy())
            .replace(DEPLOYMENT_CA_FILE, &deployment.to_string_lossy()))
    }
}

impl BackendTransportCase {
    /// The operator realm's DSN for the same database and transport, logging in as its own role.
    pub fn operator_postgres_dsn_in(&self, dir: &Path) -> std::io::Result<String> {
        Ok(self
            .postgres_dsn_in(dir)?
            .replacen("postgres://grdr@", "postgres://grdr_operator@", 1))
    }
}

const PG_VERIFY_FULL: &str = "postgres://grdr@127.0.0.1:1/grdr?sslmode=verify-full";
const NATS_TLS: Option<&str> = Some("tls://127.0.0.1:1");
const ACCEPTED: &[&str] = &[];
const REFUSED: &[&str] = &[CODE_BACKEND_TLS];
const REFUSED_TWICE: &[&str] = &[CODE_BACKEND_TLS, CODE_BACKEND_TLS];

pub const BACKEND_TRANSPORT_CASES: &[BackendTransportCase] = &[
    case(ProfileKind::Ha, PG_VERIFY_FULL, None, None, ACCEPTED),
    case(
        ProfileKind::Ha,
        "postgres://grdr@127.0.0.1:1/grdr?sslmode=verify-ca&sslrootcert={pinned_ca_file}",
        None,
        None,
        ACCEPTED,
    ),
    case(
        ProfileKind::Ha,
        "postgres://grdr@127.0.0.1:1/grdr?sslmode=verify-ca&sslrootcert={deployment_ca_file}",
        None,
        None,
        REFUSED,
    ),
    case(
        ProfileKind::Ha,
        "postgres://grdr@127.0.0.1:1/grdr?sslmode=verify-ca",
        None,
        None,
        REFUSED,
    ),
    case(
        ProfileKind::Ha,
        "postgres://grdr@127.0.0.1:1/grdr?sslmode=require",
        None,
        None,
        REFUSED,
    ),
    case(
        ProfileKind::Ha,
        "postgres://grdr@127.0.0.1:1/grdr?sslmode=prefer",
        None,
        None,
        REFUSED,
    ),
    case(
        ProfileKind::Ha,
        "postgres://grdr@127.0.0.1:1/grdr?sslmode=disable",
        None,
        None,
        REFUSED,
    ),
    case(
        ProfileKind::Ha,
        PG_VERIFY_FULL,
        None,
        Some("https://s3.example.test"),
        ACCEPTED,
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
        ACCEPTED,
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
        "postgres://grdr@127.0.0.1:1/grdr?sslmode=require",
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
    case(
        ProfileKind::Ha,
        "postgres://grdr@127.0.0.1:1/grdr?sslmode=require",
        None,
        Some("http://127.0.0.1:9000"),
        REFUSED_TWICE,
    ),
    case(
        ProfileKind::Distributed,
        PG_VERIFY_FULL,
        Some("nats://127.0.0.1:4222"),
        Some("http://s3.example.test"),
        REFUSED_TWICE,
    ),
];

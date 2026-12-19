// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeSet;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

use grdr_model::CodedError;
use grdr_ports::ProfileKind;
use rustls_pki_types::ServerName;

use crate::allowed_origin::{API_ALLOWED_ORIGINS_KEY, parse_allowed_origins};
use crate::invalid;
use crate::schema::{
    ApiKeys, BootConfig, BootFile, KeysBackendKind, KeysConfig, KeysKeys, ListenerConfig,
    ObjectStoreConfig, OperatorConfig, OperatorKeys, ServerTlsConfig, TlsConfig, TlsKeys,
};
use crate::validate_fields::{
    check_listeners_distinct, clean_optional_path, clean_optional_text, clean_text, missing,
    validate_kms_endpoint,
};

#[derive(Debug, Clone, PartialEq, Eq)]
enum CanonicalHost {
    Loopback,
    Named(ServerName<'static>),
}

impl BootConfig {
    /// Checks that the selected profile can use the resolved storage references.
    pub fn validate_storage(&self, has_database: bool) -> Result<(), CodedError> {
        if self.profile == ProfileKind::Embedded && self.outbox_key_file.is_some() {
            return Err(invalid(
                "storage.outbox.key_file requires the ha or distributed profile".into(),
            ));
        }
        if self.profile != ProfileKind::Distributed && self.bus_credentials_file.is_some() {
            return Err(invalid(
                "storage.bus.credentials_file requires the distributed profile".into(),
            ));
        }
        let problem = match self.profile {
            ProfileKind::Embedded
                if has_database || self.bus_url.is_some() || self.object_store.dir.is_some() =>
            {
                "Embedded storage cannot use a PostgreSQL DSN, a NATS URL, or an object store directory"
            }
            ProfileKind::Embedded => return Ok(()),
            ProfileKind::Ha if self.bus_url.is_some() => "HA storage cannot use a NATS URL",
            ProfileKind::Distributed if self.bus_url.is_none() => {
                "Distributed storage requires storage.bus.url"
            }
            _ if !has_database => "HA and distributed storage require a PostgreSQL DSN",
            _ if self.outbox_key_file.is_none() => {
                "HA and distributed storage require storage.outbox.key_file"
            }
            _ if self.data_dir.is_none() && self.object_store.dir.is_none() => {
                "HA and distributed storage require server.data_dir or storage.object_store.dir"
            }
            _ => return Ok(()),
        };
        Err(invalid(problem.into()))
    }

    /// Checks the Operator Plane's own PostgreSQL connection (`D-70`): the `ha` and `distributed`
    /// profiles need it, and `embedded` has no database role to give it.
    pub fn validate_operator_database(
        &self,
        has_operator_database: bool,
    ) -> Result<(), CodedError> {
        let problem = match (self.profile, has_operator_database) {
            (ProfileKind::Embedded, true) => {
                "Embedded storage cannot use an operator PostgreSQL DSN"
            }
            (ProfileKind::Ha | ProfileKind::Distributed, false) => {
                "HA and distributed storage require an operator PostgreSQL DSN (`storage.database.operator_dsn_file`)"
            }
            _ => return Ok(()),
        };
        Err(invalid(problem.into()))
    }

    /// Checks that the current server can enforce every requested listener, TLS, and Keys option.
    pub fn validate_server_support(&self) -> Result<(), CodedError> {
        if !matches!(self.keys, KeysConfig::Local) {
            return Err(invalid(
                "server build does not support keys.backend (this build supports local keys)"
                    .into(),
            ));
        }
        self.validate_public_url()?;
        if self.tls.server.is_enabled()
            && !self
                .public_url
                .as_deref()
                .is_some_and(|url| url.starts_with("https://"))
        {
            return Err(invalid(
                "`server.public_url` must be an `https://` origin when Console TLS is configured"
                    .into(),
            ));
        }
        if self.tls.next_server.is_enabled() && !self.tls.server.is_enabled() {
            return Err(invalid(
                "`tls.next_cert_file` and `tls.next_key_file` require `tls.cert_file` and `tls.key_file`"
                    .into(),
            ));
        }
        if self.tls.operator_client_ca_file.is_some() && !self.tls.operator.is_enabled() {
            return Err(invalid(
                "`tls.operator_client_ca_file` requires `tls.operator_cert_file` and `tls.operator_key_file`"
                    .into(),
            ));
        }
        if self.tls.operator.is_enabled() && self.operator.host.is_none() {
            return Err(invalid(
                "Operator TLS requires `server.operator.host` / `GRDR_OPERATOR_HOST`".into(),
            ));
        }
        if let Some(op_host) = self.operator.host.as_deref()
            && let Some(console_host) = self.public_url_host().or_else(|| self.api_listen_host())
        {
            check_distinct_tls_hosts(&console_host, op_host)?;
        }
        Ok(())
    }

    pub fn console_tls_name(&self) -> Result<Option<ServerName<'static>>, CodedError> {
        self.public_url_host()
            .as_deref()
            .map(tls_server_name)
            .transpose()
    }

    pub fn operator_tls_name(&self) -> Result<Option<ServerName<'static>>, CodedError> {
        self.operator
            .host
            .as_deref()
            .map(tls_server_name)
            .transpose()
    }
}

fn normalize_host(host: &str) -> Result<String, CodedError> {
    let hostname = host
        .trim()
        .trim_matches(['[', ']'])
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if hostname.is_empty() {
        return Err(invalid("TLS hostname must not be empty".into()));
    }
    Ok(hostname)
}

fn canonical_tls_host(host: &str) -> Result<CanonicalHost, CodedError> {
    let normalized = normalize_host(host)?;
    if normalized == "localhost" {
        return Ok(CanonicalHost::Loopback);
    }
    if let Ok(ip) = normalized.parse::<IpAddr>() {
        let canonical = ip.to_canonical();
        if canonical.is_loopback() {
            return Ok(CanonicalHost::Loopback);
        }
        return Ok(CanonicalHost::Named(ServerName::IpAddress(
            canonical.into(),
        )));
    }
    ServerName::try_from(normalized)
        .map(CanonicalHost::Named)
        .map_err(|_| invalid("invalid TLS hostname".into()))
}

/// Rejects shared, case-aliased, or loopback-equivalent Console and Operator hostnames (D-70).
pub fn check_distinct_tls_hosts(console_host: &str, operator_host: &str) -> Result<(), CodedError> {
    if canonical_tls_host(console_host)? == canonical_tls_host(operator_host)? {
        return Err(invalid(
            "Console and Operator hostnames must be distinct (D-70)".into(),
        ));
    }
    Ok(())
}

/// Validates and normalizes a TLS SAN / hostname into a `rustls` `ServerName`.
pub fn tls_server_name(host: &str) -> Result<ServerName<'static>, CodedError> {
    ServerName::try_from(normalize_host(host)?).map_err(|_| invalid("invalid TLS hostname".into()))
}

pub(crate) fn resolve_file(
    file: BootFile,
    config_dir: Option<&Path>,
    file_paths: &BTreeSet<String>,
) -> Result<BootConfig, CodedError> {
    let BootFile {
        server,
        storage,
        keys,
        tls,
    } = file;
    let base_for = |key: &str| {
        if file_paths.contains(key) {
            config_dir
        } else {
            None
        }
    };
    let api = resolve_api(
        server.api,
        base_for("server.api.web_dir"),
        base_for("server.api.token_file"),
    )?;
    let operator = resolve_operator(
        server.operator,
        base_for("server.operator.web_dir"),
        base_for("server.operator.token_file"),
    )?;
    let management_listen =
        clean_optional_text("server.management.listen", server.management.listen)?;
    check_listeners_distinct(&api.listen, &operator.listen, management_listen.as_deref())?;
    let profile = server.profile.ok_or_else(|| missing("server.profile"))?;

    Ok(BootConfig {
        profile,
        data_dir: clean_optional_path(
            "server.data_dir",
            server.data_dir,
            base_for("server.data_dir"),
        )?,
        public_url: server
            .public_url
            .as_deref()
            .map(|url| crate::public_url::parse_public_url(url, profile))
            .transpose()?,
        principals_file: clean_optional_path(
            "server.principals_file",
            server.principals_file,
            base_for("server.principals_file"),
        )?,
        enroll_token_file: clean_optional_path(
            "server.enroll_token_file",
            server.enroll_token_file,
            base_for("server.enroll_token_file"),
        )?,
        api,
        operator,
        management_listen,
        database_dsn_file: clean_optional_path(
            "storage.database.dsn_file",
            storage.database.dsn_file,
            base_for("storage.database.dsn_file"),
        )?,
        database_operator_dsn_file: clean_optional_path(
            "storage.database.operator_dsn_file",
            storage.database.operator_dsn_file,
            base_for("storage.database.operator_dsn_file"),
        )?,
        bus_url: clean_optional_text("storage.bus.url", storage.bus.url)?,
        bus_credentials_file: clean_optional_path(
            "storage.bus.credentials_file",
            storage.bus.credentials_file,
            base_for("storage.bus.credentials_file"),
        )?,
        outbox_key_file: clean_optional_path(
            "storage.outbox.key_file",
            storage.outbox.key_file,
            base_for("storage.outbox.key_file"),
        )?,
        object_store: ObjectStoreConfig {
            dir: clean_optional_path(
                "storage.object_store.dir",
                storage.object_store.dir,
                base_for("storage.object_store.dir"),
            )?,
            endpoint: clean_optional_text(
                "storage.object_store.endpoint",
                storage.object_store.endpoint,
            )?,
            bucket: clean_optional_text(
                "storage.object_store.bucket",
                storage.object_store.bucket,
            )?,
            backup_bucket: clean_optional_text(
                "storage.object_store.backup_bucket",
                storage.object_store.backup_bucket,
            )?,
            region: clean_optional_text(
                "storage.object_store.region",
                storage.object_store.region,
            )?,
            path_style: storage
                .object_store
                .path_style
                .ok_or_else(|| missing("storage.object_store.path_style"))?,
        },
        keys: resolve_keys(keys, base_for("keys.pkcs11_socket"))?,
        tls: resolve_tls(tls, config_dir, file_paths)?,
    })
}

fn resolve_api(
    keys: ApiKeys,
    web_base: Option<&Path>,
    token_base: Option<&Path>,
) -> Result<ListenerConfig, CodedError> {
    let raw_listen = keys.listen.ok_or_else(|| missing("server.api.listen"))?;
    let listen = clean_text("server.api.listen", &raw_listen)?;
    Ok(ListenerConfig {
        listen,
        web_dir: clean_optional_path("server.api.web_dir", keys.web_dir, web_base)?,
        token_file: clean_optional_path("server.api.token_file", keys.token_file, token_base)?,
        allowed_origins: parse_allowed_origins(API_ALLOWED_ORIGINS_KEY, &keys.allowed_origins)?,
    })
}

fn resolve_operator(
    keys: OperatorKeys,
    web_base: Option<&Path>,
    token_base: Option<&Path>,
) -> Result<OperatorConfig, CodedError> {
    let raw_listen = keys
        .listen
        .ok_or_else(|| missing("server.operator.listen"))?;
    let listen = clean_text("server.operator.listen", &raw_listen)?;
    let host = clean_optional_text("server.operator.host", keys.host)?;
    if let Some(op_host) = host.as_deref() {
        tls_server_name(op_host)?;
    }
    Ok(OperatorConfig {
        host,
        listen,
        web_dir: clean_optional_path("server.operator.web_dir", keys.web_dir, web_base)?,
        token_file: clean_optional_path("server.operator.token_file", keys.token_file, token_base)?,
    })
}

fn resolve_keys(keys: KeysKeys, socket_base: Option<&Path>) -> Result<KeysConfig, CodedError> {
    let backend = keys.backend.ok_or_else(|| missing("keys.backend"))?;
    let endpoint = clean_optional_text("keys.endpoint", keys.endpoint)?;
    let key_id = clean_optional_text("keys.key_id", keys.key_id)?;
    let pkcs11_socket = clean_optional_path("keys.pkcs11_socket", keys.pkcs11_socket, socket_base)?;
    match backend {
        KeysBackendKind::Local => {
            if endpoint.is_some() {
                return Err(invalid(
                    "`keys.endpoint` cannot be set when `keys.backend` is `local`".into(),
                ));
            }
            if key_id.is_some() {
                return Err(invalid(
                    "`keys.key_id` cannot be set when `keys.backend` is `local`".into(),
                ));
            }
            if pkcs11_socket.is_some() {
                return Err(invalid(
                    "`keys.pkcs11_socket` cannot be set when `keys.backend` is `local`".into(),
                ));
            }
            Ok(KeysConfig::Local)
        }
        KeysBackendKind::Kms => {
            if pkcs11_socket.is_some() {
                return Err(invalid(
                    "`keys.pkcs11_socket` cannot be set when `keys.backend` is `kms`".into(),
                ));
            }
            let endpoint = endpoint.ok_or_else(|| missing("keys.endpoint"))?;
            let endpoint = validate_kms_endpoint(&endpoint)?;
            Ok(KeysConfig::Kms { endpoint, key_id })
        }
        KeysBackendKind::Pkcs11 => {
            if endpoint.is_some() {
                return Err(invalid(
                    "`keys.endpoint` cannot be set when `keys.backend` is `pkcs11`".into(),
                ));
            }
            let socket = pkcs11_socket.ok_or_else(|| missing("keys.pkcs11_socket"))?;
            Ok(KeysConfig::Pkcs11 { socket, key_id })
        }
    }
}

fn resolve_keypair(
    cert: Option<PathBuf>,
    key: Option<PathBuf>,
    cert_key_name: &str,
    key_key_name: &str,
) -> Result<ServerTlsConfig, CodedError> {
    match (cert, key) {
        (None, None) => Ok(ServerTlsConfig::Disabled),
        (Some(cert_file), Some(key_file)) => Ok(ServerTlsConfig::KeyPair {
            cert_file,
            key_file,
        }),
        (Some(_), None) => Err(invalid(format!(
            "`{cert_key_name}` requires `{key_key_name}`"
        ))),
        (None, Some(_)) => Err(invalid(format!(
            "`{key_key_name}` requires `{cert_key_name}`"
        ))),
    }
}

fn resolve_tls(
    tls: TlsKeys,
    config_dir: Option<&Path>,
    file_paths: &BTreeSet<String>,
) -> Result<TlsConfig, CodedError> {
    let base = |k: &str| file_paths.contains(k).then_some(config_dir).flatten();
    let cert_file = clean_optional_path("tls.cert_file", tls.cert_file, base("tls.cert_file"))?;
    let key_file = clean_optional_path("tls.key_file", tls.key_file, base("tls.key_file"))?;
    let next_cert_file = clean_optional_path(
        "tls.next_cert_file",
        tls.next_cert_file,
        base("tls.next_cert_file"),
    )?;
    let next_key_file = clean_optional_path(
        "tls.next_key_file",
        tls.next_key_file,
        base("tls.next_key_file"),
    )?;
    let operator_cert_file = clean_optional_path(
        "tls.operator_cert_file",
        tls.operator_cert_file,
        base("tls.operator_cert_file"),
    )?;
    let operator_key_file = clean_optional_path(
        "tls.operator_key_file",
        tls.operator_key_file,
        base("tls.operator_key_file"),
    )?;
    Ok(TlsConfig {
        server: resolve_keypair(cert_file, key_file, "tls.cert_file", "tls.key_file")?,
        next_server: resolve_keypair(
            next_cert_file,
            next_key_file,
            "tls.next_cert_file",
            "tls.next_key_file",
        )?,
        operator: resolve_keypair(
            operator_cert_file,
            operator_key_file,
            "tls.operator_cert_file",
            "tls.operator_key_file",
        )?,
        ca_file: clean_optional_path("tls.ca_file", tls.ca_file, base("tls.ca_file"))?,
        operator_client_ca_file: clean_optional_path(
            "tls.operator_client_ca_file",
            tls.operator_client_ca_file,
            base("tls.operator_client_ca_file"),
        )?,
    })
}

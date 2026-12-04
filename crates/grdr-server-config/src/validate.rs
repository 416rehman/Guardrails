// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;

use grdr_model::CodedError;
use grdr_ports::ProfileKind;

use super::{
    BootConfig, BootFile, KeysBackendKind, KeysConfig, KeysKeys, ListenerConfig, ListenerKeys,
    ObjectStoreConfig, ServerTlsConfig, TlsConfig, TlsKeys, invalid,
};

#[derive(Debug, Clone, PartialEq, Eq)]
enum ParsedListener {
    Socket(SocketAddr),
    HostPort { host: String, port: u16 },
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

    /// Checks that the current server can enforce every requested listener and Keys option.
    pub fn validate_server_support(&self) -> Result<(), CodedError> {
        let unsupported = if !matches!(self.keys, KeysConfig::Local) {
            "keys.backend (this build supports local keys)"
        } else if !matches!(self.tls.server, ServerTlsConfig::Disabled) {
            "tls.cert_file and tls.key_file (terminate TLS at the ingress or reverse proxy)"
        } else if self.tls.operator_client_ca_file.is_some() {
            "tls.operator_client_ca_file (enforce client certificates at the operator ingress)"
        } else {
            return self.validate_public_url();
        };
        Err(invalid(format!(
            "server build does not support {unsupported}"
        )))
    }
}

impl ParsedListener {
    fn parse(key: &str, raw: &str) -> Result<Self, CodedError> {
        let addr = clean_text(key, raw)?;
        if addr.chars().any(char::is_whitespace)
            || addr.contains("://")
            || addr.contains('@')
            || addr.contains('/')
            || addr.contains('\\')
            || addr.contains('?')
            || addr.contains('#')
        {
            return Err(invalid(format!(
                "`{key}` must be a host:port listen address"
            )));
        }
        if let Ok(sock) = addr.parse::<SocketAddr>() {
            return Ok(Self::Socket(sock));
        }
        let Some((host, port_str)) = addr.rsplit_once(':') else {
            return Err(invalid(format!(
                "`{key}` must include a TCP port (`host:port`)"
            )));
        };
        if !is_valid_hostname(host) {
            return Err(invalid(format!("`{key}` has an invalid listen host")));
        }
        let port = port_str
            .parse::<u16>()
            .map_err(|_| invalid(format!("`{key}` has an invalid TCP port")))?;
        Ok(Self::HostPort {
            host: host.to_ascii_lowercase(),
            port,
        })
    }

    fn port(&self) -> u16 {
        match self {
            Self::Socket(sock) => sock.port(),
            Self::HostPort { port, .. } => *port,
        }
    }

    fn clashes_with(&self, other: &Self) -> bool {
        if self.port() == 0 || self.port() != other.port() {
            return false;
        }
        match (self, other) {
            (Self::Socket(a), Self::Socket(b)) => {
                if a == b {
                    return true;
                }
                match (a.ip().to_canonical(), b.ip().to_canonical()) {
                    (IpAddr::V4(a), IpAddr::V4(b)) => {
                        a == b || a.is_unspecified() || b.is_unspecified()
                    }
                    (IpAddr::V6(a), IpAddr::V6(b)) => a.is_unspecified() || b.is_unspecified(),
                    _ => false,
                }
            }
            (Self::HostPort { host: a, .. }, Self::HostPort { host: b, .. }) => a == b,
            (Self::HostPort { host, .. }, Self::Socket(sock))
            | (Self::Socket(sock), Self::HostPort { host, .. }) => {
                host == "localhost" && (sock.ip().is_loopback() || sock.ip().is_unspecified())
            }
        }
    }
}

pub(super) fn resolve_file(file: BootFile) -> Result<BootConfig, CodedError> {
    let BootFile {
        server,
        storage,
        keys,
        tls,
    } = file;
    let api = resolve_listener(
        server.api,
        "server.api.listen",
        "server.api.web_dir",
        "server.api.token_file",
    )?;
    let operator = resolve_listener(
        server.operator,
        "server.operator.listen",
        "server.operator.web_dir",
        "server.operator.token_file",
    )?;
    let management_listen =
        clean_optional_text("server.management.listen", server.management.listen)?;
    check_listeners_distinct(&api.listen, &operator.listen, management_listen.as_deref())?;
    let profile = server.profile.ok_or_else(|| missing("server.profile"))?;

    Ok(BootConfig {
        profile,
        data_dir: clean_optional_path("server.data_dir", server.data_dir)?,
        public_url: server
            .public_url
            .as_deref()
            .map(|url| super::public_url::parse_public_url(url, profile))
            .transpose()?,
        principals_file: clean_optional_path("server.principals_file", server.principals_file)?,
        enroll_token_file: clean_optional_path(
            "server.enroll_token_file",
            server.enroll_token_file,
        )?,
        api,
        operator,
        management_listen,
        database_dsn_file: clean_optional_path(
            "storage.database.dsn_file",
            storage.database.dsn_file,
        )?,
        bus_url: clean_optional_text("storage.bus.url", storage.bus.url)?,
        bus_credentials_file: clean_optional_path(
            "storage.bus.credentials_file",
            storage.bus.credentials_file,
        )?,
        outbox_key_file: clean_optional_path("storage.outbox.key_file", storage.outbox.key_file)?,
        object_store: ObjectStoreConfig {
            dir: clean_optional_path("storage.object_store.dir", storage.object_store.dir)?,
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
        keys: resolve_keys(keys)?,
        tls: resolve_tls(tls)?,
    })
}

fn resolve_listener(
    keys: ListenerKeys,
    listen_key: &str,
    web_dir_key: &str,
    token_file_key: &str,
) -> Result<ListenerConfig, CodedError> {
    let raw_listen = keys.listen.ok_or_else(|| missing(listen_key))?;
    let listen = clean_text(listen_key, &raw_listen)?;
    Ok(ListenerConfig {
        listen,
        web_dir: clean_optional_path(web_dir_key, keys.web_dir)?,
        token_file: clean_optional_path(token_file_key, keys.token_file)?,
    })
}

fn resolve_keys(keys: KeysKeys) -> Result<KeysConfig, CodedError> {
    let backend = keys.backend.ok_or_else(|| missing("keys.backend"))?;
    let endpoint = clean_optional_text("keys.endpoint", keys.endpoint)?;
    let key_id = clean_optional_text("keys.key_id", keys.key_id)?;
    let pkcs11_socket = clean_optional_path("keys.pkcs11_socket", keys.pkcs11_socket)?;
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

fn resolve_tls(tls: TlsKeys) -> Result<TlsConfig, CodedError> {
    let cert_file = clean_optional_path("tls.cert_file", tls.cert_file)?;
    let key_file = clean_optional_path("tls.key_file", tls.key_file)?;
    let server = match (cert_file, key_file) {
        (None, None) => ServerTlsConfig::Disabled,
        (Some(cert_file), Some(key_file)) => ServerTlsConfig::KeyPair {
            cert_file,
            key_file,
        },
        (Some(_), None) => {
            return Err(invalid("`tls.cert_file` requires `tls.key_file`".into()));
        }
        (None, Some(_)) => {
            return Err(invalid("`tls.key_file` requires `tls.cert_file`".into()));
        }
    };
    Ok(TlsConfig {
        server,
        ca_file: clean_optional_path("tls.ca_file", tls.ca_file)?,
        operator_client_ca_file: clean_optional_path(
            "tls.operator_client_ca_file",
            tls.operator_client_ca_file,
        )?,
    })
}

fn check_listeners_distinct(
    api: &str,
    operator: &str,
    management: Option<&str>,
) -> Result<(), CodedError> {
    let mut listeners = vec![
        (
            "server.api.listen",
            api,
            ParsedListener::parse("server.api.listen", api)?,
        ),
        (
            "server.operator.listen",
            operator,
            ParsedListener::parse("server.operator.listen", operator)?,
        ),
    ];
    if let Some(addr) = management {
        listeners.push((
            "server.management.listen",
            addr,
            ParsedListener::parse("server.management.listen", addr)?,
        ));
    }
    for (idx, (key, addr, parsed)) in listeners.iter().enumerate() {
        let clash = listeners
            .iter()
            .skip(idx.saturating_add(1))
            .find(|(_, _, other)| parsed.clashes_with(other));
        if let Some((other_key, other_addr, _)) = clash {
            return Err(invalid(format!(
                "`{key}` ({addr}) and `{other_key}` ({other_addr}) overlap; each plane needs its own listener (D-70)"
            )));
        }
    }
    Ok(())
}

fn validate_kms_endpoint(raw: &str) -> Result<String, CodedError> {
    if raw.chars().any(char::is_whitespace)
        || raw.contains('@')
        || raw.contains('?')
        || raw.contains('#')
    {
        return Err(invalid(
            "`keys.endpoint` must not contain whitespace, userinfo, query parameters, or fragments"
                .into(),
        ));
    }
    let (is_https, after_scheme) = if let Some(rest) = raw.strip_prefix("https://") {
        (true, rest)
    } else if let Some(rest) = raw.strip_prefix("http://") {
        (false, rest)
    } else {
        return Err(invalid(
            "`keys.endpoint` must use `https://` (or loopback `http://` for local development)"
                .into(),
        ));
    };
    let authority = after_scheme
        .split_once('/')
        .map_or(after_scheme, |(auth, _)| auth);
    if authority.is_empty() {
        return Err(invalid("`keys.endpoint` is missing a hostname".into()));
    }
    let host = extract_authority_host(authority)?;
    if !is_https && !is_loopback_host(host) {
        return Err(invalid(
            "non-loopback `keys.endpoint` must use `https://`".into(),
        ));
    }
    Ok(raw.to_owned())
}

fn extract_authority_host(authority: &str) -> Result<&str, CodedError> {
    if let Some(after_open) = authority.strip_prefix('[') {
        let Some((ip_str, rest)) = after_open.split_once(']') else {
            return Err(invalid(
                "`keys.endpoint` has an unclosed IPv6 literal".into(),
            ));
        };
        let ip: IpAddr = ip_str
            .parse()
            .map_err(|_| invalid("`keys.endpoint` has an invalid IPv6 literal".into()))?;
        if !matches!(ip, IpAddr::V6(_)) {
            return Err(invalid(
                "`keys.endpoint` bracketed host must be IPv6".into(),
            ));
        }
        if !rest.is_empty() {
            let Some(port_str) = rest.strip_prefix(':') else {
                return Err(invalid(
                    "`keys.endpoint` has unexpected trailing characters after IPv6 host".into(),
                ));
            };
            if port_str.parse::<u16>().ok().filter(|&p| p > 0).is_none() {
                return Err(invalid("`keys.endpoint` has an invalid TCP port".into()));
            }
        }
        return Ok(ip_str);
    }
    let host = match authority.split_once(':') {
        Some((h, port_str)) => {
            if port_str.parse::<u16>().ok().filter(|&p| p > 0).is_none() {
                return Err(invalid("`keys.endpoint` has an invalid TCP port".into()));
            }
            h
        }
        None => authority,
    };
    if host.parse::<IpAddr>().is_ok() || is_valid_hostname(host) {
        Ok(host)
    } else {
        Err(invalid("`keys.endpoint` has an invalid hostname".into()))
    }
}

fn is_loopback_host(host: &str) -> bool {
    host.eq_ignore_ascii_case("localhost")
        || host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

fn is_valid_hostname(host: &str) -> bool {
    host.split('.').all(|label| {
        !label.is_empty()
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    })
}

fn clean_text(key: &str, raw: &str) -> Result<String, CodedError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(invalid(format!("boot configuration key `{key}` is empty")));
    }
    if trimmed.chars().any(char::is_control) {
        return Err(invalid(format!(
            "boot configuration key `{key}` contains control characters"
        )));
    }
    Ok(trimmed.to_owned())
}

fn clean_optional_text(key: &str, value: Option<String>) -> Result<Option<String>, CodedError> {
    value.map(|raw| clean_text(key, &raw)).transpose()
}

fn clean_optional_path(key: &str, value: Option<PathBuf>) -> Result<Option<PathBuf>, CodedError> {
    value
        .map(|raw| {
            let text = raw.to_string_lossy();
            let trimmed = text.trim();
            if trimmed.is_empty() {
                return Err(invalid(format!(
                    "boot configuration key `{key}` has an empty path"
                )));
            }
            if trimmed.chars().any(char::is_control) {
                return Err(invalid(format!(
                    "boot configuration key `{key}` contains control characters"
                )));
            }
            Ok(match raw.to_str() {
                Some(s) => PathBuf::from(s.trim()),
                None => raw,
            })
        })
        .transpose()
}

fn missing(key: &str) -> CodedError {
    invalid(format!("boot configuration key `{key}` has no value"))
}

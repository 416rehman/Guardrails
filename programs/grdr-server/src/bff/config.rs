// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use grdr_crypto::AeadKey;
use grdr_ports::ProfileKind;
use grdr_server_config::{BootConfig, BootFileKind, read_trusted_file};
use serde::Deserialize;
use url::{Host, Url};
use zeroize::Zeroizing;

use crate::auth::AuthPlane;
use crate::store::AppState;

use super::bootstrap::Delivery;
use super::bootstrap_delivery::host_name;
use super::{Account, Bff, BrowserPlane, Error, SignIn, oidc, saml};

#[derive(Default)]
pub(crate) struct ParsedConfig {
    inner: Config,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    console: Option<Realm>,
    operator: Option<Realm>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Realm {
    origin: Url,
    session_key_env: Option<String>,
    #[serde(default)]
    bootstrap: bool,
    oidc: Option<oidc::Config>,
    saml: Option<saml::Config>,
}

#[derive(Default)]
pub(crate) struct Listeners {
    pub console: Option<Arc<Bff>>,
    pub operator: Option<Arc<Bff>>,
}

impl ParsedConfig {
    pub(crate) fn console_origin(&self) -> Option<&Url> {
        self.inner.console.as_ref().map(|realm| &realm.origin)
    }

    /// Builds the configured realms against the planned listen addresses, before any port
    /// opens.
    pub(crate) fn build(
        self,
        state: &AppState,
        profile: ProfileKind,
        console_address: SocketAddr,
        operator_address: SocketAddr,
    ) -> Result<Listeners, Error> {
        let Config { console, operator } = self.inner;
        if let (Some(console), Some(operator)) = (&console, &operator)
            && !distinct(console, operator)
        {
            return Err(Error::Invalid);
        }
        let console = console
            .map(|realm| realm.build(state, AuthPlane::Console, profile, console_address, true))
            .transpose()?;
        let operator = operator
            .map(|realm| realm.build(state, AuthPlane::Operator, profile, operator_address, true))
            .transpose()?;
        Ok(Listeners { console, operator })
    }
}

impl Listeners {
    fn configured_console(&self) -> Option<&Bff> {
        self.console.as_deref().filter(|bff| bff.configured_origin)
    }

    /// Whether the Console realm's origin comes from the browser sign-in file rather than
    /// from the listen address.
    pub(crate) fn has_configured_console_origin(&self) -> bool {
        self.configured_console().is_some()
    }

    /// Sets the embedded launch realm for `console_address` unless a Console realm is
    /// configured. Called again once bound when a port-0 listen learns its real port.
    pub(crate) fn attach_local_console(
        &mut self,
        state: &AppState,
        profile: ProfileKind,
        console_address: SocketAddr,
    ) -> Result<(), Error> {
        if self.has_configured_console_origin() {
            return Ok(());
        }
        let realm = Realm::local(console_address)?;
        // The launch realm has no session key, OIDC or SAML, so only its host can collide.
        if self
            .operator
            .as_deref()
            .is_some_and(|operator| !distinct_hosts(&realm.origin, operator.origin()))
        {
            return Err(Error::Invalid);
        }
        let bff = realm.build(state, AuthPlane::Console, profile, console_address, false)?;
        // Proves before bind that `move_local_console` can move it once bound.
        bff.on_address(console_address)?;
        self.console = Some(bff);
        Ok(())
    }

    /// Moves the embedded launch realm to the address its listen bound: the real port of a
    /// port-0 listen, or another loopback address of a listen name.
    pub(crate) fn move_local_console(&mut self, address: SocketAddr) -> Result<(), Error> {
        if let Some(bff) = self.console.as_mut()
            && !bff.configured_origin
        {
            let moved = bff.on_address(address)?;
            if self
                .operator
                .as_deref()
                .is_some_and(|operator| !distinct_hosts(moved.origin(), operator.origin()))
            {
                return Err(Error::Invalid);
            }
            *bff = Arc::new(moved);
        }
        Ok(())
    }

    /// Whether a one-time launch link opens the Console realm on `console_address`: the
    /// embedded launch realm follows the listen, a configured one must be plain HTTP on it.
    pub(crate) fn console_takes_launch(&self, console_address: SocketAddr) -> bool {
        self.console.as_deref().is_some_and(|bff| {
            !bff.configured_origin
                || crate::console_launch::launch_reaches(bff.origin(), console_address)
        })
    }
}

impl Realm {
    fn local(console_address: SocketAddr) -> Result<Self, Error> {
        Ok(Self {
            origin: Url::parse(&format!("http://{console_address}")).map_err(|_| Error::Invalid)?,
            session_key_env: None,
            bootstrap: false,
            oidc: None,
            saml: None,
        })
    }

    fn build(
        self,
        app: &AppState,
        plane: AuthPlane,
        profile: ProfileKind,
        listen: SocketAddr,
        configured_origin: bool,
    ) -> Result<Arc<Bff>, Error> {
        // A configured origin is never checked again once bound, so it must name a real port.
        if !valid_origin(&self.origin, profile, listen)
            || (configured_origin && self.origin.port() == Some(0))
            || (self.bootstrap && plane != AuthPlane::Operator)
            || (plane == AuthPlane::Operator && self.origin.domain().is_none())
        {
            return Err(Error::Invalid);
        }
        let mut bff = Bff::new(app.clone(), plane, self.origin)?;
        bff.configured_origin = configured_origin;
        if let Some(env) = self.session_key_env {
            let secret = Zeroizing::new(std::env::var(env).map_err(|_| Error::Invalid)?);
            let bytes = Zeroizing::new(
                URL_SAFE_NO_PAD
                    .decode(secret.as_bytes())
                    .map_err(|_| Error::Invalid)?,
            );
            let raw =
                Zeroizing::new(<[u8; 32]>::try_from(bytes.as_slice()).map_err(|_| Error::Invalid)?);
            bff.key = AeadKey::from_bytes(*raw).derive_subkey(bff.realm);
        } else if profile != ProfileKind::Embedded {
            return Err(Error::Invalid);
        }
        if let Some(config) = self.oidc {
            bff.oidc = Some(Arc::new(oidc::Rp::new(&bff, config)?));
        }
        if let Some(config) = self.saml {
            bff.saml = Some(Arc::new(saml::Service::new(&bff, config)?));
        }
        if self.bootstrap {
            bff.webauthn()?;
            bff.bootstrap = Some(Delivery::for_listener(&app.backend, listen, host_name())?);
            bff.bind_sign_in(&super::bootstrap::account(), &SignIn::OperatorBootstrap)
                .map_err(|_| Error::Invalid)?;
        }
        Ok(Arc::new(bff))
    }
}

pub(crate) fn console_public_url(
    listeners: &Listeners,
    boot: &BootConfig,
    listen: SocketAddr,
) -> Result<String, grdr_model::CodedError> {
    let browser_origin = listeners.configured_console().map(Bff::origin);
    let origin = match (boot.configured_public_url(), browser_origin) {
        (Some(_), _) | (None, None) => boot.public_origin(listen)?,
        (None, Some(browser)) => browser.origin().ascii_serialization(),
    };
    let url = Url::parse(&origin).map_err(|_| origin_conflict())?;
    if browser_origin.is_some_and(|browser| browser.origin() != url.origin()) {
        return Err(origin_conflict());
    }
    let console_host = url.host_str().unwrap_or_default();
    if let Some(op_host) = listeners
        .operator
        .as_ref()
        .and_then(|bff| bff.origin().host_str())
    {
        grdr_server_config::check_distinct_tls_hosts(console_host, op_host)
            .map_err(|_| origin_conflict())?;
    }
    if let Some(op_host) = boot.operator.host.as_deref() {
        grdr_server_config::check_distinct_tls_hosts(console_host, op_host)
            .map_err(|_| origin_conflict())?;
    }
    Ok(origin)
}

fn origin_conflict() -> grdr_model::CodedError {
    grdr_model::CodedError::new(
        grdr_model::error::CODE_INVALID_INPUT,
        "The public URL must match the Console browser origin and use a different hostname from the Operator Plane.",
        "Configure distinct Console and Operator hostnames, and use the Console origin for server.public_url or --public-url.",
    )
}

pub(crate) fn read(file: Option<&Path>) -> Result<ParsedConfig, Error> {
    let inner = match file {
        Some(file) => {
            let raw = read_trusted_file(
                file,
                BootFileKind::BootConfig,
                &crate::boot_config::verify_boot_file_trust,
            )
            .map_err(|_| Error::Invalid)?;
            serde_json::from_str(&raw).map_err(|_| Error::Invalid)?
        }
        None => Config::default(),
    };
    Ok(ParsedConfig { inner })
}

#[cfg(test)]
pub(crate) fn load(
    state: &AppState,
    file: Option<&Path>,
    profile: ProfileKind,
    console_address: SocketAddr,
    operator_address: SocketAddr,
    local_launch: bool,
) -> Result<Listeners, Error> {
    let mut listeners = read(file)?.build(state, profile, console_address, operator_address)?;
    if local_launch {
        listeners.attach_local_console(state, profile, console_address)?;
    }
    Ok(listeners)
}

fn distinct_hosts(console: &Url, operator: &Url) -> bool {
    console
        .host_str()
        .zip(operator.host_str())
        .is_some_and(|(console_host, operator_host)| {
            grdr_server_config::check_distinct_tls_hosts(console_host, operator_host).is_ok()
        })
}

fn distinct(console: &Realm, operator: &Realm) -> bool {
    distinct_hosts(&console.origin, &operator.origin)
        && console
            .session_key_env
            .as_ref()
            .is_none_or(|key| operator.session_key_env.as_ref() != Some(key))
        && console.oidc.as_ref().is_none_or(|console| {
            operator.oidc.as_ref().is_none_or(|operator| {
                Url::parse(&console.issuer).ok() != Url::parse(&operator.issuer).ok()
            })
        })
        && console.saml.as_ref().is_none_or(|console| {
            operator
                .saml
                .as_ref()
                .is_none_or(|operator| console.idp_entity_id != operator.idp_entity_id)
        })
}

fn valid_origin(url: &Url, profile: ProfileKind, listen: SocketAddr) -> bool {
    let loopback = match url.host() {
        Some(Host::Ipv4(ip)) => ip.is_loopback(),
        Some(Host::Ipv6(ip)) => ip.to_canonical().is_loopback(),
        Some(Host::Domain("localhost")) => true,
        _ => false,
    };
    endpoint(url)
        && (url.scheme() == "https"
            || (url.scheme() == "http"
                && profile == ProfileKind::Embedded
                && listen.ip().is_loopback()
                && loopback
                && url.port_or_known_default() == Some(listen.port())))
        && url.path() == "/"
        && url.query().is_none()
}

pub(super) fn https_endpoint(url: &Url) -> bool {
    url.scheme() == "https" && endpoint(url)
}

fn endpoint(url: &Url) -> bool {
    url.host().is_some()
        && url.username().is_empty()
        && url.password().is_none()
        && url.fragment().is_none()
}

pub(super) fn validate_accounts(
    bff: &Bff,
    accounts: &BTreeMap<String, Account>,
) -> Result<(), Error> {
    let prefix = match bff.plane {
        BrowserPlane::Console => "acc_",
        BrowserPlane::Operator => "opr_",
    };
    let allowed = accounts.iter().all(|(subject, account)| {
        !subject.is_empty()
            && bff.accepts_account(account)
            && !crate::principals::is_reserved_principal_id(&account.id)
            && account.id.strip_prefix(prefix).is_some_and(|id| {
                !id.is_empty()
                    && id
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-')
            })
            && account
                .roles
                .iter()
                .all(|role| crate::access::is_bindable_role(bff.plane.as_auth_plane(), role))
    });
    if !allowed {
        return Err(Error::Invalid);
    }
    for account in accounts.values() {
        let binding = crate::access::Binding {
            kind: crate::auth::PrincipalKind::Person,
            roles: account.roles.clone(),
        };
        bff.app
            .role_bindings
            .bind(
                crate::access::BindingSource::BrowserSignIn,
                &account.tenant,
                &account.id,
                binding,
            )
            .map_err(|conflict| {
                tracing::error!(
                    code = crate::access::CODE_ROLE_BINDING_CONFLICT,
                    %conflict,
                    "Refused the browser sign-in accounts"
                );
                Error::Invalid
            })?;
    }
    Ok(())
}

pub(super) fn binding_key(provider: &[&str], subject: &str) -> Result<String, Error> {
    serde_json::to_vec(&(provider, subject))
        .map(|identity| grdr_crypto::sha256_hex(&identity))
        .map_err(|_| Error::Unavailable)
}

pub(super) fn bind_accounts(
    provider: &[&str],
    accounts: BTreeMap<String, Account>,
) -> Result<BTreeMap<String, Account>, Error> {
    accounts
        .into_iter()
        .map(|(subject, account)| Ok((binding_key(provider, &subject)?, account)))
        .collect()
}

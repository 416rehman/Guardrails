// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::{BTreeMap, BTreeSet};

use axum::http::{HeaderName, HeaderValue};
use grdr_export::sinks::ResponseClass;
use grdr_integrations::outbox::ExportStream;
use grdr_model::CodedError;
use grdr_model::error::CODE_INVALID_INPUT;
use serde::{Deserialize, Serialize};

use super::sink_auth::{AuthKind, SinkAuth};
use super::sink_spec::{SettingName, SinkSettings};
use super::tuning::tuning;

pub(super) const DEFAULT_AUTHORIZATION_WORD: &str = "Bearer";

/// Headers a manifest or a destination may not set: the transport owns framing, routing and the
/// webhook signature, and a receiver must be able to trust them.
const DENIED_HEADERS: &[&str] = &[
    "host",
    "content-length",
    "content-type",
    "content-encoding",
    "transfer-encoding",
    "connection",
    "keep-alive",
    "te",
    "trailer",
    "upgrade",
    "expect",
    "forwarded",
    "x-forwarded-for",
    "x-forwarded-host",
    "x-forwarded-proto",
    "x-real-ip",
    "x-splunk-request-channel",
];
const DENIED_HEADER_PREFIXES: &[&str] = &["webhook-", "proxy-"];
const AUTHORIZATION_HEADER: &str = "authorization";

/// The mechanism that carries a delivery to its receiver.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Transport {
    HttpPost,
    S3Put,
    Syslog,
    Notification,
    SmtpSmartHost,
}

/// How records are shaped into the body a receiver reads. Each codec belongs to one transport.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Codec {
    StandardWebhook,
    SplunkHec,
    OtlpJson,
    OtlpProtobuf,
    OtlpRelay,
    ElasticBulk,
    ChronicleUdm,
    SentinelLogs,
    SyslogCef,
    SyslogLeef,
    ObjectNdjsonZstd,
}

/// A receiver that confirms a batch after it accepted it, so delivery stays open until it does.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Acknowledgement {
    SplunkIndexer,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Batching {
    #[default]
    Mixed,
    PerStream,
}

/// The preference block a destination's feed subscription must carry for this kind.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FeedPreferences {
    #[default]
    None,
    Notify,
    Email,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthPolicy {
    /// The schemes a destination of this kind may choose.
    pub schemes: BTreeSet<AuthKind>,
    /// The word before the token when a destination chooses `bearer`; `Bearer` when absent.
    #[serde(default)]
    pub authorization_word: Option<String>,
}

/// A delivery sink kind, declared as data. The server looks a destination's `kind` up here and
/// runs the named transport and codec; nothing about the kind is written into code.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SinkManifest {
    pub kind: String,
    pub transport: Transport,
    #[serde(default)]
    pub codec: Option<Codec>,
    /// The streams a destination of this kind may subscribe to.
    #[serde(default)]
    pub streams: BTreeSet<ExportStream>,
    #[serde(default = "default_response")]
    pub response: ResponseClass,
    #[serde(default)]
    pub acknowledgement: Option<Acknowledgement>,
    #[serde(default)]
    pub batching: Batching,
    #[serde(default)]
    pub feed_preferences: FeedPreferences,
    #[serde(default)]
    pub settings: BTreeSet<SettingName>,
    #[serde(default)]
    pub required_settings: BTreeSet<SettingName>,
    pub auth: AuthPolicy,
    /// Fixed headers sent with every request of this kind.
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
}

/// The file an operator declares extra sink kinds in.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct SinkManifestFile {
    pub(super) sink: Vec<SinkManifest>,
}

impl Codec {
    pub(super) const fn transport(self) -> Transport {
        match self {
            Self::StandardWebhook
            | Self::SplunkHec
            | Self::OtlpJson
            | Self::OtlpProtobuf
            | Self::OtlpRelay
            | Self::ElasticBulk
            | Self::ChronicleUdm
            | Self::SentinelLogs => Transport::HttpPost,
            Self::SyslogCef | Self::SyslogLeef => Transport::Syslog,
            Self::ObjectNdjsonZstd => Transport::S3Put,
        }
    }
}

impl Transport {
    fn takes_codec(self) -> bool {
        !matches!(self, Self::Notification | Self::SmtpSmartHost)
    }

    fn allowed_auth(self) -> &'static [AuthKind] {
        match self {
            Self::HttpPost => &[
                AuthKind::None,
                AuthKind::Bearer,
                AuthKind::ApiKey,
                AuthKind::Basic,
                AuthKind::Header,
                AuthKind::Oauth2ClientCredentials,
            ],
            Self::S3Put => &[AuthKind::AwsSigv4],
            Self::Syslog | Self::Notification | Self::SmtpSmartHost => &[AuthKind::None],
        }
    }
}

impl SinkManifest {
    pub fn accepts_stream(&self, stream: ExportStream) -> bool {
        self.streams.contains(&stream)
    }

    pub(super) fn validate(&self) -> Result<(), CodedError> {
        let max_chars = tuning()?.integrations.identifier_max_chars;
        let name_ok = !self.kind.is_empty()
            && self.kind.chars().count() <= max_chars
            && self
                .kind
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_');
        if !name_ok {
            return Err(invalid(format!(
                "Sink kind `{}` must be lower-case letters, digits and underscores, at most {max_chars} characters.",
                self.kind
            )));
        }
        self.validate_shape()?;
        self.validate_auth_policy()?;
        for (name, value) in &self.headers {
            check_header_name(name, false)?;
            if HeaderValue::from_str(value).is_err() {
                return Err(self.fault(format!("header `{name}` has an invalid value")));
            }
        }
        Ok(())
    }

    fn validate_shape(&self) -> Result<(), CodedError> {
        match (self.codec, self.transport.takes_codec()) {
            (Some(codec), true) if codec.transport() == self.transport => {}
            (None, false) => {}
            _ => {
                return Err(self.fault(format!(
                    "the codec does not belong to the {:?} transport",
                    self.transport
                )));
            }
        }
        if self.codec == Some(Codec::OtlpRelay)
            && (!self.streams.is_empty() || !self.required_settings.contains(&SettingName::Signals))
        {
            return Err(self.fault(
                "an otlp_relay codec takes no event streams and requires `signals`".to_owned(),
            ));
        }
        if !self.required_settings.is_subset(&self.settings) {
            return Err(self.fault("a required setting is not among its settings".to_owned()));
        }
        let http = self.transport == Transport::HttpPost;
        if self.acknowledgement.is_some() && !(http && self.settings.contains(&SettingName::UseAck))
        {
            return Err(self.fault(
                "an acknowledgement needs an HTTP transport and the `use_ack` setting".to_owned(),
            ));
        }
        if self.response != ResponseClass::HttpStatus && !http {
            return Err(self.fault("a response class needs an HTTP transport".to_owned()));
        }
        if !self.headers.is_empty() && !http {
            return Err(self.fault("fixed headers need an HTTP transport".to_owned()));
        }
        let preferences_fit = match self.feed_preferences {
            FeedPreferences::None => true,
            FeedPreferences::Notify => self.transport == Transport::Notification,
            FeedPreferences::Email => self.transport == Transport::SmtpSmartHost,
        };
        if !preferences_fit {
            return Err(self.fault("its feed preferences do not fit its transport".to_owned()));
        }
        Ok(())
    }

    fn validate_auth_policy(&self) -> Result<(), CodedError> {
        let allowed = self.transport.allowed_auth();
        if self.auth.schemes.is_empty() || !self.auth.schemes.iter().all(|s| allowed.contains(s)) {
            return Err(self.fault(format!(
                "its auth schemes must be chosen from {allowed:?} for the {:?} transport",
                self.transport
            )));
        }
        let word_ok = self.auth.authorization_word.as_deref().is_none_or(|word| {
            self.auth.schemes.contains(&AuthKind::Bearer)
                && !word.is_empty()
                && word.bytes().all(|b| b.is_ascii_alphanumeric())
        });
        if !word_ok {
            return Err(self.fault(
                "an authorization word needs the `bearer` scheme and letters or digits".to_owned(),
            ));
        }
        Ok(())
    }

    /// Refuses settings the kind does not declare, and those it requires but lacks.
    pub(super) fn check_settings(&self, settings: &SinkSettings) -> Result<(), CodedError> {
        let given = settings.set_names();
        if let Some(extra) = given.iter().find(|name| !self.settings.contains(*name)) {
            return Err(invalid(format!(
                "A `{}` destination does not take the `{extra}` setting.",
                self.kind
            )));
        }
        if let Some(missing) = self.required_settings.iter().find(|n| !given.contains(n)) {
            return Err(invalid(format!(
                "A `{}` destination needs the `{missing}` setting.",
                self.kind
            )));
        }
        Ok(())
    }

    pub(super) fn check_auth(&self, auth: &SinkAuth) -> Result<(), CodedError> {
        if self.auth.schemes.contains(&auth.kind()) {
            return Ok(());
        }
        Err(invalid(format!(
            "A `{}` destination cannot use `{}` authentication; it takes one of {}.",
            self.kind,
            serde_name(&auth.kind()),
            self.auth
                .schemes
                .iter()
                .map(serde_name)
                .collect::<Vec<_>>()
                .join(", ")
        )))
    }

    fn fault(&self, reason: String) -> CodedError {
        invalid(format!(
            "Sink kind `{}` is not usable: {reason}.",
            self.kind
        ))
    }
}

fn default_response() -> ResponseClass {
    ResponseClass::HttpStatus
}

/// Parses a header name and refuses the ones a manifest or destination may not set.
/// `authorization` is allowed where the caller chose a `header` scheme on purpose.
pub(super) fn check_header_name(
    name: &str,
    allow_authorization: bool,
) -> Result<HeaderName, CodedError> {
    let header = HeaderName::from_bytes(name.as_bytes())
        .map_err(|_| invalid(format!("`{name}` is not a valid header name.")))?;
    let lower = header.as_str();
    let denied = DENIED_HEADERS.contains(&lower)
        || DENIED_HEADER_PREFIXES
            .iter()
            .any(|prefix| lower.starts_with(prefix))
        || (lower == AUTHORIZATION_HEADER && !allow_authorization);
    if denied {
        return Err(invalid(format!(
            "The `{lower}` header is set by the transport and cannot be configured."
        )));
    }
    Ok(header)
}

fn serde_name<T: Serialize>(value: &T) -> String {
    serde_json::to_value(value)
        .ok()
        .and_then(|v| v.as_str().map(str::to_owned))
        .unwrap_or_default()
}

fn invalid(message: String) -> CodedError {
    CodedError::new(
        CODE_INVALID_INPUT,
        message,
        "Check the destination against its sink kind's declaration.",
    )
}

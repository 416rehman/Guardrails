// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::fmt;
use std::sync::Arc;

use grdr_integrations::mailer::{SmtpAuthMode, SmtpSmartHostConfig};
use grdr_integrations::manifest::SecretRef;
use grdr_integrations::notifications::{NotificationChannelKind, NotificationSigningKeys};
use grdr_model::CodedError;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::plugin_creds::GrpcPluginSpec;
use super::sink_auth::SinkAuth;
use super::sink_manifest::SinkManifest;
use super::sink_registry::sink_manifest;

/// The settings a sink kind can declare. Which of them a kind takes, and which it requires, is
/// in the kind's manifest.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SettingName {
    Index,
    UseAck,
    Port,
    UseTls,
    Channel,
    RoutingKeySecret,
    Signing,
    Config,
    Plugin,
}

/// Every setting is independent of the others: a manifest picks the ones its kind takes.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SinkSettings {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub index: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none", alias = "useACK")]
    pub use_ack: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub use_tls: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub channel: Option<NotificationChannelKind>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub routing_key_secret: Option<SecretRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signing: Option<NotificationSigningKeys>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config: Option<SmtpSmartHostConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plugin: Option<GrpcPluginSpec>,
}

/// What a destination names for its sink: a kind declared in a manifest, how to authenticate,
/// and the settings that kind takes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "RawSinkSpec")]
pub struct SinkSpec {
    pub kind: String,
    #[serde(default, skip_serializing_if = "SinkAuth::is_none")]
    pub auth: SinkAuth,
    #[serde(flatten)]
    pub settings: SinkSettings,
}

/// The shape on the wire: settings are checked against the typed record, so an unknown one is
/// refused instead of ignored.
#[derive(Deserialize)]
struct RawSinkSpec {
    kind: String,
    #[serde(default)]
    auth: SinkAuth,
    #[serde(flatten)]
    settings: serde_json::Map<String, Value>,
}

impl SettingName {
    const ALL: [Self; 9] = [
        Self::Index,
        Self::UseAck,
        Self::Port,
        Self::UseTls,
        Self::Channel,
        Self::RoutingKeySecret,
        Self::Signing,
        Self::Config,
        Self::Plugin,
    ];

    fn as_str(self) -> &'static str {
        match self {
            Self::Index => "index",
            Self::UseAck => "use_ack",
            Self::Port => "port",
            Self::UseTls => "use_tls",
            Self::Channel => "channel",
            Self::RoutingKeySecret => "routing_key_secret",
            Self::Signing => "signing",
            Self::Config => "config",
            Self::Plugin => "plugin",
        }
    }
}

impl fmt::Display for SettingName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl SinkSettings {
    fn is_set(&self, name: SettingName) -> bool {
        match name {
            SettingName::Index => self.index.is_some(),
            SettingName::UseAck => self.use_ack.is_some(),
            SettingName::Port => self.port.is_some(),
            SettingName::UseTls => self.use_tls.is_some(),
            SettingName::Channel => self.channel.is_some(),
            SettingName::RoutingKeySecret => self.routing_key_secret.is_some(),
            SettingName::Signing => self.signing.is_some(),
            SettingName::Config => self.config.is_some(),
            SettingName::Plugin => self.plugin.is_some(),
        }
    }

    pub(super) fn set_names(&self) -> Vec<SettingName> {
        SettingName::ALL
            .into_iter()
            .filter(|name| self.is_set(*name))
            .collect()
    }
}

impl TryFrom<RawSinkSpec> for SinkSpec {
    type Error = String;

    fn try_from(raw: RawSinkSpec) -> Result<Self, Self::Error> {
        let RawSinkSpec {
            kind,
            auth,
            settings,
        } = raw;
        let settings = serde_json::from_value(Value::Object(settings))
            .map_err(|err| format!("sink `{kind}`: {err}"))?;
        Ok(Self {
            kind,
            auth,
            settings,
        })
    }
}

impl SinkSpec {
    /// The manifest this destination's kind is declared in.
    pub fn manifest(&self) -> Result<Arc<SinkManifest>, CodedError> {
        sink_manifest(&self.kind)
    }

    /// Checks the destination against its kind's declaration: the settings it takes and
    /// requires, the authentication it allows, and each value's own rules.
    pub fn validate(&self) -> Result<Arc<SinkManifest>, CodedError> {
        let manifest = self.manifest()?;
        manifest.check_settings(&self.settings)?;
        manifest.check_auth(&self.auth)?;
        self.auth.validate()?;
        Ok(manifest)
    }

    pub(crate) fn secret_refs(&self) -> Vec<&SecretRef> {
        let signing = self.settings.signing.iter().flat_map(|keys| {
            std::iter::once(&keys.primary.secret_ref)
                .chain(keys.previous.as_ref().map(|prior| &prior.key.secret_ref))
        });
        let smtp =
            self.settings
                .config
                .iter()
                .filter_map(|config| match &config.auth {
                    SmtpAuthMode::Plain { secret_ref, .. }
                    | SmtpAuthMode::Login { secret_ref, .. } => Some(secret_ref),
                    SmtpAuthMode::None => None,
                });
        let mut refs: Vec<&SecretRef> = self
            .auth
            .secret_refs()
            .into_iter()
            .chain(self.settings.routing_key_secret.iter())
            .chain(signing)
            .chain(smtp)
            .collect();
        if let Some(flow) = self
            .settings
            .plugin
            .as_ref()
            .and_then(|plugin| plugin.credential_flow.as_deref())
        {
            flow.push_secret_refs(&mut refs);
        }
        refs
    }

    /// Where and how deliveries go, without the secrets that sign them. Signing keys can rotate
    /// without moving the route, and a credential change keeps the same recipient.
    pub(super) fn route_identity(&self) -> Value {
        let settings = SinkSettings {
            signing: None,
            ..self.settings.clone()
        };
        json!({ "kind": self.kind, "auth": self.auth.route_part(), "settings": settings })
    }
}

#[cfg(test)]
impl SinkSpec {
    pub(crate) fn of(kind: &str) -> Self {
        Self {
            kind: kind.to_owned(),
            auth: SinkAuth::None,
            settings: SinkSettings::default(),
        }
    }

    pub(crate) fn with_auth(mut self, auth: SinkAuth) -> Self {
        self.auth = auth;
        self
    }

    pub(crate) fn with_settings(mut self, settings: SinkSettings) -> Self {
        self.settings = settings;
        self
    }

    pub(crate) fn webhook_ed25519() -> Self {
        Self::of("webhook_ed25519")
    }

    pub(crate) fn otlp_http_json() -> Self {
        Self::of("otlp_http_json")
    }

    pub(crate) fn otlp_http_protobuf() -> Self {
        Self::of("otlp_http_protobuf")
    }

    pub(crate) fn splunk_hec(secret_ref: SecretRef, index: &str, use_ack: bool) -> Self {
        Self {
            auth: SinkAuth::Bearer { secret_ref },
            settings: SinkSettings {
                index: Some(index.to_owned()),
                use_ack: Some(use_ack),
                ..SinkSettings::default()
            },
            ..Self::of("splunk_hec")
        }
    }

    pub(crate) fn chronicle_udm(secret_ref: SecretRef) -> Self {
        Self {
            auth: SinkAuth::Bearer { secret_ref },
            ..Self::of("chronicle_udm")
        }
    }

    pub(crate) fn elastic_bulk(index: &str) -> Self {
        Self {
            settings: SinkSettings {
                index: Some(index.to_owned()),
                ..SinkSettings::default()
            },
            ..Self::of("elastic_bulk")
        }
    }

    pub(crate) fn syslog_rfc5425(port: u16, use_tls: bool) -> Self {
        Self {
            settings: SinkSettings {
                port: Some(port),
                use_tls: Some(use_tls),
                ..SinkSettings::default()
            },
            ..Self::of("syslog_rfc5425")
        }
    }

    pub(crate) fn notification(
        channel: NotificationChannelKind,
        routing_key_secret: Option<SecretRef>,
        signing: Option<NotificationSigningKeys>,
    ) -> Self {
        Self {
            settings: SinkSettings {
                channel: Some(channel),
                routing_key_secret,
                signing,
                ..SinkSettings::default()
            },
            ..Self::of("notification")
        }
    }

    pub(crate) fn smtp_smart_host(config: SmtpSmartHostConfig) -> Self {
        Self {
            settings: SinkSettings {
                config: Some(config),
                ..SinkSettings::default()
            },
            ..Self::of("smtp_smart_host")
        }
    }

    pub(crate) fn object_storage(
        access_key_id: SecretRef,
        secret_access_key: SecretRef,
        region: &str,
    ) -> Self {
        Self {
            auth: SinkAuth::AwsSigv4 {
                access_key_id,
                secret_access_key,
                region: region.to_owned(),
            },
            ..Self::of("object_storage")
        }
    }

    pub(crate) fn grpc_plugin(plugin: GrpcPluginSpec) -> Self {
        Self {
            settings: SinkSettings {
                plugin: Some(plugin),
                ..SinkSettings::default()
            },
            ..Self::of("grpc_plugin")
        }
    }
}

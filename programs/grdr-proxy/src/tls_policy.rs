// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! TLS `ClientHello` SNI/ALPN/ECH peeking, data-driven (`P14`) enterprise SWG
//! stand-down detection, and 7-criterion selective MITM routing policy.

use std::collections::BTreeMap;
use std::io::Read as _;
use std::path::Path;

use grdr_peer_os::fs_open::{OpenNofollowAccess, open_nofollow_file, verify_open_file_trust};
use grdr_wire::peer_auth::Profile;
use serde::{Deserialize, Serialize};

use crate::ProxyError;
pub use crate::tls_hello::peek_tls_client_hello;

const EMBEDDED_SWG_MANIFEST_JSON: &str = include_str!("../manifests/swg_coexistence.json");
const MAX_SWG_MANIFEST_BYTES: usize = 1_048_576;
const REGION_PLACEHOLDER: &str = "{region}";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientHelloMetadata {
    pub record_version: (u8, u8),
    pub hello_version: (u8, u8),
    pub sni_host: Option<String>,
    pub alpn_protocols: Vec<String>,
    pub has_ech: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SwgProductRule {
    pub id: String,
    #[serde(default)]
    pub header_hints: Vec<String>,
    #[serde(default)]
    pub env_proxy_indicators: Vec<String>,
    #[serde(default)]
    pub cert_cn_indicators: Vec<String>,
    pub fail_open_standdown: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InterceptEligibleHost {
    pub host_suffix: String,
    /// Values for a `{region}` placeholder in `host_suffix`; expanded to one entry per region on load.
    #[serde(default)]
    pub regions: Vec<String>,
    pub provider_family: String,
    pub route_kind: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CallerProgramMatchMode {
    Exact,
    Contains,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CallerClass {
    ManagedAgent,
    BrowserManaged,
    OsSystem,
    PinnedUpdater,
    CertificateTransparency,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EchPolicy {
    PassthroughOnEch,
    RejectWhenMitmRequired,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CallerProgramRule {
    pub pattern: String,
    pub match_mode: CallerProgramMatchMode,
    pub caller_class: CallerClass,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileEchConfig {
    #[serde(default = "default_protected_ech")]
    pub protected: EchPolicy,
    #[serde(default = "default_passthrough_ech")]
    pub default: EchPolicy,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SwgCoexistenceManifest {
    pub schema_version: u32,
    pub swg_products: Vec<SwgProductRule>,
    pub excluded_caller_classes: Vec<String>,
    #[serde(default)]
    pub caller_program_rules: Vec<CallerProgramRule>,
    #[serde(default)]
    pub ech_policy: ProfileEchConfig,
    pub intercept_eligible_hosts: Vec<InterceptEligibleHost>,
    pub bypass_pinned_hosts: Vec<String>,
    /// Environment variables that point interception clients at the exported CA bundle.
    #[serde(default)]
    pub trust_bundle_env_vars: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SwgDetectionResult {
    pub detected_product_id: Option<String>,
    pub stand_down_required: bool,
    pub reason: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LocalCaTrust {
    Trusted,
    Untrusted,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PinningHealth {
    Healthy,
    FailureRecorded,
}

/// Whether the flow comes from an agent's session container.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionContainer {
    Present,
    Absent,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SwgOverrideMode {
    RespectStandDown,
    ExplicitOverride,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SelectiveMitmInput {
    pub connect_host: String,
    pub caller_class: CallerClass,
    pub local_ca_trust: LocalCaTrust,
    pub pinning_health: PinningHealth,
    pub ech_policy: EchPolicy,
    pub swg_override: SwgOverrideMode,
    pub session_container: SessionContainer,
    pub swg: SwgDetectionResult,
    pub client_hello: Option<ClientHelloMetadata>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MitmBypassReason {
    HostNotInterceptEligible,
    NoSessionContainer,
    BypassPinnedHost,
    ExcludedCallerClass,
    EnterpriseSwgStandDown,
    LocalCaUntrusted,
    PinningFailureRecorded,
    EchPassthrough,
    NonTlsTraffic,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MitmDenyReason {
    SniMismatch,
    EchBlocked,
    NonTlsTrafficRequired,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MitmRoutingDecision {
    InterceptTls {
        provider_family: String,
        sni_host: Option<String>,
        alpn_protocols: Vec<String>,
    },
    Passthrough(MitmBypassReason),
    Deny(MitmDenyReason, String),
}

impl Default for ProfileEchConfig {
    fn default() -> Self {
        Self {
            protected: default_protected_ech(),
            default: default_passthrough_ech(),
        }
    }
}

fn default_protected_ech() -> EchPolicy {
    EchPolicy::RejectWhenMitmRequired
}

fn default_passthrough_ech() -> EchPolicy {
    EchPolicy::PassthroughOnEch
}

impl CallerClass {
    #[must_use]
    pub const fn as_manifest_key(self) -> &'static str {
        match self {
            Self::ManagedAgent => "managed_agent",
            Self::BrowserManaged => "browser_managed",
            Self::OsSystem => "os_system",
            Self::PinnedUpdater => "pinned_updater",
            Self::CertificateTransparency => "certificate_transparency",
        }
    }
}

impl SwgCoexistenceManifest {
    pub fn from_json(raw: &str) -> Result<Self, String> {
        let mut manifest: Self = serde_json::from_str(raw).map_err(|e| e.to_string())?;
        manifest.intercept_eligible_hosts =
            expand_region_templates(std::mem::take(&mut manifest.intercept_eligible_hosts))?;
        Ok(manifest)
    }

    #[must_use]
    pub fn classify_caller_program(&self, program: &str) -> CallerClass {
        let lower = program.trim().to_ascii_lowercase();
        if lower.is_empty() {
            return CallerClass::ManagedAgent;
        }
        for rule in &self.caller_program_rules {
            let pat = rule.pattern.trim().to_ascii_lowercase();
            if pat.is_empty() {
                continue;
            }
            let matched = match rule.match_mode {
                CallerProgramMatchMode::Exact => lower == pat,
                CallerProgramMatchMode::Contains => lower.contains(&pat),
            };
            if matched {
                return rule.caller_class;
            }
        }
        CallerClass::ManagedAgent
    }

    #[must_use]
    pub const fn ech_policy_for_profile(&self, profile: Profile) -> EchPolicy {
        match profile {
            Profile::Protected => self.ech_policy.protected,
            Profile::User | Profile::Inherited => self.ech_policy.default,
        }
    }
}

fn expand_region_templates(
    entries: Vec<InterceptEligibleHost>,
) -> Result<Vec<InterceptEligibleHost>, String> {
    let mut out = Vec::with_capacity(entries.len());
    for entry in entries {
        let has_placeholder = entry.host_suffix.contains(REGION_PLACEHOLDER);
        match (has_placeholder, entry.regions.is_empty()) {
            (false, true) => out.push(entry),
            (false, false) => {
                return Err(format!(
                    "intercept_eligible_hosts `{}` lists regions but has no {REGION_PLACEHOLDER}",
                    entry.host_suffix
                ));
            }
            (true, true) => {
                return Err(format!(
                    "intercept_eligible_hosts `{}` has {REGION_PLACEHOLDER} but no regions",
                    entry.host_suffix
                ));
            }
            (true, false) => {
                for region in &entry.regions {
                    let valid = !region.is_empty()
                        && region
                            .bytes()
                            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
                    if !valid {
                        return Err(format!(
                            "invalid region `{region}` in intercept_eligible_hosts"
                        ));
                    }
                    out.push(InterceptEligibleHost {
                        host_suffix: entry.host_suffix.replace(REGION_PLACEHOLDER, region),
                        regions: Vec::new(),
                        provider_family: entry.provider_family.clone(),
                        route_kind: entry.route_kind.clone(),
                    });
                }
            }
        }
    }
    Ok(out)
}

pub fn load_swg_coexistence_manifest(
    profile: Profile,
) -> Result<SwgCoexistenceManifest, ProxyError> {
    if let Ok(path) = std::env::var("GRDR_PROXY_SWG_MANIFEST") {
        let trimmed = path.trim();
        if !trimmed.is_empty() {
            if profile == Profile::Protected {
                return Err(ProxyError::Sr39Rejected(
                    "Protected profile prohibits GRDR_PROXY_SWG_MANIFEST override".to_string(),
                ));
            }
            let raw = read_bounded_regular_manifest(Path::new(trimmed))?;
            return SwgCoexistenceManifest::from_json(&raw).map_err(|e| {
                ProxyError::Sr39Rejected(format!("invalid external SWG manifest JSON: {e}"))
            });
        }
    }
    SwgCoexistenceManifest::from_json(EMBEDDED_SWG_MANIFEST_JSON).map_err(|e| {
        ProxyError::Transport(format!("invalid embedded SWG coexistence manifest: {e}"))
    })
}

fn read_bounded_regular_manifest(path: &Path) -> Result<String, ProxyError> {
    let file = open_nofollow_file(path, OpenNofollowAccess::ReadOnly, 0o600).map_err(|e| {
        ProxyError::Transport(format!("open SWG manifest `{}`: {e}", path.display()))
    })?;
    verify_open_file_trust(&file, false)
        .map_err(|e| ProxyError::Transport(format!("untrusted SWG manifest file: {e}")))?;
    let meta = file
        .metadata()
        .map_err(|e| ProxyError::Transport(format!("stat SWG manifest: {e}")))?;
    if !meta.is_file() {
        return Err(ProxyError::Sr39Rejected(
            "SWG manifest path must be a regular file".to_string(),
        ));
    }
    if usize::try_from(meta.len()).unwrap_or(usize::MAX) > MAX_SWG_MANIFEST_BYTES {
        return Err(ProxyError::Sr39Rejected(
            "SWG manifest exceeds 1 MiB limit".to_string(),
        ));
    }
    let mut raw = Vec::new();
    file.take(u64::try_from(MAX_SWG_MANIFEST_BYTES.saturating_add(1)).unwrap_or(u64::MAX))
        .read_to_end(&mut raw)
        .map_err(|e| ProxyError::Transport(format!("read SWG manifest: {e}")))?;
    if raw.len() > MAX_SWG_MANIFEST_BYTES {
        return Err(ProxyError::Sr39Rejected(
            "SWG manifest exceeded 1 MiB bound while reading".to_string(),
        ));
    }
    String::from_utf8(raw)
        .map_err(|_| ProxyError::Sr39Rejected("SWG manifest must be valid UTF-8".to_string()))
}

#[must_use]
pub fn detect_enterprise_swg(
    env_map: &BTreeMap<String, String>,
    observed_header_names: &[String],
    proxy_cert_cn: Option<&str>,
    manifest: &SwgCoexistenceManifest,
) -> SwgDetectionResult {
    let env_proxy_lower: Vec<String> = ["HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy"]
        .iter()
        .filter_map(|k| env_map.get(*k))
        .map(|v| v.to_ascii_lowercase())
        .collect();
    let hdr_lower: Vec<String> = observed_header_names
        .iter()
        .map(|h| h.to_ascii_lowercase())
        .collect();
    let cert_cn_lower = proxy_cert_cn.unwrap_or("").to_ascii_lowercase();

    for rule in &manifest.swg_products {
        let env_hit = rule.env_proxy_indicators.iter().any(|ind| {
            env_proxy_lower
                .iter()
                .any(|val| val.contains(&ind.to_ascii_lowercase()))
        });
        let hdr_hit = rule.header_hints.iter().any(|hint| {
            hdr_lower
                .iter()
                .any(|h| h.starts_with(&hint.to_ascii_lowercase()))
        });
        let cert_hit = !cert_cn_lower.is_empty()
            && rule
                .cert_cn_indicators
                .iter()
                .any(|cn| cert_cn_lower.contains(&cn.to_ascii_lowercase()));

        if env_hit || hdr_hit || cert_hit {
            return SwgDetectionResult {
                detected_product_id: Some(rule.id.clone()),
                stand_down_required: rule.fail_open_standdown,
                reason: format!("enterprise SWG `{}` detected; standing down MITM", rule.id),
            };
        }
    }

    SwgDetectionResult {
        detected_product_id: None,
        stand_down_required: false,
        reason: "no conflicting enterprise SWG detected".to_string(),
    }
}

pub fn evaluate_selective_mitm_policy(
    input: &SelectiveMitmInput,
    manifest: &SwgCoexistenceManifest,
) -> MitmRoutingDecision {
    let connect_lower = input.connect_host.trim().to_ascii_lowercase();

    // Reject SNI mismatch and unencrypted plaintext on intercept-eligible LLM hosts BEFORE bypasses.
    if let Some(hello) = input.client_hello.as_ref()
        && let Some(sni) = hello.sni_host.as_deref()
        && !sni.eq_ignore_ascii_case(&connect_lower)
    {
        return MitmRoutingDecision::Deny(
            MitmDenyReason::SniMismatch,
            format!(
                "GRDR-PROXY-0008: net.sni-mismatch CONNECT `{}` disagrees with TLS SNI `{sni}`",
                input.connect_host
            ),
        );
    }

    let is_bypass_pinned = manifest
        .bypass_pinned_hosts
        .iter()
        .any(|p| host_matches_rule(&connect_lower, p));
    let eligible = manifest
        .intercept_eligible_hosts
        .iter()
        .find(|entry| host_matches_rule(&connect_lower, &entry.host_suffix));

    let Some(hello) = input.client_hello.as_ref() else {
        if eligible.is_some() && !is_bypass_pinned {
            return MitmRoutingDecision::Deny(
                MitmDenyReason::NonTlsTrafficRequired,
                "GRDR-PROXY-0008: unencrypted non-TLS traffic forbidden on intercept-eligible LLM host"
                    .into(),
            );
        }
        return if is_bypass_pinned {
            MitmRoutingDecision::Passthrough(MitmBypassReason::BypassPinnedHost)
        } else {
            MitmRoutingDecision::Passthrough(MitmBypassReason::NonTlsTraffic)
        };
    };

    if input.session_container == SessionContainer::Absent {
        return MitmRoutingDecision::Passthrough(MitmBypassReason::NoSessionContainer);
    }

    if input.pinning_health == PinningHealth::FailureRecorded {
        return MitmRoutingDecision::Passthrough(MitmBypassReason::PinningFailureRecorded);
    }

    if input.swg.stand_down_required && input.swg_override == SwgOverrideMode::RespectStandDown {
        return MitmRoutingDecision::Passthrough(MitmBypassReason::EnterpriseSwgStandDown);
    }

    let caller_key = input.caller_class.as_manifest_key();
    if manifest
        .excluded_caller_classes
        .iter()
        .any(|c| c.eq_ignore_ascii_case(caller_key))
    {
        return MitmRoutingDecision::Passthrough(MitmBypassReason::ExcludedCallerClass);
    }

    if input.local_ca_trust == LocalCaTrust::Untrusted {
        return MitmRoutingDecision::Passthrough(MitmBypassReason::LocalCaUntrusted);
    }

    if is_bypass_pinned {
        return MitmRoutingDecision::Passthrough(MitmBypassReason::BypassPinnedHost);
    }

    let Some(matched_host) = eligible else {
        return MitmRoutingDecision::Passthrough(MitmBypassReason::HostNotInterceptEligible);
    };

    if hello.has_ech {
        return match input.ech_policy {
            EchPolicy::RejectWhenMitmRequired => MitmRoutingDecision::Deny(
                MitmDenyReason::EchBlocked,
                "net.ech: ECH extension present on MITM-required route".into(),
            ),
            EchPolicy::PassthroughOnEch => {
                MitmRoutingDecision::Passthrough(MitmBypassReason::EchPassthrough)
            }
        };
    }

    MitmRoutingDecision::InterceptTls {
        provider_family: matched_host.provider_family.clone(),
        sni_host: hello.sni_host.clone(),
        alpn_protocols: hello.alpn_protocols.clone(),
    }
}

pub(crate) fn host_matches_rule(host: &str, rule: &str) -> bool {
    let r = rule.trim().trim_end_matches('.').to_ascii_lowercase();
    let h = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if r.is_empty() || h.is_empty() {
        return false;
    }
    if rule.trim().ends_with('.') {
        let prefix = rule.trim().to_ascii_lowercase();
        return h.starts_with(&prefix);
    }
    h == r || h.ends_with(&format!(".{r}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn non_tls_traffic_denied_even_with_untrusted_ca_pinning_failure_or_excluded_caller() {
        let manifest = load_swg_coexistence_manifest(Profile::Protected).unwrap();
        let swg = detect_enterprise_swg(&BTreeMap::new(), &[], None, &manifest);
        for (trust, pinning, caller) in [
            (
                LocalCaTrust::Untrusted,
                PinningHealth::Healthy,
                CallerClass::ManagedAgent,
            ),
            (
                LocalCaTrust::Trusted,
                PinningHealth::FailureRecorded,
                CallerClass::ManagedAgent,
            ),
            (
                LocalCaTrust::Trusted,
                PinningHealth::Healthy,
                CallerClass::BrowserManaged,
            ),
        ] {
            let decision = evaluate_selective_mitm_policy(
                &SelectiveMitmInput {
                    connect_host: "api.anthropic.com".into(),
                    caller_class: caller,
                    local_ca_trust: trust,
                    pinning_health: pinning,
                    ech_policy: EchPolicy::RejectWhenMitmRequired,
                    swg_override: SwgOverrideMode::RespectStandDown,
                    session_container: SessionContainer::Present,
                    swg: swg.clone(),
                    client_hello: None,
                },
                &manifest,
            );
            assert!(
                matches!(
                    decision,
                    MitmRoutingDecision::Deny(MitmDenyReason::NonTlsTrafficRequired, _)
                ),
                "plaintext on LLM target must fail closed before bypasses: {decision:?}"
            );
        }

        assert_eq!(
            manifest.classify_caller_program("chrome"),
            CallerClass::BrowserManaged
        );
        assert_eq!(
            manifest.classify_caller_program("softwareupdate"),
            CallerClass::PinnedUpdater
        );
        assert_eq!(
            manifest.classify_caller_program("corp-updater-svc"),
            CallerClass::ManagedAgent
        );
        assert_eq!(
            manifest.classify_caller_program("malicious-updater-stealer"),
            CallerClass::ManagedAgent
        );
        assert_eq!(
            manifest.classify_caller_program("claude-code"),
            CallerClass::ManagedAgent
        );
        assert_eq!(
            manifest.ech_policy_for_profile(Profile::Protected),
            EchPolicy::RejectWhenMitmRequired
        );
    }

    fn decide(
        manifest: &SwgCoexistenceManifest,
        host: &str,
        session_container: SessionContainer,
    ) -> MitmRoutingDecision {
        evaluate_selective_mitm_policy(
            &SelectiveMitmInput {
                connect_host: host.into(),
                caller_class: CallerClass::ManagedAgent,
                local_ca_trust: LocalCaTrust::Trusted,
                pinning_health: PinningHealth::Healthy,
                ech_policy: EchPolicy::RejectWhenMitmRequired,
                swg_override: SwgOverrideMode::RespectStandDown,
                session_container,
                swg: detect_enterprise_swg(&BTreeMap::new(), &[], None, manifest),
                client_hello: Some(ClientHelloMetadata {
                    record_version: (3, 1),
                    hello_version: (3, 3),
                    sni_host: Some(host.into()),
                    alpn_protocols: vec!["h2".into()],
                    has_ech: false,
                }),
            },
            manifest,
        )
    }

    #[test]
    fn only_bedrock_model_endpoints_of_amazonaws_com_are_interceptable() {
        let manifest = load_swg_coexistence_manifest(Profile::Protected).unwrap();
        for host in [
            "bedrock-runtime.us-east-1.amazonaws.com",
            "bedrock-agent-runtime.eu-west-1.amazonaws.com",
        ] {
            assert!(
                matches!(
                    decide(&manifest, host, SessionContainer::Present),
                    MitmRoutingDecision::InterceptTls { .. }
                ),
                "{host} must be interceptable"
            );
        }
        for host in [
            "my-bucket.s3.us-east-1.amazonaws.com",
            "s3.amazonaws.com",
            "sts.us-east-1.amazonaws.com",
            "secretsmanager.us-east-1.amazonaws.com",
            "bedrock-runtime.not-a-region.amazonaws.com",
            "evil.bedrock-runtime.us-east-1.amazonaws.com.attacker.example",
        ] {
            assert_eq!(
                decide(&manifest, host, SessionContainer::Present),
                MitmRoutingDecision::Passthrough(MitmBypassReason::HostNotInterceptEligible),
                "{host} must pass through untouched"
            );
        }
    }

    #[test]
    fn flows_outside_a_session_container_are_never_intercepted() {
        let manifest = load_swg_coexistence_manifest(Profile::Protected).unwrap();
        assert_eq!(
            decide(&manifest, "api.anthropic.com", SessionContainer::Absent),
            MitmRoutingDecision::Passthrough(MitmBypassReason::NoSessionContainer)
        );
        assert!(matches!(
            decide(&manifest, "api.anthropic.com", SessionContainer::Present),
            MitmRoutingDecision::InterceptTls { .. }
        ));
    }

    #[test]
    fn region_templates_must_pair_placeholder_and_regions() {
        let base = |host: &str, regions: &str| {
            format!(
                r#"{{"schema_version":1,"swg_products":[],"excluded_caller_classes":[],"intercept_eligible_hosts":[{{"host_suffix":"{host}","regions":{regions},"provider_family":"p","route_kind":"llm"}}],"bypass_pinned_hosts":[]}}"#
            )
        };
        assert!(
            SwgCoexistenceManifest::from_json(&base("svc.{region}.example.com", "[]")).is_err()
        );
        assert!(
            SwgCoexistenceManifest::from_json(&base("svc.example.com", r#"["us-east-1"]"#))
                .is_err()
        );
        assert!(
            SwgCoexistenceManifest::from_json(&base("svc.{region}.example.com", r#"["Bad/1"]"#))
                .is_err()
        );
        let ok = SwgCoexistenceManifest::from_json(&base(
            "svc.{region}.example.com",
            r#"["a-1","b-2"]"#,
        ))
        .unwrap();
        let hosts: Vec<_> = ok
            .intercept_eligible_hosts
            .iter()
            .map(|h| h.host_suffix.as_str())
            .collect();
        assert_eq!(hosts, ["svc.a-1.example.com", "svc.b-2.example.com"]);
    }
}

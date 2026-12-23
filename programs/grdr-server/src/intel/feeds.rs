// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use grdr_intel::publication::{PublicationPolicy, Redistribution};
use grdr_model::{CodedError, Mode};
use grdr_schema::limits::IntelLimits;
use serde::Deserialize;
use url::Url;

use crate::store::outbox::bootstrap::read_trusted_file;

use super::CODE_INTEL_FEED_INVALID;

const SHIPPED_FEEDS: &str = include_str!("../../../../packs/lists/intel-feeds.toml");
const FEEDS_FORMAT: &str = "grdr.intel-feeds.v1";
const BYTES_PER_KIB: u64 = 1024;

/// How a feed's records are fetched from its `url`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Adapter {
    /// One JSON document holding the whole catalogue.
    JsonDocument,
    /// A JSON array of records, read page by page until a page is empty.
    JsonPages,
    /// An OSV bucket: a newest-first listing per ecosystem naming the record files to read.
    OsvBucket,
}

/// Which `grdr-intel` normaliser turns a feed's records into intel records.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Normaliser {
    OssfMalicious,
    Ghsa,
    CisaKev,
}

/// The most a mirrored pack may ask a device to do; a deployment-signed pack is capped at Ask.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum FeedMode {
    Watch,
    Ask,
}

/// One feed as declared in the shipped list or the operator's file.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct FeedDecl {
    pub(super) id: String,
    pub(super) publisher: String,
    pub(super) adapter: Adapter,
    pub(super) normaliser: Normaliser,
    pub(super) url: String,
    #[serde(default)]
    pub(super) scope: Vec<String>,
    #[serde(default)]
    pub(super) id_prefix: String,
    pub(super) interval_secs: u64,
    pub(super) mode: FeedMode,
    pub(super) redistribution: Redistribution,
    #[serde(default)]
    pub(super) disabled: bool,
}

/// Operator-only choices; the shipped list sets none of them.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct OperatorSettings {
    /// False on a site with no route out: nothing is fetched and packs arrive by import.
    #[serde(default = "network_default")]
    pub(super) network: bool,
    /// Where redistributable packs are written for sites that carry them in.
    #[serde(default)]
    pub(super) export_dir: Option<PathBuf>,
    /// Whether records Guardrails produced itself may be exported (`Q5`).
    #[serde(default)]
    pub(super) first_party_publication: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FeedFile {
    format: String,
    #[serde(default)]
    provisional_purl_prefixes: Vec<String>,
    #[serde(default)]
    operator: Option<OperatorSettings>,
    #[serde(default, rename = "feed")]
    feeds: Vec<FeedDecl>,
}

/// The feeds a server mirrors and the choices around publishing them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct MirrorConfig {
    pub(super) feeds: Vec<FeedDecl>,
    pub(super) operator: OperatorSettings,
    pub(super) policy: PublicationPolicy,
}

impl Default for OperatorSettings {
    fn default() -> Self {
        Self {
            network: network_default(),
            export_dir: None,
            first_party_publication: false,
        }
    }
}

impl FeedMode {
    pub(super) const fn mode(self) -> Mode {
        match self {
            Self::Watch => Mode::Watch,
            Self::Ask => Mode::Ask,
        }
    }
}

impl FeedDecl {
    fn problem(&self, limits: &IntelLimits) -> Option<&'static str> {
        if !is_feed_id(&self.id) {
            return Some(
                "id must be lowercase letters, digits, `-` and `_`, starting with a letter",
            );
        }
        if self.publisher.trim().is_empty() {
            return Some("publisher must be set");
        }
        if !is_https_url(&self.url) {
            return Some("url must be an https address");
        }
        if !(limits.mirror_interval_min_s..=limits.mirror_interval_max_s)
            .contains(&self.interval_secs)
        {
            return Some("interval_secs is outside the allowed refresh interval");
        }
        let needs_scope = self.adapter == Adapter::OsvBucket;
        if needs_scope == self.scope.is_empty() {
            return Some("scope lists ecosystems for an osv_bucket feed and is empty for others");
        }
        if needs_scope == self.id_prefix.is_empty() {
            return Some(
                "id_prefix names the records an osv_bucket feed reads and is empty for others",
            );
        }
        let is_catalogue = self.normaliser == Normaliser::CisaKev;
        if (self.adapter == Adapter::JsonDocument) != is_catalogue {
            return Some(
                "adapter and normaliser do not fit: a catalogue normaliser reads a json_document feed",
            );
        }
        None
    }
}

impl MirrorConfig {
    /// The shipped list with the operator's file, if any, applied on top.
    pub(super) fn load(
        limits: &IntelLimits,
        operator_file: Option<&Path>,
    ) -> Result<Self, CodedError> {
        let shipped = parse_file(SHIPPED_FEEDS)?;
        let operator = match operator_file {
            Some(path) => {
                let max_bytes = u64::try_from(limits.mirror_feeds_file_max_kb)
                    .unwrap_or(u64::MAX)
                    .saturating_mul(BYTES_PER_KIB);
                let text = read_trusted_file(path, max_bytes)?;
                Some(parse_file(&text)?)
            }
            None => None,
        };
        Self::merge(shipped, operator, limits)
    }

    fn merge(
        shipped: FeedFile,
        operator: Option<FeedFile>,
        limits: &IntelLimits,
    ) -> Result<Self, CodedError> {
        let mut by_id: BTreeMap<String, FeedDecl> = shipped
            .feeds
            .into_iter()
            .map(|feed| (feed.id.clone(), feed))
            .collect();
        let mut settings = OperatorSettings::default();
        if let Some(operator) = operator {
            settings = operator.operator.unwrap_or_default();
            for feed in operator.feeds {
                by_id.insert(feed.id.clone(), feed);
            }
        }
        let feeds: Vec<FeedDecl> = by_id.into_values().filter(|feed| !feed.disabled).collect();
        if feeds.len() > limits.mirror_feeds_max {
            return Err(invalid(format!(
                "{} feeds are declared and intel.mirror_feeds_max allows {}",
                feeds.len(),
                limits.mirror_feeds_max
            )));
        }
        if let Some((feed, why)) = feeds
            .iter()
            .find_map(|feed| feed.problem(limits).map(|why| (feed, why)))
        {
            return Err(invalid(format!("feed `{}`: {why}", feed.id)));
        }
        Ok(Self {
            feeds,
            policy: PublicationPolicy {
                first_party_enabled: settings.first_party_publication,
                provisional_purl_prefixes: shipped.provisional_purl_prefixes,
            },
            operator: settings,
        })
    }
}

const fn network_default() -> bool {
    true
}

fn parse_file(text: &str) -> Result<FeedFile, CodedError> {
    let file: FeedFile =
        toml::from_str(text).map_err(|e| invalid(format!("the feed list is not valid: {e}")))?;
    if file.format != FEEDS_FORMAT {
        return Err(invalid(format!(
            "the feed list format is `{}` and `{FEEDS_FORMAT}` is expected",
            file.format
        )));
    }
    Ok(file)
}

fn is_feed_id(id: &str) -> bool {
    let mut chars = id.chars();
    chars.next().is_some_and(|c| c.is_ascii_lowercase())
        && id.len() <= grdr_intel::MAX_ORG_INTEL_ID_LEN.saturating_div(2)
        && chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '-' | '_'))
}

fn is_https_url(raw: &str) -> bool {
    Url::parse(raw).is_ok_and(|url| url.scheme() == "https" && url.host_str().is_some())
}

fn invalid(message: String) -> CodedError {
    CodedError::new(
        CODE_INTEL_FEED_INVALID,
        message,
        "Fix the intel feed list, or the file named by GRDR_INTEL_MIRROR_FILE.",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn limits() -> IntelLimits {
        grdr_schema::limits::load_embedded_limits().unwrap().intel
    }

    fn operator_file(body: &str) -> FeedFile {
        parse_file(&format!("format = \"{FEEDS_FORMAT}\"\n{body}")).unwrap()
    }

    fn merged(body: &str) -> Result<MirrorConfig, CodedError> {
        let shipped = parse_file(SHIPPED_FEEDS).unwrap();
        MirrorConfig::merge(shipped, Some(operator_file(body)), &limits())
    }

    const EXTRA_FEED: &str = r#"
[[feed]]
id = "partner-kev"
publisher = "Partner mirror"
adapter = "json_document"
normaliser = "cisa_kev"
url = "https://intel.partner.test/kev.json"
interval_secs = 3600
mode = "watch"
redistribution = "server_local_only"
"#;

    #[test]
    fn the_shipped_list_is_valid_and_keeps_kev_on_the_server() {
        let config = MirrorConfig::load(&limits(), None).unwrap();
        let ids: Vec<&str> = config.feeds.iter().map(|f| f.id.as_str()).collect();
        assert_eq!(ids, ["cisa-kev", "ghsa-malware", "ossf-malicious-packages"]);
        let kev = config.feeds.iter().find(|f| f.id == "cisa-kev").unwrap();
        assert_eq!(kev.redistribution, Redistribution::ServerLocalOnly);
        assert!(!config.policy.first_party_enabled);
        assert!(config.operator.network);
    }

    #[test]
    fn adding_a_feed_is_a_data_change() {
        let config = merged(EXTRA_FEED).unwrap();
        assert!(config.feeds.iter().any(|f| f.id == "partner-kev"));
        assert_eq!(config.feeds.len(), 4);
    }

    #[test]
    fn an_operator_entry_replaces_a_shipped_feed_and_can_drop_it() {
        let config = merged(
            r#"
[[feed]]
id = "cisa-kev"
publisher = "CISA Known Exploited Vulnerabilities"
adapter = "json_document"
normaliser = "cisa_kev"
url = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
interval_secs = 43200
mode = "watch"
redistribution = "public"
disabled = true
"#,
        )
        .unwrap();
        assert!(config.feeds.iter().all(|f| f.id != "cisa-kev"));
    }

    #[test]
    fn operator_settings_turn_the_network_off_and_publication_on() {
        let config = merged(
            "[operator]\nnetwork = false\nfirst_party_publication = true\nexport_dir = \"out\"\n",
        )
        .unwrap();
        assert!(!config.operator.network);
        assert!(config.policy.first_party_enabled);
        assert_eq!(config.operator.export_dir, Some(PathBuf::from("out")));
    }

    #[test]
    fn a_feed_that_breaks_a_rule_is_refused_with_its_id() {
        for (edit, expect) in [
            ("url = \"http://intel.partner.test/kev.json\"", "https"),
            ("interval_secs = 5", "interval"),
            ("id = \"Partner KEV\"", "id must"),
            ("adapter = \"json_pages\"", "do not fit"),
            ("publisher = \" \"", "publisher"),
        ] {
            let key = edit.split(" = ").next().unwrap();
            let body: String = EXTRA_FEED
                .lines()
                .map(|line| if line.starts_with(key) { edit } else { line })
                .collect::<Vec<_>>()
                .join("\n");
            let err = merged(&body).unwrap_err();
            assert_eq!(err.code, CODE_INTEL_FEED_INVALID);
            assert!(err.message.contains(expect), "{edit}: {}", err.message);
        }
    }

    #[test]
    fn unknown_fields_and_formats_are_refused() {
        assert!(parse_file("format = \"grdr.intel-feeds.v1\"\nsurprise = 1\n").is_err());
        assert!(parse_file("format = \"other\"\n").is_err());
    }

    #[test]
    fn more_feeds_than_the_limit_are_refused() {
        let mut tight = limits();
        tight.mirror_feeds_max = 3;
        let shipped = parse_file(SHIPPED_FEEDS).unwrap();
        let err =
            MirrorConfig::merge(shipped, Some(operator_file(EXTRA_FEED)), &tight).unwrap_err();
        assert!(err.message.contains("mirror_feeds_max"));
    }
}

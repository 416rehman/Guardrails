// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Mutex;

use grdr_intel::SignedOrgIntelPack;
use grdr_intel::publication::Redistribution;
use grdr_model::Mode;
use grdr_schema::limits::IntelLimits;
use jiff::{SignedDuration, Timestamp};
use uuid::Uuid;

use crate::auth::DEFAULT_TENANT;
use crate::store::{AppState, StorageBackend};

use super::feeds::{FeedDecl, MirrorConfig};
use super::fetch::{FetchError, ReadLimit, Transport};
use super::refresh::Mirror;
use super::status::AttemptResult;
use super::{CODE_INTEL_FETCH_FAILED, CODE_INTEL_PUBLISH_FAILED};

const OSV_BASE: &str = "https://storage.googleapis.com/osv-vulnerabilities";
const GHSA_PAGE: &str =
    "https://api.github.com/advisories?type=malware&per_page=100&sort=updated&direction=desc";
const KEV_URL: &str =
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";
const OSV_ECOSYSTEMS: [&str; 8] = [
    "npm",
    "PyPI",
    "crates.io",
    "Go",
    "Maven",
    "NuGet",
    "Packagist",
    "RubyGems",
];

/// Answers each url with a scripted body, as a feed host would, and records what was asked.
#[derive(Default)]
struct Scripted {
    routes: Mutex<BTreeMap<String, Vec<u8>>>,
    asked: Mutex<Vec<String>>,
}

impl Scripted {
    fn serve(&self, url: impl Into<String>, body: impl Into<Vec<u8>>) {
        self.routes.lock().unwrap().insert(url.into(), body.into());
    }

    fn go_dark(&self) {
        self.routes.lock().unwrap().clear();
    }

    fn requests(&self) -> usize {
        self.asked.lock().unwrap().len()
    }
}

impl Transport for std::sync::Arc<Scripted> {
    async fn get(&self, url: &str, read: ReadLimit) -> Result<Vec<u8>, FetchError> {
        self.asked.lock().unwrap().push(url.to_owned());
        let body = self
            .routes
            .lock()
            .unwrap()
            .get(url)
            .cloned()
            .ok_or(FetchError::Status(404))?;
        match read {
            ReadLimit::Whole(max) if body.len() > max => Err(FetchError::TooLarge),
            ReadLimit::Whole(_) => Ok(body),
            ReadLimit::Prefix(max) => Ok(body.into_iter().take(max).collect()),
        }
    }
}

struct Site {
    dir: PathBuf,
    state: AppState,
    feeds: std::sync::Arc<Scripted>,
    limits: IntelLimits,
}

impl Drop for Site {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

impl Site {
    fn open() -> Self {
        let dir = std::env::temp_dir().join(format!("grdr-intel-mirror-{}", Uuid::now_v7()));
        crate::fleet_key::ensure_online_keys(&dir);
        let state = AppState::init(StorageBackend::Disk(dir.clone()), false).unwrap();
        let limits = state.limits.intel.clone();
        let feeds = std::sync::Arc::new(Scripted::default());
        serve_upstream(&feeds);
        Self {
            dir,
            state,
            feeds,
            limits,
        }
    }

    fn mirror(&self, config: MirrorConfig) -> Mirror<std::sync::Arc<Scripted>> {
        Mirror::new(
            self.state.clone(),
            self.feeds.clone(),
            config,
            self.limits.clone(),
        )
    }

    fn shipped(&self) -> MirrorConfig {
        MirrorConfig::load(&self.limits, None).unwrap()
    }

    async fn packs(&self) -> Vec<SignedOrgIntelPack> {
        self.state
            .list_org_intel_packs(DEFAULT_TENANT)
            .await
            .unwrap()
    }
}

fn serve_upstream(feeds: &Scripted) {
    for ecosystem in OSV_ECOSYSTEMS {
        let listing = if ecosystem == "npm" {
            "2026-12-02T00:00:00Z,MAL-2026-0002\n2026-12-01T00:00:00Z,GHSA-xxxx-yyyy-zzzz\n2026-11-30T00:00:00Z,MAL-2026-0001\n"
        } else {
            ""
        };
        feeds.serve(format!("{OSV_BASE}/{ecosystem}/modified_id.csv"), listing);
    }
    for (id, name) in [("MAL-2026-0001", "evil-one"), ("MAL-2026-0002", "evil-two")] {
        feeds.serve(
            format!("{OSV_BASE}/npm/{id}.json"),
            serde_json::json!({
                "id": id,
                "summary": "Malicious npm package",
                "affected": [{
                    "package": { "ecosystem": "npm", "name": name },
                    "versions": ["1.0.0"]
                }]
            })
            .to_string(),
        );
    }
    feeds.serve(
        format!("{GHSA_PAGE}&page=1"),
        serde_json::json!([{
            "ghsa_id": "GHSA-aaaa-bbbb-cccc",
            "type": "malware",
            "severity": "critical",
            "summary": "Malicious Maven package",
            "vulnerabilities": [{
                "package": { "ecosystem": "maven", "name": "org.evil:stealer" },
                "vulnerable_version_range": ">= 1.0.0, < 1.1.0"
            }]
        }])
        .to_string(),
    );
    feeds.serve(format!("{GHSA_PAGE}&page=2"), "[]");
    feeds.serve(KEV_URL, kev_catalogue(3));
}

fn kev_catalogue(entries: u32) -> String {
    let vulnerabilities: Vec<_> = (1..=entries)
        .map(|n| {
            serde_json::json!({
                "cveID": format!("CVE-2024-{n:04}"),
                "vulnerabilityName": format!("Exploited flaw number {n} in a widely used agent gateway"),
                "dateAdded": format!("2024-{:02}-{:02}", 1 + (n - 1) / 28, 1 + (n - 1) % 28),
                "knownRansomwareCampaignUse": "Unknown"
            })
        })
        .collect();
    serde_json::json!({ "catalogVersion": "1", "vulnerabilities": vulnerabilities }).to_string()
}

fn feed<'a>(config: &'a MirrorConfig, id: &str) -> &'a FeedDecl {
    config.feeds.iter().find(|f| f.id == id).unwrap()
}

fn pack<'a>(packs: &'a [SignedOrgIntelPack], id: &str) -> Option<&'a SignedOrgIntelPack> {
    packs.iter().find(|p| p.id == id)
}

#[tokio::test]
async fn every_feed_is_refreshed_published_and_reported() {
    let site = Site::open();
    let mirror = site.mirror(site.shipped());
    let now = Timestamp::now();

    let attempted = mirror.run_due(now).await;

    assert_eq!(attempted.len(), 3);
    for status in &attempted {
        assert_eq!(
            status.last_attempt.result,
            AttemptResult::Succeeded,
            "{status:?}"
        );
        let good = status.last_good.as_ref().unwrap();
        assert_eq!(good.as_of, now);
        assert!(good.records_published > 0 && !good.truncated);
    }
    let packs = site.packs().await;
    let ossf = pack(&packs, "mirror-ossf-malicious-packages").unwrap();
    assert_eq!(ossf.mode, Mode::Ask);
    assert_eq!(ossf.signer_role, grdr_intel::OrgIntelSignerRole::Deployment);
    assert_eq!(
        pack(&packs, "mirror-ghsa-malware").unwrap().mode,
        Mode::Watch
    );
    let kev = site.state.load_feed_status("cisa-kev").unwrap().unwrap();
    assert_eq!(kev.last_good.unwrap().records_published, 3);
    let ossf_status = site
        .state
        .load_feed_status("ossf-malicious-packages")
        .unwrap()
        .unwrap();
    assert_eq!(ossf_status.last_good.unwrap().records_read, 2);
}

#[tokio::test]
async fn a_feed_waits_for_its_interval_and_then_publishes_a_newer_pack() {
    let site = Site::open();
    let config = site.shipped();
    let interval = feed(&config, "cisa-kev").interval_secs;
    let mirror = site.mirror(config);
    let now = Timestamp::now();
    mirror.run_due(now).await;
    let first = pack(&site.packs().await, "mirror-cisa-kev")
        .unwrap()
        .version;

    let asked = site.feeds.requests();
    let too_soon = now.checked_add(SignedDuration::from_secs(60)).unwrap();
    assert!(mirror.run_due(too_soon).await.is_empty());
    assert_eq!(site.feeds.requests(), asked);

    let later = now
        .checked_add(SignedDuration::from_secs(i64::try_from(interval).unwrap()))
        .unwrap();
    let refreshed = mirror.run_due(later).await;
    assert!(refreshed.iter().any(|s| s.feed_id == "cisa-kev"));
    assert!(
        pack(&site.packs().await, "mirror-cisa-kev")
            .unwrap()
            .version
            > first
    );
}

#[tokio::test]
async fn a_failed_refresh_keeps_the_last_good_pack_and_retries_sooner() {
    let site = Site::open();
    let mirror = site.mirror(site.shipped());
    let now = Timestamp::now();
    mirror.run_due(now).await;
    site.feeds.go_dark();

    let retry = now.checked_add(SignedDuration::from_hours(24)).unwrap();
    let failed = mirror.run_due(retry).await;

    assert_eq!(failed.len(), 3);
    for status in &failed {
        let AttemptResult::Failed { code, .. } = &status.last_attempt.result else {
            panic!("expected a failure: {status:?}");
        };
        assert_eq!(code, CODE_INTEL_FETCH_FAILED);
        assert_eq!(status.last_good.as_ref().unwrap().as_of, now);
    }
    assert_eq!(site.packs().await.len(), 3);
    let retry_again = retry
        .checked_add(SignedDuration::from_secs(
            i64::try_from(site.limits.mirror_interval_min_s).unwrap(),
        ))
        .unwrap();
    assert_eq!(mirror.run_due(retry_again).await.len(), 3);
}

#[tokio::test]
async fn a_pack_that_cannot_hold_the_feed_is_cut_and_the_status_says_so() {
    let mut site = Site::open();
    site.feeds.serve(KEV_URL, kev_catalogue(40));
    site.limits.mirror_pack_max_kb = 8;
    let mirror = site.mirror(site.shipped());

    mirror.run_due(Timestamp::now()).await;

    let status = site.state.load_feed_status("cisa-kev").unwrap().unwrap();
    let good = status.last_good.unwrap();
    assert!(good.truncated);
    assert!(good.records_published > 0 && good.records_published < 40);
    let packs = site.packs().await;
    let published = pack(&packs, "mirror-cisa-kev").unwrap();
    assert!(published.pack.len() <= 8 * 1024);
    assert!(
        published.pack.contains("CVE-2024-0040"),
        "the newest records are kept"
    );
}

#[tokio::test]
async fn the_request_budget_stops_a_refresh_and_marks_it_truncated() {
    let mut site = Site::open();
    site.limits.mirror_requests_per_refresh_max = 9;
    let mirror = site.mirror(site.shipped());

    mirror.run_due(Timestamp::now()).await;

    let status = site
        .state
        .load_feed_status("ossf-malicious-packages")
        .unwrap()
        .unwrap();
    assert!(status.last_good.unwrap().truncated);
}

#[tokio::test]
async fn kev_raises_apply_on_the_server_but_are_never_exported() {
    let site = Site::open();
    let export_dir = site.dir.join("export");
    let mut config = site.shipped();
    config.operator.export_dir = Some(export_dir.clone());
    let mirror = site.mirror(config);

    mirror.run_due(Timestamp::now()).await;

    assert!(pack(&site.packs().await, "mirror-cisa-kev").is_some());
    assert!(!export_dir.join("cisa-kev.json").exists());
    assert!(export_dir.join("ghsa-malware.json").exists());
    assert!(export_dir.join("ossf-malicious-packages.json").exists());
}

#[tokio::test]
async fn a_kev_feed_an_operator_makes_public_is_exported() {
    let site = Site::open();
    let export_dir = site.dir.join("export");
    let mut config = site.shipped();
    config.operator.export_dir = Some(export_dir.clone());
    config
        .feeds
        .iter_mut()
        .find(|f| f.id == "cisa-kev")
        .unwrap()
        .redistribution = Redistribution::Public;
    let mirror = site.mirror(config);

    mirror.run_due(Timestamp::now()).await;

    assert!(export_dir.join("cisa-kev.json").exists());
}

#[tokio::test]
async fn a_class_that_stops_allowing_export_removes_the_old_file() {
    let site = Site::open();
    let export_dir = site.dir.join("export");
    let mut config = site.shipped();
    config.operator.export_dir = Some(export_dir.clone());
    let kev_public = {
        let mut open = config.clone();
        open.feeds
            .iter_mut()
            .find(|f| f.id == "cisa-kev")
            .unwrap()
            .redistribution = Redistribution::Public;
        open
    };
    let now = Timestamp::now();
    site.mirror(kev_public).run_due(now).await;
    assert!(export_dir.join("cisa-kev.json").exists());

    let day_later = now.checked_add(SignedDuration::from_hours(48)).unwrap();
    site.mirror(config).run_due(day_later).await;

    assert!(!export_dir.join("cisa-kev.json").exists());
}

#[tokio::test]
async fn a_reference_only_feed_never_becomes_a_verdict_or_an_export() {
    let site = Site::open();
    let export_dir = site.dir.join("export");
    let mut config = site.shipped();
    config.operator.export_dir = Some(export_dir.clone());
    let kev = config
        .feeds
        .iter_mut()
        .find(|f| f.id == "cisa-kev")
        .unwrap();
    kev.redistribution = Redistribution::ReferenceOnly;
    let now = Timestamp::now();
    site.mirror(config.clone()).run_due(now).await;

    assert!(pack(&site.packs().await, "mirror-cisa-kev").is_none());
    assert!(!export_dir.join("cisa-kev.json").exists());
    let good = site
        .state
        .load_feed_status("cisa-kev")
        .unwrap()
        .unwrap()
        .last_good
        .unwrap();
    assert_eq!((good.records_read, good.records_published), (3, 0));
    assert_eq!(good.pack_version, None);
}

#[tokio::test]
async fn switching_a_feed_to_reference_only_withdraws_its_pack() {
    let site = Site::open();
    let config = site.shipped();
    let now = Timestamp::now();
    site.mirror(config.clone()).run_due(now).await;
    assert!(pack(&site.packs().await, "mirror-cisa-kev").is_some());

    let mut reference = config;
    reference
        .feeds
        .iter_mut()
        .find(|f| f.id == "cisa-kev")
        .unwrap()
        .redistribution = Redistribution::ReferenceOnly;
    let later = now.checked_add(SignedDuration::from_hours(48)).unwrap();
    site.mirror(reference).run_due(later).await;

    assert!(pack(&site.packs().await, "mirror-cisa-kev").is_none());
}

#[tokio::test]
async fn an_unreadable_feed_is_a_failure_not_an_empty_pack() {
    let site = Site::open();
    site.feeds.serve(KEV_URL, "{ not json");
    let mirror = site.mirror(site.shipped());

    mirror.run_due(Timestamp::now()).await;

    let status = site.state.load_feed_status("cisa-kev").unwrap().unwrap();
    assert!(matches!(
        status.last_attempt.result,
        AttemptResult::Failed { .. }
    ));
    assert!(status.last_good.is_none());
    assert!(pack(&site.packs().await, "mirror-cisa-kev").is_none());
}

#[tokio::test]
async fn an_export_that_cannot_be_written_fails_before_devices_get_a_new_pack() {
    let site = Site::open();
    let blocked = site.dir.join("blocked");
    std::fs::write(&blocked, b"a file where the export folder should be").unwrap();
    let mut config = site.shipped();
    config.operator.export_dir = Some(blocked.join("export"));
    let mirror = site.mirror(config);

    mirror.run_due(Timestamp::now()).await;

    let status = site
        .state
        .load_feed_status("ghsa-malware")
        .unwrap()
        .unwrap();
    let AttemptResult::Failed { code, .. } = status.last_attempt.result else {
        panic!("expected a failure");
    };
    assert_eq!(code, CODE_INTEL_PUBLISH_FAILED);
    assert!(pack(&site.packs().await, "mirror-ghsa-malware").is_none());
}

#[tokio::test]
async fn a_site_with_the_network_off_builds_no_mirror() {
    let site = Site::open();
    let mut config = site.shipped();
    config.operator.network = false;

    let mirror = super::IntelMirror::from_config(&site.state, config, site.limits.clone()).unwrap();

    assert!(mirror.is_none());
    assert_eq!(site.feeds.requests(), 0);
}

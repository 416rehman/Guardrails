// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use grdr_intel::IntelError;
use grdr_intel::feeds::{normalize_cisa_kev_catalog, normalize_ghsa, normalize_ossf_malicious};
use grdr_intel::record::IntelRecord;
use grdr_model::CodedError;
use serde_json::Value;
use url::Url;

use super::CODE_INTEL_FETCH_FAILED;
use super::feeds::{Adapter, FeedDecl, Normaliser};
use super::fetch::{FetchError, ReadLimit, Transport};

const OSV_LISTING_FILE: &str = "modified_id.csv";
const OSV_RECORD_EXTENSION: &str = "json";
const PAGE_PARAM: &str = "page";
const MAX_RECORD_SEQUENCE: u32 = 99_999;

/// What one refresh may spend: requests, bytes read and the size of the pack it fills.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct RunBounds {
    pub(super) requests: usize,
    pub(super) listing_prefix_bytes: usize,
    pub(super) fetch_max_bytes: usize,
    pub(super) records_max_bytes: usize,
}

/// The newest records of a feed that fit one pack.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(super) struct Collected {
    pub(super) records: Vec<IntelRecord>,
    /// Upstream entries a normaliser refused or that could not be read.
    pub(super) skipped: usize,
    /// True when more upstream records existed than the pack or the request budget held.
    pub(super) truncated: bool,
}

/// Fills a pack newest first, handing out record ids and stopping at its size bound.
struct Sink {
    year: u16,
    bytes: usize,
    max_bytes: usize,
    next_sequence: u32,
    collected: Collected,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Listed {
    modified: String,
    ecosystem: String,
    id: String,
}

impl Sink {
    fn new(year: u16, max_bytes: usize) -> Self {
        Self {
            year,
            bytes: 0,
            max_bytes,
            next_sequence: 1,
            collected: Collected::default(),
        }
    }

    fn next_id(&self) -> String {
        format!("GRDRI-{}-{:05}", self.year, self.next_sequence)
    }

    /// Keeps `record` when the pack has room for it; otherwise marks the feed truncated.
    fn accept(&mut self, record: IntelRecord) -> bool {
        let size =
            serde_json::to_vec(&record).map_or(usize::MAX, |bytes| bytes.len().saturating_add(1));
        let fits = self.bytes.saturating_add(size) <= self.max_bytes
            && self.next_sequence <= MAX_RECORD_SEQUENCE;
        if !fits {
            self.collected.truncated = true;
            return false;
        }
        self.bytes = self.bytes.saturating_add(size);
        self.next_sequence = self.next_sequence.saturating_add(1);
        self.collected.records.push(record);
        true
    }

    fn finish(self) -> Collected {
        self.collected
    }
}

/// Reads the newest records of `feed` through `transport` within `bounds`.
pub(super) async fn collect<T: Transport>(
    transport: &T,
    feed: &FeedDecl,
    bounds: RunBounds,
    year: u16,
) -> Result<Collected, CodedError> {
    let mut sink = Sink::new(year, bounds.records_max_bytes);
    let mut requests = Requests::new(bounds.requests);
    match feed.adapter {
        Adapter::JsonDocument => {
            document(transport, feed, bounds, &mut requests, &mut sink).await?;
        }
        Adapter::JsonPages => pages(transport, feed, bounds, &mut requests, &mut sink).await?,
        Adapter::OsvBucket => bucket(transport, feed, bounds, &mut requests, &mut sink).await?,
    }
    Ok(sink.finish())
}

struct Requests {
    left: usize,
}

impl Requests {
    const fn new(left: usize) -> Self {
        Self { left }
    }

    /// Spends one request, or returns false when the refresh has none left.
    fn take(&mut self) -> bool {
        match self.left.checked_sub(1) {
            Some(left) => {
                self.left = left;
                true
            }
            None => false,
        }
    }
}

async fn document<T: Transport>(
    transport: &T,
    feed: &FeedDecl,
    bounds: RunBounds,
    requests: &mut Requests,
    sink: &mut Sink,
) -> Result<(), CodedError> {
    if !requests.take() {
        sink.collected.truncated = true;
        return Ok(());
    }
    let body = transport
        .get(&feed.url, ReadLimit::Whole(bounds.fetch_max_bytes))
        .await
        .map_err(|err| fetch_failed(feed, err))?;
    let text = utf8(feed, &body)?;
    let mut records = normalize_cisa_kev_catalog(text, sink.year, sink.next_sequence)
        .map_err(|err| unreadable(feed, &err))?;
    records.sort_by(|a, b| b.timestamp.cmp(&a.timestamp));
    for record in records {
        if !sink.accept(record) {
            break;
        }
    }
    Ok(())
}

async fn pages<T: Transport>(
    transport: &T,
    feed: &FeedDecl,
    bounds: RunBounds,
    requests: &mut Requests,
    sink: &mut Sink,
) -> Result<(), CodedError> {
    let mut page: u32 = 1;
    loop {
        if !requests.take() {
            sink.collected.truncated = true;
            return Ok(());
        }
        let url = page_url(feed, page)?;
        let body = transport
            .get(&url, ReadLimit::Whole(bounds.fetch_max_bytes))
            .await
            .map_err(|err| fetch_failed(feed, err))?;
        let items: Vec<Value> = serde_json::from_slice(&body).map_err(|_| {
            unreadable(
                feed,
                &IntelError::CodecParse("the page is not a JSON array".into()),
            )
        })?;
        if items.is_empty() {
            return Ok(());
        }
        for item in items {
            let raw = item.to_string();
            match normalise_single(feed.normaliser, &raw, &sink.next_id()) {
                Ok(record) => {
                    if !sink.accept(record) {
                        return Ok(());
                    }
                }
                Err(_) => sink.collected.skipped = sink.collected.skipped.saturating_add(1),
            }
        }
        page = page.saturating_add(1);
    }
}

async fn bucket<T: Transport>(
    transport: &T,
    feed: &FeedDecl,
    bounds: RunBounds,
    requests: &mut Requests,
    sink: &mut Sink,
) -> Result<(), CodedError> {
    let mut listed = Vec::new();
    for ecosystem in &feed.scope {
        if !requests.take() {
            sink.collected.truncated = true;
            break;
        }
        let url = bucket_url(feed, ecosystem, OSV_LISTING_FILE);
        let body = transport
            .get(&url, ReadLimit::Prefix(bounds.listing_prefix_bytes))
            .await
            .map_err(|err| fetch_failed(feed, err))?;
        let cut_short = body.len() >= bounds.listing_prefix_bytes;
        listed.extend(parse_listing(
            utf8(feed, &body)?,
            ecosystem,
            &feed.id_prefix,
            cut_short,
        ));
    }
    listed.sort_by(|a, b| b.modified.cmp(&a.modified));
    for entry in listed {
        if !requests.take() {
            sink.collected.truncated = true;
            break;
        }
        let url = bucket_url(
            feed,
            &entry.ecosystem,
            &format!("{}.{OSV_RECORD_EXTENSION}", entry.id),
        );
        let Ok(body) = transport
            .get(&url, ReadLimit::Whole(bounds.fetch_max_bytes))
            .await
        else {
            sink.collected.skipped = sink.collected.skipped.saturating_add(1);
            continue;
        };
        let record = std::str::from_utf8(&body)
            .map_err(|_| IntelError::CodecParse("the record is not UTF-8".into()))
            .and_then(|text| normalise_single(feed.normaliser, text, &sink.next_id()));
        match record {
            Ok(record) => {
                if !sink.accept(record) {
                    break;
                }
            }
            Err(_) => sink.collected.skipped = sink.collected.skipped.saturating_add(1),
        }
    }
    Ok(())
}

fn parse_listing(text: &str, ecosystem: &str, id_prefix: &str, cut_short: bool) -> Vec<Listed> {
    let mut lines: Vec<&str> = text.lines().collect();
    if cut_short {
        lines.pop();
    }
    lines
        .into_iter()
        .filter_map(|line| line.split_once(','))
        .filter(|(_, id)| id.starts_with(id_prefix))
        .map(|(modified, id)| Listed {
            modified: modified.trim().to_owned(),
            ecosystem: ecosystem.to_owned(),
            id: id.trim().to_owned(),
        })
        .collect()
}

fn normalise_single(
    normaliser: Normaliser,
    raw: &str,
    assigned_id: &str,
) -> Result<IntelRecord, IntelError> {
    match normaliser {
        Normaliser::OssfMalicious => normalize_ossf_malicious(raw, assigned_id),
        Normaliser::Ghsa => normalize_ghsa(raw, assigned_id),
        Normaliser::CisaKev => Err(IntelError::CodecParse(
            "a catalogue normaliser cannot read single records".into(),
        )),
    }
}

fn page_url(feed: &FeedDecl, page: u32) -> Result<String, CodedError> {
    let mut url = Url::parse(&feed.url).map_err(|_| {
        CodedError::new(
            CODE_INTEL_FETCH_FAILED,
            format!("The url of intel feed `{}` is not valid.", feed.id),
            "Fix the intel feed list.",
        )
    })?;
    url.query_pairs_mut()
        .append_pair(PAGE_PARAM, &page.to_string());
    Ok(url.into())
}

fn bucket_url(feed: &FeedDecl, ecosystem: &str, file: &str) -> String {
    format!("{}/{ecosystem}/{file}", feed.url.trim_end_matches('/'))
}

fn utf8<'a>(feed: &FeedDecl, body: &'a [u8]) -> Result<&'a str, CodedError> {
    std::str::from_utf8(body).map_err(|_| {
        unreadable(
            feed,
            &IntelError::CodecParse("the answer is not UTF-8".into()),
        )
    })
}

fn fetch_failed(feed: &FeedDecl, err: FetchError) -> CodedError {
    CodedError::new(
        CODE_INTEL_FETCH_FAILED,
        format!("Intel feed `{}` failed: {}.", feed.id, err.describe()),
        "Check the server's route to the feed, or set network = false in the operator file.",
    )
}

fn unreadable(feed: &FeedDecl, err: &IntelError) -> CodedError {
    CodedError::new(
        CODE_INTEL_FETCH_FAILED,
        format!(
            "Intel feed `{}` answered with data that is not valid: {}.",
            feed.id,
            grdr_intel::sanitized_refusal_reason(err)
        ),
        "Check the feed's url and adapter in the intel feed list.",
    )
}

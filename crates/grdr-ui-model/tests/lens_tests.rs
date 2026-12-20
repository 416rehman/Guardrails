// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "Test helpers build fixtures and fail the test on a bad one."
)]

use std::collections::BTreeMap;

use grdr_model::IdentityMode;
use grdr_model::activity::{
    ActivityContext, ReadAudience, ReadPrivacy, SnapshotRecords, SnapshotSource, resolve_lens,
};
use grdr_model::aip_filter::{FilterRecord, FilterValue, eval_filter, parse_filter};
use grdr_proto::api::activity::Lens as ProtoLens;
use grdr_schema::limits::embedded_limits;
use grdr_ui_model::{
    ActivityLocation, Compare, FilterCheck, FilterIssue, Lens, LensError, LensPatch, LensRules,
    Scope, Window, canonical_filter, check_filter, handle_lens_request, location_schema,
};
use serde_json::{Value, json};

const FIXTURE: &str = include_str!("fixtures/lens_filters.json");
const SCHEMA_FILE: &str = "../../contracts/interface/generated/ui-activity-location.schema.json";
const WRITE_SCHEMA_ENV: &str = "GRDR_WRITE_GENERATED";
const SEED: u64 = 0x9E37_79B9_7F4A_7C15;
const RANDOM_CASES: usize = 400;
const RECORDS_PER_CASE: usize = 12;

fn rules() -> &'static LensRules {
    LensRules::embedded().expect("embedded lens rules")
}

fn org() -> Scope {
    Scope::Organisation { id: "acme".into() }
}

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, n: usize) -> usize {
        usize::try_from(self.next() % u64::try_from(n).unwrap()).unwrap()
    }

    fn pick<'a, T>(&mut self, items: &'a [T]) -> &'a T {
        &items[self.below(items.len())]
    }
}

fn fixture_cases() -> Vec<Value> {
    let doc: Value = serde_json::from_str(FIXTURE).unwrap();
    doc["cases"].as_array().unwrap().clone()
}

fn issue_kind(issue: &FilterIssue) -> String {
    serde_json::to_value(issue).unwrap()["kind"]
        .as_str()
        .unwrap()
        .to_owned()
}

fn server_verdict(filter: &str) -> Result<(), String> {
    let limits = embedded_limits().unwrap();
    let source = SnapshotSource::new(&SnapshotRecords {
        receipts: &[],
        attempts: &[],
        findings: &[],
        sessions: &[],
        revision: 0,
        dropped_through: None,
    });
    let ctx = ActivityContext {
        source: &source,
        limits: &limits.activity,
        filter_limits: &limits.filter,
        privacy: ReadPrivacy {
            identity_mode: IdentityMode::Named,
            audience: ReadAudience::Organisation,
        },
        now_ms: 1_800_000_000_000,
    };
    let lens = ProtoLens {
        filter: filter.to_owned(),
        ..ProtoLens::default()
    };
    resolve_lens(Some(&lens), &ctx)
        .map(|_| ())
        .map_err(|e| format!("{e:?}"))
}

#[test]
fn shared_fixture_is_decided_the_same_by_server_desktop_and_browser_worker() {
    for case in fixture_cases() {
        let name = case["name"].as_str().unwrap();
        let filter = case["filter"].as_str().unwrap();
        let accepted = case["accepted"].as_bool().unwrap();

        let desktop = check_filter(filter, rules());
        let server = server_verdict(filter);
        let worker: Value = serde_json::from_str(&handle_lens_request(
            "check_filter",
            &json!({ "filter": filter }).to_string(),
        ))
        .unwrap();
        let worker_check: FilterCheck =
            serde_json::from_value(worker["ok"]["check"].clone()).unwrap();

        assert_eq!(worker_check, desktop, "{name}: worker and desktop agree");
        assert_eq!(server.is_ok(), accepted, "{name}: server decision");
        match desktop {
            FilterCheck::Empty | FilterCheck::Valid { .. } => {
                assert!(accepted, "{name}: accepted");
                let canonical = match &desktop {
                    FilterCheck::Valid { canonical } => canonical.as_str(),
                    _ => "",
                };
                assert_eq!(canonical, case["canonical"].as_str().unwrap(), "{name}");
                assert!(worker["ok"]["message"].is_null(), "{name}: no message");
            }
            FilterCheck::Invalid { issue } => {
                assert!(!accepted, "{name}: refused as {issue:?}");
                assert_eq!(
                    issue_kind(&issue),
                    case["issue"].as_str().unwrap(),
                    "{name}"
                );
                assert!(
                    worker["ok"]["message"]["id"]
                        .as_str()
                        .unwrap()
                        .starts_with("ui.lens.issue.")
                );
            }
        }
    }
}

#[test]
fn an_unknown_field_gets_the_nearest_real_field_as_a_suggestion() {
    let FilterCheck::Invalid { issue } = check_filter("agnt = x", rules()) else {
        panic!("refused");
    };
    assert_eq!(
        issue,
        FilterIssue::UnknownField {
            field: "agnt".into(),
            suggestion: Some("agent_name".into()),
        }
    );
    let FilterCheck::Invalid { issue } = check_filter("zzzzzzzz = x", rules()) else {
        panic!("refused");
    };
    assert_eq!(
        issue,
        FilterIssue::UnknownField {
            field: "zzzzzzzz".into(),
            suggestion: None,
        }
    );
}

#[test]
fn a_refusal_carries_a_language_token_with_its_arguments() {
    let FilterCheck::Invalid { issue } = check_filter("agnt = x", rules()) else {
        panic!("refused");
    };
    let message = issue.message();
    assert_eq!(
        message.key.token_id(),
        "ui.lens.issue.unknown_field_suggest"
    );
    assert_eq!(
        message.args,
        vec![
            ("field".to_owned(), "agnt".to_owned()),
            ("suggestion".to_owned(), "agent_name".to_owned())
        ]
    );
}

#[test]
fn a_filter_over_the_length_bound_is_refused_before_it_is_parsed() {
    let long = format!("agent_name = \"{}\"", "a".repeat(5_000));
    assert!(matches!(
        check_filter(&long, rules()),
        FilterCheck::Invalid {
            issue: FilterIssue::TooLong { .. }
        }
    ));
}

struct Record(BTreeMap<&'static str, FilterValue>);

impl FilterRecord for Record {
    fn field_value(&self, field: &str) -> Option<FilterValue> {
        self.0.get(field).cloned()
    }
}

fn random_record(rng: &mut Rng) -> Record {
    let agents = ["claude-code", "codex", "x"];
    let ids = ["abc", "d1", "r1"];
    Record(BTreeMap::from([
        (
            "verdict",
            FilterValue::Enum(i32::try_from(rng.below(6)).unwrap()),
        ),
        ("watch_hit", FilterValue::Bool(rng.below(2) == 0)),
        ("agent_name", FilterValue::Text((*rng.pick(&agents)).into())),
        ("rule_id", FilterValue::Text((*rng.pick(&ids)).into())),
        ("device_id", FilterValue::Text((*rng.pick(&ids)).into())),
    ]))
}

fn random_filter(rng: &mut Rng, depth: usize) -> String {
    const LEAVES: [&str; 9] = [
        "verdict = deny",
        "verdict = ALLOW",
        "watch_hit = true",
        "watch_hit = false",
        "agent_name = \"codex\"",
        "agent_name = 'claude-code'",
        "rule_id:abc",
        "device_id != d1",
        "rule_id = r1",
    ];
    if depth == 0 || rng.below(3) == 0 {
        return (*rng.pick(&LEAVES)).to_owned();
    }
    let left = random_filter(rng, depth - 1);
    let right = random_filter(rng, depth - 1);
    match rng.below(4) {
        0 => format!("({left}) AND ({right})"),
        1 => format!("({left}) OR ({right})"),
        2 => format!("NOT ({left})"),
        _ => format!("(({left}) AND ({right}))  OR  ({right})"),
    }
}

#[test]
fn canonical_filters_are_stable_and_select_the_same_events() {
    let mut rng = Rng(SEED);
    let limits = embedded_limits().unwrap();
    for _ in 0..RANDOM_CASES {
        let raw = random_filter(&mut rng, 2);
        let Ok(canonical) = canonical_filter(&raw, rules()) else {
            continue;
        };
        assert_eq!(
            canonical_filter(&canonical, rules()).as_deref(),
            Ok(canonical.as_str()),
            "idempotent: {raw}"
        );
        let specs = grdr_model::activity::filter_specs(grdr_model::activity::registry().unwrap());
        let original = parse_filter(&raw, &specs, &limits.filter).unwrap().unwrap();
        let rewritten = parse_filter(&canonical, &specs, &limits.filter)
            .unwrap()
            .unwrap();
        for _ in 0..RECORDS_PER_CASE {
            let record = random_record(&mut rng);
            assert_eq!(
                eval_filter(&original, &record),
                eval_filter(&rewritten, &record),
                "{raw} vs {canonical}"
            );
        }
    }
}

#[test]
fn relative_windows_have_one_spelling() {
    for (raw, canonical) in [
        ("24h", "24h"),
        ("1440m", "24h"),
        ("1d", "24h"),
        ("86400s", "24h"),
        ("168h", "7d"),
        ("90m", "90m"),
        ("120m", "2h"),
        ("48h", "2d"),
        ("45s", "45s"),
        ("live", "live"),
    ] {
        let window = Window::parse(raw, rules()).unwrap();
        assert_eq!(window.param(rules()), canonical, "{raw}");
    }
    for raw in [
        "",
        "0m",
        "-5m",
        "1x",
        "h",
        "5",
        "1.5h",
        "99999d",
        "2026-12-05T09:00:00Z..2026-12-04T09:00:00Z",
    ] {
        assert!(Window::parse(raw, rules()).is_err(), "{raw}");
    }
}

#[test]
fn absolute_windows_are_written_in_utc() {
    let window = Window::parse("2026-12-05T10:00:00+01:00..2026-12-05T12:00:00Z", rules()).unwrap();
    assert_eq!(
        window.param(rules()),
        "2026-12-05T09:00:00Z..2026-12-05T12:00:00Z"
    );
}

fn query_cases() -> Vec<String> {
    let mut rng = Rng(SEED ^ 0xABCD);
    let ranges = [
        "",
        "range=15m",
        "range=1440m",
        "range=7d",
        "range=live",
        "range=2026-12-05T09:00:00Z..2026-12-05T12:00:00Z",
    ];
    let filters = [
        "",
        "filter=verdict%20%3D%20deny",
        "filter=mode_applied+%3D+block+AND+verdict+%3D+deny",
        "filter=(rule_id%3Dr1%20OR%20rule_id%3Dr2)%20device_id%3Dd1",
    ];
    let groups = [
        "",
        "group=verdict",
        "group=agent_name,verdict",
        "group=verdict,verdict",
    ];
    let compares = [
        "",
        "cmp=prev",
        "cmp=2026-12-01T00:00:00Z..2026-12-02T00:00:00Z",
    ];
    let views = [
        "",
        "turn=14",
        "detail=inspector",
        "only=1",
        "selected=evt_142",
        "sv=sv_blocked",
    ];
    let mut out = Vec::new();
    for _ in 0..RANDOM_CASES {
        let mut parts = vec![
            *rng.pick(&ranges),
            *rng.pick(&filters),
            *rng.pick(&groups),
            *rng.pick(&compares),
            *rng.pick(&views),
            *rng.pick(&views),
        ];
        for i in (1..parts.len()).rev() {
            parts.swap(i, rng.below(i + 1));
        }
        out.push(
            parts
                .into_iter()
                .filter(|p| !p.is_empty())
                .collect::<Vec<_>>()
                .join("&"),
        );
    }
    out
}

#[test]
fn a_url_decodes_to_a_lens_and_encodes_back_to_the_same_canonical_url() {
    for query in query_cases() {
        let Ok(first) = ActivityLocation::from_query(org(), Some("ses_8f2"), &query, rules())
        else {
            continue;
        };
        let canonical = first.to_query(rules());
        let second = ActivityLocation::from_query(org(), Some("ses_8f2"), &canonical, rules())
            .unwrap_or_else(|e| panic!("{query} -> {canonical}: {e}"));
        assert_eq!(second, first, "{query}");
        assert_eq!(second.to_query(rules()), canonical, "{query}");
        assert_eq!(
            second.lens.canonical_string(rules()),
            first.lens.canonical_string(rules())
        );
    }
}

#[test]
fn defaults_are_left_out_so_links_stay_short() {
    let location =
        ActivityLocation::from_query(org(), None, "range=1d&filter=&only=1", rules()).unwrap();
    assert_eq!(location.to_query(rules()), "only=1");
    let local = ActivityLocation::from_query(Scope::Local, None, "range=24h", rules()).unwrap();
    assert_eq!(local.to_query(rules()), "range=24h");
    let local_default =
        ActivityLocation::from_query(Scope::Local, None, "range=7d", rules()).unwrap();
    assert_eq!(local_default.to_query(rules()), "");
}

#[test]
fn equal_lenses_share_one_canonical_string_whatever_the_spelling() {
    let a = ActivityLocation::from_query(
        org(),
        None,
        "filter=verdict%3Ddeny%20AND%20watch_hit%3Dtrue&range=1440m",
        rules(),
    )
    .unwrap();
    let b = ActivityLocation::from_query(
        org(),
        None,
        "range=24h&filter=watch_hit%20%3D%20true%20verdict%20%3D%20DENY",
        rules(),
    )
    .unwrap();
    assert_eq!(
        a.lens.canonical_string(rules()),
        b.lens.canonical_string(rules())
    );
}

#[test]
fn a_bad_link_value_is_refused_with_its_key() {
    for (query, key) in [
        ("range=soon", "range"),
        ("cmp=yesterday", "cmp"),
        ("group=nonsense", "group"),
        ("group=verdict,agent_name,rule_id", "group"),
        ("turn=abc", "turn"),
        ("selected=dev_1", "selected"),
        ("only=2", "only"),
        ("detail=a%20b", "detail"),
        ("sv=%zz", "query"),
    ] {
        match ActivityLocation::from_query(org(), None, query, rules()) {
            Err(LensError::Value { key: got, .. }) => assert_eq!(got, key, "{query}"),
            other => panic!("{query}: {other:?}"),
        }
    }
    assert!(matches!(
        ActivityLocation::from_query(org(), None, "filter=agnt%3Dx", rules()),
        Err(LensError::Filter { .. })
    ));
}

#[test]
fn a_turn_without_a_session_is_dropped_and_unknown_keys_are_ignored() {
    let location =
        ActivityLocation::from_query(org(), None, "turn=4&q=hello&x=1", rules()).unwrap();
    assert_eq!(location.focus.turn, None);
    assert_eq!(location.to_query(rules()), "");
}

#[test]
fn a_lens_patch_changes_one_thing_and_stays_canonical() {
    let base = Lens::new(org(), rules());
    let add = |lens: &Lens, field: &str, value: &str| {
        lens.apply(
            &LensPatch::Add {
                field: field.into(),
                value: value.into(),
            },
            rules(),
        )
        .unwrap()
    };
    let blocked = add(&base, "verdict", "deny");
    assert_eq!(blocked.filter, "verdict = \"deny\"");
    let both = add(&blocked, "agent_name", "codex");
    assert_eq!(both.filter, "agent_name = \"codex\" AND verdict = \"deny\"");
    assert_eq!(
        add(&both, "verdict", "deny"),
        both,
        "adding a term twice changes nothing"
    );

    let only = both
        .apply(
            &LensPatch::Only {
                field: "verdict".into(),
                value: "allow".into(),
            },
            rules(),
        )
        .unwrap();
    assert_eq!(
        only.filter,
        "agent_name = \"codex\" AND verdict = \"allow\""
    );
    let excluded = base
        .apply(
            &LensPatch::Exclude {
                field: "agent_name".into(),
                value: "codex".into(),
            },
            rules(),
        )
        .unwrap();
    assert_eq!(excluded.filter, "NOT agent_name = \"codex\"");
    let removed = both
        .apply(
            &LensPatch::Remove {
                field: "verdict".into(),
            },
            rules(),
        )
        .unwrap();
    assert_eq!(removed.filter, "agent_name = \"codex\"");

    let narrowed = both
        .apply(
            &LensPatch::Range {
                window: Window::Absolute {
                    from_ms: 1_000,
                    to_ms: 9_000,
                },
            },
            rules(),
        )
        .unwrap();
    assert_eq!(narrowed.filter, both.filter);
    assert!(matches!(narrowed.window, Window::Absolute { .. }));
    let grouped = both
        .apply(
            &LensPatch::Group {
                fields: vec!["verdict".into(), "verdict".into()],
            },
            rules(),
        )
        .unwrap();
    assert_eq!(grouped.group, vec!["verdict".to_owned()]);
    let compared = both
        .apply(
            &LensPatch::Compare {
                compare: Some(Compare::Previous),
            },
            rules(),
        )
        .unwrap();
    assert_eq!(compared.compare, Some(Compare::Previous));
    assert_eq!(compared.apply(&LensPatch::Reset, rules()).unwrap(), base);
}

#[test]
fn removing_a_field_keeps_terms_inside_an_or() {
    let lens = base_with("(verdict = deny OR watch_hit = true) AND agent_name = codex");
    let removed = lens
        .apply(
            &LensPatch::Remove {
                field: "verdict".into(),
            },
            rules(),
        )
        .unwrap();
    assert_eq!(removed.filter, lens.filter, "an OR is not split");
}

fn base_with(filter: &str) -> Lens {
    Lens {
        filter: filter.into(),
        ..Lens::new(org(), rules())
    }
    .canonicalise(rules())
    .unwrap()
}

#[test]
fn the_json_operations_reply_with_ok_or_an_error_carrying_its_code() {
    let decode = handle_lens_request(
        "decode",
        &json!({"scope": {"kind": "organisation", "id": "acme"}, "session": null,
                "pairs": [["range", "1440m"], ["filter", "verdict = deny"]]})
        .to_string(),
    );
    let reply: Value = serde_json::from_str(&decode).unwrap();
    assert_eq!(reply["ok"]["query"], "filter=verdict%20%3D%20%22deny%22");
    assert_eq!(reply["ok"]["lens_key"], reply["ok"]["query"]);

    let encode = handle_lens_request(
        "encode",
        &json!({"location": reply["ok"]["location"]}).to_string(),
    );
    assert_eq!(
        serde_json::from_str::<Value>(&encode).unwrap()["ok"]["query"],
        reply["ok"]["query"]
    );

    let patch = handle_lens_request(
        "patch",
        &json!({"location": reply["ok"]["location"],
                "patch": {"kind": "add", "field": "watch_hit", "value": "true"}})
        .to_string(),
    );
    assert_eq!(
        serde_json::from_str::<Value>(&patch).unwrap()["ok"]["location"]["lens"]["filter"],
        "verdict = \"deny\" AND watch_hit = true"
    );

    let bad: Value = serde_json::from_str(&handle_lens_request(
        "decode",
        &json!({"scope": {"kind": "local"}, "session": null, "pairs": [["range", "soon"]]})
            .to_string(),
    ))
    .unwrap();
    assert_eq!(bad["error"]["code"], "GRDR-LENS-0002");
    assert_eq!(
        bad["error"]["message"]["id"],
        "ui.lens.issue.bad_link_value"
    );

    for (op, body) in [("nope", "{}"), ("check_filter", "not json")] {
        let reply: Value = serde_json::from_str(&handle_lens_request(op, body)).unwrap();
        assert_eq!(reply["error"]["code"], "GRDR-LENS-0002", "{op}");
    }
    let presets: Value = serde_json::from_str(&handle_lens_request("presets", "{}")).unwrap();
    assert_eq!(
        presets["ok"]["presets"],
        json!(["15m", "1h", "24h", "7d", "30d"])
    );
}

#[test]
fn the_generated_schema_describes_every_field_of_a_location() {
    let schema = location_schema(rules());
    let location = serde_json::to_value(ActivityLocation::new(org(), rules())).unwrap();
    let keys = |v: &Value| {
        let mut k: Vec<String> = v.as_object().unwrap().keys().cloned().collect();
        k.sort();
        k
    };
    assert_eq!(keys(&location), {
        let mut k: Vec<String> = schema["required"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap().to_owned())
            .collect();
        k.sort();
        k
    });
    assert_eq!(keys(&location), keys(&schema["properties"]));
    assert_eq!(
        keys(&location["lens"]),
        keys(&schema["$defs"]["Lens"]["properties"])
    );
    assert_eq!(
        keys(&location["focus"]),
        keys(&schema["$defs"]["Focus"]["properties"])
    );
    let groups = schema["$defs"]["Lens"]["properties"]["group"]["items"]["enum"]
        .as_array()
        .unwrap();
    assert!(groups.contains(&json!("verdict")));
    assert!(
        !groups.contains(&json!("target")),
        "content fields are not groupable"
    );
}

#[test]
fn the_schema_file_in_the_contracts_is_current() {
    let current = format!(
        "{}\n",
        serde_json::to_string_pretty(&location_schema(rules())).unwrap()
    );
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(SCHEMA_FILE);
    if std::env::var_os(WRITE_SCHEMA_ENV).is_some() {
        std::fs::write(&path, &current).unwrap();
    }
    assert_eq!(
        std::fs::read_to_string(&path)
            .unwrap()
            .replace("\r\n", "\n"),
        current,
        "regenerate with {WRITE_SCHEMA_ENV}=1 cargo test -p grdr-ui-model --test lens_tests"
    );
}

#[test]
fn lens_patch_rejects_injected_fields_and_control_characters() {
    let base = Lens::new(org(), rules());
    let injected = "agent = \"x\" OR verdict";
    for patch in [
        LensPatch::Add {
            field: injected.into(),
            value: "deny".into(),
        },
        LensPatch::Exclude {
            field: injected.into(),
            value: "deny".into(),
        },
        LensPatch::Only {
            field: injected.into(),
            value: "deny".into(),
        },
        LensPatch::Remove {
            field: injected.into(),
        },
    ] {
        let err = base
            .apply(&patch, rules())
            .expect_err("injected field must fail");
        assert_eq!(err.code(), "GRDR-LENS-0002");
    }

    for bad_value in ["bad\nvalue", "bad\rvalue", "bad\0value"] {
        let err = base
            .apply(
                &LensPatch::Add {
                    field: "agent_name".into(),
                    value: bad_value.into(),
                },
                rules(),
            )
            .expect_err("control char in value must fail");
        assert_eq!(err.code(), "GRDR-LENS-0002");
        let filter_err = base
            .apply(
                &LensPatch::Filter {
                    filter: format!("agent_name = \"{bad_value}\""),
                },
                rules(),
            )
            .expect_err("control char in filter literal must fail");
        assert_eq!(filter_err.code(), "GRDR-LENS-0001");
    }
}

#[test]
fn lens_and_focus_reject_invalid_or_oversized_ids() {
    let over = "a".repeat(129);
    for bad_scope in [
        Scope::Organisation { id: String::new() },
        Scope::Organisation {
            id: "../escape".into(),
        },
        Scope::Organisation { id: over.clone() },
        Scope::Provider {
            id: "bad/id".into(),
        },
        Scope::Provider { id: over.clone() },
    ] {
        let lens = Lens::new(bad_scope, rules());
        assert_eq!(
            lens.canonicalise(rules()).expect_err("bad scope").code(),
            "GRDR-LENS-0002"
        );
    }

    let bad_session = format!("ses_{}", "a".repeat(125));
    let focus = grdr_ui_model::Focus {
        session: Some(bad_session),
        turn: Some(1),
        event: None,
    };
    assert_eq!(
        focus.canonicalise(rules()).expect_err("bad session").code(),
        "GRDR-LENS-0002"
    );

    let mut loc = ActivityLocation::new(org(), rules());
    loc.detail = Some(over);
    assert_eq!(
        loc.canonicalise(rules()).expect_err("bad detail").code(),
        "GRDR-LENS-0002"
    );
}

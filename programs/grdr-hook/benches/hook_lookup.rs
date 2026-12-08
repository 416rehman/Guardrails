// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::hint::black_box;
use std::process::ExitCode;
use std::time::{Duration, Instant};

use grdr_agents::AgentCatalogue;
use grdr_core::compile::{compile_binary_floor_table, compile_floor_table};
use grdr_core::policy::{Engine, VerifiedBundle, essentials_pack};
use grdr_crypto::sha256_digest;
use grdr_fastpath::{BinaryFloorTable, FastActionClass, FastVerdict, PRINCIPAL_SESSION};
use grdr_hook::dialect::{
    classify_action, escape_json, format_dialect_decision, infer_dialect_with_session_key,
};
use grdr_hook::dialect_pack::DialectRegistry;
use grdr_hook::json_scan::scan_hook_json;
use grdr_model::{ActionClass, ApprovalGrade, IdentityMode, InstallProfile, PolicyPack};
use grdr_schema::limits::load_embedded_limits;
use grdr_wire::messages::WireVerdict;
use jiff::Timestamp;

const WARMUP: usize = 512;
const BATCH_SIZE: u128 = 2_000;
const BATCH_COUNT: usize = 40;
const P95_INDEX: usize = BATCH_COUNT
    .saturating_mul(95)
    .div_ceil(100)
    .saturating_sub(1);
const MISS: &str = "__grdr_bench_missing__";

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("GRDR-HOOK-0008: {error}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<(), String> {
    if cfg!(debug_assertions) {
        return Err("run hook_lookup with the optimized bench profile".into());
    }

    let limits = load_embedded_limits().map_err(|err| err.to_string())?;
    let budget = Duration::from_micros(u64::from(limits.endpoint.latency_ms.hook_lookup_us));
    let catalogue = AgentCatalogue::embedded().map_err(|err| err.to_string())?;
    let agent = catalogue
        .agents()
        .last()
        .ok_or("embedded catalogue is empty")?;
    let packs = [essentials_pack()];
    let engine = load_engine(&packs)?;
    let interest = engine.interest();
    let matcher = interest
        .path_contains
        .iter()
        .next_back()
        .ok_or("the built-in interest set has no path substrings")?;
    if catalogue.resolve(&agent.id).is_none()
        || catalogue.resolve(MISS).is_some()
        || interest.path_contains.contains(MISS)
    {
        return Err(
            "catalogue or interest-set inputs do not produce the expected hits and misses".into(),
        );
    }

    let floor = compile_floor_table(&packs, Timestamp::UNIX_EPOCH);
    let needle = floor
        .rules
        .iter()
        .filter(|rule| rule.action_classes.contains(&ActionClass::FileWrite))
        .find_map(|rule| rule.target_contains.first())
        .ok_or("the built-in floor has no file-write substring rule")?;
    let target = format!("repo/{needle}");
    let bytes = compile_binary_floor_table(&packs).map_err(|err| format!("{err:?}"))?;
    let table = BinaryFloorTable::parse(&bytes).map_err(|err| format!("{err:?}"))?;
    let event = DialectRegistry::embedded()
        .dialects
        .iter()
        .flat_map(|dialect| dialect.event_hints.iter().copied())
        .find(|event| {
            classify_action("Write", event, "") == FastActionClass::FileWrite
                && infer_dialect_with_session_key(event, "Write", "session_id").is_some()
        })
        .ok_or("the hook dialect registry has no recognized file-write event")?;
    let payload = format!(
        r#"{{"session_id":"bench","hook_event_name":"{}","tool_name":"Write","tool_input":{{"file_path":"{}"}}}}"#,
        escape_json(event),
        escape_json(&target),
    );
    let hook_fast_path = |payload: &[u8], agent: &str| {
        let scanned = scan_hook_json(payload, "auto").ok()?;
        let hit = table.evaluate(
            scanned.action_class,
            PRINCIPAL_SESSION,
            0,
            agent,
            &scanned.target,
        )?;
        let verdict = match hit.verdict {
            FastVerdict::Allow => WireVerdict::Allow,
            FastVerdict::StepUp => WireVerdict::Ask,
            FastVerdict::Deny => WireVerdict::Block,
        };
        let output = format_dialect_decision(
            scanned.dialect,
            &scanned.event_name,
            verdict,
            hit.reason,
            hit.rule_id,
        );
        Some((verdict, output))
    };
    if !matches!(
        hook_fast_path(payload.as_bytes(), &agent.id),
        Some((WireVerdict::Block, output)) if output.starts_with('{') && output.ends_with('}')
    ) {
        return Err("the file-write probe must return a block response".into());
    }

    println!(
        "hook_lookup: {} us budget, p95 of {BATCH_COUNT} batches of {BATCH_SIZE}",
        budget.as_micros()
    );
    let measurements = [
        (
            "catalogue hit",
            measure(|| catalogue.resolve(black_box(&agent.id))),
        ),
        (
            "catalogue miss",
            measure(|| catalogue.resolve(black_box(MISS))),
        ),
        (
            "interest-set hit",
            measure(|| interest.path_contains.contains(black_box(matcher.as_str()))),
        ),
        (
            "interest-set miss",
            measure(|| interest.path_contains.contains(black_box(MISS))),
        ),
        (
            "hook fast path",
            measure(|| hook_fast_path(black_box(payload.as_bytes()), black_box(&agent.id))),
        ),
    ];
    for (name, elapsed_ns) in measurements {
        let status = if elapsed_ns <= budget.as_nanos() {
            "PASS"
        } else {
            "FAIL"
        };
        println!("  [{status}] {name}: {elapsed_ns} ns/op");
    }
    if measurements.iter().any(|(_, ns)| *ns > budget.as_nanos()) {
        return Err("one or more lookups exceeded the configured budget".into());
    }
    Ok(())
}

fn load_engine(packs: &[PolicyPack]) -> Result<Engine, String> {
    let mode = IdentityMode::Pseudonymous;
    let profile = InstallProfile::Protected;
    let grade = ApprovalGrade::G1;
    let hash = VerifiedBundle::compute_bundle_hash(packs, &[], mode, profile, false, grade);
    // The benchmark never writes or restores a snapshot.
    let snapshot_key = sha256_digest(hash.as_bytes());
    let bundle = VerifiedBundle::new_verified(
        "hook-lookup-bench".into(),
        hash,
        "1.0.0".into(),
        packs.to_vec(),
        Vec::new(),
        mode,
        profile,
        false,
        grade,
        Vec::new(),
    )
    .map_err(|err| err.to_string())?;
    Engine::load(bundle, snapshot_key, Timestamp::UNIX_EPOCH).map_err(|err| err.to_string())
}

fn measure<T>(mut operation: impl FnMut() -> T) -> u128 {
    for _ in 0..WARMUP {
        black_box(operation());
    }

    let mut samples = std::array::from_fn::<_, BATCH_COUNT, _>(|_| {
        let started = Instant::now();
        for _ in 0..BATCH_SIZE {
            black_box(operation());
        }
        started.elapsed().as_nanos().div_ceil(BATCH_SIZE)
    });
    samples.sort_unstable();
    samples.get(P95_INDEX).copied().unwrap_or(u128::MAX)
}

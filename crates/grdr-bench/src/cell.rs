// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! S-24: what one cell sustains. It starts the server as a process, offers decisions at the
//! sustained and burst rates of the profile, opens connections as fast as it can, and measures
//! the Tier 0 decision latency while Tier 2 is saturated (design/20 section 11, design/21
//! section 3, R17).

use std::path::Path;
use std::time::{Duration, Instant};

use grdr_model::CodedError;
use reqwest::Client;

use crate::error::{CODE_BENCH_SERVER, failed};
use crate::profile::Plan;
use crate::report::{Metric, Report, Samples, Suite, Unit};
use crate::server::Server;

const EVALUATE_PATH: &str = "/grdr.api.verdict.v1alpha1.VerdictService/Evaluate";
const TIER_TWO_PATH: &str = "/grdr.api.activity.v1alpha1.SessionService/ListSessions";
const EVALUATE_BODY: &str = r#"{"sessionId":"bench-session","deviceId":"bench-device","agentName":"bench","actionClass":"ACTION_CLASS_EXEC","target":"ls"}"#;
const TIER_TWO_BODY: &str = "{}";
const PERCENT_99: usize = 99;

/// What a group of concurrent clients did in one phase.
struct Outcome {
    latencies: Samples,
    completed: u64,
    refused: u64,
    elapsed: Duration,
}

#[derive(Clone, Copy)]
enum Connections {
    Reused,
    Fresh,
}

pub async fn run(plan: &Plan, server_binary: &Path) -> Result<Report, CodedError> {
    let wait = Duration::from_millis(plan.scale.wait_ms);
    let server = Server::start(server_binary, wait).await?;
    let tier0 = &plan.limits.server.tiers.tier0;
    let window = Duration::from_millis(plan.scale.run_ms);
    let clients = tier0.worker_threads;
    let burst_clients =
        clients.saturating_mul(usize::try_from(plan.scale.burst_multiplier).unwrap_or(1));

    let sampled = usize::try_from(plan.scale.sample_requests).unwrap_or(usize::MAX);
    let idle = sequential(&server, sampled, wait).await?;
    let sustained = offer(
        &server,
        EVALUATE_PATH,
        EVALUATE_BODY,
        clients,
        window,
        Connections::Reused,
        wait,
    )
    .await?;
    let burst = offer(
        &server,
        EVALUATE_PATH,
        EVALUATE_BODY,
        burst_clients,
        window,
        Connections::Reused,
        wait,
    )
    .await?;
    let connecting = offer(
        &server,
        EVALUATE_PATH,
        EVALUATE_BODY,
        clients,
        window,
        Connections::Fresh,
        wait,
    )
    .await?;
    let saturated = decide_under_tier_two_load(plan, &server, clients, window, wait).await?;
    server.stop().await;

    let metrics = vec![
        Metric::count("tier2_clients", u64::from(plan.scale.saturating_queries)),
        Metric::observed(
            "decisions_per_second_sustained",
            Unit::PerSecond,
            rate(&sustained),
        ),
        Metric::observed("decisions_per_second_burst", Unit::PerSecond, rate(&burst)),
        Metric::observed("connections_per_second", Unit::PerSecond, rate(&connecting)),
        Metric::count(
            "requests_refused",
            sustained.refused.saturating_add(burst.refused),
        ),
        Metric::observed(
            "tier0_idle_p99_ms",
            Unit::Milliseconds,
            idle.percentile_ms(PERCENT_99),
        ),
        Metric::at_most(
            "tier0_p99_ms_while_tier2_saturated",
            Unit::Milliseconds,
            saturated.latencies.percentile_ms(PERCENT_99),
            f64::from(tier0.p99_ms),
        ),
    ];
    Ok(Report::new(
        Suite::S24,
        plan.name.as_str(),
        plan.scale.seed,
        metrics,
    ))
}

/// Offers decisions on `clients` connections while `saturating_queries` other clients keep the
/// Tier 2 runtime busy, and returns what the decisions saw.
async fn decide_under_tier_two_load(
    plan: &Plan,
    server: &Server,
    clients: usize,
    window: Duration,
    wait: Duration,
) -> Result<Outcome, CodedError> {
    let load_clients = usize::try_from(plan.scale.saturating_queries).unwrap_or(usize::MAX);
    let load = {
        let server = server.clone();
        tokio::spawn(async move {
            offer(
                &server,
                TIER_TWO_PATH,
                TIER_TWO_BODY,
                load_clients,
                window.saturating_mul(2),
                Connections::Reused,
                wait,
            )
            .await
        })
    };
    tokio::time::sleep(window / 4).await;
    let decisions = offer(
        server,
        EVALUATE_PATH,
        EVALUATE_BODY,
        clients,
        window,
        Connections::Reused,
        wait,
    )
    .await;
    let _ = load.await;
    decisions
}

fn rate(outcome: &Outcome) -> f64 {
    let seconds = outcome.elapsed.as_secs_f64();
    if seconds <= 0.0 {
        return 0.0;
    }
    Metric::counted(outcome.completed) / seconds
}

async fn sequential(
    server: &Server,
    requests: usize,
    wait: Duration,
) -> Result<Samples, CodedError> {
    let http = client(Connections::Reused, wait)?;
    let mut samples = Samples::default();
    for _ in 0..requests {
        let started = Instant::now();
        post(&http, server, EVALUATE_PATH, EVALUATE_BODY).await?;
        samples.push(started.elapsed());
    }
    Ok(samples)
}

/// Runs `clients` concurrent loops against `path` for `window`.
async fn offer(
    server: &Server,
    path: &'static str,
    body: &'static str,
    clients: usize,
    window: Duration,
    connections: Connections,
    wait: Duration,
) -> Result<Outcome, CodedError> {
    let started = Instant::now();
    let deadline = started + window;
    let mut tasks = Vec::new();
    for _ in 0..clients.max(1) {
        let http = client(connections, wait)?;
        let server = server.clone();
        tasks.push(tokio::spawn(async move {
            let mut latencies = Samples::default();
            let (mut completed, mut refused) = (0_u64, 0_u64);
            while Instant::now() < deadline {
                let sent = Instant::now();
                match post(&http, &server, path, body).await {
                    Ok(true) => {
                        completed = completed.saturating_add(1);
                        latencies.push(sent.elapsed());
                    }
                    Ok(false) | Err(_) => refused = refused.saturating_add(1),
                }
            }
            (latencies, completed, refused)
        }));
    }
    let mut outcome = Outcome {
        latencies: Samples::default(),
        completed: 0,
        refused: 0,
        elapsed: Duration::ZERO,
    };
    for task in tasks {
        let (latencies, completed, refused) = task
            .await
            .map_err(|err| failed(CODE_BENCH_SERVER, "join a client", err))?;
        for sample in latencies.iter() {
            outcome.latencies.push(sample);
        }
        outcome.completed = outcome.completed.saturating_add(completed);
        outcome.refused = outcome.refused.saturating_add(refused);
    }
    outcome.elapsed = started.elapsed();
    Ok(outcome)
}

fn client(connections: Connections, wait: Duration) -> Result<Client, CodedError> {
    let builder = Client::builder().no_proxy().timeout(wait);
    let builder = match connections {
        Connections::Reused => builder,
        Connections::Fresh => builder.pool_max_idle_per_host(0),
    };
    builder
        .build()
        .map_err(|err| failed(CODE_BENCH_SERVER, "build a client", err))
}

/// Sends one request; true when the server accepted it, false when it refused it.
async fn post(
    http: &Client,
    server: &Server,
    path: &str,
    body: &'static str,
) -> Result<bool, CodedError> {
    let response = http
        .post(server.url(path))
        .bearer_auth(server.token())
        .header("content-type", "application/json")
        .body(body)
        .send()
        .await
        .map_err(|err| failed(CODE_BENCH_SERVER, "reach the server", err))?;
    Ok(response.status().is_success())
}

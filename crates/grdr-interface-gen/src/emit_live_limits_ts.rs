// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Emits the reconnect backoff the web clients follow, from `[server.live_stream]` in
//! `contracts/limits.toml`, so the console and the server share one set of numbers.

use grdr_schema::limits::ServerLiveStreamLimits;

use crate::emit_brand::generated_header;
use crate::model::InterfaceBundle;

pub const LIVE_LIMITS_TS_PATH: &str = "web/packages/api/src/liveLimits.generated.ts";

pub fn render_live_limits_ts(bundle: &InterfaceBundle, live: &ServerLiveStreamLimits) -> String {
    let mut out = generated_header(bundle, "contracts/limits.toml");
    out.push_str(&format!(
        "/** Reconnect delay doubles from `initialMs` to `maxMs`, plus up to `jitterPct` percent of random spread. */\nexport const LIVE_RECONNECT = {{\n  initialMs: {},\n  maxMs: {},\n  jitterPct: {},\n}} as const;\n",
        live.reconnect_initial_ms, live.reconnect_max_ms, live.reconnect_jitter_pct
    ));
    out
}

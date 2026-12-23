// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The Lens operations as JSON in and JSON out. The browser's wasm worker is a thin shell over
//! [`handle`], so the browser runs this code and not a copy of it.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::lens::{ActivityLocation, Scope};
use crate::lens_error::LensError;
use crate::lens_filter::{FilterCheck, check_filter};
use crate::lens_patch::LensPatch;
use crate::lens_rules::LensRules;
use crate::lens_schema::location_schema;
use crate::message::MessageRef;

const OP_CHECK_FILTER: &str = "check_filter";
const OP_DECODE: &str = "decode";
const OP_ENCODE: &str = "encode";
const OP_PATCH: &str = "patch";
const OP_PRESETS: &str = "presets";
const OP_SCHEMA: &str = "schema";
const FALLBACK_REPLY: &str = r#"{"error":{"code":"GRDR-LENS-0003"}}"#;

#[derive(Deserialize)]
struct CheckRequest {
    filter: String,
}

#[derive(Deserialize)]
struct DecodeRequest {
    scope: Scope,
    session: Option<String>,
    pairs: Vec<(String, String)>,
}

#[derive(Deserialize)]
struct PatchRequest {
    location: ActivityLocation,
    patch: LensPatch,
}

#[derive(Deserialize)]
struct EncodeRequest {
    location: ActivityLocation,
}

/// A language token and its arguments, for the browser's `t(id, args)`.
#[derive(Serialize)]
struct TokenReply {
    id: &'static str,
    args: BTreeMap<String, String>,
}

#[derive(Serialize)]
struct CheckReply {
    check: FilterCheck,
    message: Option<TokenReply>,
}

#[derive(Serialize)]
struct LocationReply {
    location: ActivityLocation,
    pairs: Vec<(&'static str, String)>,
    query: String,
    /// The canonical Lens string that keys caches.
    lens_key: String,
}

#[derive(Serialize)]
struct PresetsReply<'a> {
    presets: Vec<&'a str>,
}

#[derive(Serialize)]
struct ErrorReply {
    code: &'static str,
    error: LensError,
    message: TokenReply,
}

#[derive(Serialize)]
#[serde(rename_all = "snake_case")]
enum Reply<T> {
    Ok(T),
    Error(ErrorReply),
}

impl From<&MessageRef> for TokenReply {
    fn from(message: &MessageRef) -> Self {
        Self {
            id: message.key.token_id(),
            args: message.args.iter().cloned().collect(),
        }
    }
}

/// Runs one operation. `request` is the operation's JSON body; the reply is `{"ok": ...}` or
/// `{"error": {"code", "error", "message"}}`, never a panic and never plain text.
#[must_use]
pub fn handle(op: &str, request: &str) -> String {
    let reply = match LensRules::embedded() {
        Ok(rules) => run(op, request, rules).unwrap_or_else(|e| failed(&e)),
        Err(e) => failed(&e),
    };
    reply.unwrap_or_else(|| FALLBACK_REPLY.to_owned())
}

fn failed(error: &LensError) -> Option<String> {
    serde_json::to_string(&Reply::<()>::Error(ErrorReply {
        code: error.code(),
        message: TokenReply::from(&error.message()),
        error: error.clone(),
    }))
    .ok()
}

fn ok<T: Serialize>(value: &T) -> Result<Option<String>, LensError> {
    Ok(serde_json::to_string(&Reply::Ok(value)).ok())
}

fn parse<'a, T: Deserialize<'a>>(op: &str, request: &'a str) -> Result<T, LensError> {
    serde_json::from_str(request).map_err(|_| LensError::value("request", op))
}

fn run(op: &str, request: &str, rules: &LensRules) -> Result<Option<String>, LensError> {
    match op {
        OP_CHECK_FILTER => {
            let req: CheckRequest = parse(op, request)?;
            let check = check_filter(&req.filter, rules);
            let message = match &check {
                FilterCheck::Invalid { issue } => Some(TokenReply::from(&issue.message())),
                _ => None,
            };
            ok(&CheckReply { check, message })
        }
        OP_DECODE => {
            let req: DecodeRequest = parse(op, request)?;
            let location =
                ActivityLocation::from_pairs(req.scope, req.session.as_deref(), &req.pairs, rules)?;
            ok(&location_reply(location, rules))
        }
        OP_ENCODE => {
            let req: EncodeRequest = parse(op, request)?;
            ok(&location_reply(req.location.canonicalise(rules)?, rules))
        }
        OP_PATCH => {
            let req: PatchRequest = parse(op, request)?;
            let mut location = req.location.canonicalise(rules)?;
            location.lens = location.lens.apply(&req.patch, rules)?;
            ok(&location_reply(location, rules))
        }
        OP_PRESETS => ok(&PresetsReply {
            presets: rules.preset_labels(),
        }),
        OP_SCHEMA => ok(&location_schema(rules)),
        other => Err(LensError::value("op", other)),
    }
}

fn location_reply(location: ActivityLocation, rules: &LensRules) -> LocationReply {
    LocationReply {
        pairs: location.to_pairs(rules),
        query: location.to_query(rules),
        lens_key: location.lens.canonical_string(rules),
        location,
    }
}

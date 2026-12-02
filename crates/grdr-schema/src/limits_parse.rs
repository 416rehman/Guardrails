// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeMap;

use crate::limits_sections::allowed_keys_for_section;
use crate::limits_types::{
    BrokerCircuitBreakerLimits, BrokerLimits, LIMITS_SCHEMA_V1ALPHA1, LimitsError,
};

pub(crate) type SectionMap<'a> = BTreeMap<String, BTreeMap<String, (&'a str, usize)>>;

pub(crate) fn parse_sections(src: &str) -> Result<SectionMap<'_>, LimitsError> {
    let clean = src.strip_prefix('\u{feff}').unwrap_or(src);
    let mut map: SectionMap<'_> = BTreeMap::new();
    let mut current_section = String::new();
    for (idx, raw_line) in clean.lines().enumerate() {
        let line_no = idx.saturating_add(1);
        let stripped = strip_toml_comment(raw_line).trim();
        if stripped.is_empty() {
            continue;
        }
        if stripped.starts_with('[') {
            let inner = stripped
                .strip_prefix('[')
                .and_then(|s| s.strip_suffix(']'))
                .map(str::trim)
                .ok_or_else(|| LimitsError::Parse {
                    line: line_no,
                    message: "unclosed TOML section header".into(),
                })?;
            if inner.is_empty() || inner.contains('[') || inner.contains(']') {
                return Err(LimitsError::Parse {
                    line: line_no,
                    message: "invalid TOML section header".into(),
                });
            }
            if allowed_keys_for_section(inner).is_none() {
                return Err(LimitsError::Parse {
                    line: line_no,
                    message: format!("unknown limits section `[{inner}]`"),
                });
            }
            current_section = inner.to_string();
            map.entry(current_section.clone()).or_default();
            continue;
        }
        let Some((raw_k, raw_v)) = stripped.split_once('=') else {
            return Err(LimitsError::Parse {
                line: line_no,
                message: "expected `key = value`".into(),
            });
        };
        let key = raw_k.trim();
        let val = raw_v.trim();
        if key.is_empty() || val.is_empty() {
            return Err(LimitsError::Parse {
                line: line_no,
                message: "empty key or value".into(),
            });
        }
        let Some(allowed_keys) = allowed_keys_for_section(&current_section) else {
            return Err(LimitsError::Parse {
                line: line_no,
                message: format!("unknown limits section `[{current_section}]`"),
            });
        };
        if !allowed_keys.contains(&key) {
            return Err(LimitsError::Parse {
                line: line_no,
                message: format!("unknown key `{}`", full_key(&current_section, key)),
            });
        }
        let sec = map.entry(current_section.clone()).or_default();
        if sec.contains_key(key) {
            return Err(LimitsError::Parse {
                line: line_no,
                message: format!("duplicate key `{key}` in [{current_section}]"),
            });
        }
        sec.insert(key.to_string(), (val, line_no));
    }
    Ok(map)
}

pub(crate) fn strip_toml_comment(line: &str) -> &str {
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;
    for (idx, ch) in line.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' if in_double => escaped = true,
            '"' if !in_single => in_double = !in_double,
            '\'' if !in_double => in_single = !in_single,
            '#' if !in_double && !in_single => return line.get(..idx).unwrap_or(line),
            _ => {}
        }
    }
    line
}

pub(crate) fn parse_schema_version(sections: &SectionMap<'_>) -> Result<String, LimitsError> {
    let schema = req_str(sections, "", "schema")?.to_string();
    if schema != LIMITS_SCHEMA_V1ALPHA1 {
        return Err(LimitsError::UnsupportedSchema { found: schema });
    }
    Ok(schema)
}

fn lookup<'a>(
    sections: &'a SectionMap<'a>,
    section: &str,
    key: &str,
) -> Result<(&'a str, usize), LimitsError> {
    let full = full_key(section, key);
    sections
        .get(section)
        .and_then(|s| s.get(key))
        .copied()
        .ok_or(LimitsError::MissingKey { key: full })
}

pub(crate) fn req_str<'a>(
    sections: &'a SectionMap<'a>,
    section: &str,
    key: &str,
) -> Result<&'a str, LimitsError> {
    let (raw, line_no) = lookup(sections, section, key)?;
    raw.strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .or_else(|| raw.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')))
        .ok_or_else(|| LimitsError::Parse {
            line: line_no,
            message: format!("expected quoted string for `{}`", full_key(section, key)),
        })
}

pub(crate) fn req_u8(
    sections: &SectionMap<'_>,
    section: &str,
    key: &str,
) -> Result<u8, LimitsError> {
    let (raw, line_no) = lookup(sections, section, key)?;
    raw.replace('_', "")
        .parse::<u8>()
        .map_err(|_| LimitsError::Parse {
            line: line_no,
            message: format!("expected u8 for `{}`", full_key(section, key)),
        })
}

pub(crate) fn req_u16(
    sections: &SectionMap<'_>,
    section: &str,
    key: &str,
) -> Result<u16, LimitsError> {
    let (raw, line_no) = lookup(sections, section, key)?;
    raw.replace('_', "")
        .parse::<u16>()
        .map_err(|_| LimitsError::Parse {
            line: line_no,
            message: format!("expected u16 for `{}`", full_key(section, key)),
        })
}

pub(crate) fn req_u32(
    sections: &SectionMap<'_>,
    section: &str,
    key: &str,
) -> Result<u32, LimitsError> {
    let (raw, line_no) = lookup(sections, section, key)?;
    raw.replace('_', "")
        .parse::<u32>()
        .map_err(|_| LimitsError::Parse {
            line: line_no,
            message: format!("expected u32 for `{}`", full_key(section, key)),
        })
}

pub(crate) fn req_u64(
    sections: &SectionMap<'_>,
    section: &str,
    key: &str,
) -> Result<u64, LimitsError> {
    let (raw, line_no) = lookup(sections, section, key)?;
    raw.replace('_', "")
        .parse::<u64>()
        .map_err(|_| LimitsError::Parse {
            line: line_no,
            message: format!("expected u64 for `{}`", full_key(section, key)),
        })
}

pub(crate) fn req_usize(
    sections: &SectionMap<'_>,
    section: &str,
    key: &str,
) -> Result<usize, LimitsError> {
    let (raw, line_no) = lookup(sections, section, key)?;
    raw.replace('_', "")
        .parse::<usize>()
        .map_err(|_| LimitsError::Parse {
            line: line_no,
            message: format!("expected usize for `{}`", full_key(section, key)),
        })
}

pub(crate) fn req_f64(
    sections: &SectionMap<'_>,
    section: &str,
    key: &str,
) -> Result<f64, LimitsError> {
    let (raw, line_no) = lookup(sections, section, key)?;
    raw.replace('_', "")
        .parse::<f64>()
        .ok()
        .filter(|v| v.is_finite())
        .ok_or_else(|| LimitsError::Parse {
            line: line_no,
            message: format!("expected finite f64 for `{}`", full_key(section, key)),
        })
}

fn full_key(section: &str, key: &str) -> String {
    if section.is_empty() {
        key.to_string()
    } else {
        format!("{section}.{key}")
    }
}

pub(crate) fn parse_broker(sections: &SectionMap<'_>) -> Result<BrokerLimits, LimitsError> {
    let s = "broker.circuit_breaker";
    Ok(BrokerLimits {
        max_worker_threads: req_usize(sections, "broker", "max_worker_threads")?,
        circuit_breaker: BrokerCircuitBreakerLimits {
            consecutive_failures: req_u32(sections, s, "consecutive_failures")?,
            window_ms: req_u64(sections, s, "window_ms")?,
            min_calls: req_usize(sections, s, "min_calls")?,
            error_rate_bp: req_u64(sections, s, "error_rate_bp")?,
            cooldown_ms: req_u64(sections, s, "cooldown_ms")?,
            max_outcomes: req_usize(sections, s, "max_outcomes")?,
        },
    })
}

pub(crate) fn validate_broker(b: &BrokerLimits) -> Result<(), LimitsError> {
    if b.max_worker_threads == 0 || b.max_worker_threads > 64 {
        return Err(LimitsError::InvalidBound {
            key: "broker.max_worker_threads".to_string(),
            reason: "must be in 1..=64".to_string(),
        });
    }
    let cb = &b.circuit_breaker;
    if cb.consecutive_failures == 0
        || cb.window_ms == 0
        || cb.min_calls == 0
        || cb.cooldown_ms == 0
        || cb.max_outcomes == 0
    {
        return Err(LimitsError::InvalidBound {
            key: "broker.circuit_breaker".to_string(),
            reason: "circuit breaker thresholds and capacities must be > 0".to_string(),
        });
    }
    if cb.error_rate_bp > 10_000 {
        return Err(LimitsError::InvalidBound {
            key: "broker.circuit_breaker.error_rate_bp".to_string(),
            reason: "must be <= 10000".to_string(),
        });
    }
    Ok(())
}

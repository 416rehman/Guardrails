// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Checks that a batch is a well-formed OTLP export request and counts its trace spans, without
//! changing a byte of it. Only the few message levels that hold the spans are read; the rest of
//! the batch is skipped as the length-delimited blob it is on the wire.

use serde::Deserialize;
use serde::de::IgnoredAny;

use crate::store::outbox::relay::{OtlpEncoding, OtlpSignal};

const VARINT_MAX_BYTES: usize = 10;
const VARINT_LAST_INDEX: usize = VARINT_MAX_BYTES - 1;
const FIXED32_BYTES: usize = 4;
const FIXED64_BYTES: usize = 8;

const WIRE_VARINT: u64 = 0;
const WIRE_FIXED64: u64 = 1;
const WIRE_LEN: u64 = 2;
const WIRE_FIXED32: u64 = 5;

/// `ExportTraceServiceRequest.resource_spans`, `ResourceSpans.scope_spans` and
/// `ScopeSpans.spans`: field 1, then 2, then 2 of the OTLP trace messages.
const RESOURCE_SPANS_FIELD: u64 = 1;
const SCOPE_SPANS_FIELD: u64 = 2;
const SPANS_FIELD: u64 = 2;

/// Why a batch was refused. The text never repeats the batch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Malformed(pub(super) &'static str);

#[derive(Deserialize)]
struct JsonTraces {
    #[serde(default, rename = "resourceSpans", alias = "resource_spans")]
    resource_spans: Option<Vec<JsonResourceSpans>>,
}

#[derive(Deserialize)]
struct JsonResourceSpans {
    #[serde(default, rename = "scopeSpans", alias = "scope_spans")]
    scope_spans: Option<Vec<JsonScopeSpans>>,
}

#[derive(Deserialize)]
struct JsonScopeSpans {
    #[serde(default)]
    spans: Option<Vec<IgnoredAny>>,
}

#[derive(Deserialize)]
struct JsonLogs {
    #[serde(default, rename = "resourceLogs", alias = "resource_logs")]
    _resource_logs: Option<Vec<IgnoredAny>>,
}

#[derive(Deserialize)]
struct JsonMetrics {
    #[serde(default, rename = "resourceMetrics", alias = "resource_metrics")]
    _resource_metrics: Option<Vec<IgnoredAny>>,
}

enum Value<'a> {
    Skipped,
    Bytes(&'a [u8]),
}

struct Fields<'a> {
    rest: &'a [u8],
}

/// Returns how many trace spans the batch holds (zero for logs and metrics), or why it is not a
/// well-formed batch of `signal`.
pub(super) fn count_spans(
    signal: OtlpSignal,
    encoding: OtlpEncoding,
    body: &[u8],
) -> Result<u64, Malformed> {
    match encoding {
        OtlpEncoding::Json => count_json(signal, body),
        OtlpEncoding::Protobuf => count_protobuf(signal, body),
    }
}

fn count_json(signal: OtlpSignal, body: &[u8]) -> Result<u64, Malformed> {
    let bad = |_| Malformed("The body is not a valid OTLP JSON export request.");
    if body.iter().find(|byte| !byte.is_ascii_whitespace()) != Some(&b'{') {
        return Err(Malformed("An OTLP JSON export request is a JSON object."));
    }
    match signal {
        OtlpSignal::Traces => {
            let request: JsonTraces = serde_json::from_slice(body).map_err(bad)?;
            let mut spans = 0_u64;
            for resource in request.resource_spans.iter().flatten() {
                for scope in resource.scope_spans.iter().flatten() {
                    let count = scope.spans.as_ref().map_or(0, Vec::len);
                    spans = spans.saturating_add(u64::try_from(count).unwrap_or(u64::MAX));
                }
            }
            Ok(spans)
        }
        OtlpSignal::Logs => serde_json::from_slice::<JsonLogs>(body)
            .map(|_| 0)
            .map_err(bad),
        OtlpSignal::Metrics => serde_json::from_slice::<JsonMetrics>(body)
            .map(|_| 0)
            .map_err(bad),
    }
}

fn count_protobuf(signal: OtlpSignal, body: &[u8]) -> Result<u64, Malformed> {
    let mut spans = 0_u64;
    for field in Fields::new(body) {
        let (number, value) = field?;
        if signal != OtlpSignal::Traces || number != RESOURCE_SPANS_FIELD {
            continue;
        }
        let Value::Bytes(resource_spans) = value else {
            return Err(Malformed("resource_spans is not a message."));
        };
        spans = spans.saturating_add(count_scope_spans(resource_spans)?);
    }
    Ok(spans)
}

fn count_scope_spans(resource_spans: &[u8]) -> Result<u64, Malformed> {
    let mut spans = 0_u64;
    for field in Fields::new(resource_spans) {
        let (number, value) = field?;
        if number != SCOPE_SPANS_FIELD {
            continue;
        }
        let Value::Bytes(scope_spans) = value else {
            return Err(Malformed("scope_spans is not a message."));
        };
        for inner in Fields::new(scope_spans) {
            let (inner_number, inner_value) = inner?;
            if inner_number == SPANS_FIELD {
                if !matches!(inner_value, Value::Bytes(_)) {
                    return Err(Malformed("spans is not a message."));
                }
                spans = spans.saturating_add(1);
            }
        }
    }
    Ok(spans)
}

impl<'a> Fields<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { rest: buf }
    }

    fn varint(&mut self) -> Result<u64, Malformed> {
        let mut value = 0_u64;
        for (index, byte) in self.rest.iter().take(VARINT_MAX_BYTES).enumerate() {
            if index == VARINT_LAST_INDEX && (byte & 0x7f) > 1 {
                return Err(Malformed("A varint overflows 64 bits."));
            }
            let shift = u32::try_from(index.saturating_mul(7)).unwrap_or(u32::MAX);
            let payload = u64::from(byte & 0x7f);
            value |= payload.checked_shl(shift).unwrap_or(0);
            if byte & 0x80 == 0 {
                self.rest = self.rest.get(index.saturating_add(1)..).unwrap_or_default();
                return Ok(value);
            }
        }
        Err(Malformed("A field number or length is cut short."))
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8], Malformed> {
        let (head, tail) = self
            .rest
            .split_at_checked(len)
            .ok_or(Malformed("A field runs past the end of the body."))?;
        self.rest = tail;
        Ok(head)
    }

    fn read_field(&mut self) -> Result<(u64, Value<'a>), Malformed> {
        let key = self.varint()?;
        let number = key >> 3;
        if number == 0 {
            return Err(Malformed("A field has number zero."));
        }
        let value = match key & 0x7 {
            WIRE_VARINT => {
                self.varint()?;
                Value::Skipped
            }
            WIRE_FIXED64 => {
                self.take(FIXED64_BYTES)?;
                Value::Skipped
            }
            WIRE_FIXED32 => {
                self.take(FIXED32_BYTES)?;
                Value::Skipped
            }
            WIRE_LEN => {
                let len = usize::try_from(self.varint()?)
                    .map_err(|_| Malformed("A field length does not fit."))?;
                Value::Bytes(self.take(len)?)
            }
            _ => return Err(Malformed("A field has an unsupported wire type.")),
        };
        Ok((number, value))
    }
}

impl<'a> Iterator for Fields<'a> {
    type Item = Result<(u64, Value<'a>), Malformed>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.rest.is_empty() {
            return None;
        }
        let item = self.read_field();
        if item.is_err() {
            self.rest = &[];
        }
        Some(item)
    }
}

#[cfg(test)]
pub(super) mod fixtures {
    use super::{RESOURCE_SPANS_FIELD, SCOPE_SPANS_FIELD, SPANS_FIELD, WIRE_LEN};

    pub(in crate::otlp_relay) fn varint(mut value: u64) -> Vec<u8> {
        let mut out = Vec::new();
        loop {
            let byte = u8::try_from(value & 0x7f).expect("seven bits");
            value >>= 7;
            if value == 0 {
                out.push(byte);
                return out;
            }
            out.push(byte | 0x80);
        }
    }

    pub(in crate::otlp_relay) fn message(field: u64, inner: &[u8]) -> Vec<u8> {
        let mut out = varint((field << 3) | WIRE_LEN);
        out.extend(varint(inner.len() as u64));
        out.extend_from_slice(inner);
        out
    }

    /// An export request whose resources each hold the given number of spans per scope.
    pub(in crate::otlp_relay) fn trace_request(resources: &[&[usize]]) -> Vec<u8> {
        let mut request = Vec::new();
        for scopes in resources {
            let mut resource = message(1, b"resource attributes");
            for spans in *scopes {
                let mut scope = message(1, b"scope");
                for _ in 0..*spans {
                    scope.extend(message(SPANS_FIELD, b"span"));
                }
                resource.extend(message(SCOPE_SPANS_FIELD, &scope));
            }
            request.extend(message(RESOURCE_SPANS_FIELD, &resource));
        }
        request
    }
}

#[cfg(test)]
mod tests {
    use super::fixtures::{message, trace_request, varint};
    use super::*;

    #[test]
    fn protobuf_traces_count_every_span() {
        let body = trace_request(&[&[2, 3], &[1]]);
        assert_eq!(
            count_spans(OtlpSignal::Traces, OtlpEncoding::Protobuf, &body),
            Ok(6)
        );
        assert_eq!(
            count_spans(OtlpSignal::Traces, OtlpEncoding::Protobuf, &[]),
            Ok(0)
        );
    }

    #[test]
    fn protobuf_logs_and_metrics_are_checked_but_not_counted() {
        let body = message(1, b"resource logs");
        assert_eq!(
            count_spans(OtlpSignal::Logs, OtlpEncoding::Protobuf, &body),
            Ok(0)
        );
        assert_eq!(
            count_spans(OtlpSignal::Metrics, OtlpEncoding::Protobuf, &body),
            Ok(0)
        );
    }

    #[test]
    fn truncated_or_impossible_protobuf_is_refused() {
        let mut cut = trace_request(&[&[1]]);
        cut.pop();
        for body in [
            cut,
            vec![0x80],
            vec![0x08],
            vec![0x00, 0x01],
            vec![0x0b],
            message(RESOURCE_SPANS_FIELD, &[0xff]),
            varint(0x7fff_ffff_ffff_ffff),
        ] {
            assert!(
                count_spans(OtlpSignal::Traces, OtlpEncoding::Protobuf, &body).is_err(),
                "{body:?}"
            );
        }
    }

    #[test]
    fn a_field_length_past_the_body_is_refused_without_allocating() {
        let mut body = varint((RESOURCE_SPANS_FIELD << 3) | WIRE_LEN);
        body.extend(varint(u64::MAX));
        assert!(count_spans(OtlpSignal::Traces, OtlpEncoding::Protobuf, &body).is_err());
    }

    #[test]
    fn overflowing_varint_tenth_byte_is_refused() {
        let mut overflow = vec![0x80; VARINT_MAX_BYTES - 1];
        overflow.push(0x02);
        assert_eq!(
            count_spans(OtlpSignal::Traces, OtlpEncoding::Protobuf, &overflow),
            Err(Malformed("A varint overflows 64 bits."))
        );
        let mut max_key = vec![0x48];
        max_key.extend(varint(u64::MAX));
        assert_eq!(
            count_spans(OtlpSignal::Traces, OtlpEncoding::Protobuf, &max_key),
            Ok(0)
        );
    }

    #[test]
    fn json_traces_count_spans_in_both_field_spellings() {
        let camel = br#"{"resourceSpans":[{"scopeSpans":[{"spans":[{},{}]},{"spans":[{}]}]}]}"#;
        let snake = br#"{"resource_spans":[{"scope_spans":[{"spans":[{}]}]}]}"#;
        assert_eq!(
            count_spans(OtlpSignal::Traces, OtlpEncoding::Json, camel),
            Ok(3)
        );
        assert_eq!(
            count_spans(OtlpSignal::Traces, OtlpEncoding::Json, snake),
            Ok(1)
        );
        assert_eq!(
            count_spans(OtlpSignal::Traces, OtlpEncoding::Json, b"{}"),
            Ok(0)
        );
        assert_eq!(
            count_spans(
                OtlpSignal::Traces,
                OtlpEncoding::Json,
                br#"{"resourceSpans":null}"#
            ),
            Ok(0)
        );
    }

    #[test]
    fn json_that_is_not_an_export_request_is_refused() {
        for (signal, body) in [
            (OtlpSignal::Traces, &b"[]"[..]),
            (OtlpSignal::Traces, br#"{"resourceSpans":"x"}"#),
            (OtlpSignal::Logs, br#"{"resourceLogs":{}}"#),
            (OtlpSignal::Metrics, b"not json"),
            (OtlpSignal::Traces, b""),
        ] {
            assert!(
                count_spans(signal, OtlpEncoding::Json, body).is_err(),
                "{signal:?} {}",
                String::from_utf8_lossy(body)
            );
        }
    }
}

// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeSet;

use crate::content_recognisers::{
    ContentRecogniserCatalog, FindingDetectorKind, default_content_recognisers,
};
use crate::redaction::redact_with_loaded_markers;
use crate::*;

const MARKERS_YAML: &str = include_str!("../../../packs/lists/secret-markers.yaml");
const RECOGNISERS_YAML: &str = include_str!("../../../packs/lists/content-recognisers.yaml");

fn catalogue() -> ContentRecogniserCatalog {
    default_content_recognisers().expect("recognisers").clone()
}

fn pack_from(markers_yaml: &str) -> Result<SecretMarkerPack, SecretMarkerError> {
    SecretMarkerPack::from_marker_list(markers_yaml, catalogue())
}

/// One sample per secret recogniser id, built at run time so the source holds no token.
fn recogniser_samples() -> Vec<(&'static str, String)> {
    let mixed = "A1b2C3d4";
    vec![
        (
            "pem_private_key_block",
            format!(
                "{}RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAtestbody\n-----END RSA PRIVATE KEY-----",
                "-----BEGIN "
            ),
        ),
        (
            "pem_private_key_header",
            format!("{}OPENSSH PRIVATE KEY-----", "-----BEGIN "),
        ),
        ("openai_api_key", format!("sk-proj-{}", mixed.repeat(4))),
        (
            "anthropic_api_key",
            format!("sk-ant-api03-{}", mixed.repeat(4)),
        ),
        ("github_token", format!("ghp_{}", mixed.repeat(5))),
        ("gitlab_token", format!("glpat-{}", mixed.repeat(3))),
        ("huggingface_token", format!("hf_{}", mixed.repeat(3))),
        ("npm_token", format!("npm_{}", mixed.repeat(4))),
        ("aws_access_key", format!("AKIA{}", "ABCD2345".repeat(2))),
        ("stripe_live_key", format!("sk_live_{}", mixed.repeat(3))),
        ("slack_token", format!("xoxb-{}", "1234567890-abcdefgh")),
        (
            "google_api_key",
            format!("AIza{}{}", "A1b2C3d4e5".repeat(3), "A1b2C"),
        ),
        ("jwt_token", format!("eyJ{0}.eyJ{0}.{0}", "hbGciOiJIUzI1")),
        (
            "aws_secret_key",
            format!("aws_secret_access_key={}", "A1b2C3d4E5".repeat(4)),
        ),
        (
            "pypi_token",
            format!("pypi-{}", "AgEIcHlwaS5vcmc".repeat(4)),
        ),
        ("grdr_work_token", format!("grdr_wk_{}", mixed.repeat(3))),
        ("grdr_phantom_token", format!("grdr_ph_{}", mixed.repeat(3))),
        (
            "google_oauth_access_token",
            format!("ya29.{}", mixed.repeat(4)),
        ),
        ("hashicorp_vault_token", format!("hvs.{}", mixed.repeat(3))),
        ("docker_pat", format!("dckr_pat_{}", mixed.repeat(3))),
        (
            "pulumi_token",
            format!("pul-{}{}", "0123456789abcdef".repeat(2), "01234567"),
        ),
        (
            "grdr_ephemeral_credential",
            format!("grdr_ephem_{}", "A1b2+C3d4/E5f6=="),
        ),
        (
            "grdr_honeytoken",
            format!("GRDR_HONEY_{}", "DECOY_VECTOR_001"),
        ),
    ]
}

#[test]
fn shipped_marker_list_loads_with_the_product_recognisers() {
    let shipped = default_secret_markers().expect("shipped markers");
    let rebuilt = pack_from(MARKERS_YAML).expect("pack");
    assert_eq!(rebuilt.replacement, shipped.replacement);
    assert_eq!(rebuilt.secret_key_names, shipped.secret_key_names);
    assert_eq!(rebuilt.auth_schemes, shipped.auth_schemes);
    assert_eq!(rebuilt.key_separators, shipped.key_separators);
    assert_eq!(shipped.replacement, "[redacted secret material]");
    assert_eq!(export_field_max_chars(), shipped.max_redacted_chars);
    assert!(shipped.is_secret_key_name("Proxy-Authorization"));
}

#[test]
fn secret_key_names_serve_headers_assignments_and_structured_names() {
    let pack = default_secret_markers().expect("markers");
    for name in ["Authorization", " X-Goog-Api-Key ", "cookie", "dd-api-key"] {
        assert!(pack.is_secret_key_name(name), "{name}");
    }
    assert!(!pack.is_secret_key_name("service.name"));
    assert_eq!(pack.key_separators.len(), pack.secret_key_names.len());
    assert!(
        pack.secret_key_names
            .iter()
            .all(|name| pack.key_separators.contains(&format!("{name}="))),
        "every secret key name must have a matching key separator"
    );
    assert_eq!(
        pack.scrub("id_token=abc and master_key=xyz"),
        format!("id_token={0} and master_key={0}", pack.replacement)
    );
}

#[test]
fn auth_schemes_include_the_token_scheme() {
    let pack = default_secret_markers().expect("markers");
    for scheme in ["Bearer", "basic", " Splunk", "TOKEN"] {
        assert!(pack.is_auth_scheme(scheme), "{scheme}");
    }
    assert!(!pack.is_auth_scheme("digest"));
    assert_eq!(
        pack.scrub("Authorization: token opaque-credential-1"),
        format!("Authorization: {}", pack.replacement)
    );
    assert_eq!(
        pack.scrub("deploy --token opaque-credential-1"),
        format!("deploy --token {}", pack.replacement)
    );
    let ghp = format!("ghp_{}", "A1b2C3d4".repeat(5));
    assert_eq!(
        pack.scrub(&format!("deploy --token {ghp}")),
        format!("deploy --token {}", pack.replacement)
    );
}

#[test]
fn every_secret_recogniser_family_is_redacted_on_export() {
    let pack = default_secret_markers().expect("markers");
    let samples = recogniser_samples();
    let sampled: BTreeSet<&str> = samples.iter().map(|(id, _)| *id).collect();
    let secret_ids: BTreeSet<&str> = default_content_recognisers()
        .expect("recognisers")
        .rules
        .iter()
        .filter(|r| r.detector_kind == FindingDetectorKind::Secret)
        .map(|r| r.id.as_str())
        .collect();
    assert_eq!(
        sampled, secret_ids,
        "each secret recogniser needs a sample here"
    );
    for (id, sample) in &samples {
        let text = format!("leaked {sample} in a field");
        assert_eq!(
            redact_untrusted_text(&text, RedactionPolicy::StrictP8),
            pack.replacement,
            "{id}"
        );
        assert!(!pack.scrub(&text).contains(sample.as_str()), "{id}");
    }
}

#[test]
fn a_recogniser_added_as_content_hides_values_with_that_prefix() {
    let value = format!("acmecorp_live_{}", "9f8e7d6c5b4a3210");
    let shipped = default_secret_markers().expect("markers");
    assert_ne!(
        redact_untrusted_text_with(&value, RedactionPolicy::StrictP8, shipped),
        shipped.replacement
    );

    let extended_yaml = format!(
        "{RECOGNISERS_YAML}  - id: acmecorp_live_key\n    detector_kind: secret\n    rule_kind: acmecorp_live_key\n    regex: '\\bacmecorp_live_[0-9a-f]{{16,}}'\n"
    );
    let extended = ContentRecogniserCatalog::from_yaml(&extended_yaml).expect("catalogue");
    let pack = SecretMarkerPack::from_marker_list(MARKERS_YAML, extended).expect("pack");
    assert_eq!(
        redact_untrusted_text_with(&value, RedactionPolicy::StrictP8, &pack),
        pack.replacement
    );
    assert_eq!(
        pack.scrub(&format!("key {value} end")),
        format!("key {} end", pack.replacement)
    );
}

#[test]
fn ordinary_words_and_identifiers_are_not_treated_as_secrets() {
    let pack = default_secret_markers().expect("markers");
    for text in [
        "Suspicious download",
        "conscious and precious",
        "env_file and pip_install and mvn_build",
        "basic check passed",
        "the bearer of news",
    ] {
        assert_eq!(pack.find_secret_spans(text), SecretSpans::None, "{text}");
        assert_ne!(
            redact_untrusted_text(text, RedactionPolicy::StrictP8),
            pack.replacement,
            "{text}"
        );
    }
}

#[test]
fn auth_scheme_credentials_and_key_values_are_scrubbed_whole() {
    let pack = default_secret_markers().expect("markers");
    let scrubbed = pack.scrub("header Bearer opaque-token-123 sent");
    assert_eq!(scrubbed, format!("header {} sent", pack.replacement));
    let scrubbed = pack.scrub("GET /x?api_key=abc123&page=2 and token=\"quoted-value\"");
    assert!(!scrubbed.contains("abc123"));
    assert!(!scrubbed.contains("quoted-value"));
    assert!(scrubbed.contains("&page=2"));
    let scrubbed = pack.scrub("see https://alice:hunter2@evil.example/path");
    assert_eq!(
        scrubbed,
        format!("see https://{}@evil.example/path", pack.replacement)
    );
}

#[test]
fn spaced_json_and_quoted_multi_word_values_are_scrubbed() {
    let pack = default_secret_markers().expect("markers");

    let multi_word = pack.scrub("cmd token=\"a b\" keep=1 and secret='c d' end");
    assert_eq!(
        multi_word,
        format!(
            "cmd token=\"{}\" keep=1 and secret='{}' end",
            pack.replacement, pack.replacement
        )
    );

    let escaped_inner = pack.scrub(r#"cmd token="a \"b\" c" end"#);
    assert_eq!(
        escaped_inner,
        format!(r#"cmd token="{}" end"#, pack.replacement)
    );

    let spaced = pack.scrub("config password = secret-val value and api_key\t=\tapival");
    assert_eq!(
        spaced,
        format!(
            "config password = {} value and api_key\t=\t{}",
            pack.replacement, pack.replacement
        )
    );

    let spaced_quoted = pack.scrub("config password = \"secret value\" keep");
    assert_eq!(
        spaced_quoted,
        format!("config password = \"{}\" keep", pack.replacement)
    );

    let json_compact = pack.scrub(r#"{"access_token":"opaque-json-secret","ok":true}"#);
    assert_eq!(
        json_compact,
        format!(r#"{{"access_token":"{}","ok":true}}"#, pack.replacement)
    );

    let json_spaced =
        pack.scrub(r#"{ "client_secret" : "two words", 'private_key': 'k1 k2', "count": 2 }"#);
    assert_eq!(
        json_spaced,
        format!(
            r#"{{ "client_secret" : "{}", 'private_key': '{}', "count": 2 }}"#,
            pack.replacement, pack.replacement
        )
    );

    let json_escaped = pack.scrub(r#"{"body":"{\"access_token\":\"nested val\"}"}"#);
    assert_eq!(
        json_escaped,
        format!(
            r#"{{"body":"{{\"access_token\":\"{}\"}}"}}"#,
            pack.replacement
        )
    );

    for (label, sample) in [
        ("quoted_multi_word", "token=\"a b\""),
        ("spaced_assignment", "password = secret value"),
        ("json_field", r#"{"access_token":"secret"}"#),
    ] {
        assert_eq!(
            redact_untrusted_text(sample, RedactionPolicy::StrictP8),
            pack.replacement,
            "{label}"
        );
    }
}

#[test]
fn empty_quoted_literals_nested_json_and_already_scrubbed_values_are_preserved() {
    let pack = default_secret_markers().expect("markers");

    for untouched in [
        r#"{"access_token":"","ok":true}"#,
        r#"["api_key=","token="]"#,
        r#"{"token":{"ok":true}}"#,
        r#"{"note":"missing token","count":5}"#,
        r#"Error "missing token": please retry"#,
        "token_count=5 and max_tokens=100",
        "password=\nuser=alice",
    ] {
        assert_eq!(
            pack.find_secret_spans(untouched),
            SecretSpans::None,
            "{untouched}"
        );
        assert_eq!(pack.scrub(untouched), untouched);
    }

    let first = pack.scrub("token=abc123");
    assert_eq!(first, format!("token={}", pack.replacement));
    assert_eq!(pack.scrub(&first), first);

    let smuggled = format!("token={}extra", pack.replacement);
    assert_eq!(pack.scrub(&smuggled), format!("token={}", pack.replacement));

    let unclosed = pack.scrub("token=\"unclosed secret tail");
    assert_eq!(unclosed, format!("token=\"{}", pack.replacement));
}

#[test]
fn an_unavailable_marker_list_sends_no_field_content() {
    let failed = Err(SecretMarkerError("unreadable".to_owned()));
    let out = redact_with_loaded_markers(
        "Bearer opaque-token-123 and other text",
        RedactionPolicy::StrictP8,
        failed,
    );
    assert_eq!(out, "[redacted len=38]");
    assert!(
        SecretMarkerError("x".to_owned())
            .to_string()
            .starts_with("GRDR-MODEL-0002")
    );
}

#[test]
fn malformed_marker_lists_are_rejected() {
    let cases = [
        (
            MARKERS_YAML.replace("grdr.secret-markers.v1", "grdr.secret-markers.v0"),
            "format",
        ),
        (
            MARKERS_YAML.replace("secret_key_names:", "secret_key_name:"),
            "unknown key",
        ),
        (
            MARKERS_YAML.replace("  - \"bearer\"", "  - \"e\""),
            "shorter than",
        ),
        (
            MARKERS_YAML.replace("  - \"bearer\"", "  - \"redacted\""),
            "replacement",
        ),
        (
            MARKERS_YAML.replace("  - \"basic\"", "  - \"bearer\""),
            "listed twice",
        ),
        (
            MARKERS_YAML.replace("  - \"api_key\"", "  - \"api key\""),
            "whitespace",
        ),
        (
            MARKERS_YAML.replace(
                "replacement: \"[redacted secret material]\"",
                "replacement: \"[api_key=hidden]\"",
            ),
            "replacement",
        ),
        (
            MARKERS_YAML.replace("max_redacted_chars: 240", "max_redacted_chars: 0"),
            "max_redacted_chars",
        ),
        (
            MARKERS_YAML.replace("pack_id: grdr.lists.secret-markers\n", ""),
            "pack_id",
        ),
        (
            MARKERS_YAML.replace(
                "replacement: \"[redacted secret material]\"",
                "replacement: \" \"",
            ),
            "replacement",
        ),
    ];
    for (yaml, expected) in cases {
        assert_ne!(
            yaml, MARKERS_YAML,
            "case `{expected}` did not change the list"
        );
        let detail = pack_from(&yaml).expect_err(expected).to_string();
        let has_expected = detail.contains(expected);
        let has_code = detail.starts_with("GRDR-MODEL-0002");
        assert!(has_expected, "missing expected detail `{expected}`");
        assert!(has_code, "missing GRDR-MODEL-0002 for `{expected}`");
    }
}

#[test]
fn a_catalogue_without_secret_recognisers_is_rejected() {
    let pii_only = "format: grdr.content-recognisers.v1\npack_id: t\nrecognisers:\n  - id: us_ssn\n    detector_kind: pii\n    rule_kind: us_ssn\n    regex: '\\b\\d{3}-\\d{2}-\\d{4}\\b'\n";
    let catalogue = ContentRecogniserCatalog::from_yaml(pii_only).expect("catalogue");
    assert!(SecretMarkerPack::from_marker_list(MARKERS_YAML, catalogue).is_err());
}

fn crc32_ieee(bytes: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFF_u32;
    for &b in bytes {
        crc ^= u32::from(b);
        for _ in 0..8 {
            crc = if (crc & 1) != 0 {
                (crc >> 1) ^ 0xEDB8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

pub(crate) fn gzip_stored(payload: &[u8]) -> Vec<u8> {
    let mut out = vec![0x1F, 0x8B, 0x08, 0x00, 0, 0, 0, 0, 0x00, 0x03];
    let len = u16::try_from(payload.len()).expect("test gzip payload fits u16");
    let nlen = !len;
    out.push(0x01); // BFINAL=1, BTYPE=00 stored block
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(&nlen.to_le_bytes());
    out.extend_from_slice(payload);
    out.extend_from_slice(&crc32_ieee(payload).to_le_bytes());
    let isize_val = u32::try_from(payload.len()).expect("test isize");
    out.extend_from_slice(&isize_val.to_le_bytes());
    out
}

#[test]
fn encoded_secrets_across_base64_hex_percent_and_gzip_return_unlocated_and_redact() {
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD;

    let pack = pack_from(MARKERS_YAML).expect("pack");
    let secret = format!("sk-proj-{}", "A1b2C3d4".repeat(4));
    let b64 = STANDARD.encode(secret.as_bytes());
    let hex_str: String = secret.bytes().map(|b| format!("{b:02x}")).collect();
    let pct_recogniser = secret.replace('-', "%2D");
    let pct_bearer = format!("Bearer%20{}", "AbCdEf01".repeat(3));
    let gz = gzip_stored(secret.as_bytes());
    let b64_gz = STANDARD.encode(&gz);
    let pct_gz: String = gz.iter().map(|b| format!("%{b:02x}")).collect();

    for (label, encoded) in [
        ("base64", b64),
        ("hex", hex_str),
        ("url_percent_recogniser", pct_recogniser),
        ("url_percent_auth_scheme", pct_bearer),
        ("base64_gzip", b64_gz),
        ("url_percent_gzip", pct_gz),
    ] {
        assert_eq!(
            pack.find_secret_spans(&encoded),
            SecretSpans::Unlocated,
            "{label} should resolve as SecretSpans::Unlocated"
        );
        assert_eq!(
            pack.scrub(&encoded),
            pack.replacement,
            "{label} scrub must fail closed"
        );
        assert_eq!(
            redact_untrusted_text(&encoded, RedactionPolicy::StrictP8),
            pack.replacement,
            "{label} redact_untrusted_text must not leak encoded secret"
        );
    }

    let max_scan = crate::content_recognisers::content_max_scan_bytes();
    let oversized = "x".repeat(max_scan.saturating_add(1));
    assert_eq!(pack.find_secret_spans(&oversized), SecretSpans::Unlocated);
    assert_eq!(
        redact_untrusted_text(&oversized, RedactionPolicy::StrictP8),
        pack.replacement
    );

    // Base64-wrapped empty-block gzip bomb fits under scan bound but exceeds deflate budget -> Unlocated.
    let mut gz_bomb = vec![0x1F, 0x8B, 0x08, 0x00, 0, 0, 0, 0, 0, 0xFF];
    for _ in 0..300 {
        gz_bomb.extend_from_slice(&[0x00, 0x00, 0x00, 0xFF, 0xFF]);
    }
    gz_bomb.extend_from_slice(&[0x01, 0x00, 0x00, 0xFF, 0xFF]);
    gz_bomb.extend_from_slice(&crc32_ieee(b"").to_le_bytes());
    gz_bomb.extend_from_slice(&0_u32.to_le_bytes());
    let b64_gz_bomb = STANDARD.encode(&gz_bomb);
    assert!(b64_gz_bomb.len() < max_scan);
    assert_eq!(pack.find_secret_spans(&b64_gz_bomb), SecretSpans::Unlocated);
    assert_eq!(
        redact_untrusted_text(&b64_gz_bomb, RedactionPolicy::StrictP8),
        pack.replacement
    );

    let safe_pct = "https://example.com/search?q=hello%20world";
    assert_eq!(pack.find_secret_spans(safe_pct), SecretSpans::None);
}

#[test]
fn payloads_exceeding_max_decode_layers_fail_closed_to_unlocated() {
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD;

    let pack = pack_from(MARKERS_YAML).expect("pack");
    let secret = format!("sk-proj-{}", "A1b2C3d4".repeat(4));

    let b64_4 = (0..4).fold(secret.clone(), |acc, _| STANDARD.encode(acc.as_bytes()));
    assert_eq!(
        crate::decode_layers::decode_payload_layers_checked(b64_4.as_bytes()).2,
        Some(crate::decode::DecodeStatus::LimitExceeded)
    );
    assert_eq!(pack.find_secret_spans(&b64_4), SecretSpans::Unlocated);
    assert_eq!(pack.scrub(&b64_4), pack.replacement);
    assert_eq!(
        redact_untrusted_text(&b64_4, RedactionPolicy::StrictP8),
        pack.replacement
    );

    let gz = gzip_stored(secret.as_bytes());
    let hex_gz: String = gz.iter().map(|b| format!("{b:02x}")).collect();
    let b64_hex_gz = STANDARD.encode(hex_gz.as_bytes());
    let pct_b64_hex_gz: String = b64_hex_gz.bytes().map(|b| format!("%{b:02x}")).collect();
    assert_eq!(
        pack.find_secret_spans(&pct_b64_hex_gz),
        SecretSpans::Unlocated
    );
    assert_eq!(pack.scrub(&pct_b64_hex_gz), pack.replacement);
    assert_eq!(
        redact_untrusted_text(&pct_b64_hex_gz, RedactionPolicy::StrictP8),
        pack.replacement
    );

    let mut gz_bomb = vec![0x1F, 0x8B, 0x08, 0x00, 0, 0, 0, 0, 0, 0xFF];
    for _ in 0..300 {
        gz_bomb.extend_from_slice(&[0x00, 0x00, 0x00, 0xFF, 0xFF]);
    }
    gz_bomb.extend_from_slice(&[0x01, 0x00, 0x00, 0xFF, 0xFF]);
    gz_bomb.extend_from_slice(&crc32_ieee(b"").to_le_bytes());
    gz_bomb.extend_from_slice(&0_u32.to_le_bytes());
    let b64_3_gz_bomb = (0..3).fold(gz_bomb, |acc, _| STANDARD.encode(&acc).into_bytes());
    let b64_3_gz_bomb = String::from_utf8(b64_3_gz_bomb).expect("base64 ascii");
    assert_eq!(
        pack.find_secret_spans(&b64_3_gz_bomb),
        SecretSpans::Unlocated
    );

    let benign_3 = (0..3).fold("hello ordinary workspace text".to_owned(), |acc, _| {
        STANDARD.encode(acc.as_bytes())
    });
    assert_eq!(pack.find_secret_spans(&benign_3), SecretSpans::None);
}

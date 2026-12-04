// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::io::{Read, Write};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64_STD;
use grdr_crypto::{constant_time_eq, fill_random, hmac_sha256, pbkdf2_hmac_sha256, sha256_digest};
use grdr_rel_postgres::wire_codec::{decode_data_row, encode_query_message};
use unicode_normalization::UnicodeNormalization;
use zeroize::Zeroizing;

use crate::server_preflight::probe_types::PreflightThresholds;

const SCRAM_MECH_SHA256: &str = "SCRAM-SHA-256";
const SCRAM_MECH_SHA256_PLUS: &str = "SCRAM-SHA-256-PLUS";
const MIN_SCRAM_ITERATIONS: u32 = 4_096;
const MAX_SCRAM_ITERATIONS: u32 = 1_000_000;
const CLIENT_NONCE_BYTES: usize = 18;
const MIN_SERVER_NONCE_SUFFIX_LEN: usize = 8;

pub(super) enum PgStartupAuthState {
    AwaitingChallenge,
    SaslInitialSent {
        client_first_bare: String,
        channel_binding_b64: String,
    },
    SaslFinalSent {
        expected_server_sig: Zeroizing<[u8; 32]>,
    },
    VerifiedSaslWaitingOk,
    Authenticated,
    Ready,
}

pub(super) fn authenticate_pg<IO: Read + Write>(
    io: &mut IO,
    user: &str,
    database: &str,
    password: Option<&str>,
    peer_cert_binding: Option<&[u8]>,
    thresholds: &PreflightThresholds,
) -> Result<(), String> {
    send_startup_packet(io, user, database)?;
    let max_frames = thresholds.max_pg_frames;
    let max_frame_bytes = thresholds.max_pg_wire_frame_bytes;
    let mut auth_state = PgStartupAuthState::AwaitingChallenge;

    for _ in 0..max_frames {
        let (tag, payload) = read_pg_backend_msg(io, max_frame_bytes)?;
        match tag {
            b'R' => {
                handle_pg_auth_frame(io, &payload, password, peer_cert_binding, &mut auth_state)?
            }
            b'Z' => {
                if !matches!(auth_state, PgStartupAuthState::Authenticated) {
                    return Err(
                        "PostgreSQL sent ReadyForQuery before completing authentication.".into(),
                    );
                }
                auth_state = PgStartupAuthState::Ready;
                break;
            }
            b'E' => return Err("PostgreSQL rejected authentication/startup query.".into()),
            _ => {}
        }
    }
    if !matches!(auth_state, PgStartupAuthState::Ready) {
        return Err("PostgreSQL startup did not complete authentication cleanly.".into());
    }
    Ok(())
}

pub(super) fn query_pg_rows<IO: Read + Write>(
    io: &mut IO,
    sql: &str,
    thresholds: &PreflightThresholds,
) -> Result<Vec<Vec<Option<String>>>, String> {
    let packet = encode_query_message(sql).map_err(|err| err.message)?;
    io.write_all(&packet)
        .and_then(|()| io.flush())
        .map_err(|err| format!("Could not send PostgreSQL preflight query: {err}"))?;
    let mut rows = Vec::new();
    let mut control_frames = 0usize;
    let max_total = thresholds
        .max_pg_frames
        .saturating_add(thresholds.max_pg_query_rows);
    for _ in 0..max_total {
        let (tag, payload) = read_pg_backend_msg(io, thresholds.max_pg_wire_frame_bytes)?;
        match tag {
            b'D' => {
                if rows.len() >= thresholds.max_pg_query_rows {
                    return Err(format!(
                        "PostgreSQL preflight query exceeded {} rows.",
                        thresholds.max_pg_query_rows
                    ));
                }
                rows.push(decode_data_row(&payload).map_err(|err| err.message)?);
            }
            b'Z' if payload == b"I" => return Ok(rows),
            b'Z' => return Err("PostgreSQL preflight query left a transaction open.".into()),
            b'E' => return Err("PostgreSQL rejected the preflight query.".into()),
            _ => {
                control_frames = control_frames.saturating_add(1);
                if control_frames > thresholds.max_pg_frames {
                    return Err(
                        "PostgreSQL preflight query exceeded the control frame limit.".into(),
                    );
                }
            }
        }
    }
    Err("PostgreSQL preflight query did not reach ReadyForQuery.".into())
}

pub(super) fn query_pg_epoch<IO: Read + Write>(
    io: &mut IO,
    thresholds: &PreflightThresholds,
) -> Result<i64, String> {
    query_pg_rows(
        io,
        "SELECT FLOOR(EXTRACT(EPOCH FROM NOW()))::bigint",
        thresholds,
    )?
    .first()
    .and_then(|row| row.first())
    .and_then(|value| value.as_deref())
    .and_then(|value| value.trim().parse().ok())
    .ok_or_else(|| "PostgreSQL NOW() query returned no valid epoch over TLS.".into())
}

fn select_scram_mechanism(
    offered_raw: &str,
    peer_cert_binding: Option<&[u8]>,
) -> Result<(&'static str, String, String), String> {
    let offered: Vec<&str> = offered_raw.split('\0').filter(|s| !s.is_empty()).collect();
    if let Some(cert_hash) = peer_cert_binding {
        if offered.contains(&SCRAM_MECH_SHA256_PLUS) {
            let gs2 = "p=tls-server-end-point,,".to_string();
            let mut cbind = Vec::with_capacity(gs2.len().saturating_add(cert_hash.len()));
            cbind.extend_from_slice(gs2.as_bytes());
            cbind.extend_from_slice(cert_hash);
            return Ok((SCRAM_MECH_SHA256_PLUS, gs2, B64_STD.encode(cbind)));
        }
        if offered.contains(&SCRAM_MECH_SHA256) {
            let gs2 = "y,,".to_string();
            return Ok((
                SCRAM_MECH_SHA256,
                gs2.clone(),
                B64_STD.encode(gs2.as_bytes()),
            ));
        }
    } else if offered.contains(&SCRAM_MECH_SHA256) {
        let gs2 = "n,,".to_string();
        return Ok((
            SCRAM_MECH_SHA256,
            gs2.clone(),
            B64_STD.encode(gs2.as_bytes()),
        ));
    }
    Err("PostgreSQL SASL advertised no supported SCRAM-SHA-256 mechanism.".into())
}

fn handle_pg_auth_frame<IO: Write>(
    io: &mut IO,
    payload: &[u8],
    password: Option<&str>,
    peer_cert_binding: Option<&[u8]>,
    auth_state: &mut PgStartupAuthState,
) -> Result<(), String> {
    let auth_code = read_be_i32(payload, 0)?;
    let non_empty_pw = password.filter(|p| !p.is_empty());
    match auth_code {
        0 => match auth_state {
            PgStartupAuthState::AwaitingChallenge if non_empty_pw.is_some() => Err(
                "PostgreSQL skipped SCRAM authentication despite configured DSN password.".into(),
            ),
            PgStartupAuthState::AwaitingChallenge | PgStartupAuthState::VerifiedSaslWaitingOk => {
                *auth_state = PgStartupAuthState::Authenticated;
                Ok(())
            }
            _ => Err("PostgreSQL returned AuthOk before completing SCRAM ServerFinal.".into()),
        },
        3 => {
            Err("Refusing PostgreSQL cleartext password authentication; use SCRAM-SHA-256.".into())
        }
        5 => Err("Refusing deprecated PostgreSQL MD5 password authentication.".into()),
        10 => {
            if !matches!(auth_state, PgStartupAuthState::AwaitingChallenge) {
                return Err("Unexpected PostgreSQL SASL start mid-handshake.".into());
            }
            if non_empty_pw.is_none() {
                return Err("PostgreSQL SCRAM-SHA-256 requires a configured DSN password.".into());
            }
            let mechs = std::str::from_utf8(payload.get(4..).unwrap_or(&[]))
                .map_err(|_| "Non-UTF8 SASL mechanism list.".to_string())?;
            let (mech, gs2_hdr, channel_binding_b64) =
                select_scram_mechanism(mechs, peer_cert_binding)?;
            let mut nonce_raw = [0u8; CLIENT_NONCE_BYTES];
            fill_random(&mut nonce_raw)
                .map_err(|e| format!("Failed generating SCRAM client nonce: {e}"))?;
            let nonce = B64_STD.encode(nonce_raw);
            let client_first_bare = format!("n=,r={nonce}");
            let gs2_msg = format!("{gs2_hdr}{client_first_bare}");
            let mut body = Vec::new();
            body.extend_from_slice(mech.as_bytes());
            body.push(0);
            let mlen =
                i32::try_from(gs2_msg.len()).map_err(|_| "SCRAM message too long.".to_string())?;
            body.extend_from_slice(&mlen.to_be_bytes());
            body.extend_from_slice(gs2_msg.as_bytes());
            send_tagged_packet(io, b'p', &[&body])?;
            *auth_state = PgStartupAuthState::SaslInitialSent {
                client_first_bare,
                channel_binding_b64,
            };
            Ok(())
        }
        11 => {
            let prev = std::mem::replace(auth_state, PgStartupAuthState::AwaitingChallenge);
            let PgStartupAuthState::SaslInitialSent {
                client_first_bare,
                channel_binding_b64,
            } = prev
            else {
                return Err("Unexpected PostgreSQL SCRAM server-first challenge.".into());
            };
            let pw = non_empty_pw
                .ok_or_else(|| "PostgreSQL SCRAM-SHA-256 requires DSN password.".to_string())?;
            let server_first = std::str::from_utf8(payload.get(4..).unwrap_or(&[]))
                .map_err(|_| "Non-UTF8 SCRAM server-first message.".to_string())?;
            let (client_final, srv_sig) =
                build_scram_final(&client_first_bare, &channel_binding_b64, server_first, pw)?;
            send_tagged_packet(io, b'p', &[client_final.as_bytes()])?;
            *auth_state = PgStartupAuthState::SaslFinalSent {
                expected_server_sig: srv_sig,
            };
            Ok(())
        }
        12 => {
            let prev = std::mem::replace(auth_state, PgStartupAuthState::AwaitingChallenge);
            let PgStartupAuthState::SaslFinalSent {
                expected_server_sig,
            } = prev
            else {
                return Err("Unexpected SCRAM ServerFinal without client proof.".into());
            };
            let srv_final = std::str::from_utf8(payload.get(4..).unwrap_or(&[]))
                .map_err(|_| "Non-UTF8 SCRAM server-final.".to_string())?;
            verify_scram_server_final(srv_final, &expected_server_sig)?;
            *auth_state = PgStartupAuthState::VerifiedSaslWaitingOk;
            Ok(())
        }
        other => Err(format!("Unsupported PostgreSQL wire auth scheme {other}.")),
    }
}

fn verify_scram_server_final(raw: &str, expected_server_sig: &[u8; 32]) -> Result<(), String> {
    if raw.contains('\0') {
        return Err("PostgreSQL SCRAM server-final contains unexpected NUL byte.".into());
    }
    let mut verifier_b64: Option<&str> = None;
    for part in raw.split(',') {
        if part.is_empty() || !part.contains('=') {
            return Err("Malformed attribute in PostgreSQL SCRAM server-final message.".into());
        }
        if let Some(err_val) = part.strip_prefix("e=") {
            return Err(format!("PostgreSQL SCRAM authentication error: {err_val}"));
        }
        if part.starts_with("m=") {
            return Err(
                "PostgreSQL SCRAM server-final contains unsupported mandatory extension.".into(),
            );
        }
        if let Some(val) = part.strip_prefix("v=") {
            if verifier_b64.is_some() {
                return Err("Duplicate server signature in PostgreSQL SCRAM server-final.".into());
            }
            verifier_b64 = Some(val);
        }
    }
    let b64 = verifier_b64
        .ok_or_else(|| "PostgreSQL SCRAM server-final omitted server signature.".to_string())?;
    let actual_sig = B64_STD
        .decode(b64)
        .map_err(|_| "Invalid base64 in PostgreSQL SCRAM server signature.".to_string())?;
    if !constant_time_eq(&actual_sig, expected_server_sig) {
        return Err("PostgreSQL SCRAM-SHA-256 server signature mismatch.".into());
    }
    Ok(())
}

fn send_startup_packet<IO: Write>(io: &mut IO, user: &str, database: &str) -> Result<(), String> {
    if user.contains('\0') || database.contains('\0') {
        return Err("PostgreSQL startup parameter contains prohibited NUL byte.".into());
    }
    let mut body = Vec::new();
    body.extend_from_slice(&196_608u32.to_be_bytes());
    body.extend_from_slice(b"user\0");
    body.extend_from_slice(user.as_bytes());
    body.push(0);
    body.extend_from_slice(b"database\0");
    body.extend_from_slice(database.as_bytes());
    body.push(0);
    body.extend_from_slice(b"application_name\0grdr-preflight\0\0");
    let total = u32::try_from(body.len().saturating_add(4))
        .map_err(|_| "Startup packet overflow.".to_string())?;
    let total_usize =
        usize::try_from(total).map_err(|_| "Startup packet length out of range.".to_string())?;
    let mut pkt = Vec::with_capacity(total_usize);
    pkt.extend_from_slice(&total.to_be_bytes());
    pkt.extend_from_slice(&body);
    io.write_all(&pkt).map_err(|e| e.to_string())?;
    io.flush().map_err(|e| e.to_string())
}

fn send_tagged_packet<IO: Write>(io: &mut IO, tag: u8, parts: &[&[u8]]) -> Result<(), String> {
    let payload_len: usize = parts.iter().map(|p| p.len()).sum();
    let total = u32::try_from(payload_len.saturating_add(4))
        .map_err(|_| "PG packet overflow.".to_string())?;
    io.write_all(&[tag]).map_err(|e| e.to_string())?;
    io.write_all(&total.to_be_bytes())
        .map_err(|e| e.to_string())?;
    for part in parts {
        io.write_all(part).map_err(|e| e.to_string())?;
    }
    io.flush().map_err(|e| e.to_string())
}

fn read_pg_backend_msg<IO: Read>(
    io: &mut IO,
    max_frame_bytes: usize,
) -> Result<(u8, Vec<u8>), String> {
    let mut hdr = [0u8; 5];
    io.read_exact(&mut hdr)
        .map_err(|e| format!("PG TLS wire read failed: {e}"))?;
    let len_bytes = [
        *hdr.get(1).unwrap_or(&0),
        *hdr.get(2).unwrap_or(&0),
        *hdr.get(3).unwrap_or(&0),
        *hdr.get(4).unwrap_or(&0),
    ];
    let len = usize::try_from(u32::from_be_bytes(len_bytes))
        .map_err(|_| "PG wire backend frame length out of platform bounds.".to_string())?;
    if !(4..=max_frame_bytes).contains(&len) {
        return Err("PG wire backend frame length out of safe bounds.".into());
    }
    let body_len = len.saturating_sub(4);
    let mut body = vec![0u8; body_len];
    io.read_exact(&mut body)
        .map_err(|e| format!("PG TLS payload read failed: {e}"))?;
    Ok((hdr[0], body))
}

fn read_be_i32(buf: &[u8], offset: usize) -> Result<i32, String> {
    let slice = buf
        .get(offset..offset.saturating_add(4))
        .ok_or_else(|| "Truncated PG BE i32.".to_string())?;
    let arr: [u8; 4] = slice
        .try_into()
        .map_err(|_| "Invalid BE i32 slice.".to_string())?;
    Ok(i32::from_be_bytes(arr))
}

fn normalize_scram_password(password: &str) -> Result<Zeroizing<String>, String> {
    if password.is_empty() {
        return Err("SCRAM password cannot be empty.".into());
    }
    let normalized: String = password.nfkc().collect();
    if normalized.chars().any(|c| c == '\0' || c.is_control()) {
        return Err("SCRAM password contains prohibited control character.".into());
    }
    Ok(Zeroizing::new(normalized))
}

fn build_scram_final(
    client_first_bare: &str,
    channel_binding_b64: &str,
    server_first: &str,
    password: &str,
) -> Result<(String, Zeroizing<[u8; 32]>), String> {
    let mut srv_nonce: Option<&str> = None;
    let mut salt_b64: Option<&str> = None;
    let mut iters: Option<u32> = None;
    for part in server_first.split(',') {
        if part.is_empty() || !part.contains('=') || part.starts_with("m=") {
            return Err("Invalid or unsupported SCRAM server-first attribute.".into());
        }
        if let Some(v) = part.strip_prefix("r=") {
            if srv_nonce.replace(v).is_some() {
                return Err("Duplicate nonce in SCRAM server-first.".into());
            }
        } else if let Some(v) = part.strip_prefix("s=") {
            if salt_b64.replace(v).is_some() {
                return Err("Duplicate salt in SCRAM server-first.".into());
            }
        } else if let Some(v) = part.strip_prefix("i=")
            && iters
                .replace(
                    v.parse::<u32>()
                        .map_err(|_| "Invalid SCRAM iterations.".to_string())?,
                )
                .is_some()
        {
            return Err("Duplicate iteration count in SCRAM server-first.".into());
        }
    }
    let srv_nonce = srv_nonce.ok_or_else(|| "Missing SCRAM server nonce.".to_string())?;
    let salt_raw = salt_b64.ok_or_else(|| "Missing SCRAM server salt.".to_string())?;
    let iters = iters.ok_or_else(|| "Missing SCRAM iteration count.".to_string())?;
    let client_nonce = client_first_bare
        .strip_prefix("n=,r=")
        .ok_or_else(|| "Invalid SCRAM client nonce.".to_string())?;
    let Some(suffix) = srv_nonce.strip_prefix(client_nonce) else {
        return Err("Invalid SCRAM server nonce prefix.".into());
    };
    if suffix.len() < MIN_SERVER_NONCE_SUFFIX_LEN
        || !srv_nonce.bytes().all(|b| b.is_ascii_graphic() && b != b',')
        || !(MIN_SCRAM_ITERATIONS..=MAX_SCRAM_ITERATIONS).contains(&iters)
    {
        return Err("Invalid SCRAM server challenge parameters.".into());
    }
    let salt = B64_STD
        .decode(salt_raw.as_bytes())
        .map_err(|_| "Invalid SCRAM base64 salt.".to_string())?;
    if salt.is_empty() {
        return Err("SCRAM server salt cannot be empty.".into());
    }
    let normalized_pw = normalize_scram_password(password)?;
    let hi = pbkdf2_hmac_sha256(normalized_pw.as_bytes(), &salt, iters)
        .map_err(|_| "SCRAM PBKDF2 derivation failed.".to_string())?;
    let client_key = Zeroizing::new(hmac_sha256(&*hi, b"Client Key"));
    let stored_key = Zeroizing::new(sha256_digest(&*client_key));
    let server_key = Zeroizing::new(hmac_sha256(&*hi, b"Server Key"));
    let client_final_without_proof = format!("c={channel_binding_b64},r={srv_nonce}");
    let auth_msg = format!("{client_first_bare},{server_first},{client_final_without_proof}");
    let client_sig = Zeroizing::new(hmac_sha256(&*stored_key, auth_msg.as_bytes()));
    let mut client_proof = Zeroizing::new([0u8; 32]);
    for ((dst, ck), cs) in client_proof
        .iter_mut()
        .zip(client_key.iter())
        .zip(client_sig.iter())
    {
        *dst = *ck ^ *cs;
    }
    let server_sig = Zeroizing::new(hmac_sha256(&*server_key, auth_msg.as_bytes()));
    let proof_b64 = B64_STD.encode(*client_proof);
    Ok((
        format!("{client_final_without_proof},p={proof_b64}"),
        server_sig,
    ))
}

#[cfg(test)]
pub(crate) fn query_pg_epoch_over_io<IO: std::io::Read + std::io::Write>(
    io: &mut IO,
    user: &str,
    database: &str,
    password: Option<&str>,
    thresholds: &PreflightThresholds,
) -> Result<i64, String> {
    authenticate_pg(io, user, database, password, None, thresholds)?;
    query_pg_epoch(io, thresholds)
}

#[cfg(test)]
mod tests {
    use super::{
        B64_STD, build_scram_final, normalize_scram_password, query_pg_epoch_over_io,
        query_pg_rows, verify_scram_server_final,
    };
    use crate::server_preflight::probe_types::load_preflight_thresholds;
    use base64::Engine as _;
    use grdr_crypto::{encode_lower_hex, fill_random};
    use std::collections::VecDeque;
    use std::io::{Read, Result as IoResult, Write};

    struct ScriptedPgIo {
        responses: VecDeque<Vec<u8>>,
        outbound: Vec<u8>,
    }

    impl ScriptedPgIo {
        fn new(chunks: Vec<Vec<u8>>) -> Self {
            Self {
                responses: chunks.into_iter().collect(),
                outbound: Vec::new(),
            }
        }
    }

    impl Read for ScriptedPgIo {
        fn read(&mut self, buf: &mut [u8]) -> IoResult<usize> {
            while let Some(front) = self.responses.front_mut() {
                if front.is_empty() {
                    self.responses.pop_front();
                    continue;
                }
                let take = front.len().min(buf.len());
                buf[..take].copy_from_slice(&front[..take]);
                front.drain(..take);
                return Ok(take);
            }
            Ok(0)
        }
    }

    impl Write for ScriptedPgIo {
        fn write(&mut self, buf: &[u8]) -> IoResult<usize> {
            self.outbound.extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> IoResult<()> {
            Ok(())
        }
    }

    fn pg_frame(tag: u8, body: &[u8]) -> Vec<u8> {
        let len = u32::try_from(body.len() + 4).unwrap();
        let mut out = vec![tag];
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(body);
        out
    }

    fn pg_auth_i32(code: i32, extra: &[u8]) -> Vec<u8> {
        let mut body = code.to_be_bytes().to_vec();
        body.extend_from_slice(extra);
        pg_frame(b'R', &body)
    }

    #[test]
    fn scram_sha256_matches_rfc7677_and_validates_nfkc_and_nul_safety() {
        let client_first_bare = "n=,r=rOprNGfwEbeRWgbNEkqO";
        let server_first = "r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096";
        let rfc_pw = ["pen", "cil"].concat();
        let (final_msg, srv_sig) =
            build_scram_final(client_first_bare, "biws", server_first, &rfc_pw).unwrap();
        assert_eq!(
            final_msg,
            "c=biws,r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,p=qvT2SWdEH5Q06albL+hjSYuUhCG7VndFyzIb7CK4n9k="
        );
        assert_eq!(
            B64_STD.encode(*srv_sig),
            "3HO6Qt1M4MKJrmlKaoOqLAI0/0TV0HZe7J9H3MBtSOg="
        );
        let nfkc_input: String = std::iter::once(0x212Bu32)
            .filter_map(char::from_u32)
            .collect();
        let expected_nfkc: String = std::iter::once(0x00C5u32)
            .filter_map(char::from_u32)
            .collect();
        assert_eq!(
            normalize_scram_password(&nfkc_input).unwrap().as_str(),
            expected_nfkc.as_str()
        );
        assert!(verify_scram_server_final("v=abc=\0", &srv_sig).is_err());

        let mut rand_raw = [0u8; 16];
        fill_random(&mut rand_raw).unwrap();
        let rand_pw = encode_lower_hex(&rand_raw);
        for bad in [
            "r=wrongnonce,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096",
            "r=rOprNGfwEbeRWgbNEkqO,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096",
            "r=rOprNGfwEbeRWgbNEkqO%srvextra,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=2048",
            "r=rOprNGfwEbeRWgbNEkqO%srvextra,s=,i=4096",
            "m=crit,r=rOprNGfwEbeRWgbNEkqO%srvextra,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096",
            "r=rOprNGfwEbeRWgbNEkqO%a,r=rOprNGfwEbeRWgbNEkqO%b,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096",
        ] {
            assert!(
                build_scram_final(client_first_bare, "biws", bad, &rand_pw).is_err(),
                "expected rejection for `{bad}`"
            );
        }
    }

    #[test]
    fn pg_wire_auth_state_machine_enforces_scram_downgrades_and_nul() {
        let thresholds = load_preflight_thresholds().unwrap();
        let mut rand_pw = [0u8; 16];
        fill_random(&mut rand_pw).unwrap();
        let pw = encode_lower_hex(&rand_pw);

        let mut cleartext = ScriptedPgIo::new(vec![pg_auth_i32(3, &[])]);
        let err =
            query_pg_epoch_over_io(&mut cleartext, "grdr", "guardrails", Some(&pw), &thresholds)
                .unwrap_err();
        assert!(err.contains("cleartext"), "unexpected err: {err}");

        let mut nul_user = ScriptedPgIo::new(vec![]);
        assert!(
            query_pg_epoch_over_io(
                &mut nul_user,
                "grdr\0x",
                "guardrails",
                Some(&pw),
                &thresholds
            )
            .is_err()
        );

        let mut skipped_auth = ScriptedPgIo::new(vec![pg_auth_i32(0, &[]), pg_frame(b'Z', b"I")]);
        let err = query_pg_epoch_over_io(
            &mut skipped_auth,
            "grdr",
            "guardrails",
            Some(&pw),
            &thresholds,
        )
        .unwrap_err();
        assert!(err.contains("skipped SCRAM"), "unexpected err: {err}");

        let mut mid_switch = ScriptedPgIo::new(vec![
            pg_auth_i32(10, b"SCRAM-SHA-256\0\0"),
            pg_auth_i32(3, &[]),
        ]);
        assert!(
            query_pg_epoch_over_io(
                &mut mid_switch,
                "grdr",
                "guardrails",
                Some(&pw),
                &thresholds
            )
            .is_err()
        );
    }

    #[test]
    fn query_pg_rows_supports_many_rows_and_bounds_control_frames() {
        let thresholds = load_preflight_thresholds().unwrap();
        let make_row = || {
            let body = vec![0u8, 1, 0, 0, 0, 1, b'1'];
            pg_frame(b'D', &body)
        };

        let mut many_rows_frames = Vec::new();
        for _ in 0..80 {
            many_rows_frames.push(make_row());
        }
        many_rows_frames.push(pg_frame(b'C', b"SELECT 80\0"));
        many_rows_frames.push(pg_frame(b'Z', b"I"));
        let mut ok_io = ScriptedPgIo::new(many_rows_frames);
        let rows = query_pg_rows(&mut ok_io, "SELECT 1", &thresholds).unwrap();
        assert_eq!(rows.len(), 80);

        let mut too_many_ctrl = Vec::new();
        for _ in 0..=thresholds.max_pg_frames {
            too_many_ctrl.push(pg_frame(b'N', b"Snotice\0\0"));
        }
        too_many_ctrl.push(pg_frame(b'Z', b"I"));
        let mut bad_ctrl_io = ScriptedPgIo::new(too_many_ctrl);
        assert!(query_pg_rows(&mut bad_ctrl_io, "SELECT 1", &thresholds).is_err());

        let mut capped = thresholds.clone();
        capped.max_pg_query_rows = 3;
        let mut too_many_rows = ScriptedPgIo::new(vec![
            make_row(),
            make_row(),
            make_row(),
            make_row(),
            pg_frame(b'Z', b"I"),
        ]);
        assert!(query_pg_rows(&mut too_many_rows, "SELECT 1", &capped).is_err());
    }
}

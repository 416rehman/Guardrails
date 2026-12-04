// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#![deny(clippy::arithmetic_side_effects)]

use std::error::Error;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, TcpListener};
use std::sync::Arc;
use std::thread::JoinHandle;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use grdr_crypto::{SigningKeypair, sha256_hex};
use grdr_os_clock::SystemClock;
use grdr_peer_os::fs_open::{OpenNofollowAccess, create_private_dir_all, open_nofollow_file};
use grdr_wire::messages::UplinkCommandFrame;
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, UnixTime};
use rustls::server::WebPkiClientVerifier;
use rustls::sign::SigningKey;
use rustls::{
    ProtocolVersion, RootCertStore, ServerConfig, ServerConnection, SignatureScheme, StreamOwned,
};

use grdr_uplink::allowlist::AllowEntry;
use grdr_uplink::auth::{
    EphemeralTransportSigner, FleetTrustAnchor, OutboundAuth, TransportKeyCertificate,
};
use grdr_uplink::dialer::{
    DialPurpose, DialTarget, Dialer, NetworkMode, ProxyCredentialKind, ProxyResolver, ProxyScheme,
    ProxySelection, ResolvedProxy, SystemProxyResolver,
};
use grdr_uplink::error::UplinkError;
use grdr_uplink::proxy_resolver::{
    ProxyAuthHeader, parse_pac_directive_list, parse_scutil_proxy_output,
    parse_windows_proxy_server, parse_winhttp_binary_settings,
};
use grdr_uplink::tls_pin::{
    ClientIdentity, FipsTlsMode, TlsPinPolicy, TlsTransportOptions, TlsVersionPolicy,
    extract_x509_spki_sha256_hex,
};
use grdr_uplink::worker::{UplinkWorkerConfig, UplinkWorkerState};
use grdr_uplink::zstd_codec::{
    RequestCompression, decode_http_response_body, decode_zstd_frame, encode_zstd_frame,
};

type TestResult = Result<(), Box<dyn Error>>;
type SignerPair = Result<(Vec<u8>, Arc<dyn SigningKey>), Box<dyn Error>>;
type TlsServerSpawn = Result<
    (
        u16,
        JoinHandle<Result<(Option<ProtocolVersion>, Option<rustls::NamedGroup>), String>>,
    ),
    Box<dyn Error>,
>;
type PlainServerSpawn = Result<(u16, JoinHandle<Result<(), String>>), Box<dyn Error>>;

const OK_RESPONSE: &[u8] = b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok";
const ROOT_SEED: [u8; 32] = [0x11; 32];
const SERVER_LEAF_SEED: [u8; 32] = [0x22; 32];
const CLIENT_LEAF_SEED: [u8; 32] = [0x33; 32];

fn check(cond: bool, msg: &str) -> TestResult {
    if !cond {
        return Err(msg.into());
    }
    Ok(())
}

fn der_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    if body.len() < 0x80 {
        out.push(u8::try_from(body.len()).unwrap_or(0));
    } else {
        let len_bytes = (body.len() as u32).to_be_bytes();
        let trimmed: Vec<u8> = len_bytes.into_iter().skip_while(|&b| b == 0).collect();
        out.push(0x80 | u8::try_from(trimmed.len()).unwrap_or(1));
        out.extend_from_slice(&trimmed);
    }
    out.extend_from_slice(body);
    out
}

fn der_bit_string(unused_bits: u8, payload: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(payload.len().saturating_add(1));
    body.push(unused_bits);
    body.extend_from_slice(payload);
    der_tlv(0x03, &body)
}

fn ed25519_alg_id() -> Vec<u8> {
    // OID 1.3.101.112 (Ed25519), no parameters per RFC 8410.
    der_tlv(0x30, &[0x06, 0x03, 0x2B, 0x65, 0x70])
}

fn pkcs8_ed25519_der(seed: [u8; 32]) -> Vec<u8> {
    let mut der = Vec::with_capacity(48);
    der.extend_from_slice(&[
        0x30, 0x2E, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x70, 0x04, 0x22, 0x04,
        0x20,
    ]);
    der.extend_from_slice(&seed);
    der
}

fn load_ed25519_signer(seed: [u8; 32]) -> SignerPair {
    let key_der = pkcs8_ed25519_der(seed);
    let parsed = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_der.clone()));
    let signing_key = rustls::crypto::aws_lc_rs::default_provider()
        .key_provider
        .load_private_key(parsed)?;
    Ok((key_der, signing_key))
}

fn x509_cn_name(cn: &str) -> Vec<u8> {
    let cn_oid = [0x06, 0x03, 0x55, 0x04, 0x03];
    let mut atv = Vec::new();
    atv.extend_from_slice(&cn_oid);
    atv.extend_from_slice(&der_tlv(0x0C, cn.as_bytes()));
    let rdn = der_tlv(0x31, &der_tlv(0x30, &atv));
    der_tlv(0x30, &rdn)
}

fn x509_validity() -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&der_tlv(0x17, b"200101000000Z"));
    body.extend_from_slice(&der_tlv(0x17, b"400101000000Z"));
    der_tlv(0x30, &body)
}

fn x509_extension(oid_bytes: &[u8], critical: bool, value_der: &[u8]) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&der_tlv(0x06, oid_bytes));
    if critical {
        body.extend_from_slice(&der_tlv(0x01, &[0xFF]));
    }
    body.extend_from_slice(&der_tlv(0x04, value_der));
    der_tlv(0x30, &body)
}

fn finish_signed_der(
    issuer: &Arc<dyn SigningKey>,
    tbs_der: Vec<u8>,
) -> Result<Vec<u8>, Box<dyn Error>> {
    let signer = issuer
        .choose_scheme(&[SignatureScheme::ED25519])
        .ok_or("ed25519 signing scheme unavailable")?;
    let sig = signer.sign(&tbs_der)?;
    let mut outer = Vec::new();
    outer.extend_from_slice(&tbs_der);
    outer.extend_from_slice(&ed25519_alg_id());
    outer.extend_from_slice(&der_bit_string(0, &sig));
    Ok(der_tlv(0x30, &outer))
}

fn build_test_ca_cert(
    cn: &str,
    ca_key: &Arc<dyn SigningKey>,
) -> Result<(Vec<u8>, Vec<u8>), Box<dyn Error>> {
    let spki = ca_key.public_key().ok_or("CA signing key missing SPKI")?;
    let issuer_name = x509_cn_name(cn);
    let bc = x509_extension(
        &[0x55, 0x1D, 0x13],
        true,
        &der_tlv(0x30, &[0x01, 0x01, 0xFF]),
    );
    let ku = x509_extension(&[0x55, 0x1D, 0x0F], true, &der_bit_string(1, &[0x06]));
    let mut exts = Vec::new();
    exts.extend_from_slice(&bc);
    exts.extend_from_slice(&ku);

    let mut tbs = Vec::new();
    tbs.extend_from_slice(&der_tlv(0xA0, &[0x02, 0x01, 0x02]));
    tbs.extend_from_slice(&der_tlv(0x02, &[0x01]));
    tbs.extend_from_slice(&ed25519_alg_id());
    tbs.extend_from_slice(&issuer_name);
    tbs.extend_from_slice(&x509_validity());
    tbs.extend_from_slice(&issuer_name);
    tbs.extend_from_slice(spki.as_ref());
    tbs.extend_from_slice(&der_tlv(0xA3, &der_tlv(0x30, &exts)));
    let cert_der = finish_signed_der(ca_key, der_tlv(0x30, &tbs))?;
    Ok((cert_der, issuer_name))
}

fn build_test_intermediate_ca_cert(
    serial: u8,
    cn: &str,
    issuer_name: &[u8],
    ca_key: &Arc<dyn SigningKey>,
    inter_key: &Arc<dyn SigningKey>,
) -> Result<(Vec<u8>, Vec<u8>), Box<dyn Error>> {
    let spki = inter_key
        .public_key()
        .ok_or("intermediate CA key missing SPKI")?;
    let subj_name = x509_cn_name(cn);
    let bc = x509_extension(
        &[0x55, 0x1D, 0x13],
        true,
        &der_tlv(0x30, &[0x01, 0x01, 0xFF]),
    );
    let ku = x509_extension(&[0x55, 0x1D, 0x0F], true, &der_bit_string(1, &[0x06]));
    let mut exts = Vec::new();
    exts.extend_from_slice(&bc);
    exts.extend_from_slice(&ku);

    let mut tbs = Vec::new();
    tbs.extend_from_slice(&der_tlv(0xA0, &[0x02, 0x01, 0x02]));
    tbs.extend_from_slice(&der_tlv(0x02, &[serial]));
    tbs.extend_from_slice(&ed25519_alg_id());
    tbs.extend_from_slice(issuer_name);
    tbs.extend_from_slice(&x509_validity());
    tbs.extend_from_slice(&subj_name);
    tbs.extend_from_slice(spki.as_ref());
    tbs.extend_from_slice(&der_tlv(0xA3, &der_tlv(0x30, &exts)));
    let cert_der = finish_signed_der(ca_key, der_tlv(0x30, &tbs))?;
    Ok((cert_der, subj_name))
}

fn build_test_leaf_cert(
    serial: u8,
    cn: &str,
    issuer_name: &[u8],
    ca_key: &Arc<dyn SigningKey>,
    leaf_key: &Arc<dyn SigningKey>,
    is_client_auth: bool,
) -> Result<Vec<u8>, Box<dyn Error>> {
    let spki = leaf_key
        .public_key()
        .ok_or("leaf signing key missing SPKI")?;
    let bc = x509_extension(&[0x55, 0x1D, 0x13], true, &der_tlv(0x30, &[]));
    let ku = x509_extension(&[0x55, 0x1D, 0x0F], true, &der_bit_string(7, &[0x80]));
    let eku_oid: &[u8] = if is_client_auth {
        &[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x02]
    } else {
        &[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01]
    };
    let eku = x509_extension(
        &[0x55, 0x1D, 0x25],
        false,
        &der_tlv(0x30, &der_tlv(0x06, eku_oid)),
    );
    let mut san_items = Vec::new();
    san_items.extend_from_slice(&der_tlv(0x82, b"localhost"));
    san_items.extend_from_slice(&der_tlv(0x87, &[127, 0, 0, 1]));
    let san = x509_extension(&[0x55, 0x1D, 0x11], false, &der_tlv(0x30, &san_items));

    let mut exts = Vec::new();
    exts.extend_from_slice(&bc);
    exts.extend_from_slice(&ku);
    exts.extend_from_slice(&eku);
    if !is_client_auth {
        exts.extend_from_slice(&san);
    }

    let mut tbs = Vec::new();
    tbs.extend_from_slice(&der_tlv(0xA0, &[0x02, 0x01, 0x02]));
    tbs.extend_from_slice(&der_tlv(0x02, &[serial]));
    tbs.extend_from_slice(&ed25519_alg_id());
    tbs.extend_from_slice(issuer_name);
    tbs.extend_from_slice(&x509_validity());
    tbs.extend_from_slice(&x509_cn_name(cn));
    tbs.extend_from_slice(spki.as_ref());
    tbs.extend_from_slice(&der_tlv(0xA3, &der_tlv(0x30, &exts)));
    finish_signed_der(ca_key, der_tlv(0x30, &tbs))
}

fn build_test_v2_crl(
    issuer_name: &[u8],
    ca_key: &Arc<dyn SigningKey>,
    revoked_serial: u8,
) -> Result<Vec<u8>, Box<dyn Error>> {
    let mut revoked_entry = Vec::new();
    revoked_entry.extend_from_slice(&der_tlv(0x02, &[revoked_serial]));
    revoked_entry.extend_from_slice(&der_tlv(0x17, b"210101000000Z"));
    let revoked_seq = der_tlv(0x30, &der_tlv(0x30, &revoked_entry));

    let crl_number_ext = x509_extension(&[0x55, 0x1D, 0x14], false, &der_tlv(0x02, &[0x01]));
    let crl_exts = der_tlv(0xA0, &der_tlv(0x30, &crl_number_ext));

    let mut tbs = Vec::new();
    tbs.extend_from_slice(&der_tlv(0x02, &[0x01]));
    tbs.extend_from_slice(&ed25519_alg_id());
    tbs.extend_from_slice(issuer_name);
    tbs.extend_from_slice(&der_tlv(0x17, b"200101000000Z"));
    tbs.extend_from_slice(&der_tlv(0x17, b"400101000000Z"));
    tbs.extend_from_slice(&revoked_seq);
    tbs.extend_from_slice(&crl_exts);
    finish_signed_der(ca_key, der_tlv(0x30, &tbs))
}

fn pem_wrap(label: &str, der: &[u8]) -> Vec<u8> {
    let b64 = STANDARD.encode(der);
    format!("-----BEGIN {label}-----\n{b64}\n-----END {label}-----\n").into_bytes()
}

#[test]
fn transport_cert_ed25519_signature_rejects_forgery_and_wrong_device_key() {
    let res = run_transport_cert_sig_tests();
    assert!(res.is_ok(), "transport cert signature test failed: {res:?}");
}

fn run_transport_cert_sig_tests() -> TestResult {
    let device_kp = SigningKeypair::generate()?;
    let rogue_device_kp = SigningKeypair::generate()?;
    let transport_kp = SigningKeypair::generate()?;
    let now_s = 1_760_000_000i64;

    let cert = TransportKeyCertificate::issue(
        &device_kp,
        "dev-sig-1",
        "dep-sig-1",
        &transport_kp,
        now_s.saturating_sub(60),
        3_600,
    )?;
    cert.validate(Some(now_s))?;
    cert.validate_against_device_key(&device_kp.public_key_b64(), Some(now_s))?;

    // Corrupt a byte while preserving 64-byte raw signature length.
    let mut raw_sig = STANDARD.decode(&cert.device_signature_b64)?;
    if let Some(first) = raw_sig.first_mut() {
        *first ^= 0xFF;
    }
    let mut forged_sig_cert = cert.clone();
    forged_sig_cert.device_signature_b64 = STANDARD.encode(raw_sig);
    check(
        matches!(
            forged_sig_cert.validate(Some(now_s)),
            Err(grdr_wire::WireError::Crypto(_))
        ),
        "corrupted 64-byte Ed25519 signature must be rejected",
    )?;

    // Mutate payload field without re-signing.
    let mut tampered_field = cert.clone();
    tampered_field.deployment_id = "dep-hijacked".to_string();
    check(
        matches!(
            tampered_field.validate(Some(now_s)),
            Err(grdr_wire::WireError::Crypto(_))
        ),
        "tampered transport cert payload must fail Ed25519 verification",
    )?;

    // Re-signed by rogue device key must fail binding check against enrolled device key.
    let rogue_cert = TransportKeyCertificate::issue(
        &rogue_device_kp,
        "dev-sig-1",
        "dep-sig-1",
        &transport_kp,
        now_s.saturating_sub(60),
        3_600,
    )?;
    check(
        matches!(
            rogue_cert.validate_against_device_key(&device_kp.public_key_b64(), Some(now_s)),
            Err(grdr_wire::WireError::Crypto(_))
        ),
        "cert signed by rogue device key must fail validate_against_device_key",
    )?;
    check(
        matches!(
            EphemeralTransportSigner::new_verified_against_device(
                SigningKeypair::from_seed_b64(&transport_kp.seed_b64())?,
                rogue_cert,
                &device_kp.public_key_b64(),
                now_s,
            ),
            Err(UplinkError::CertificateInvalid { .. })
        ),
        "signer bound to enrolled device key must reject rogue cert",
    )?;

    // Verify weak small-order Ed25519 keys, expired signer cert, whitespace padding, and overflow fail.
    for weak_bytes in [[0u8; 32], {
        let mut pts = [0u8; 32];
        if let Some(first) = pts.first_mut() {
            *first = 1;
        }
        pts
    }] {
        let weak_b64 = STANDARD.encode(weak_bytes);
        let mut weak_dev = cert.clone();
        weak_dev.device_public_key_b64 = weak_b64.clone();
        check(
            matches!(
                weak_dev.validate(Some(now_s)),
                Err(grdr_wire::WireError::Crypto(_))
            ),
            "weak/small-order device_public_key_b64 must fail validation",
        )?;
        let mut weak_tr = cert.clone();
        weak_tr.transport_public_key_b64 = weak_b64;
        check(
            matches!(
                weak_tr.validate(Some(now_s)),
                Err(grdr_wire::WireError::Crypto(_))
            ),
            "weak/small-order transport_public_key_b64 must fail validation",
        )?;
    }

    let mut padded = cert.clone();
    padded.device_signature_b64 = format!(" {} ", padded.device_signature_b64);
    check(
        matches!(
            padded.validate(Some(now_s)),
            Err(grdr_wire::WireError::Crypto(_))
        ),
        "untrimmed signature whitespace must be rejected",
    )?;

    check(
        matches!(
            TransportKeyCertificate::issue(
                &device_kp,
                "dev-sig-1",
                "dep-sig-1",
                &transport_kp,
                i64::MAX - 10,
                60,
            ),
            Err(grdr_wire::WireError::Crypto(_))
        ),
        "timestamp overflow in cert issue must be rejected cleanly",
    )?;

    check(
        matches!(
            EphemeralTransportSigner::new_verified_against_device(
                SigningKeypair::from_seed_b64(&transport_kp.seed_b64())?,
                cert,
                &device_kp.public_key_b64(),
                now_s.saturating_add(10_000),
            ),
            Err(UplinkError::CertificateInvalid { .. })
        ),
        "expired transport cert must fail signer construction",
    )?;

    Ok(())
}

#[test]
fn outbound_auth_from_verified_file_enforces_protected_flag() {
    let res = run_outbound_auth_file_test();
    assert!(res.is_ok(), "outbound auth file test failed: {res:?}");
}

struct AuthTestDir(std::path::PathBuf);

impl AuthTestDir {
    fn base_candidates() -> Vec<std::path::PathBuf> {
        let mut candidates = Vec::new();
        if let Some(target_tmp) =
            option_env!("CARGO_TARGET_TMPDIR").filter(|s| !s.trim().is_empty())
        {
            candidates.push(std::path::PathBuf::from(target_tmp));
        }
        #[cfg(unix)]
        {
            for key in ["HOME", "XDG_RUNTIME_DIR"] {
                if let Some(val) = std::env::var_os(key).filter(|v| !v.is_empty()) {
                    candidates.push(std::path::PathBuf::from(val));
                }
            }
        }
        #[cfg(not(unix))]
        {
            for key in ["LOCALAPPDATA", "USERPROFILE"] {
                if let Some(val) = std::env::var_os(key).filter(|v| !v.is_empty()) {
                    candidates.push(std::path::PathBuf::from(val));
                }
            }
            candidates.push(std::env::temp_dir());
        }
        candidates
    }

    fn create() -> Result<Self, Box<dyn Error>> {
        let mut last_err: Option<Box<dyn Error>> = None;
        for raw_base in Self::base_candidates() {
            #[cfg(unix)]
            let base = {
                if let Err(err) = std::fs::create_dir_all(&raw_base) {
                    last_err = Some(err.into());
                    continue;
                }
                // Resolve symlinks (such as /var -> /private/var on macOS) before ancestor checks.
                match std::fs::canonicalize(&raw_base) {
                    Ok(canon) => canon,
                    Err(err) => {
                        last_err = Some(err.into());
                        continue;
                    }
                }
            };
            #[cfg(not(unix))]
            let base = raw_base;

            let candidate = base.join(format!("grdr-auth-dir-{}", uuid::Uuid::now_v7()));
            match create_private_dir_all(&candidate) {
                Ok(_) => return Ok(Self(candidate)),
                Err(err) => {
                    let _ = std::fs::remove_dir_all(&candidate);
                    last_err = Some(err.into());
                }
            }
        }
        Err(last_err.unwrap_or_else(|| "no trusted parent directory for auth file test".into()))
    }
}

impl Drop for AuthTestDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn run_outbound_auth_file_test() -> TestResult {
    let scratch = AuthTestDir::create()?;
    let dir = &scratch.0;
    let path = dir.join("auth.json");
    let body = serde_json::json!({
        "bearer_token": "tok-bearer-123",
        "enroll_token": "tok-enroll-456"
    });
    {
        let mut f = open_nofollow_file(&path, OpenNofollowAccess::TruncateCreate, 0o600)?;
        f.write_all(body.to_string().as_bytes())?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
        }
    }

    let std_loaded = OutboundAuth::from_verified_file(&path, false)?;
    check(
        std_loaded.bearer_token.as_deref() == Some("tok-bearer-123"),
        "standard mode loads valid auth file",
    )?;

    #[cfg(unix)]
    {
        let uid_is_root =
            grdr_peer_os::unix_peer::current_effective_ids().is_some_and(|(uid, _)| uid == 0);
        if !uid_is_root {
            check(
                matches!(
                    OutboundAuth::from_verified_file(&path, true),
                    Err(UplinkError::InvalidEndpoint { .. })
                ),
                "protected mode rejects non-root auth file on Unix",
            )?;
        }
    }
    #[cfg(windows)]
    {
        let is_elevated_admin = grdr_peer_os::windows_pid_is_elevated_admin(std::process::id())?;
        if !is_elevated_admin {
            let protected_res = OutboundAuth::from_verified_file(&path, true);
            check(
                matches!(protected_res, Err(UplinkError::InvalidEndpoint { .. })),
                "protected mode rejects non-admin user-created auth file on Windows",
            )?;
        }

        let permissive_path = dir.join("permissive-auth.json");
        {
            let mut f =
                open_nofollow_file(&permissive_path, OpenNofollowAccess::TruncateCreate, 0o600)?;
            f.write_all(body.to_string().as_bytes())?;
        }
        let sys_dir = grdr_peer_os::windows_system_directory()?;
        let icacls = std::path::PathBuf::from(sys_dir).join("icacls.exe");
        let grant_out = std::process::Command::new(&icacls)
            .arg(&permissive_path)
            .args(["/grant", "*S-1-5-32-545:(R)"])
            .output()?;
        if !grant_out.status.success() {
            return Err(format!(
                "icacls failed granting Users read on permissive test file: {}",
                String::from_utf8_lossy(&grant_out.stderr)
            )
            .into());
        }
        check(
            matches!(
                OutboundAuth::from_verified_file(&permissive_path, true),
                Err(UplinkError::InvalidEndpoint { .. })
            ),
            "protected mode must reject auth file granting Users access on Windows",
        )?;
        check(
            matches!(
                OutboundAuth::from_verified_file(&permissive_path, false),
                Err(UplinkError::InvalidEndpoint { .. })
            ),
            "standard mode must reject auth file granting Users access on Windows",
        )?;
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644))?;
        check(
            matches!(
                OutboundAuth::from_verified_file(&path, false),
                Err(UplinkError::InvalidEndpoint { .. })
            ),
            "world-readable 0644 auth file must be rejected in standard mode on Unix",
        )?;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;

        let symlink_path = dir.join("auth-link.json");
        std::os::unix::fs::symlink(&path, &symlink_path)?;
        check(
            matches!(
                OutboundAuth::from_verified_file(&symlink_path, false),
                Err(UplinkError::InvalidEndpoint { .. })
            ),
            "symlinked auth file must be rejected on Unix",
        )?;
    }

    let oversized_path = dir.join("oversized-auth.json");
    {
        use std::io::Write as _;
        let mut f = open_nofollow_file(&oversized_path, OpenNofollowAccess::TruncateCreate, 0o600)?;
        let big = format!("{{\"bearer_token\":\"{}\"}}", "x".repeat(70_000));
        f.write_all(big.as_bytes())?;
    }
    check(
        matches!(
            OutboundAuth::from_verified_file(&oversized_path, false),
            Err(UplinkError::InvalidEndpoint { .. })
        ),
        "oversized auth file exceeding limits.toml credential cap must be rejected",
    )?;

    // Verify UplinkWorkerState with protected=true rejects TLS 1.2 fallback, unpinned server_url,
    // and runtime IPC check_in/flush_spool attempts without startup pinned anchor and SPKI pins.
    let worker_stage = dir.join("worker-stage");
    create_private_dir_all(&worker_stage)?;
    let clock = SystemClock::new();
    check(
        UplinkWorkerState::with_config(
            worker_stage.clone(),
            UplinkWorkerConfig {
                protected: true,
                tls_options: TlsTransportOptions {
                    version_policy: TlsVersionPolicy::AllowTls12FallbackWhenUnpinned,
                    ..TlsTransportOptions::default()
                },
                ..UplinkWorkerConfig::default()
            },
            &clock,
        )
        .is_err(),
        "protected UplinkWorkerState must refuse AllowTls12FallbackWhenUnpinned",
    )?;
    check(
        UplinkWorkerState::with_config(
            worker_stage.clone(),
            UplinkWorkerConfig {
                protected: true,
                server_url: Some("https://fleet.example.com".to_string()),
                ..UplinkWorkerConfig::default()
            },
            &clock,
        )
        .is_err(),
        "protected UplinkWorkerState with server_url must refuse missing anchor/pins",
    )?;
    let mut protected_no_srv = UplinkWorkerState::with_config(
        worker_stage,
        UplinkWorkerConfig {
            device_id: "dev-protected".to_string(),
            protected: true,
            outbound_auth: std_loaded,
            ..UplinkWorkerConfig::default()
        },
        &clock,
    )?;
    let checkin_ev = protected_no_srv.handle_command(
        &UplinkCommandFrame {
            command_id: "prot-checkin".to_string(),
            action: "check_in".to_string(),
            lane: "decision".to_string(),
            seq_hint: 0,
            payload: br#"{"server_url":"https://fleet.example.com","spki_pins":["aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"]}"#.to_vec(),
        },
        &clock,
    );
    check(
        checkin_ev.degraded_reason.contains("GRDR-UPLINK-0006")
            && checkin_ev.degraded_reason.contains("protected profile"),
        "protected worker started without pins must refuse runtime IPC check_in even with directive spki_pins",
    )?;
    let rec_hash = sha256_hex(b"{}");
    let flush_payload = format!(
        r#"{{"server_url":"https://fleet.example.com","records":[{{"seq":1,"entry_hash_hex":"{rec_hash}","payload":[123,125]}}]}}"#
    );
    let flush_ev = protected_no_srv.handle_command(
        &UplinkCommandFrame {
            command_id: "prot-flush".to_string(),
            action: "flush_spool".to_string(),
            lane: "decision".to_string(),
            seq_hint: 1,
            payload: flush_payload.into_bytes(),
        },
        &clock,
    );
    check(
        flush_ev.degraded_reason.contains("GRDR-UPLINK-0006")
            && flush_ev.degraded_reason.contains("protected profile"),
        "protected worker started without pins must refuse runtime IPC flush_spool with server_url",
    )?;

    let fleet_kp = SigningKeypair::generate()?;
    let mut keys = std::collections::BTreeMap::new();
    keys.insert(fleet_kp.key_id().to_string(), fleet_kp.public_key_b64());
    let pinned_stage = dir.join("worker-stage-pinned");
    create_private_dir_all(&pinned_stage)?;
    let mut protected_pinned = UplinkWorkerState::with_config(
        pinned_stage,
        UplinkWorkerConfig {
            device_id: "dev-protected-pinned".to_string(),
            server_url: Some("https://fleet.example.com".to_string()),
            protected: true,
            pinned_anchor: Some(FleetTrustAnchor {
                deployment_id: "dep-prot-1".to_string(),
                fleet_public_keys: keys,
            }),
            tls_pins: TlsPinPolicy {
                pinned_spki_sha256: vec!["11".repeat(32)],
                ..TlsPinPolicy::default()
            },
            ..UplinkWorkerConfig::default()
        },
        &clock,
    )?;
    let widen_payload = format!(
        r#"{{"server_url":"https://fleet.example.com","spki_pins":["{}"]}}"#,
        "22".repeat(32)
    );
    let widen_ev = protected_pinned.handle_command(
        &UplinkCommandFrame {
            command_id: "prot-widen-pins".to_string(),
            action: "check_in".to_string(),
            lane: "decision".to_string(),
            seq_hint: 0,
            payload: widen_payload.into_bytes(),
        },
        &clock,
    );
    check(
        widen_ev.degraded_reason.contains("GRDR-UPLINK-0006")
            && widen_ev.degraded_reason.contains("protected profile"),
        "protected worker must refuse runtime directive spki_pins that would widen startup pins",
    )?;

    Ok(())
}

#[test]
fn isolated_ip_allowlist_conjunction_and_standard_rfc1918_origins() {
    let res = run_ip_isolation_and_rfc1918_tests();
    assert!(res.is_ok(), "IP policy test failed: {res:?}");
}

fn run_ip_isolation_and_rfc1918_tests() -> TestResult {
    // 1. Isolated host + IP/CIDR conjunction rejects public IPs outside the CIDR.
    let combined_dialer = Dialer::new(
        NetworkMode::Isolated {
            allow_list: vec![
                AllowEntry::parse("fleet.example.com")?,
                AllowEntry::parse("203.0.113.0/24")?,
            ],
        },
        ProxySelection::Direct,
    );
    combined_dialer.authorize_dial(
        &DialTarget {
            uri: "https://fleet.example.com/v1/checkin".to_string(),
            purpose: DialPurpose::FleetControl,
            resolved_ips: vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 15))],
        },
        None,
        1_000,
    )?;
    check(
        matches!(
            combined_dialer.authorize_dial(
                &DialTarget {
                    uri: "https://fleet.example.com/v1/checkin".to_string(),
                    purpose: DialPurpose::FleetControl,
                    resolved_ips: vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))],
                },
                None,
                1_000,
            ),
            Err(UplinkError::EgressUnlisted { .. })
        ),
        "Isolated mode with host+IP rules must reject public IP outside IP allow_list",
    )?;

    // Host-only Isolated allowlist still accepts matching host resolving to public IP.
    let host_only = Dialer::new(
        NetworkMode::Isolated {
            allow_list: vec![AllowEntry::parse("fleet.example.com")?],
        },
        ProxySelection::Direct,
    );
    host_only.authorize_dial(
        &DialTarget {
            uri: "https://fleet.example.com/v1/checkin".to_string(),
            purpose: DialPurpose::FleetControl,
            resolved_ips: vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))],
        },
        None,
        1_000,
    )?;

    // 2. Standard mode explicit RFC 1918 private server origins vs IMDS/loopback.
    check(
        Dialer::new(NetworkMode::Standard, ProxySelection::Direct)
            .with_allowed_private_server_origins(vec![AllowEntry::parse("169.254.0.0/16")?])
            .is_err(),
        "IMDS CIDR must be rejected in private server origins config",
    )?;
    check(
        Dialer::new(NetworkMode::Standard, ProxySelection::Direct)
            .with_allowed_private_server_origins(vec![AllowEntry::parse("127.0.0.0/8")?])
            .is_err(),
        "loopback CIDR must be rejected in private server origins config",
    )?;
    for spilling_cidr in ["192.168.0.0/13", "192.168.0.0/14", "192.168.0.0/15"] {
        check(
            Dialer::new(NetworkMode::Standard, ProxySelection::Direct)
                .with_allowed_private_server_origins(vec![AllowEntry::parse(spilling_cidr)?])
                .is_err(),
            "RFC 1918 supernet spilling into public IPs must be rejected",
        )?;
    }

    // IP-only private origins allow explicit IP-literal target without DNS, never arbitrary hostnames.
    let ip_only_priv = Dialer::new(NetworkMode::Standard, ProxySelection::Direct)
        .with_allowed_private_server_origins(vec![AllowEntry::parse("10.20.0.0/16")?])?;
    ip_only_priv.authorize_dial(
        &DialTarget {
            uri: "https://10.20.0.5/v1/checkin".to_string(),
            purpose: DialPurpose::FleetControl,
            resolved_ips: vec![],
        },
        None,
        1_000,
    )?;
    check(
        matches!(
            ip_only_priv.authorize_dial(
                &DialTarget {
                    uri: "https://evil.attacker.example/v1/checkin".to_string(),
                    purpose: DialPurpose::FleetControl,
                    resolved_ips: vec![IpAddr::V4(Ipv4Addr::new(10, 20, 0, 5))],
                },
                None,
                1_000,
            ),
            Err(UplinkError::EgressUnlisted { .. })
        ),
        "IP-only private origin config must reject DNS rebinding from untrusted hostname",
    )?;

    // ProxySelection::Pac must fail closed without a resolver and block IMDS PAC host.
    let pac_no_resolver = Dialer::new(
        NetworkMode::Standard,
        ProxySelection::Pac {
            pac_url: "https://93.184.216.34/proxy.pac".to_string(),
            credential: ProxyCredentialKind::None,
        },
    );
    check(
        matches!(
            pac_no_resolver.authorize_dial(
                &DialTarget {
                    uri: "https://fleet.example.com/v1/checkin".to_string(),
                    purpose: DialPurpose::FleetControl,
                    resolved_ips: vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 40))],
                },
                None,
                1_000,
            ),
            Err(UplinkError::InvalidEndpoint { .. })
        ),
        "PAC proxy mode without ProxyResolver must fail closed instead of falling back Direct",
    )?;
    let pac_ssrf_dialer = Dialer::new(
        NetworkMode::Standard,
        ProxySelection::Pac {
            pac_url: "https://169.254.169.254/proxy.pac".to_string(),
            credential: ProxyCredentialKind::None,
        },
    )
    .with_proxy_resolver(Arc::new(
        SystemProxyResolver::from_env_pairs(Vec::new()).with_pac_script("DIRECT"),
    ));
    check(
        matches!(
            pac_ssrf_dialer.authorize_dial(
                &DialTarget {
                    uri: "https://fleet.example.com/v1/checkin".to_string(),
                    purpose: DialPurpose::FleetControl,
                    resolved_ips: vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 40))],
                },
                None,
                1_000,
            ),
            Err(UplinkError::EgressUnlisted { .. })
        ),
        "PAC URL targeting IMDS link-local address must be blocked",
    )?;

    let priv_dialer = Dialer::new(NetworkMode::Standard, ProxySelection::Direct)
        .with_allowed_private_server_origins(vec![
            AllowEntry::parse("selfhost.corp.internal")?,
            AllowEntry::parse("10.20.0.0/16")?,
        ])?;
    priv_dialer.authorize_dial(
        &DialTarget {
            uri: "https://selfhost.corp.internal/v1/checkin".to_string(),
            purpose: DialPurpose::FleetControl,
            resolved_ips: vec![IpAddr::V4(Ipv4Addr::new(10, 20, 30, 40))],
        },
        None,
        1_000,
    )?;
    for blocked in [
        (
            "https://selfhost.corp.internal/v1/checkin",
            Ipv4Addr::new(169, 254, 169, 254),
        ),
        (
            "https://selfhost.corp.internal/v1/checkin",
            Ipv4Addr::new(127, 0, 0, 1),
        ),
        (
            "https://selfhost.corp.internal/v1/checkin",
            Ipv4Addr::new(172, 16, 4, 5),
        ),
        (
            "https://other.corp.internal/v1/checkin",
            Ipv4Addr::new(10, 20, 30, 40),
        ),
    ] {
        check(
            matches!(
                priv_dialer.authorize_dial(
                    &DialTarget {
                        uri: blocked.0.to_string(),
                        purpose: DialPurpose::FleetControl,
                        resolved_ips: vec![IpAddr::V4(blocked.1)],
                    },
                    None,
                    1_000,
                ),
                Err(UplinkError::EgressUnlisted { .. })
            ),
            "IMDS, loopback, and non-configured RFC 1918 targets must stay blocked",
        )?;
    }

    Ok(())
}

#[test]
fn tls13_hybrid_pq_kx_fallback_tls12_rejection_mtls_and_offline_crl() {
    let res = run_tls13_crypto_and_crl_tests();
    assert!(res.is_ok(), "TLS 1.3 security test failed: {res:?}");
}

fn run_tls13_crypto_and_crl_tests() -> TestResult {
    let (_, root_key) = load_ed25519_signer(ROOT_SEED)?;
    let (server_key_der, server_key) = load_ed25519_signer(SERVER_LEAF_SEED)?;
    let (client_key_der, client_key) = load_ed25519_signer(CLIENT_LEAF_SEED)?;
    let (root_der, issuer_name) = build_test_ca_cert("Guardrails Test Root CA", &root_key)?;
    let valid_server_der =
        build_test_leaf_cert(2, "localhost", &issuer_name, &root_key, &server_key, false)?;
    let revoked_server_der =
        build_test_leaf_cert(3, "localhost", &issuer_name, &root_key, &server_key, false)?;
    let client_mtls_der = build_test_leaf_cert(
        4,
        "device-mtls-1",
        &issuer_name,
        &root_key,
        &client_key,
        true,
    )?;
    let crl_der = build_test_v2_crl(&issuer_name, &root_key, 3)?;
    let leaf_pin = extract_x509_spki_sha256_hex(&valid_server_der)?;

    let loopback_mode = NetworkMode::Isolated {
        allow_list: vec![
            AllowEntry::parse("localhost")?,
            AllowEntry::parse("127.0.0.1")?,
        ],
    };

    // 1. Live TLS 1.3 HTTP CONNECT proxy tunnel over http:// proxy + hybrid X25519MLKEM768 KX.
    let (srv_port, srv_handle) =
        spawn_tls_test_server(valid_server_der.clone(), server_key_der.clone(), None, true)?;
    let (proxy_port, proxy_handle) = spawn_http_connect_proxy(srv_port)?;
    let proxy = ProxySelection::from_proxy_url(
        &format!("http://127.0.0.1:{proxy_port}"),
        vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
        ProxyCredentialKind::None,
    )?;
    check(
        matches!(
            proxy,
            ProxySelection::Explicit {
                scheme: ProxyScheme::Http,
                ..
            }
        ),
        "http:// proxy URL must yield ProxyScheme::Http",
    )?;
    let dialer = Dialer::new(loopback_mode.clone(), proxy)
        .with_tls_pins(TlsPinPolicy {
            pinned_spki_sha256: vec![leaf_pin.clone()],
            pinned_certs_der: vec![root_der.clone()],
        })
        .with_request_compression(RequestCompression::Zstd);
    let target = DialTarget {
        uri: format!("https://localhost:{srv_port}/v1/fleet/checkin"),
        purpose: DialPurpose::FleetControl,
        resolved_ips: vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
    };
    let plan = dialer.authorize_dial(&target, None, 1_000)?;
    let client = dialer.build_http_client_for_plan(Some(&plan))?;
    let (content_enc, body_bytes) = dialer
        .prepare_request_body(br#"{"device":"abc","pad":"aaaaaaaaaaaaaaaaaaaaaaaa"}"#.to_vec())?;
    check(
        content_enc == Some("zstd"),
        "zstd request encoding expected",
    )?;
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let resp_status = rt.block_on(async {
        let resp = client
            .post(format!("https://localhost:{srv_port}/v1/fleet/checkin"))
            .header("content-encoding", "zstd")
            .body(body_bytes)
            .send()
            .await?;
        let status = resp.status();
        let enc = resp
            .headers()
            .get(reqwest::header::CONTENT_ENCODING)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        let raw = resp.bytes().await?;
        let decoded = dialer.decode_response_body(enc.as_deref(), &raw)?;
        check(decoded == b"ok", "decoded response must equal server body")?;
        Ok::<reqwest::StatusCode, Box<dyn Error>>(status)
    })?;
    check(
        resp_status.is_success(),
        "HTTP CONNECT + TLS 1.3 + zstd POST must succeed",
    )?;
    let (srv_proto, srv_kx) = srv_handle.join().map_err(|_| "server panicked")??;
    check(
        srv_proto == Some(ProtocolVersion::TLSv1_3),
        "must negotiate TLS 1.3",
    )?;
    check(
        srv_kx == Some(rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768.name()),
        "must negotiate X25519MLKEM768 hybrid PQ key exchange",
    )?;
    proxy_handle.join().map_err(|_| "proxy panicked")??;

    // 2. Classical X25519-only TLS 1.3 server fallback works cleanly.
    let (classical_port, classical_srv) =
        spawn_classical_x25519_tls13_server(valid_server_der.clone(), server_key_der.clone())?;
    let classical_dialer = Dialer::new(loopback_mode.clone(), ProxySelection::Direct)
        .with_tls_pins(TlsPinPolicy {
            pinned_spki_sha256: vec![leaf_pin.clone()],
            pinned_certs_der: vec![root_der.clone()],
        });
    let c_target = DialTarget {
        uri: format!("https://localhost:{classical_port}/v1/fleet/checkin"),
        purpose: DialPurpose::FleetControl,
        resolved_ips: vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
    };
    let c_plan = classical_dialer.authorize_dial(&c_target, None, 2_000)?;
    let c_client = classical_dialer.build_http_client_for_plan(Some(&c_plan))?;
    let c_status = rt.block_on(async {
        Ok::<_, reqwest::Error>(
            c_client
                .post(format!(
                    "https://localhost:{classical_port}/v1/fleet/checkin"
                ))
                .body("ok")
                .send()
                .await?
                .status(),
        )
    })?;
    check(
        c_status.is_success(),
        "classical X25519 fallback must succeed",
    )?;
    let (c_proto, c_kx) = classical_srv
        .join()
        .map_err(|_| "classical srv panicked")??;
    check(
        c_proto == Some(ProtocolVersion::TLSv1_3),
        "classical fallback uses TLS 1.3",
    )?;
    check(
        c_kx == Some(rustls::crypto::aws_lc_rs::kx_group::X25519.name()),
        "classical fallback negotiates X25519",
    )?;

    // 3. Default Tls13Only rejects a TLS 1.2-only server; AllowTls12FallbackWhenUnpinned permits unpinned.
    let (tls12_port, tls12_srv) =
        spawn_tls12_only_server(valid_server_der.clone(), server_key_der.clone())?;
    let strict_dialer =
        Dialer::new(loopback_mode.clone(), ProxySelection::Direct).with_tls_pins(TlsPinPolicy {
            pinned_spki_sha256: Vec::new(),
            pinned_certs_der: vec![root_der.clone()],
        });
    let t12_target = DialTarget {
        uri: format!("https://localhost:{tls12_port}/v1/ping"),
        purpose: DialPurpose::FleetControl,
        resolved_ips: vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
    };
    let t12_plan = strict_dialer.authorize_dial(&t12_target, None, 3_000)?;
    let t12_client = strict_dialer.build_http_client_for_plan(Some(&t12_plan))?;
    let t12_res = rt.block_on(async {
        t12_client
            .post(format!("https://localhost:{tls12_port}/v1/ping"))
            .body("x")
            .send()
            .await
    });
    check(
        t12_res.is_err(),
        "default Tls13Only must refuse TLS 1.2 downgrade",
    )?;
    let _ = tls12_srv.join();

    // Unpinned TLS 1.2 fallback permitted only without SPKI pins.
    let (tls12_ok_port, tls12_ok_srv) =
        spawn_tls12_only_server(valid_server_der.clone(), server_key_der.clone())?;
    let fallback_dialer = Dialer::new(loopback_mode.clone(), ProxySelection::Direct)
        .with_tls_version_policy(TlsVersionPolicy::AllowTls12FallbackWhenUnpinned)
        .with_tls_pins(TlsPinPolicy {
            pinned_spki_sha256: Vec::new(),
            pinned_certs_der: vec![root_der.clone()],
        });
    let fb_plan = fallback_dialer.authorize_dial(
        &DialTarget {
            uri: format!("https://localhost:{tls12_ok_port}/v1/ping"),
            purpose: DialPurpose::FleetControl,
            resolved_ips: vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
        },
        None,
        3_100,
    )?;
    let fb_client = fallback_dialer.build_http_client_for_plan(Some(&fb_plan))?;
    let fb_status = rt.block_on(async {
        Ok::<_, reqwest::Error>(
            fb_client
                .post(format!("https://localhost:{tls12_ok_port}/v1/ping"))
                .body("x")
                .send()
                .await?
                .status(),
        )
    })?;
    check(
        fb_status.is_success(),
        "unpinned TLS 1.2 fallback must succeed",
    )?;
    tls12_ok_srv
        .join()
        .map_err(|_| "tls12 fallback srv panicked")??;

    // Pinned TLS 1.2 fallback MUST still refuse downgrade when SPKI pins are configured.
    let (tls12_pin_port, tls12_pin_srv) =
        spawn_tls12_only_server(valid_server_der.clone(), server_key_der.clone())?;
    let pinned_fb_dialer = Dialer::new(loopback_mode.clone(), ProxySelection::Direct)
        .with_tls_version_policy(TlsVersionPolicy::AllowTls12FallbackWhenUnpinned)
        .with_tls_pins(TlsPinPolicy {
            pinned_spki_sha256: vec![leaf_pin.clone()],
            pinned_certs_der: vec![root_der.clone()],
        });
    let pinned_fb_plan = pinned_fb_dialer.authorize_dial(
        &DialTarget {
            uri: format!("https://localhost:{tls12_pin_port}/v1/ping"),
            purpose: DialPurpose::FleetControl,
            resolved_ips: vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
        },
        None,
        3_200,
    )?;
    let pinned_fb_client = pinned_fb_dialer.build_http_client_for_plan(Some(&pinned_fb_plan))?;
    let pinned_fb_res = rt.block_on(async {
        pinned_fb_client
            .post(format!("https://localhost:{tls12_pin_port}/v1/ping"))
            .body("x")
            .send()
            .await
    });
    check(
        pinned_fb_res.is_err(),
        "pinned dialer must refuse TLS 1.2 downgrade even with AllowTls12FallbackWhenUnpinned",
    )?;
    let _ = tls12_pin_srv.join();

    // 4. mTLS TLS 1.3: succeeds with ClientIdentity, fails when ClientIdentity omitted.
    let mut client_roots = RootCertStore::empty();
    client_roots.add(CertificateDer::from(root_der.clone()))?;
    let client_verifier = WebPkiClientVerifier::builder(Arc::new(client_roots)).build()?;
    let (mtls_port, mtls_srv) = spawn_tls_test_server(
        valid_server_der.clone(),
        server_key_der.clone(),
        Some(client_verifier.clone()),
        false,
    )?;
    // ClientIdentity rejects private key that does not match leaf cert + omits key hash in Debug.
    check(
        matches!(
            ClientIdentity::from_der(
                vec![client_mtls_der.clone()],
                pkcs8_ed25519_der(SERVER_LEAF_SEED)
            ),
            Err(UplinkError::CertificateInvalid { .. })
        ),
        "mTLS ClientIdentity must reject private key mismatched with leaf cert",
    )?;
    let mtls_id = ClientIdentity::from_pem(
        &pem_wrap("CERTIFICATE", &client_mtls_der),
        &pem_wrap("PRIVATE KEY", &client_key_der),
    )?;
    check(
        format!("{mtls_id:?}").contains("cert_count: 1"),
        "ClientIdentity Debug must display non-secret metadata cleanly",
    )?;
    let mtls_dialer = Dialer::new(loopback_mode.clone(), ProxySelection::Direct)
        .with_tls_pins(TlsPinPolicy {
            pinned_spki_sha256: vec![leaf_pin.clone()],
            pinned_certs_der: vec![root_der.clone()],
        })
        .with_client_identity(mtls_id);
    let m_target = DialTarget {
        uri: format!("https://localhost:{mtls_port}/v1/checkin"),
        purpose: DialPurpose::FleetControl,
        resolved_ips: vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
    };
    let m_plan = mtls_dialer.authorize_dial(&m_target, None, 4_000)?;
    let m_client = mtls_dialer.build_http_client_for_plan(Some(&m_plan))?;
    let m_status = rt.block_on(async {
        Ok::<_, reqwest::Error>(
            m_client
                .post(format!("https://localhost:{mtls_port}/v1/checkin"))
                .body("mtls")
                .send()
                .await?
                .status(),
        )
    })?;
    check(
        m_status.is_success(),
        "mTLS client identity handshake must succeed",
    )?;
    mtls_srv.join().map_err(|_| "mtls srv panicked")??;

    // Missing client mTLS identity against ClientCertVerifier must fail.
    let (mtls_req_port, mtls_req_srv) = spawn_tls_test_server(
        valid_server_der.clone(),
        server_key_der.clone(),
        Some(client_verifier),
        false,
    )?;
    let no_id_dialer =
        Dialer::new(loopback_mode.clone(), ProxySelection::Direct).with_tls_pins(TlsPinPolicy {
            pinned_spki_sha256: vec![leaf_pin],
            pinned_certs_der: vec![root_der.clone()],
        });
    let no_id_plan = no_id_dialer.authorize_dial(
        &DialTarget {
            uri: format!("https://localhost:{mtls_req_port}/v1/checkin"),
            purpose: DialPurpose::FleetControl,
            resolved_ips: vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
        },
        None,
        4_100,
    )?;
    let no_id_client = no_id_dialer.build_http_client_for_plan(Some(&no_id_plan))?;
    let no_id_res = rt.block_on(async {
        no_id_client
            .post(format!("https://localhost:{mtls_req_port}/v1/checkin"))
            .body("missing-mtls")
            .send()
            .await
    });
    check(
        no_id_res.is_err(),
        "omitted mTLS ClientIdentity must fail against mTLS server",
    )?;
    let _ = mtls_req_srv.join();

    // 5. Offline CRL: revoked leaf (serial 3) rejected before sending bytes; valid leaf (serial 2) allowed.
    let (rev_port, rev_srv) =
        spawn_tls_test_server(revoked_server_der, server_key_der, None, false)?;
    let revoked_dialer = Dialer::new(loopback_mode, ProxySelection::Direct)
        .with_tls_pins(TlsPinPolicy {
            pinned_spki_sha256: Vec::new(),
            pinned_certs_der: vec![root_der.clone()],
        })
        .with_offline_crls(vec![crl_der.clone()]);
    let rev_target = DialTarget {
        uri: format!("https://localhost:{rev_port}/v1/checkin"),
        purpose: DialPurpose::FleetControl,
        resolved_ips: vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
    };
    let rev_plan = revoked_dialer.authorize_dial(&rev_target, None, 5_000)?;
    let rev_client = revoked_dialer.build_http_client_for_plan(Some(&rev_plan))?;
    let rev_res = rt.block_on(async {
        rev_client
            .post(format!("https://localhost:{rev_port}/v1/checkin"))
            .body("secret")
            .send()
            .await
    });
    check(
        rev_res.is_err(),
        "offline CRL must reject revoked leaf certificate",
    )?;
    let _ = rev_srv.join();

    let (ok_port, ok_srv) = spawn_tls_test_server(
        valid_server_der,
        pkcs8_ed25519_der(SERVER_LEAF_SEED),
        None,
        false,
    )?;
    let ok_plan = revoked_dialer.authorize_dial(
        &DialTarget {
            uri: format!("https://localhost:{ok_port}/v1/checkin"),
            purpose: DialPurpose::FleetControl,
            resolved_ips: vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
        },
        None,
        5_001,
    )?;
    let ok_client = revoked_dialer.build_http_client_for_plan(Some(&ok_plan))?;
    let ok_status = rt.block_on(async {
        Ok::<_, reqwest::Error>(
            ok_client
                .post(format!("https://localhost:{ok_port}/v1/checkin"))
                .body("ok")
                .send()
                .await?
                .status(),
        )
    })?;
    check(
        ok_status.is_success(),
        "non-revoked leaf must pass offline CRL verification",
    )?;
    ok_srv.join().map_err(|_| "ok srv panicked")??;

    // Intermediate CA revoked via Root offline CRL must reject valid non-revoked leaf;
    // commented PEM CRL passes while malformed DER CRL fails TlsTransportOptions::validate().
    let mut commented_pem = b"# Guardrails offline CRL bundle\n".to_vec();
    commented_pem.extend_from_slice(&pem_wrap("X509 CRL", &crl_der));
    TlsTransportOptions {
        offline_crls_der: vec![commented_pem],
        ..Default::default()
    }
    .validate()?;
    check(
        matches!(
            TlsTransportOptions {
                offline_crls_der: vec![b"not-a-valid-der-crl".to_vec()],
                ..Default::default()
            }
            .validate(),
            Err(UplinkError::CertificateInvalid { .. })
        ),
        "malformed DER offline CRL must fail validation eagerly",
    )?;

    let (inter_key_der, inter_key) = load_ed25519_signer([0x44u8; 32])?;
    let (leaf2_key_der, leaf2_key) = load_ed25519_signer([0x55u8; 32])?;
    let (inter_der, inter_name) = build_test_intermediate_ca_cert(
        10,
        "Guardrails Test Inter CA",
        &issuer_name,
        &root_key,
        &inter_key,
    )?;
    let inter_leaf_der =
        build_test_leaf_cert(11, "localhost", &inter_name, &inter_key, &leaf2_key, false)?;
    let root_crl_revoking_inter = build_test_v2_crl(&issuer_name, &root_key, 10)?;
    let (inter_port, inter_srv) =
        spawn_tls_test_server_chain(vec![inter_leaf_der, inter_der], leaf2_key_der, None, false)?;
    let inter_revoked_dialer = Dialer::new(
        NetworkMode::Isolated {
            allow_list: vec![
                AllowEntry::parse("localhost")?,
                AllowEntry::parse("127.0.0.1")?,
            ],
        },
        ProxySelection::Direct,
    )
    .with_tls_pins(TlsPinPolicy {
        pinned_spki_sha256: Vec::new(),
        pinned_certs_der: vec![root_der.clone()],
    })
    .with_offline_crls(vec![root_crl_revoking_inter]);
    let inter_plan = inter_revoked_dialer.authorize_dial(
        &DialTarget {
            uri: format!("https://localhost:{inter_port}/v1/checkin"),
            purpose: DialPurpose::FleetControl,
            resolved_ips: vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
        },
        None,
        5_100,
    )?;
    let inter_client = inter_revoked_dialer.build_http_client_for_plan(Some(&inter_plan))?;
    let inter_res = rt.block_on(async {
        inter_client
            .post(format!("https://localhost:{inter_port}/v1/checkin"))
            .body("secret")
            .send()
            .await
    });
    check(
        inter_res.is_err(),
        "root offline CRL revoking intermediate CA must reject valid leaf cert",
    )?;
    let _ = inter_srv.join();
    let _ = inter_key_der;

    // 6. Verify FIPS provider check error surface when non-FIPS suites are absent/filtered.
    let fips_err = grdr_uplink::dialer::Dialer::new(NetworkMode::Standard, ProxySelection::Direct)
        .with_tls_options(grdr_uplink::tls_pin::TlsTransportOptions {
            fips_mode: FipsTlsMode::RequireValidated,
            ..Default::default()
        })
        .build_http_client_for_plan(None);
    let has_non_fips_suite = rustls::crypto::aws_lc_rs::default_provider()
        .cipher_suites
        .iter()
        .any(|cs| !cs.fips());
    if has_non_fips_suite {
        check(
            matches!(fips_err, Err(UplinkError::CertificateInvalid { .. })),
            "RequireValidated must fail closed when non-FIPS aws-lc-rs build lacks FIPS suites",
        )?;
    }
    let _ = (
        TlsVersionPolicy::AllowTls12FallbackWhenUnpinned,
        CertificateDer::pem_slice_iter(&[]),
        UnixTime::now(),
    );
    Ok(())
}

#[test]
fn system_proxy_resolver_pac_windows_macos_and_ssrf_checks() {
    let res = run_proxy_resolver_tests();
    assert!(res.is_ok(), "proxy resolver test failed: {res:?}");
}

fn run_proxy_resolver_tests() -> TestResult {
    // 1. Env HTTPS_PROXY + NO_PROXY domain/CIDR bypass.
    let resolver = Arc::new(
        SystemProxyResolver::from_env_pairs(vec![
            (
                "HTTPS_PROXY".to_string(),
                "http://93.184.216.34:3128".to_string(),
            ),
            (
                "NO_PROXY".to_string(),
                ".corp.internal,198.51.100.0/24".to_string(),
            ),
        ])
        .with_negotiate_token("Negotiate dGVzdC1zc3Bp")?,
    );

    // Refuse Basic/CRLF/HTAB smuggling in Negotiate tokens and suppress auth when credential=None.
    check(
        matches!(
            SystemProxyResolver::from_env_pairs(Vec::new())
                .with_negotiate_token("Basic dXNlcjpwYXNz"),
            Err(UplinkError::ProxyAuthUserOnly { .. })
        ),
        "Negotiate token setter must refuse Basic credentials",
    )?;
    check(
        matches!(
            SystemProxyResolver::from_env_pairs(Vec::new())
                .with_negotiate_token("Negotiate abc\tdef"),
            Err(UplinkError::ProxyAuthUserOnly { .. })
        ),
        "Negotiate token setter must refuse HTAB characters",
    )?;
    let no_cred_dialer = Dialer::new(
        NetworkMode::Standard,
        ProxySelection::System {
            credential: ProxyCredentialKind::None,
        },
    )
    .with_proxy_resolver(resolver.clone());
    let no_cred_plan = no_cred_dialer.authorize_dial(
        &DialTarget {
            uri: "https://fleet.example.com/v1/checkin".to_string(),
            purpose: DialPurpose::FleetControl,
            resolved_ips: vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 40))],
        },
        None,
        1_000,
    )?;
    check(
        no_cred_plan.resolved_proxy.is_some()
            && no_cred_plan.selected_proxy_ip == Some(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)))
            && no_cred_dialer
                .build_http_client_for_plan(Some(&no_cred_plan))
                .is_ok(),
        "ProxyCredentialKind::None must cleanly build plan suppressing Negotiate credentials",
    )?;
    let std_dialer = Dialer::new(
        NetworkMode::Standard,
        ProxySelection::System {
            credential: ProxyCredentialKind::ProtectedMachine,
        },
    )
    .with_proxy_resolver(resolver.clone());

    let proxied = std_dialer.authorize_dial(
        &DialTarget {
            uri: "https://fleet.example.com/v1/checkin".to_string(),
            purpose: DialPurpose::FleetControl,
            resolved_ips: vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 40))],
        },
        None,
        1_000,
    )?;
    check(
        proxied.selected_proxy_ip == Some(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))),
        "HTTPS_PROXY must resolve proxy IP cleanly",
    )?;
    check(
        std_dialer
            .build_http_client_for_plan(Some(&proxied))
            .is_ok(),
        "system proxy client with Negotiate token must build",
    )?;

    let bypassed = std_dialer.authorize_dial(
        &DialTarget {
            uri: "https://api.corp.internal/v1/checkin".to_string(),
            purpose: DialPurpose::FleetControl,
            resolved_ips: vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 40))],
        },
        None,
        1_000,
    )?;
    check(
        bypassed.selected_proxy_ip.is_none(),
        "NO_PROXY suffix must bypass system proxy",
    )?;

    // 2. SSRF via HTTPS_PROXY=http://169.254.169.254:80 must be rejected.
    let ssrf_resolver = Arc::new(SystemProxyResolver::from_env_pairs(vec![(
        "HTTPS_PROXY".to_string(),
        "http://169.254.169.254:80".to_string(),
    )]));
    let ssrf_dialer = Dialer::new(
        NetworkMode::Standard,
        ProxySelection::System {
            credential: ProxyCredentialKind::None,
        },
    )
    .with_proxy_resolver(ssrf_resolver);
    check(
        matches!(
            ssrf_dialer.authorize_dial(
                &DialTarget {
                    uri: "https://fleet.example.com/v1/checkin".to_string(),
                    purpose: DialPurpose::FleetControl,
                    resolved_ips: vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 40))],
                },
                None,
                1_000,
            ),
            Err(UplinkError::EgressUnlisted { .. })
        ),
        "IMDS IP in HTTPS_PROXY must fail SSRF guard",
    )?;

    // 3. PAC directive list & FindProxyForURL subset evaluation.
    check(
        matches!(
            parse_pac_directive_list("PROXY proxy.corp:8080; DIRECT", ProxyAuthHeader::None)?,
            ResolvedProxy::Endpoint {
                scheme: ProxyScheme::Http,
                port: 8080,
                ..
            }
        ),
        "PAC PROXY directive parses as HTTP CONNECT proxy",
    )?;
    check(
        matches!(
            parse_pac_directive_list("HTTPS secure.corp:8443; DIRECT", ProxyAuthHeader::None)?,
            ResolvedProxy::Endpoint {
                scheme: ProxyScheme::Https,
                port: 8443,
                ..
            }
        ),
        "PAC HTTPS directive parses as HTTPS proxy",
    )?;

    // 4. Windows ProxyServer & WinHttpSettings binary parser + macOS scutil parser.
    let win_multi = parse_windows_proxy_server(
        "http=p1.corp:8080;https=https://p2.corp:8443",
        ProxyAuthHeader::None,
    )?;
    check(
        matches!(
            win_multi,
            Some(ResolvedProxy::Endpoint {
                scheme: ProxyScheme::Https,
                port: 8443,
                ..
            })
        ),
        "Windows per-protocol ProxyServer prefers HTTPS entry",
    )?;

    let mut blob = Vec::new();
    blob.extend_from_slice(&0x28u32.to_le_bytes());
    blob.extend_from_slice(&1u32.to_le_bytes());
    blob.extend_from_slice(&0x02u32.to_le_bytes());
    let proxy_bytes = b"p-win.corp:3128";
    blob.extend_from_slice(&(u32::try_from(proxy_bytes.len())?).to_le_bytes());
    blob.extend_from_slice(proxy_bytes);
    let bypass_bytes = b"*.bypass.local";
    blob.extend_from_slice(&(u32::try_from(bypass_bytes.len())?).to_le_bytes());
    blob.extend_from_slice(bypass_bytes);
    check(
        matches!(
            parse_winhttp_binary_settings(&blob, "fleet.example.com", 443, ProxyAuthHeader::None)?,
            ResolvedProxy::Endpoint { port: 3128, .. }
        ),
        "WinHTTP binary manual proxy parses correctly",
    )?;
    check(
        matches!(
            parse_winhttp_binary_settings(&blob, "a.bypass.local", 443, ProxyAuthHeader::None)?,
            ResolvedProxy::Direct
        ),
        "WinHTTP binary bypass list returns Direct",
    )?;

    let scutil_out = "<dictionary> {\n  HTTPEnable : 1\n  HTTPProxy : macproxy.corp\n  HTTPPort : 8888\n  ExceptionsList : {\n    0 : *.local\n  }\n}";
    check(
        matches!(
            parse_scutil_proxy_output(scutil_out, "fleet.example.com", 443, ProxyAuthHeader::None)?,
            ResolvedProxy::Endpoint {
                scheme: ProxyScheme::Http,
                port: 8888,
                ..
            }
        ),
        "macOS scutil proxy parses correctly",
    )?;

    // Enforce strict scutil port errors, WinHTTP truncated bypass rejection, brace-scoped PAC, size cap.
    let bad_scutil = "HTTPEnable : 1\nHTTPProxy : macproxy.corp\nHTTPPort : badport\n";
    check(
        parse_scutil_proxy_output(bad_scutil, "fleet.example.com", 443, ProxyAuthHeader::None)
            .is_err(),
        "malformed macOS scutil port must fail instead of defaulting to 8080",
    )?;
    let trunc_blob = blob
        .get(..blob.len().saturating_sub(2))
        .ok_or("blob slice failed")?;
    check(
        parse_winhttp_binary_settings(trunc_blob, "fleet.example.com", 443, ProxyAuthHeader::None)
            .is_err(),
        "truncated WinHTTP bypass list must fail closed",
    )?;

    let scoped_pac = r#"
    function FindProxyForURL(url, host) {
        if (isPlainHostName(host)) return "DIRECT";
        if (dnsDomainIs(host, ".other.internal")) {
            var x = 1;
        }
        if (dnsDomainIs(host, ".corp.internal")) {
            return "HTTPS secure-gw.corp.internal:8443";
        }
        return "PROXY fallback.corp.internal:8080";
    }
    "#;
    let pac_res = SystemProxyResolver::from_env_pairs(Vec::new()).with_pac_script(scoped_pac);
    check(
        matches!(
            pac_res.resolve_for_target("https://intranet/v1")?,
            ResolvedProxy::Direct
        ),
        "same-line PAC if(...) return DIRECT must execute",
    )?;
    check(
        matches!(
            pac_res.resolve_for_target("https://host.other.internal/v1")?,
            ResolvedProxy::Endpoint {
                host: ref h,
                port: 8080,
                ..
            } if h == "fallback.corp.internal"
        ),
        "empty matching PAC block must not bleed into next branch",
    )?;
    check(
        matches!(
            pac_res.resolve_for_target("https://api.corp.internal/v1")?,
            ResolvedProxy::Endpoint {
                scheme: ProxyScheme::Https,
                port: 8443,
                ..
            }
        ),
        "later PAC block must match independently",
    )?;
    let huge_pac = format!("// {}\nDIRECT", "a".repeat(70_000));
    let huge_pac_res = SystemProxyResolver::from_env_pairs(Vec::new()).with_pac_script(huge_pac);
    check(
        huge_pac_res
            .resolve_for_target("https://fleet.example/v1")
            .is_err(),
        "oversized PAC script >64 KiB must fail closed",
    )?;
    Ok(())
}

#[test]
fn zstd_codec_rfc8878_roundtrip_and_bomb_rejection() {
    let res = run_zstd_codec_tests();
    assert!(res.is_ok(), "zstd codec test failed: {res:?}");
}

fn hex_decode_test(hex: &str) -> Result<Vec<u8>, Box<dyn Error>> {
    let (chunks, rem) = hex.as_bytes().as_chunks::<2>();
    if !rem.is_empty() {
        return Err("odd hex length".into());
    }
    let mut out = Vec::with_capacity(chunks.len());
    for pair in chunks {
        let s = std::str::from_utf8(pair)?;
        out.push(u8::from_str_radix(s, 16)?);
    }
    Ok(out)
}

fn run_zstd_codec_tests() -> TestResult {
    let mixed_multi_block: Vec<u8> = (0..140_000usize)
        .map(|i| ((i.wrapping_mul(31) ^ (i >> 7)) & 0xFF) as u8)
        .collect();
    for sample in [
        b"".as_slice(),
        b"hello world".as_slice(),
        &[0x41u8; 512],
        mixed_multi_block.as_slice(),
    ] {
        let compressed = encode_zstd_frame(sample, 262_144)?;
        let decoded = decode_zstd_frame(&compressed, 262_144)?;
        check(decoded == sample, "zstd roundtrip mismatch")?;
    }

    // Authentic RFC 8878 block_type=2 compressed frames produced by libzstd (Huffman + FSE + repeat offsets).
    const LIBZSTD_JSON_REP_HEX: &str = "28b52ffd60b2013d03006286151a80a96dc00fb0dfeea3da7b245b89a4494cb127de7d902264ce080ddfaec551e8bef0fc9e95687a6a08e45049fa11b5b57142659a9137e1e9171bc100f9f0656345e1c274c5d2c601c0b1c49076900f094fb8fccc080400e061877aa16945ce06bf962f";
    let expected_c1 = br#"{"device_id":"dev-alpha-01","lane":"decision","seq":42,"verdict":"allow","target":"echo guardrails-telemetry-zstd"}"#.repeat(6);
    let c1_decoded = decode_zstd_frame(&hex_decode_test(LIBZSTD_JSON_REP_HEX)?, 16_384)?;
    check(
        c1_decoded == expected_c1,
        "RFC 8878 compressed vector C1 mismatch",
    )?;

    const LIBZSTD_MULTI_SEQ_HEX: &str = "28b52ffd60d60a9d040032471517902b1dab806d4dd5bc9fff0fb2ffa54c29056f4655191677777777776666666666ffffffbf6ddbb6ddb66ddb922449925555555525089cdd6595c7692c12438604153a8406721890a104710a08158021c561902350a821fcfaff06c033aa03129841e0ff6710cce30f108221521441220ac2b018ee4ff8499ff0c99ed2933cc113ed4eed3645ec2d153b2c16015a15";
    let expected_c2: Vec<u8> = (0..80)
        .flat_map(|i| format!("{{\"seq\":{i},\"agent\":\"claude\",\"ok\":true}},").into_bytes())
        .collect();
    let c2_decoded = decode_zstd_frame(&hex_decode_test(LIBZSTD_MULTI_SEQ_HEX)?, 16_384)?;
    check(
        c2_decoded == expected_c2,
        "RFC 8878 compressed vector C2 mismatch",
    )?;

    let compressed_rle = encode_zstd_frame(&[b'Z'; 512], 8_192)?;
    check(
        compressed_rle.len() < 64,
        "uniform block must use RLE zstd compression",
    )?;
    check(
        decode_zstd_frame(&compressed_rle, 256).is_err(),
        "zstd frame exceeding max_output_bytes must be rejected",
    )?;

    // 64x decompression ratio bomb cap (17-byte frame claiming 4096 bytes > 17*64 even within 8192 limit).
    let ratio_bomb = encode_zstd_frame(&[b'Z'; 4096], 8_192)?;
    check(
        decode_zstd_frame(&ratio_bomb, 8_192).is_err(),
        "zstd bomb exceeding 64x decompression ratio must be rejected",
    )?;

    // dict_flag != 0 must fail closed.
    let mut with_dict = compressed_rle.clone();
    if let Some(fhd) = with_dict.get_mut(4) {
        *fhd |= 0x01;
    }
    check(
        decode_zstd_frame(&with_dict, 8_192).is_err(),
        "zstd frame specifying dictionary ID must be rejected",
    )?;

    let huge_declared = [
        0x28, 0xB5, 0x2F, 0xFD, 0xA0, 0xFF, 0xFF, 0xFF, 0x7F, 0x01, 0x00, 0x00,
    ];
    check(
        decode_zstd_frame(&huge_declared, 8_192).is_err(),
        "zstd frame with huge declared FCS must be rejected before allocating",
    )?;

    let mut corrupted = compressed_rle.clone();
    if let Some(last) = corrupted.last_mut() {
        *last ^= 0x01;
    }
    check(
        decode_zstd_frame(&corrupted, 8_192).is_err(),
        "corrupted XXH64 checksum must fail verification",
    )?;

    let body_dec = decode_http_response_body(Some("zstd"), &compressed_rle, 8_192)?;
    check(body_dec.len() == 512, "HTTP zstd response decode mismatch")?;
    check(
        decode_http_response_body(Some("br"), b"abc", 8_192).is_err(),
        "unsupported HTTP encoding must fail closed",
    )?;
    Ok(())
}

fn spawn_tls_test_server(
    cert_der: Vec<u8>,
    key_der: Vec<u8>,
    client_verifier: Option<Arc<dyn rustls::server::danger::ClientCertVerifier>>,
    compress_response: bool,
) -> TlsServerSpawn {
    spawn_tls_test_server_chain(vec![cert_der], key_der, client_verifier, compress_response)
}

fn spawn_tls_test_server_chain(
    cert_chain_der: Vec<Vec<u8>>,
    key_der: Vec<u8>,
    client_verifier: Option<Arc<dyn rustls::server::danger::ClientCertVerifier>>,
    compress_response: bool,
) -> TlsServerSpawn {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_der));
    let builder = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?;
    let auth_builder = match client_verifier {
        Some(v) => builder.with_client_cert_verifier(v),
        None => builder.with_no_client_auth(),
    };
    let certs: Vec<CertificateDer<'static>> = cert_chain_der
        .into_iter()
        .map(CertificateDer::from)
        .collect();
    let config = Arc::new(auth_builder.with_single_cert(certs, key)?);
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let port = listener.local_addr()?.port();
    let handle = std::thread::spawn(move || {
        let (sock, _) = listener.accept().map_err(|e| e.to_string())?;
        let mut conn = ServerConnection::new(config).map_err(|e| e.to_string())?;
        let mut stream = StreamOwned::new(conn, sock);
        let mut buf = [0u8; 4096];
        while let Ok(n) = stream.read(&mut buf) {
            if n == 0 {
                break;
            }
            if buf
                .get(..n)
                .is_some_and(|b| b.windows(4).any(|w| w == b"\r\n\r\n"))
            {
                if compress_response {
                    let zstd_body = encode_zstd_frame(b"ok", 1024).map_err(|e| e.to_string())?;
                    let hdr = format!(
                        "HTTP/1.1 200 OK\r\ncontent-encoding: zstd\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                        zstd_body.len()
                    );
                    let _ = stream.write_all(hdr.as_bytes());
                    let _ = stream.write_all(&zstd_body);
                } else {
                    let _ = stream.write_all(OK_RESPONSE);
                }
                let _ = stream.flush();
                break;
            }
        }
        conn = stream.conn;
        Ok((
            conn.protocol_version(),
            conn.negotiated_key_exchange_group().map(|g| g.name()),
        ))
    });
    Ok((port, handle))
}

fn spawn_classical_x25519_tls13_server(cert_der: Vec<u8>, key_der: Vec<u8>) -> TlsServerSpawn {
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519];
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_der));
    let config = Arc::new(
        ServerConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .with_no_client_auth()
            .with_single_cert(vec![CertificateDer::from(cert_der)], key)?,
    );
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let port = listener.local_addr()?.port();
    let handle = std::thread::spawn(move || {
        let (sock, _) = listener.accept().map_err(|e| e.to_string())?;
        let mut conn = ServerConnection::new(config).map_err(|e| e.to_string())?;
        let mut stream = StreamOwned::new(conn, sock);
        let mut buf = [0u8; 4096];
        while let Ok(n) = stream.read(&mut buf) {
            if n == 0 {
                break;
            }
            if buf
                .get(..n)
                .is_some_and(|b| b.windows(4).any(|w| w == b"\r\n\r\n"))
            {
                let _ = stream.write_all(OK_RESPONSE);
                let _ = stream.flush();
                break;
            }
        }
        conn = stream.conn;
        Ok((
            conn.protocol_version(),
            conn.negotiated_key_exchange_group().map(|g| g.name()),
        ))
    });
    Ok((port, handle))
}

fn spawn_tls12_only_server(cert_der: Vec<u8>, key_der: Vec<u8>) -> PlainServerSpawn {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_der));
    let config = Arc::new(
        ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS12])?
            .with_no_client_auth()
            .with_single_cert(vec![CertificateDer::from(cert_der)], key)?,
    );
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let port = listener.local_addr()?.port();
    let handle = std::thread::spawn(move || {
        let (sock, _) = listener.accept().map_err(|e| e.to_string())?;
        let conn = ServerConnection::new(config).map_err(|e| e.to_string())?;
        let mut stream = StreamOwned::new(conn, sock);
        let mut buf = [0u8; 4096];
        while let Ok(n) = stream.read(&mut buf) {
            if n == 0 {
                break;
            }
            if buf
                .get(..n)
                .is_some_and(|b| b.windows(4).any(|w| w == b"\r\n\r\n"))
            {
                let _ = stream.write_all(OK_RESPONSE);
                let _ = stream.flush();
                stream.conn.send_close_notify();
                let _ = stream.flush();
                break;
            }
        }
        Ok(())
    });
    Ok((port, handle))
}

fn spawn_http_connect_proxy(target_port: u16) -> PlainServerSpawn {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let proxy_port = listener.local_addr()?.port();
    let handle = std::thread::spawn(move || {
        let (mut client, _) = listener.accept().map_err(|e| e.to_string())?;
        let mut head = [0u8; 2048];
        let _ = client.read(&mut head).map_err(|e| e.to_string())?;
        client
            .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
            .map_err(|e| e.to_string())?;
        client.flush().map_err(|e| e.to_string())?;

        let mut upstream =
            std::net::TcpStream::connect(("127.0.0.1", target_port)).map_err(|e| e.to_string())?;
        let mut client_r = client.try_clone().map_err(|e| e.to_string())?;
        let mut upstream_w = upstream.try_clone().map_err(|e| e.to_string())?;
        let t1 = std::thread::spawn(move || {
            let _ = std::io::copy(&mut client_r, &mut upstream_w);
            let _ = upstream_w.shutdown(std::net::Shutdown::Write);
        });
        let _ = std::io::copy(&mut upstream, &mut client);
        let _ = client.shutdown(std::net::Shutdown::Write);
        let _ = t1.join();
        Ok(())
    });
    Ok((proxy_port, handle))
}

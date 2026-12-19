// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! A handover marker signed by a hardware store key (ECDSA P-256 over the device-key message)
//! is honoured by the hook, and a key line that names the wrong kind of key is not.

use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};

use grdr_crypto::approver_test_keys::TestApproverKey;
use grdr_crypto::{
    SignatureKind, SigningKeypair, der_ecdsa_sig_to_fixed_rs, domain_separated_device_message,
};
use grdr_hook::offline_spool::active_handover_remaining_ms_for_profile;
use grdr_os_clock::{Clock, SystemClock};

const DOMAIN: &str = "grdr-handover-marker-v1";
const KEY_ID: &str = "kid_0123456789abcdef";

fn expect_remaining(dir: &Path, expected: Option<u64>, what: &str) -> Result<(), Box<dyn Error>> {
    let actual = active_handover_remaining_ms_for_profile(dir, 300, false);
    if actual == expected {
        return Ok(());
    }
    Err(format!("{what}: expected {expected:?}, got {actual:?}").into())
}

fn state_dir(tag: &str) -> Result<PathBuf, Box<dyn Error>> {
    #[cfg(unix)]
    let keys = ["XDG_RUNTIME_DIR", "HOME"];
    #[cfg(windows)]
    let keys = ["LOCALAPPDATA", "USERPROFILE"];
    let base = keys
        .iter()
        .filter_map(|key| std::env::var_os(key))
        .map(PathBuf::from)
        .find(|candidate| candidate.is_absolute())
        .ok_or("no private base folder for the test state")?;
    let dir = base.join(format!(".grdr-hook-{tag}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    grdr_peer_os::fs_open::create_private_dir_all(&dir)?;
    Ok(dir)
}

fn body(boot_id: &str, sha: &str) -> String {
    format!(
        "{{\"version\":1,\"marker_status\":\"active\",\"target_slot\":\"slot_b\",\"target_binary_path\":\"/var/lib/grdr/slots/b/grdr-daemon\",\"target_sha256\":\"{sha}\",\"boot_id\":\"{boot_id}\",\"created_mono_ms\":200,\"expires_mono_ms\":1500,\"issued_wall_unix_ms\":1760000000000,\"expires_wall_unix_ms\":1760000001800}}"
    )
}

fn marker_with_signature(boot_id: &str, sha: &str, signature_b64: &str) -> String {
    format!(
        "{{\"version\":1,\"marker_status\":\"active\",\"target_slot\":\"slot_b\",\"target_binary_path\":\"/var/lib/grdr/slots/b/grdr-daemon\",\"target_sha256\":\"{sha}\",\"boot_id\":\"{boot_id}\",\"created_mono_ms\":200,\"expires_mono_ms\":1500,\"issued_wall_unix_ms\":1760000000000,\"expires_wall_unix_ms\":1760000001800,\"key_id\":\"{KEY_ID}\",\"signature_b64\":\"{signature_b64}\"}}"
    )
}

#[test]
fn hook_honours_a_marker_signed_by_a_p256_store_key() -> Result<(), Box<dyn Error>> {
    use base64::Engine as _;
    let b64 = base64::engine::general_purpose::STANDARD;

    let dir = state_dir("store-signed")?;
    let key = TestApproverKey::generate_ecdsa()?;
    let public_b64 = b64.encode(key.public_key());
    let boot_id = SystemClock::new().boot_id().unwrap_or_default();
    let sha = grdr_crypto::sha256_hex(b"daemon-v2");
    let signed_body = body(&boot_id, &sha);
    let der = key.sign(&domain_separated_device_message(
        DOMAIN,
        signed_body.as_bytes(),
    ))?;
    let signature = b64.encode(der_ecdsa_sig_to_fixed_rs(&der)?);
    let marker = marker_with_signature(&boot_id, &sha, &signature);

    fs::write(dir.join("handover"), &marker)?;
    let key_line = |kind: SignatureKind| format!("{KEY_ID}:{}:{public_b64}\n", kind.tag());

    fs::write(
        dir.join("handover.pub"),
        key_line(SignatureKind::DeviceEcdsaP256),
    )?;
    expect_remaining(&dir, Some(1200), "store-signed marker honoured")?;

    fs::write(
        dir.join("handover.pub"),
        key_line(SignatureKind::DeviceEd25519),
    )?;
    expect_remaining(&dir, None, "a P-256 key named as Ed25519")?;

    fs::write(dir.join("handover.pub"), format!("{KEY_ID}:{public_b64}\n"))?;
    expect_remaining(&dir, None, "an unmarked key line is a file key")?;

    fs::write(
        dir.join("handover.pub"),
        format!("{KEY_ID}:rsa:{public_b64}\n"),
    )?;
    expect_remaining(&dir, None, "an unknown key kind")?;

    fs::write(
        dir.join("handover.pub"),
        key_line(SignatureKind::DeviceEcdsaP256),
    )?;
    let tampered = marker.replace(&sha, &grdr_crypto::sha256_hex(b"tampered"));
    fs::write(dir.join("handover"), tampered)?;
    expect_remaining(&dir, None, "a tampered store-signed marker")?;

    let other = TestApproverKey::generate_ecdsa()?;
    fs::write(
        dir.join("handover.pub"),
        format!(
            "{KEY_ID}:{}:{}\n",
            SignatureKind::DeviceEcdsaP256.tag(),
            b64.encode(other.public_key())
        ),
    )?;
    fs::write(dir.join("handover"), &marker)?;
    expect_remaining(&dir, None, "a marker from a different store key")?;

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn hook_still_honours_a_marker_signed_by_a_key_file() -> Result<(), Box<dyn Error>> {
    let dir = state_dir("file-signed")?;
    let keypair = SigningKeypair::generate()?;
    let boot_id = SystemClock::new().boot_id().unwrap_or_default();
    let sha = grdr_crypto::sha256_hex(b"daemon-v2");
    let signature = keypair.sign_bytes(DOMAIN, body(&boot_id, &sha).as_bytes());
    fs::write(
        dir.join("handover"),
        marker_with_signature(&boot_id, &sha, &signature).replace(KEY_ID, keypair.key_id()),
    )?;
    for line in [
        format!("{}:{}\n", keypair.key_id(), keypair.public_key_b64()),
        format!(
            "{}:{}:{}\n",
            keypair.key_id(),
            SignatureKind::FileEd25519.tag(),
            keypair.public_key_b64()
        ),
    ] {
        fs::write(dir.join("handover.pub"), line)?;
        expect_remaining(&dir, Some(1200), "a key file signature")?;
    }
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

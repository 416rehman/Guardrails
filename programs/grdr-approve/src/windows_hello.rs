// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Windows Hello approver key: a TPM-backed RSA key that Windows only lets this user sign with
//! after a Hello PIN or biometric check. The daemon holds the public half (see `assertion`).

use std::process::Command;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use grdr_crypto::sha256_hex;
use serde::Deserialize;

use crate::assertion::{ApproverEnrolment, ProofAlgorithm, StepUpProof, VerificationMethod};
use crate::error::ApproveError;
use crate::os_presence::windows_powershell_exe;
use crate::windows_dialog::encode_utf16le_base64;

const CREDENTIAL_NAME: &str = "grdr-approver";
const CREDENTIAL_ID_PREFIX: &str = "hello-";
const CREDENTIAL_ID_HEX_CHARS: usize = 24;

const HELLO_SCRIPT: &str = r#"
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Runtime.WindowsRuntime
[void][Windows.Security.Credentials.KeyCredentialManager, Windows.Security.Credentials, ContentType=WindowsRuntime]
[void][Windows.Security.Cryptography.CryptographicBuffer, Windows.Security.Cryptography, ContentType=WindowsRuntime]
[void][Windows.Security.Cryptography.Core.CryptographicPublicKeyBlobType, Windows.Security.Cryptography.Core, ContentType=WindowsRuntime]
$asTask = ([System.WindowsRuntimeSystemExtensions].GetMethods() | Where-Object { $_.Name -eq 'AsTask' -and $_.GetParameters().Count -eq 1 -and $_.GetParameters()[0].ParameterType.Name -eq 'IAsyncOperation`1' })[0]
function Await($op, [Type]$type) {
  $task = $asTask.MakeGenericMethod($type).Invoke($null, @($op))
  if (-not $task.Wait([int]$env:GRDR_HELLO_TIMEOUT_MS)) { throw 'Windows Hello timed out' }
  $task.Result
}
$mgr = [Windows.Security.Credentials.KeyCredentialManager]
$rt = [Windows.Security.Credentials.KeyCredentialRetrievalResult]
$name = $env:GRDR_HELLO_NAME
if ($env:GRDR_HELLO_OP -eq 'enroll') {
  $res = Await ($mgr::RequestCreateAsync($name, [Windows.Security.Credentials.KeyCredentialCreationOption]::FailIfExists)) $rt
  if ($res.Status -eq 'CredentialAlreadyExists') { $res = Await ($mgr::OpenAsync($name)) $rt }
} else {
  $res = Await ($mgr::OpenAsync($name)) $rt
}
if ($res.Status -ne 'Success') { throw ('Windows Hello key unavailable: ' + $res.Status) }
$cred = $res.Credential
$pub = $cred.RetrievePublicKey([Windows.Security.Cryptography.Core.CryptographicPublicKeyBlobType]::Pkcs1RsaPublicKey)
$out = @{ public_key = [Windows.Security.Cryptography.CryptographicBuffer]::EncodeToBase64String($pub) }
if ($env:GRDR_HELLO_OP -eq 'enroll') {
  $att = Await ($cred.GetAttestationAsync()) ([Windows.Security.Credentials.KeyCredentialAttestationResult])
  if ($att.Status -eq 'Success') { $out.attestation = [Windows.Security.Cryptography.CryptographicBuffer]::EncodeToBase64String($att.AttestationBuffer) }
}
if ($env:GRDR_HELLO_OP -eq 'sign') {
  $data = [Windows.Security.Cryptography.CryptographicBuffer]::DecodeFromBase64String($env:GRDR_HELLO_CHALLENGE)
  $signed = Await ($cred.RequestSignAsync($data)) ([Windows.Security.Credentials.KeyCredentialOperationResult])
  if ($signed.Status -ne 'Success') { throw ('Windows Hello did not sign: ' + $signed.Status) }
  $out.signature = [Windows.Security.Cryptography.CryptographicBuffer]::EncodeToBase64String($signed.Result)
}
Write-Output ($out | ConvertTo-Json -Compress)
"#;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HelloOp {
    Enroll,
    Sign,
}

#[derive(Debug, Deserialize)]
struct HelloOutput {
    public_key: String,
    signature: Option<String>,
    attestation: Option<String>,
}

pub fn enrol(timeout_ms: u64) -> Result<ApproverEnrolment, ApproveError> {
    let out = run_hello(HelloOp::Enroll, None, timeout_ms)?;
    let mut enrolment = enrolment_from_public_key(&out.public_key)?;
    enrolment.attestation_b64 = out.attestation;
    Ok(enrolment)
}

pub fn sign(challenge: &[u8; 32], timeout_ms: u64) -> Result<StepUpProof, ApproveError> {
    let challenge_b64 = B64.encode(challenge);
    let out = run_hello(HelloOp::Sign, Some(&challenge_b64), timeout_ms)?;
    let signature_b64 = out.signature.ok_or_else(|| {
        ApproveError::StepUpFailed("Windows Hello returned no signature".to_owned())
    })?;
    Ok(StepUpProof {
        method: VerificationMethod::WindowsHello,
        algorithm: ProofAlgorithm::RsaPkcs1Sha256,
        credential_id: enrolment_from_public_key(&out.public_key)?.credential_id,
        signature_b64,
    })
}

fn enrolment_from_public_key(public_key_b64: &str) -> Result<ApproverEnrolment, ApproveError> {
    let raw = B64.decode(public_key_b64.as_bytes()).map_err(|e| {
        ApproveError::StepUpFailed(format!("Windows Hello public key is not base64: {e}"))
    })?;
    let digest = sha256_hex(&raw);
    let short = digest.get(..CREDENTIAL_ID_HEX_CHARS).unwrap_or(&digest);
    Ok(ApproverEnrolment {
        credential_id: format!("{CREDENTIAL_ID_PREFIX}{short}"),
        algorithm: ProofAlgorithm::RsaPkcs1Sha256,
        public_key_b64: public_key_b64.to_owned(),
        attestation_b64: None,
    })
}

fn run_hello(
    op: HelloOp,
    challenge_b64: Option<&str>,
    timeout_ms: u64,
) -> Result<HelloOutput, ApproveError> {
    let powershell = windows_powershell_exe()?;
    let mut command = Command::new(powershell);
    command
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-EncodedCommand",
            &encode_utf16le_base64(HELLO_SCRIPT),
        ])
        .env("GRDR_HELLO_NAME", CREDENTIAL_NAME)
        .env("GRDR_HELLO_TIMEOUT_MS", timeout_ms.to_string())
        .env(
            "GRDR_HELLO_OP",
            match op {
                HelloOp::Enroll => "enroll",
                HelloOp::Sign => "sign",
            },
        );
    if let Some(challenge) = challenge_b64 {
        command.env("GRDR_HELLO_CHALLENGE", challenge);
    }
    let output = command
        .output()
        .map_err(|e| ApproveError::StepUpFailed(format!("Windows Hello launch failed: {e}")))?;
    if !output.status.success() {
        let detail = String::from_utf8_lossy(&output.stderr);
        let first_line = detail.lines().next().unwrap_or("no detail");
        return Err(ApproveError::StepUpFailed(format!(
            "Windows Hello step-up failed: {first_line}"
        )));
    }
    serde_json::from_slice(&output.stdout).map_err(|e| {
        ApproveError::StepUpFailed(format!("Windows Hello returned unreadable output: {e}"))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn credential_id_is_stable_for_a_public_key() {
        let key = B64.encode(b"public-key-bytes");
        let first = enrolment_from_public_key(&key).expect("enrolment");
        let second = enrolment_from_public_key(&key).expect("enrolment");
        assert_eq!(first, second);
        assert!(first.credential_id.starts_with(CREDENTIAL_ID_PREFIX));
        assert_eq!(
            first.credential_id.len(),
            CREDENTIAL_ID_PREFIX.len() + CREDENTIAL_ID_HEX_CHARS
        );
    }

    #[test]
    fn non_base64_public_key_is_refused() {
        assert!(enrolment_from_public_key("***").is_err());
    }
}

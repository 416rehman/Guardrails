// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Pure-Rust Linux `/dev/tpmrm0` TPM 2.0 device signing key store.

#[cfg(target_os = "linux")]
use std::fs;
#[cfg(target_os = "linux")]
use std::io::{ErrorKind, Read as _, Write as _};
use std::path::{Path, PathBuf};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use grdr_crypto::{
    KeyFileScope, delete_private_key_file, read_verified_key_bytes, sha256_digest,
    write_private_key_bytes_no_clobber,
};

#[cfg(target_os = "linux")]
use crate::device_key_linux_tpm2::TPM_HEADER_LEN;
use crate::device_key_linux_tpm2::{
    MAX_TPM_RESPONSE_BYTES, SealedTpmKey, TPM2_CAP_TPM_PROPERTIES, TPM2_ST_NO_SESSIONS,
    build_flush_context_cmd, build_get_capability_cmd, create_child_signing_key,
    create_primary_srk, decode_sealed_blob, encode_sealed_blob, load_child_key,
    sign_with_loaded_key, validate_response_header,
};
use crate::device_keystore::{
    DeviceKeyAlgorithm, DeviceKeyBackendKind, DeviceKeyDescriptor, DeviceKeyError, DeviceKeyStore,
    KeyCustodyTier, KeyExportPolicy, compute_device_key_id, domain_separated_device_message,
    validate_key_label, verify_device_signature,
};

const TPMRM0_PATH: &str = "/dev/tpmrm0";

pub trait Tpm2Session {
    fn transmit(&mut self, command: &[u8]) -> Result<Vec<u8>, DeviceKeyError>;
}

pub trait Tpm2Transport: Send + Sync {
    fn open_session(&self) -> Result<Box<dyn Tpm2Session + '_>, DeviceKeyError>;
}

pub struct DevTpmRm0 {
    device_path: PathBuf,
}

#[cfg(target_os = "linux")]
struct DevTpmRm0Session {
    file: fs::File,
}

pub struct LinuxTpm2Store<T: Tpm2Transport = DevTpmRm0> {
    transport: T,
    state_dir: PathBuf,
}

struct TpmSessionScope<'a> {
    session: Box<dyn Tpm2Session + 'a>,
    handles: Vec<u32>,
}

impl<'a> TpmSessionScope<'a> {
    fn open<T: Tpm2Transport>(transport: &'a T) -> Result<Self, DeviceKeyError> {
        Ok(Self {
            session: transport.open_session()?,
            handles: Vec::with_capacity(2),
        })
    }

    fn session_mut(&mut self) -> &mut dyn Tpm2Session {
        &mut *self.session
    }

    fn track(&mut self, handle: u32) {
        if handle != 0 {
            self.handles.push(handle);
        }
    }
}

impl Drop for TpmSessionScope<'_> {
    fn drop(&mut self) {
        while let Some(handle) = self.handles.pop() {
            let cmd = build_flush_context_cmd(handle);
            let _ = self.session.transmit(&cmd);
        }
    }
}

impl DevTpmRm0 {
    #[must_use]
    pub fn with_path(device_path: impl Into<PathBuf>) -> Self {
        Self {
            device_path: device_path.into(),
        }
    }

    fn precondition_err(&self, detail: String) -> DeviceKeyError {
        DeviceKeyError::PreconditionUnmet {
            backend: DeviceKeyBackendKind::LinuxTpm2,
            precondition: format!("{} character device", self.device_path.display()),
            detail,
        }
    }
}

impl Tpm2Transport for DevTpmRm0 {
    fn open_session(&self) -> Result<Box<dyn Tpm2Session + '_>, DeviceKeyError> {
        #[cfg(not(target_os = "linux"))]
        {
            Err(self.precondition_err("Linux /dev/tpmrm0 requires Linux host".into()))
        }
        #[cfg(target_os = "linux")]
        {
            use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _, OpenOptionsExt as _};

            let lstat = match fs::symlink_metadata(&self.device_path) {
                Ok(meta) => meta,
                Err(err)
                    if matches!(
                        err.kind(),
                        ErrorKind::NotFound | ErrorKind::PermissionDenied
                    ) =>
                {
                    return Err(self.precondition_err(format!("cannot stat device: {err}")));
                }
                Err(err) => {
                    return Err(DeviceKeyError::Unavailable {
                        backend: DeviceKeyBackendKind::LinuxTpm2,
                        detail: format!("stat {}: {err}", self.device_path.display()),
                    });
                }
            };
            if lstat.file_type().is_symlink() || !lstat.file_type().is_char_device() {
                return Err(DeviceKeyError::StoreFailed {
                    detail: format!(
                        "refusing non-character TPM device {}",
                        self.device_path.display()
                    ),
                });
            }
            let file = match fs::OpenOptions::new()
                .read(true)
                .write(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .open(&self.device_path)
            {
                Ok(f) => f,
                Err(err)
                    if matches!(
                        err.kind(),
                        ErrorKind::NotFound | ErrorKind::PermissionDenied
                    ) =>
                {
                    return Err(self.precondition_err(format!("cannot open device: {err}")));
                }
                Err(err) => {
                    return Err(DeviceKeyError::Unavailable {
                        backend: DeviceKeyBackendKind::LinuxTpm2,
                        detail: format!("open {}: {err}", self.device_path.display()),
                    });
                }
            };
            let fstat = file.metadata().map_err(|e| DeviceKeyError::Unavailable {
                backend: DeviceKeyBackendKind::LinuxTpm2,
                detail: format!("fstat TPM device: {e}"),
            })?;
            if !fstat.file_type().is_char_device()
                || fstat.dev() != lstat.dev()
                || fstat.ino() != lstat.ino()
            {
                return Err(DeviceKeyError::StoreFailed {
                    detail: "TPM device changed identity between stat and open".into(),
                });
            }
            Ok(Box::new(DevTpmRm0Session { file }))
        }
    }
}

#[cfg(target_os = "linux")]
impl Tpm2Session for DevTpmRm0Session {
    fn transmit(&mut self, command: &[u8]) -> Result<Vec<u8>, DeviceKeyError> {
        self.file
            .write_all(command)
            .map_err(|e| DeviceKeyError::Unavailable {
                backend: DeviceKeyBackendKind::LinuxTpm2,
                detail: format!("write TPM2 command failed: {e}"),
            })?;

        let mut hdr = [0u8; TPM_HEADER_LEN];
        self.file
            .read_exact(&mut hdr)
            .map_err(|e| DeviceKeyError::Unavailable {
                backend: DeviceKeyBackendKind::LinuxTpm2,
                detail: format!("read TPM2 response header failed: {e}"),
            })?;
        let size_bytes: [u8; 4] =
            hdr.get(2..6)
                .and_then(|s| s.try_into().ok())
                .ok_or_else(|| DeviceKeyError::StoreFailed {
                    detail: "invalid TPM2 response header slice".into(),
                })?;
        let total_size = u32::from_be_bytes(size_bytes) as usize;
        if !(TPM_HEADER_LEN..=MAX_TPM_RESPONSE_BYTES).contains(&total_size) {
            return Err(DeviceKeyError::StoreFailed {
                detail: format!("invalid TPM2 response frame length {total_size}"),
            });
        }
        let mut out = vec![0u8; total_size];
        if let Some(dst) = out.get_mut(..TPM_HEADER_LEN) {
            dst.copy_from_slice(&hdr);
        }
        if let Some(rest) = out.get_mut(TPM_HEADER_LEN..) {
            self.file
                .read_exact(rest)
                .map_err(|e| DeviceKeyError::StoreFailed {
                    detail: format!("truncated TPM2 response payload: {e}"),
                })?;
        }
        Ok(out)
    }
}

impl LinuxTpm2Store<DevTpmRm0> {
    #[must_use]
    pub fn system(state_dir: &Path) -> Self {
        Self::with_transport(DevTpmRm0::with_path(TPMRM0_PATH), state_dir)
    }
}

impl<T: Tpm2Transport> LinuxTpm2Store<T> {
    #[must_use]
    pub fn with_transport(transport: T, state_dir: &Path) -> Self {
        Self {
            transport,
            state_dir: state_dir.to_path_buf(),
        }
    }

    fn sealed_path(&self, label: &str) -> Result<PathBuf, DeviceKeyError> {
        let valid = validate_key_label(label)?;
        Ok(self.state_dir.join(format!("{valid}.tpm2")))
    }

    fn load_or_create_sealed(
        &self,
        label: &str,
        scope: KeyFileScope,
    ) -> Result<(TpmSessionScope<'_>, u32, SealedTpmKey), DeviceKeyError> {
        let path = self.sealed_path(label)?;
        let mut tpm = TpmSessionScope::open(&self.transport)?;
        let srk = create_primary_srk(tpm.session_mut())?;
        tpm.track(srk);
        if let Some(raw) = read_verified_key_bytes(&path, MAX_TPM_RESPONSE_BYTES, scope)? {
            let sealed = decode_sealed_blob(&raw)?;
            return Ok((tpm, srk, sealed));
        }

        let created = create_child_signing_key(tpm.session_mut(), srk)?;
        let encoded = encode_sealed_blob(&created.private_blob, &created.public_blob)?;
        if !write_private_key_bytes_no_clobber(&path, &encoded, scope)? {
            let raw = read_verified_key_bytes(&path, MAX_TPM_RESPONSE_BYTES, scope)?.ok_or_else(
                || DeviceKeyError::StoreFailed {
                    detail: format!(
                        "sealed TPM2 key disappeared after creation race at {}",
                        path.display()
                    ),
                },
            )?;
            let existing = decode_sealed_blob(&raw)?;
            return Ok((tpm, srk, existing));
        }
        Ok((tpm, srk, created))
    }

    fn open_existing_sealed(
        &self,
        label: &str,
        scope: KeyFileScope,
    ) -> Result<(TpmSessionScope<'_>, u32, SealedTpmKey), DeviceKeyError> {
        let path = self.sealed_path(label)?;
        let raw =
            read_verified_key_bytes(&path, MAX_TPM_RESPONSE_BYTES, scope)?.ok_or_else(|| {
                DeviceKeyError::StoreFailed {
                    detail: format!("TPM2 sealed key missing at {}", path.display()),
                }
            })?;
        let sealed = decode_sealed_blob(&raw)?;
        let mut tpm = TpmSessionScope::open(&self.transport)?;
        let srk = create_primary_srk(tpm.session_mut())?;
        tpm.track(srk);
        Ok((tpm, srk, sealed))
    }
}

/// Load the sealed key into the TPM, proving it still opens there, and describe it.
fn describe_loaded_key(
    mut tpm: TpmSessionScope<'_>,
    srk: u32,
    sealed: SealedTpmKey,
) -> Result<DeviceKeyDescriptor, DeviceKeyError> {
    let child_handle = load_child_key(
        tpm.session_mut(),
        srk,
        &sealed.private_blob,
        &sealed.public_blob,
    )?;
    tpm.track(child_handle);
    Ok(DeviceKeyDescriptor {
        key_id: compute_device_key_id(&sealed.sec1_public_key),
        custody_tier: KeyCustodyTier::HardwareTpm,
        backend: DeviceKeyBackendKind::LinuxTpm2,
        algorithm: DeviceKeyAlgorithm::EcdsaP256,
        key_protection: KeyCustodyTier::HardwareTpm
            .status_protection_label()
            .to_string(),
        public_key_b64: B64.encode(sealed.sec1_public_key),
    })
}

impl<T: Tpm2Transport> DeviceKeyStore for LinuxTpm2Store<T> {
    fn backend_kind(&self) -> DeviceKeyBackendKind {
        DeviceKeyBackendKind::LinuxTpm2
    }

    fn custody_tier(&self) -> KeyCustodyTier {
        KeyCustodyTier::HardwareTpm
    }

    fn export_policy(&self) -> KeyExportPolicy {
        KeyExportPolicy::NonExportableHardware
    }

    fn probe_availability(&self) -> Result<(), DeviceKeyError> {
        let cmd = build_get_capability_cmd();
        let mut session = self.transport.open_session()?;
        let resp = session.transmit(&cmd)?;
        let mut cur = validate_response_header(&resp, TPM2_ST_NO_SESSIONS, "TPM2_GetCapability")?;
        let _more = cur.read_u8()?;
        let cap = cur.read_u32()?;
        let count = cur.read_u32()?;
        if cap != TPM2_CAP_TPM_PROPERTIES || count == 0 {
            return Err(DeviceKeyError::Unavailable {
                backend: DeviceKeyBackendKind::LinuxTpm2,
                detail: "TPM2_GetCapability returned empty property list".into(),
            });
        }
        Ok(())
    }

    fn load_or_create_key(
        &self,
        label: &str,
        scope: KeyFileScope,
    ) -> Result<DeviceKeyDescriptor, DeviceKeyError> {
        let (tpm, srk, sealed) = self.load_or_create_sealed(label, scope)?;
        describe_loaded_key(tpm, srk, sealed)
    }

    fn load_existing_key(
        &self,
        label: &str,
        scope: KeyFileScope,
    ) -> Result<Option<DeviceKeyDescriptor>, DeviceKeyError> {
        let path = self.sealed_path(label)?;
        if read_verified_key_bytes(&path, MAX_TPM_RESPONSE_BYTES, scope)?.is_none() {
            return Ok(None);
        }
        let (tpm, srk, sealed) = self.open_existing_sealed(label, scope)?;
        describe_loaded_key(tpm, srk, sealed).map(Some)
    }

    fn sign(
        &self,
        label: &str,
        scope: KeyFileScope,
        domain: &str,
        message: &[u8],
    ) -> Result<Vec<u8>, DeviceKeyError> {
        let (mut tpm, srk, sealed) = self.open_existing_sealed(label, scope)?;
        let child_handle = load_child_key(
            tpm.session_mut(),
            srk,
            &sealed.private_blob,
            &sealed.public_blob,
        )?;
        tpm.track(child_handle);
        let payload = domain_separated_device_message(domain, message);
        let digest = sha256_digest(&payload);
        sign_with_loaded_key(tpm.session_mut(), child_handle, &digest)
    }

    fn verify(
        &self,
        public_key: &[u8],
        algorithm: DeviceKeyAlgorithm,
        domain: &str,
        message: &[u8],
        signature: &[u8],
    ) -> Result<bool, DeviceKeyError> {
        verify_device_signature(public_key, algorithm, domain, message, signature)
    }

    fn delete_key(&self, label: &str, _scope: KeyFileScope) -> Result<(), DeviceKeyError> {
        let path = self.sealed_path(label)?;
        delete_private_key_file(&path).map_err(Into::into)
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::sync::Mutex;

    use grdr_crypto::approver_test_keys::TestApproverKey;
    use grdr_crypto::der_ecdsa_sig_to_fixed_rs;

    use crate::device_key_linux_tpm2::{
        SIGN_KEY_ATTRS, TPM2_ALG_ECC, TPM2_ALG_ECDSA, TPM2_ALG_NULL, TPM2_ALG_SHA256,
        TPM2_CC_CREATE, TPM2_CC_CREATE_PRIMARY, TPM2_CC_FLUSH_CONTEXT, TPM2_CC_GET_CAPABILITY,
        TPM2_CC_LOAD, TPM2_CC_SIGN, TPM2_ECC_NIST_P256, TPM2_PT_MANUFACTURER, TPM2_ST_SESSIONS,
        push_tpm2b,
    };

    use super::*;

    struct MockTpm2Transport {
        flushed: Mutex<Vec<u32>>,
        seen_digests: Mutex<Vec<[u8; 32]>>,
        next_handle: Mutex<u32>,
        fail_rc: Option<(Option<u32>, u32)>,
        key: TestApproverKey,
        payload_for_sign: Vec<u8>,
    }

    struct MockTpm2Session<'a> {
        parent: &'a MockTpm2Transport,
        live_handles: Vec<u32>,
    }

    impl MockTpm2Transport {
        fn new(fail_rc: Option<u32>, domain: &str, message: &[u8]) -> Self {
            Self::with_failure(fail_rc.map(|rc| (None, rc)), domain, message)
        }

        fn fail_command(cc: u32, rc: u32, domain: &str, message: &[u8]) -> Self {
            Self::with_failure(Some((Some(cc), rc)), domain, message)
        }

        fn with_failure(fail_rc: Option<(Option<u32>, u32)>, domain: &str, message: &[u8]) -> Self {
            Self {
                flushed: Mutex::new(Vec::new()),
                seen_digests: Mutex::new(Vec::new()),
                next_handle: Mutex::new(0x8000_0001),
                fail_rc,
                key: TestApproverKey::generate_ecdsa().unwrap(),
                payload_for_sign: domain_separated_device_message(domain, message),
            }
        }

        fn alloc_handle(&self) -> u32 {
            let mut next = self.next_handle.lock().unwrap();
            let h = *next;
            *next = next.saturating_add(1);
            h
        }

        fn wrap_resp(tag: u16, rc: u32, payload: &[u8]) -> Vec<u8> {
            let total = u32::try_from(10usize.saturating_add(payload.len())).unwrap();
            let mut out = Vec::with_capacity(total as usize);
            out.extend_from_slice(&tag.to_be_bytes());
            out.extend_from_slice(&total.to_be_bytes());
            out.extend_from_slice(&rc.to_be_bytes());
            out.extend_from_slice(payload);
            out
        }
    }

    impl Tpm2Transport for MockTpm2Transport {
        fn open_session(&self) -> Result<Box<dyn Tpm2Session + '_>, DeviceKeyError> {
            Ok(Box::new(MockTpm2Session {
                parent: self,
                live_handles: Vec::new(),
            }))
        }
    }

    impl Tpm2Session for MockTpm2Session<'_> {
        fn transmit(&mut self, command: &[u8]) -> Result<Vec<u8>, DeviceKeyError> {
            let cc = u32::from_be_bytes(command[6..10].try_into().unwrap());
            if let Some((target_cc, rc)) = self.parent.fail_rc
                && cc != TPM2_CC_FLUSH_CONTEXT
                && target_cc.is_none_or(|expected| expected == cc)
            {
                return Ok(MockTpm2Transport::wrap_resp(TPM2_ST_NO_SESSIONS, rc, &[]));
            }
            match cc {
                TPM2_CC_GET_CAPABILITY => {
                    let mut p = Vec::new();
                    p.push(0);
                    p.extend_from_slice(&TPM2_CAP_TPM_PROPERTIES.to_be_bytes());
                    p.extend_from_slice(&1u32.to_be_bytes());
                    p.extend_from_slice(&TPM2_PT_MANUFACTURER.to_be_bytes());
                    p.extend_from_slice(&0x494E_5443u32.to_be_bytes());
                    Ok(MockTpm2Transport::wrap_resp(TPM2_ST_NO_SESSIONS, 0, &p))
                }
                TPM2_CC_CREATE_PRIMARY => {
                    let h = self.parent.alloc_handle();
                    self.live_handles.push(h);
                    let mut p = Vec::new();
                    p.extend_from_slice(&h.to_be_bytes());
                    p.extend_from_slice(&0u32.to_be_bytes());
                    Ok(MockTpm2Transport::wrap_resp(TPM2_ST_SESSIONS, 0, &p))
                }
                TPM2_CC_CREATE => {
                    let parent_h = u32::from_be_bytes(command[10..14].try_into().unwrap());
                    if !self.live_handles.contains(&parent_h) {
                        return Ok(MockTpm2Transport::wrap_resp(
                            TPM2_ST_NO_SESSIONS,
                            0x0000_018B,
                            &[],
                        ));
                    }
                    let mut pub_area = Vec::new();
                    pub_area.extend_from_slice(&TPM2_ALG_ECC.to_be_bytes());
                    pub_area.extend_from_slice(&TPM2_ALG_SHA256.to_be_bytes());
                    pub_area.extend_from_slice(&SIGN_KEY_ATTRS.to_be_bytes());
                    pub_area.extend_from_slice(&0u16.to_be_bytes());
                    pub_area.extend_from_slice(&TPM2_ALG_NULL.to_be_bytes());
                    pub_area.extend_from_slice(&TPM2_ALG_ECDSA.to_be_bytes());
                    pub_area.extend_from_slice(&TPM2_ALG_SHA256.to_be_bytes());
                    pub_area.extend_from_slice(&TPM2_ECC_NIST_P256.to_be_bytes());
                    pub_area.extend_from_slice(&TPM2_ALG_NULL.to_be_bytes());
                    let sec1 = self.parent.key.public_key();
                    push_tpm2b(&mut pub_area, &sec1[1..33]).unwrap();
                    push_tpm2b(&mut pub_area, &sec1[33..65]).unwrap();

                    let mut params = Vec::new();
                    push_tpm2b(&mut params, b"sealed-tpm-priv").unwrap();
                    push_tpm2b(&mut params, &pub_area).unwrap();

                    let mut p = Vec::new();
                    p.extend_from_slice(&(params.len() as u32).to_be_bytes());
                    p.extend_from_slice(&params);
                    Ok(MockTpm2Transport::wrap_resp(TPM2_ST_SESSIONS, 0, &p))
                }
                TPM2_CC_LOAD => {
                    let parent_h = u32::from_be_bytes(command[10..14].try_into().unwrap());
                    if !self.live_handles.contains(&parent_h) {
                        return Ok(MockTpm2Transport::wrap_resp(
                            TPM2_ST_NO_SESSIONS,
                            0x0000_018B,
                            &[],
                        ));
                    }
                    let child_h = self.parent.alloc_handle();
                    self.live_handles.push(child_h);
                    let mut p = Vec::new();
                    p.extend_from_slice(&child_h.to_be_bytes());
                    p.extend_from_slice(&0u32.to_be_bytes());
                    Ok(MockTpm2Transport::wrap_resp(TPM2_ST_SESSIONS, 0, &p))
                }
                TPM2_CC_SIGN => {
                    let key_h = u32::from_be_bytes(command[10..14].try_into().unwrap());
                    if !self.live_handles.contains(&key_h) {
                        return Ok(MockTpm2Transport::wrap_resp(
                            TPM2_ST_NO_SESSIONS,
                            0x0000_018B,
                            &[],
                        ));
                    }
                    let digest_start = 29;
                    let digest: [u8; 32] =
                        command[digest_start..digest_start + 32].try_into().unwrap();
                    self.parent.seen_digests.lock().unwrap().push(digest);
                    if digest != sha256_digest(&self.parent.payload_for_sign) {
                        return Err(DeviceKeyError::StoreFailed {
                            detail: "unexpected TPM2_Sign digest payload".into(),
                        });
                    }

                    let der_sig = self.parent.key.sign(&self.parent.payload_for_sign).unwrap();
                    let fixed_sig = der_ecdsa_sig_to_fixed_rs(&der_sig).unwrap();
                    let mut sig_params = Vec::new();
                    sig_params.extend_from_slice(&TPM2_ALG_ECDSA.to_be_bytes());
                    sig_params.extend_from_slice(&TPM2_ALG_SHA256.to_be_bytes());
                    push_tpm2b(&mut sig_params, &fixed_sig[..32]).unwrap();
                    push_tpm2b(&mut sig_params, &fixed_sig[32..]).unwrap();

                    let mut p = Vec::new();
                    p.extend_from_slice(&(sig_params.len() as u32).to_be_bytes());
                    p.extend_from_slice(&sig_params);
                    Ok(MockTpm2Transport::wrap_resp(TPM2_ST_SESSIONS, 0, &p))
                }
                TPM2_CC_FLUSH_CONTEXT => {
                    let h = u32::from_be_bytes(command[10..14].try_into().unwrap());
                    self.live_handles.retain(|item| *item != h);
                    self.parent.flushed.lock().unwrap().push(h);
                    Ok(MockTpm2Transport::wrap_resp(TPM2_ST_NO_SESSIONS, 0, &[]))
                }
                other => Err(DeviceKeyError::StoreFailed {
                    detail: format!("unexpected TPM2 command 0x{other:08x}"),
                }),
            }
        }
    }

    #[test]
    fn tpm2_store_roundtrips_flushes_handles_and_rejects_bad_frames() {
        let nonce = grdr_crypto::random_bytes_16().unwrap_or([2u8; 16]);
        let dir = std::env::temp_dir().join(format!(
            "grdr-tpm2-test-{}",
            grdr_crypto::encode_lower_hex(&nonce)
        ));
        fs::create_dir_all(&dir).unwrap();

        let store = LinuxTpm2Store::with_transport(
            MockTpm2Transport::new(None, "test.tpm2.v1", b"attest"),
            &dir,
        );
        store.probe_availability().unwrap();
        let d1 = store
            .load_or_create_key("node-tpm", KeyFileScope::User)
            .unwrap();
        assert_eq!(d1.custody_tier, KeyCustodyTier::HardwareTpm);
        assert_eq!(d1.algorithm, DeviceKeyAlgorithm::EcdsaP256);

        let d2 = store
            .load_or_create_key("node-tpm", KeyFileScope::User)
            .unwrap();
        assert_eq!(d1.key_id, d2.key_id);

        let sig = store
            .sign("node-tpm", KeyFileScope::User, "test.tpm2.v1", b"attest")
            .unwrap();
        let pk = B64.decode(&d1.public_key_b64).unwrap();
        assert!(
            store
                .verify(
                    &pk,
                    DeviceKeyAlgorithm::EcdsaP256,
                    "test.tpm2.v1",
                    b"attest",
                    &sig
                )
                .unwrap()
        );
        assert!(!store.transport.flushed.lock().unwrap().is_empty());
        assert_eq!(
            *store.transport.seen_digests.lock().unwrap(),
            vec![sha256_digest(&domain_separated_device_message(
                "test.tpm2.v1",
                b"attest"
            ))]
        );

        // Reject corrupt sealed TPM2 blob instead of silently creating a replacement key.
        fs::write(dir.join("node-tpm.tpm2"), b"corrupt-blob").unwrap();
        assert!(matches!(
            store.load_or_create_key("node-tpm", KeyFileScope::User),
            Err(DeviceKeyError::StoreFailed { .. })
        ));

        // Signing after sealed blob deletion fails closed instead of auto-creating a new key.
        let _ = fs::remove_file(dir.join("node-tpm.tpm2"));
        assert!(matches!(
            store.sign("node-tpm", KeyFileScope::User, "test.tpm2.v1", b"attest"),
            Err(DeviceKeyError::StoreFailed { .. })
        ));

        // Transient handles live strictly inside one TPM session and become invalid after close.
        let srk = {
            let mut s1 = store.transport.open_session().unwrap();
            create_primary_srk(&mut *s1).unwrap()
        };
        let mut s2 = store.transport.open_session().unwrap();
        assert!(matches!(
            create_child_signing_key(&mut *s2, srk),
            Err(DeviceKeyError::Unavailable { .. })
        ));

        // TPM error code maps cleanly to Unavailable for software fallback.
        let failing = LinuxTpm2Store::with_transport(
            MockTpm2Transport::new(Some(0x0000_0100), "test.tpm2.v1", b"attest"),
            &dir,
        );
        assert!(matches!(
            failing.probe_availability(),
            Err(DeviceKeyError::Unavailable { .. })
        ));

        // Permanent owner-auth failure during key creation maps to PreconditionUnmet while probe still passes.
        let owner_auth = LinuxTpm2Store::with_transport(
            MockTpm2Transport::fail_command(
                TPM2_CC_CREATE_PRIMARY,
                0x0000_09A2,
                "test.tpm2.v1",
                b"attest",
            ),
            &dir,
        );
        owner_auth.probe_availability().unwrap();
        assert!(
            owner_auth
                .load_existing_key("node-tpm-auth", KeyFileScope::Protected)
                .unwrap()
                .is_none()
        );
        assert!(matches!(
            owner_auth.load_or_create_key("node-tpm-auth", KeyFileScope::Protected),
            Err(DeviceKeyError::PreconditionUnmet { ref precondition, .. })
                if precondition == "tpm_2_0_empty_owner_auth"
        ));
        let resolved = crate::device_keystore::open_device_key_store_with_primary(
            Some(Box::new(owner_auth)),
            &dir,
            "node-tpm-auth",
            KeyFileScope::User,
        )
        .unwrap();
        assert_eq!(resolved.custody_tier(), KeyCustodyTier::SoftwareFallback);
        assert!(
            resolved
                .fallback_reason()
                .is_some_and(|r| r.contains("tpm_2_0_empty_owner_auth"))
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_dev_tpmrm0_transport_rejects_regular_file_and_reports_missing_device() {
        let nonce = grdr_crypto::random_bytes_16().unwrap_or([4u8; 16]);
        let dir = std::env::temp_dir().join(format!(
            "grdr-tpmrm0-dev-check-{}",
            grdr_crypto::encode_lower_hex(&nonce)
        ));
        fs::create_dir_all(&dir).unwrap();
        let fake_dev = dir.join("fake-tpmrm0");
        fs::write(&fake_dev, b"not-a-char-dev").unwrap();

        let spoof_err = DevTpmRm0::with_path(&fake_dev)
            .open_session()
            .err()
            .expect("spoofed non-char file must fail");
        assert!(matches!(spoof_err, DeviceKeyError::StoreFailed { .. }));

        let missing_err = DevTpmRm0::with_path(dir.join("nonexistent-tpmrm0"))
            .open_session()
            .err()
            .expect("missing tpmrm0 must report PreconditionUnmet");
        assert!(matches!(
            missing_err,
            DeviceKeyError::PreconditionUnmet { .. }
        ));

        let _ = fs::remove_dir_all(&dir);
    }
}

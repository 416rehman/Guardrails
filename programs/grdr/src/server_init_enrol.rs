// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use grdr_crypto::{
    KeyFileScope, SigningKeypair, read_existing_keypair_with_scope,
    write_private_key_bytes_no_clobber,
};
use grdr_model::{KeyPurpose, SigningKeypairExt as _};
use grdr_server_config::state_layout::{DEPLOYMENT_KEYS_FILE, ROOT_KEY_FILE, SIGNING_KEY_FILE};
use grdr_wire::enrolment_file::{
    ENROLMENT_FILE_VERSION, EnrolmentFile, ServerIdentity, key_fingerprint,
};
use zeroize::Zeroizing;

use crate::airgap::server_keys::{KeysBackendArgs, ServerProfileArg};

const SERVER_INIT_CEREMONY_ID: &str = "server-init";

pub(super) struct CreatedKeyFiles(Vec<PathBuf>);

impl CreatedKeyFiles {
    fn new() -> Self {
        Self(Vec::new())
    }

    fn push(&mut self, path: PathBuf) {
        self.0.push(path);
    }

    fn extend(&mut self, paths: Vec<PathBuf>) {
        self.0.extend(paths);
    }

    pub(super) fn remove(&self) {
        for path in &self.0 {
            let _ = fs::remove_file(path);
        }
    }
}

pub(super) fn is_not_found(path: &Path) -> bool {
    matches!(
        fs::symlink_metadata(path),
        Err(err) if err.kind() == ErrorKind::NotFound
    )
}

pub(super) struct EnrolmentMaterial {
    pub(super) bytes: Zeroizing<String>,
    pub(super) fleet_key_fingerprint: String,
    pub(super) server_key_fingerprint: String,
    pub(super) fleet_pinned_key: String,
    pub(super) server_pinned_key: String,
    created: CreatedKeyFiles,
}

impl EnrolmentMaterial {
    pub(super) fn cleanup_created(&self) {
        self.created.remove();
    }
}

/// `enrol.toml`: the enrolment key and the server's identity, signed with the placed `fleet`
/// key from `data`, so a joining machine pins that key before it asks the server.
pub(super) fn signed_enrolment_file(
    data: &Path,
    public_url: &str,
    token: Zeroizing<String>,
    tls_anchors: Option<String>,
) -> Result<EnrolmentMaterial, String> {
    let mut created = CreatedKeyFiles::new();
    match build_enrolment_material(data, public_url, token, tls_anchors, &mut created) {
        Ok(mut material) => {
            material.created = created;
            Ok(material)
        }
        Err(err) => {
            created.remove();
            Err(err)
        }
    }
}

fn load_or_create_signing_key(
    path: &Path,
    created: &mut CreatedKeyFiles,
) -> Result<SigningKeypair, String> {
    if let Some(key) = read_existing_keypair_with_scope(path, KeyFileScope::User)
        .map_err(|_| "cannot read the server signing key")?
    {
        return Ok(key);
    }
    let key = SigningKeypair::generate().map_err(|_| "cannot create the server signing key")?;
    let seed = Zeroizing::new(key.seed_b64());
    let wrote = write_private_key_bytes_no_clobber(path, seed.as_bytes(), KeyFileScope::User)
        .map_err(|_| "cannot create the server signing key")?;
    if wrote {
        created.push(path.to_owned());
        return Ok(key);
    }
    read_existing_keypair_with_scope(path, KeyFileScope::User)
        .map_err(|_| "cannot read the server signing key")?
        .ok_or_else(|| "cannot read the server signing key".to_owned())
}

fn build_enrolment_material(
    data: &Path,
    public_url: &str,
    mut token: Zeroizing<String>,
    tls_anchors: Option<String>,
    created: &mut CreatedKeyFiles,
) -> Result<EnrolmentMaterial, String> {
    let backend = KeysBackendArgs {
        profile: ServerProfileArg::Embedded,
        data_dir: Some(data.to_owned()),
        object_store_dir: None,
        keys_config: None,
    };
    let root_path = data.join(ROOT_KEY_FILE);
    let root_absent = is_not_found(&root_path);
    let store = backend
        .open_for_place(SERVER_INIT_CEREMONY_ID, None)
        .map_err(|err| err.to_string())?;
    let (_, placed_created) = store
        .place_tracking_created(SERVER_INIT_CEREMONY_ID, None)
        .map_err(|err| err.to_string())?;
    let created_key_set = placed_created
        .iter()
        .any(|path| path.file_name() == Some(std::ffi::OsStr::new(DEPLOYMENT_KEYS_FILE)));
    created.extend(placed_created);
    if root_absent && created_key_set {
        created.push(root_path);
    }
    let (deployment_id, fleet_key) = store.fleet_signer().map_err(|err| err.to_string())?;
    let server_key = load_or_create_signing_key(&data.join(SIGNING_KEY_FILE), created)?;
    if fleet_key.key_id() == server_key.key_id() {
        return Err("the placed fleet key matches the server signing key".into());
    }
    let delegable = KeyPurpose::fleet_delegable();
    let content = KeyPurpose::fleet_delegated_content();
    let fleet_info = fleet_key.public_info_for(&delegable);
    let server_info = server_key.public_info_for(&content);
    let fleet_key_fingerprint = key_fingerprint(&fleet_info.public_key_b64)
        .map_err(|err| format!("cannot hash fleet signing key: {err}"))?;
    let server_key_fingerprint = key_fingerprint(&server_info.public_key_b64)
        .map_err(|err| format!("cannot hash server signing key: {err}"))?;
    let fleet_pinned_key = fleet_info.pinned_spec();
    let server_pinned_key = server_info.pinned_spec();
    let server = ServerIdentity {
        server_origin: public_url.to_owned(),
        deployment_id,
        fleet_key: fleet_info,
        server_tls_anchors: tls_anchors,
        server_spki_pins: Vec::new(),
        project_root_fingerprint: None,
        deployment_root_fingerprint: None,
    };
    let file = EnrolmentFile {
        version: ENROLMENT_FILE_VERSION,
        token: std::mem::take(&mut *token),
        signature: server
            .sign(&fleet_key)
            .map_err(|_| "cannot sign the enrolment file")?,
        server,
    };
    let bytes = toml::to_string(&file)
        .map(Zeroizing::new)
        .map_err(|_| "cannot encode enrolment file".to_owned())?;
    Ok(EnrolmentMaterial {
        bytes,
        fleet_key_fingerprint,
        server_key_fingerprint,
        fleet_pinned_key,
        server_pinned_key,
        created: CreatedKeyFiles::new(),
    })
}

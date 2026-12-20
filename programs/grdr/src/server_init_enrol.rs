// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::path::Path;

use grdr_model::{KeyPurpose, SigningKeypairExt as _};
use grdr_server_config::state_layout::SIGNING_KEY_FILE;
use grdr_wire::enrolment_file::{
    ENROLMENT_FILE_VERSION, EnrolmentFile, ServerIdentity, key_fingerprint,
};
use zeroize::Zeroizing;

use crate::airgap::server_keys::{KeysBackendArgs, ServerProfileArg};

const SERVER_INIT_CEREMONY_ID: &str = "server-init";

pub(super) struct EnrolmentMaterial {
    pub(super) bytes: Zeroizing<String>,
    pub(super) fleet_key_fingerprint: String,
    pub(super) server_key_fingerprint: String,
    pub(super) fleet_pinned_key: String,
    pub(super) server_pinned_key: String,
}

/// `enrol.toml`: the enrolment key and the server's identity, signed with the placed `fleet`
/// key from `data`, so a joining machine pins that key before it asks the server.
pub(super) fn signed_enrolment_file(
    data: &Path,
    public_url: &str,
    token: &str,
    tls_anchors: Option<String>,
) -> Result<EnrolmentMaterial, String> {
    let backend = KeysBackendArgs {
        profile: ServerProfileArg::Embedded,
        data_dir: Some(data.to_owned()),
        object_store_dir: None,
        keys_config: None,
    };
    let store = backend
        .open_for_place(SERVER_INIT_CEREMONY_ID, None)
        .map_err(|err| err.to_string())?;
    store
        .place(SERVER_INIT_CEREMONY_ID, None)
        .map_err(|err| err.to_string())?;
    let (deployment_id, fleet_key) = store.fleet_signer().map_err(|err| err.to_string())?;
    let server_key = grdr_crypto::load_or_create_keypair(&data.join(SIGNING_KEY_FILE))
        .map_err(|_| "cannot create the server signing key")?;
    if fleet_key.key_id() == server_key.key_id() {
        return Err("the placed fleet key matches the server signing key".into());
    }
    let delegable = KeyPurpose::fleet_delegable();
    let content: Vec<KeyPurpose> = delegable
        .iter()
        .copied()
        .filter(|purpose| *purpose != KeyPurpose::CheckinReply)
        .collect();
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
        token: token.to_owned(),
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
    })
}

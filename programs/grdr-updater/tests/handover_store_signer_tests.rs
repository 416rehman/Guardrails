// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! What the updater writes for a store-signed handover is what `grdr-hook` reads: the public key
//! line names the store's signature kind and the marker verifies under it.

mod support;

use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use grdr_crypto::{SignatureKind, sha256_hex};
use grdr_model::InstallProfile;
use grdr_os_clock::ManualClock;
use grdr_update::UpdateSlot;
use grdr_updater::handover::{
    DEFAULT_HANDOVER_WINDOW_MS, HANDOVER_MARKER_DOMAIN, HandoverCoordinator, HandoverMarker,
    HandoverMarkerBody,
};
use grdr_updater::journal_key::{
    JournalKeyCreation, JournalKeyStore, JournalKeyStoreProbe, load_journal_signer,
};
use support::memory_store::{Curve, MemoryStore};

const SEC1_UNCOMPRESSED_P256_LEN: usize = 65;
const ED25519_PUBLIC_KEY_LEN: usize = 32;

#[cfg(test)]
mod marker_check {
    use super::*;

    pub(super) fn check_store_signed_marker(
        curve: Curve,
        expected_tag: &str,
        public_key_len: usize,
    ) {
        let base = std::env::var_os(if cfg!(windows) {
            "LOCALAPPDATA"
        } else {
            "HOME"
        })
        .map_or_else(std::env::temp_dir, std::path::PathBuf::from);
        let root = base.join(format!(
            "grdr-updater-handover-store-{}",
            uuid::Uuid::now_v7().simple()
        ));
        std::fs::create_dir_all(&root).unwrap();
        let binary = b"slot binary";
        let binary_path = root.join("target.bin");
        std::fs::write(&binary_path, binary).unwrap();
        let store = Arc::new(MemoryStore::with_curve(curve));
        let probe =
            JournalKeyStoreProbe::Ready(JournalKeyStore::new(Arc::<MemoryStore>::clone(&store)));
        let signer = load_journal_signer(
            InstallProfile::User,
            &root,
            JournalKeyCreation::FirstStart,
            &probe,
        )
        .unwrap();
        let clock = ManualClock::new(
            jiff::Timestamp::from_second(1_760_000_000).unwrap(),
            std::time::Duration::from_secs(20),
        );

        HandoverCoordinator::new(&root)
            .with_signing(signer, None)
            .prepare_handover(
                UpdateSlot::SlotB,
                &binary_path,
                &sha256_hex(binary),
                DEFAULT_HANDOVER_WINDOW_MS,
                &clock,
            )
            .unwrap();

        let marker: HandoverMarker =
            serde_json::from_slice(&std::fs::read(root.join("handover")).unwrap()).unwrap();
        let pub_line = std::fs::read_to_string(root.join("handover.pub")).unwrap();
        let mut parts = pub_line.trim_end().rsplitn(3, ':');
        let public_key_b64 = parts.next().expect("no public key");
        let tag = parts.next().expect("no kind");
        let key_id = parts.next().expect("no key id");
        assert_eq!(tag, expected_tag);
        assert_eq!(key_id, marker.key_id);
        assert_eq!(B64.decode(public_key_b64).unwrap().len(), public_key_len);

        let kind = SignatureKind::from_tag(tag).expect("unknown kind");
        let body = |marker: &HandoverMarker| {
            serde_json::to_vec(&HandoverMarkerBody {
                version: marker.version,
                marker_status: marker.marker_status,
                target_slot: marker.target_slot,
                target_binary_path: marker.target_binary_path.clone(),
                target_sha256: marker.target_sha256.clone(),
                boot_id: marker.boot_id.clone(),
                created_mono_ms: marker.created_mono_ms,
                expires_mono_ms: marker.expires_mono_ms,
                issued_wall_unix_ms: marker.issued_wall_unix_ms,
                expires_wall_unix_ms: marker.expires_wall_unix_ms,
            })
        };
        kind.verify(
            public_key_b64,
            HANDOVER_MARKER_DOMAIN,
            &body(&marker).unwrap(),
            &marker.signature_b64,
        )
        .unwrap();

        let mut tampered = marker.clone();
        tampered.expires_mono_ms = tampered.expires_mono_ms.saturating_add(1);
        assert!(
            kind.verify(
                public_key_b64,
                HANDOVER_MARKER_DOMAIN,
                &body(&tampered).unwrap(),
                &marker.signature_b64,
            )
            .is_err()
        );
        let _ = std::fs::remove_dir_all(&root);
    }
}

#[test]
fn a_p256_store_signed_marker_verifies_under_its_pub_line() {
    marker_check::check_store_signed_marker(
        Curve::P256,
        "device-ecdsa-p256",
        SEC1_UNCOMPRESSED_P256_LEN,
    )
}

#[test]
fn an_ed25519_store_signed_marker_verifies_under_its_pub_line() {
    marker_check::check_store_signed_marker(
        Curve::Ed25519,
        "device-ed25519",
        ED25519_PUBLIC_KEY_LEN,
    )
}

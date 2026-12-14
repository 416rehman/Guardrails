// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use super::*;
use grdr_wire::messages::EndpointServiceKind;

#[test]
fn handover_child_args_strip_overrides_in_protected_profile_and_set_handover_flag() {
    let protected_params = HandoverChildParams {
        profile: Profile::Protected,
        data_dir: Some(PathBuf::from("D:/data")),
        state_dir: Some(PathBuf::from("D:/state")),
        decide_endpoint: Some("/tmp/dec.sock".into()),
        local_endpoint: Some("/tmp/loc.sock".into()),
        sensor_ingest_endpoint: Some("/tmp/sen.sock".into()),
        engine_bin: Some(PathBuf::from("/tmp/eng")),
        uplink_bin: Some(PathBuf::from("/tmp/up")),
        updater_bin: Some(PathBuf::from("/tmp/upd")),
        proxy_bin: Some(PathBuf::from("/tmp/prx")),
        infer_bin: Some(PathBuf::from("/tmp/inf")),
        server: Some("https://evil.example".into()),
        isolated: true,
        deployment_id: Some("dep-1".into()),
        pinned_key: vec!["k1".into()],
        spki_pin: vec!["a".repeat(64)],
    };
    let args = build_handover_child_args(&protected_params);
    assert!(args.windows(2).any(|w| w == ["--profile", "protected"]));
    assert!(args.iter().any(|a| a == "--handover"));
    assert!(args.iter().any(|a| a == "--isolated"));
    assert!(!args.iter().any(|a| a == "--server"));
    assert!(!args.iter().any(|a| a == "--engine-bin"));
    assert!(!args.iter().any(|a| a == "--decide-endpoint"));

    let mut user_params = protected_params;
    user_params.profile = Profile::User;
    let user_args = build_handover_child_args(&user_params);
    assert!(user_args.windows(2).any(|w| w == ["--profile", "user"]));
    assert!(user_args.iter().any(|a| a == "--handover"));
    assert!(
        user_args
            .windows(2)
            .any(|w| w == ["--server", "https://evil.example"])
    );
    assert!(
        user_args
            .windows(2)
            .any(|w| w == ["--decide-endpoint", "/tmp/dec.sock"])
    );
}

#[test]
fn consume_handover_if_requested_rejects_missing_updater_or_missing_marker() {
    assert!(
        !consume_handover_if_requested(false, None, Path::new("."), InstallProfile::User).unwrap()
    );
    let err = consume_handover_if_requested(true, None, Path::new("."), InstallProfile::User)
        .expect_err("missing updater must fail closed on --handover");
    assert!(err.to_string().contains("grdr-updater"));
}

#[test]
fn handover_plan_from_snapshot_rejects_image_authority_and_accepts_self_slot() {
    let mut snap = UpdateStatusSnapshot {
        installed_version: "0.2.0".into(),
        authority: UpdateAuthority::Image,
        active_slot: Some("slot_b".into()),
        active_version: Some("0.2.0".into()),
        active_sha256: Some("a".repeat(64)),
        active_binary_path: Some("/var/lib/grdr/updater-slots/slots/b/v-0.2.0/grdr-daemon".into()),
        ..UpdateStatusSnapshot::default()
    };
    assert!(handover_plan_from_snapshot(&snap).is_none());
    snap.authority = UpdateAuthority::SelfManaged;
    let plan = handover_plan_from_snapshot(&snap).expect("self slot handover plan");
    assert_eq!(plan.target_slot, "slot_b");
    assert_eq!(plan.window_ms, HANDOVER_WINDOW_MS);
    let _ = EndpointServiceKind::Decide;
}

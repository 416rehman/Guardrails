// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![forbid(unsafe_code)]
#![deny(clippy::arithmetic_side_effects)]

mod purge;
mod repos_judge_cache;
mod repos_policy_user;
mod repos_token_use;
mod schema;
mod store;

pub use purge::{count_organisation_rows, purge_organisation_file, purge_organisation_rows};
pub use schema::{CODE_REL_CODEC, CODE_REL_IO, CODE_REL_MIGRATION, SQLITE_MIGRATIONS};
pub use store::SqliteRelationalStore;

#[cfg(test)]
mod schema_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use grdr_model::{
        AssuranceLevel, Device, Finding, FindingClass, FindingLifecycle, FindingSeverity,
        InstallProfile, SessionSummary,
    };
    use grdr_ports::{
        DeviceRepo, FindingRepo, OrgId, RelationalStorePort, SessionSummaryRepo, SingleCtx,
        TenantCtx,
    };
    use jiff::Timestamp;

    #[test]
    fn sqlite_relational_passes_port_contract() {
        let store = SqliteRelationalStore::open_in_memory().unwrap();
        grdr_ports_testkit::contract_rel_bus::assert_single_organisation_relational_store_contract(
            &store,
        )
        .unwrap();
        let store = SqliteRelationalStore::open_in_memory().unwrap();
        grdr_ports_testkit::assert_kv_conditional_write_race(&store).unwrap();
        grdr_ports_testkit::assert_token_use_contract(&store).unwrap();
        grdr_ports_testkit::assert_token_use_race(&store).unwrap();
        grdr_ports_testkit::assert_judge_cache_contract(&store).unwrap();
    }

    #[test]
    fn sqlite_relational_persists_wal_across_reopen_and_fts_searches() {
        let dir = std::env::temp_dir().join(format!("grdr-rel-sqlite-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let db_path = dir.join("relational.sqlite3");

        let org = OrgId::new("org-persist").unwrap();
        let ctx = SingleCtx::new(org);
        let read_ctx = TenantCtx::Single(ctx.clone());
        let dev = Device {
            id: "dev-wal-1".into(),
            hostname: "workstation-omega".into(),
            os: "windows".into(),
            arch: "x86_64".into(),
            install_profile: InstallProfile::Protected,
            daemon_version: "0.1.0".into(),
            online: true,
            hook_effective: true,
            agents: Vec::new(),
            mcp_servers: Vec::new(),
            artifacts: Vec::new(),
            user_id: None,
            user_display: None,
            last_seen: Timestamp::from_second(1_700_000_000).unwrap(),
            public_key: None,
            last_refusal: None,
        };

        {
            let store = SqliteRelationalStore::open(&db_path).unwrap();
            store.upsert_device(&ctx, &dev).unwrap();
        }

        let reopened = SqliteRelationalStore::open(&db_path).unwrap();
        let other = OrgId::new("org-other").unwrap();
        let delegated =
            SingleCtx::with_delegation(ctx.organisation_id().clone(), "del_a", 1).unwrap();
        assert_eq!(
            reopened.bind_organisation(&other).unwrap_err().code,
            grdr_ports::CODE_TENANT_SCOPE_MISMATCH
        );
        assert_eq!(
            reopened.upsert_device(&delegated, &dev).unwrap_err().code,
            grdr_ports::CODE_TENANT_SCOPE_MISMATCH
        );
        let loaded = reopened
            .get_device(&read_ctx, "dev-wal-1")
            .unwrap()
            .unwrap();
        assert_eq!(loaded.hostname, "workstation-omega");

        let hits = reopened.search_entities(&read_ctx, "omega", 10).unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].entity_id, "dev-wal-1");

        reopened.delete_device(&ctx, "dev-wal-1").unwrap();
        assert!(
            reopened
                .get_device(&read_ctx, "dev-wal-1")
                .unwrap()
                .is_none()
        );
        assert!(
            reopened
                .search_entities(&read_ctx, "omega", 10)
                .unwrap()
                .is_empty()
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn sqlite_relational_deletes_finding_and_session_summary_from_wal_and_fts() {
        let dir = std::env::temp_dir().join(format!("grdr-rel-sqlite-del-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let db_path = dir.join("relational.sqlite3");

        let org = OrgId::new("org-del").unwrap();
        let ctx = SingleCtx::new(org);
        let read_ctx = TenantCtx::Single(ctx.clone());
        let now = Timestamp::from_second(1_700_000_000).unwrap();

        let summary = SessionSummary {
            id: "sess-wal-1".into(),
            device_id: "dev-wal-1".into(),
            device_name: "laptop-wal".into(),
            agent_name: "zeta-agent".into(),
            user_id: None,
            user_display: None,
            turn_count: 1,
            parent_session_id: None,
            started_at: now,
            last_activity: now,
            total_actions: 1,
            blocked_count: 1,
            step_up_count: 0,
            watch_hits: 0,
            assurance_level: AssuranceLevel::Al2Guided,
            labels: Vec::new(),
        };
        let finding = Finding {
            organisation: None,
            id: "fnd-wal-1".into(),
            session_id: "sess-wal-1".into(),
            device_id: "dev-wal-1".into(),
            device_name: "laptop-wal".into(),
            agent_name: "zeta-agent".into(),
            class: FindingClass::PolicyViolation,
            finding_class_other: None,
            severity: FindingSeverity::High,
            lifecycle: FindingLifecycle::Open,
            rule_id: Some("rule-1".into()),
            title: "Stealth token dump".into(),
            summary: "Read denied".into(),
            target: "~/.npmrc".into(),
            detected_at: now,
        };

        {
            let store = SqliteRelationalStore::open(&db_path).unwrap();
            store.upsert_session_summary(&ctx, &summary).unwrap();
            store.upsert_finding(&ctx, &finding).unwrap();
        }

        let reopened = SqliteRelationalStore::open(&db_path).unwrap();
        assert_eq!(
            reopened
                .search_entities(&read_ctx, "zeta-agent", 10)
                .unwrap()
                .len(),
            1
        );
        assert_eq!(
            reopened
                .search_entities(&read_ctx, "Stealth", 10)
                .unwrap()
                .len(),
            1
        );

        reopened.delete_finding(&ctx, "fnd-wal-1").unwrap();
        reopened.delete_session_summary(&ctx, "sess-wal-1").unwrap();

        let after_delete = SqliteRelationalStore::open(&db_path).unwrap();
        assert!(
            after_delete
                .get_finding(&read_ctx, "fnd-wal-1")
                .unwrap()
                .is_none()
        );
        assert!(
            after_delete
                .get_session_summary(&read_ctx, "sess-wal-1")
                .unwrap()
                .is_none()
        );
        assert!(
            after_delete
                .search_entities(&read_ctx, "Stealth", 10)
                .unwrap()
                .is_empty()
        );
        assert!(
            after_delete
                .search_entities(&read_ctx, "zeta-agent", 10)
                .unwrap()
                .is_empty()
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn bind_organisation_blocks_when_entity_fts_holds_foreign_organisation() {
        let dir = std::env::temp_dir().join(format!("grdr-rel-sqlite-fts-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let db_path = dir.join("relational.sqlite3");

        let store = SqliteRelationalStore::open(&db_path).unwrap();
        let org_a = OrgId::new("org_fts_a").unwrap();
        let org_b = OrgId::new("org_fts_b").unwrap();
        store
            .upsert_finding(
                &SingleCtx::new(org_a.clone()),
                &Finding {
                    organisation: None,
                    id: "fnd-fts".into(),
                    session_id: "sess-fts".into(),
                    device_id: "dev-fts".into(),
                    device_name: "host".into(),
                    agent_name: "agent".into(),
                    class: FindingClass::PolicyViolation,
                    finding_class_other: None,
                    severity: FindingSeverity::High,
                    lifecycle: FindingLifecycle::Open,
                    rule_id: None,
                    title: "Foreign FTS".into(),
                    summary: "sum".into(),
                    target: "target".into(),
                    detected_at: Timestamp::from_second(1_700_000_000).unwrap(),
                },
            )
            .unwrap();
        // Delete main row via raw sqlite leaving orphan entity_fts row, then bind to org_b.
        {
            let conn = rusqlite::Connection::open(&db_path).unwrap();
            conn.execute(
                "DELETE FROM finding WHERE organisation_id = ?1",
                [org_a.as_str()],
            )
            .unwrap();
        }
        let reopened = SqliteRelationalStore::open(&db_path).unwrap();
        let err = reopened.bind_organisation(&org_b).unwrap_err();
        assert_eq!(err.code, grdr_ports::CODE_TENANT_SCOPE_MISMATCH);
        let _ = std::fs::remove_dir_all(&dir);
    }
}

// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![forbid(unsafe_code)]
#![deny(clippy::arithmetic_side_effects)]

mod bus_pg;
mod bus_pg_offline;
mod bus_pg_wire;
pub mod config;
pub mod dialect;
mod jobs;
mod jobs_lease;
mod jobs_transfer;
pub mod migrations;
mod operator_store;
mod outbox;
mod outbox_import;
mod outbox_metadata;
mod outbox_seal;
mod outbox_suppression;
pub mod pool;
mod repos;
mod repos_core;
mod repos_judge_cache;
mod repos_judge_cache_wire;
mod repos_kv;
mod repos_token_use;
mod role_checks;
mod schema_credentials;
mod schema_pg;
mod scram;
mod store;
mod tls;
mod tls_hash;
mod transport_policy;
pub mod wire;
pub mod wire_codec;
mod wire_repos;

pub use bus_pg::PostgresLogBus;
pub use config::{
    CODE_PG_CODEC, CODE_PG_CONFIG, CODE_PG_IO, CODE_PG_MIGRATION, CODE_PG_RLS, CODE_PG_UNREACHABLE,
    CODE_PG_WIRE, PostgresConfig, PostgresSslMode, PostgresTransport,
};
pub use dialect::{
    PostgresSqlRegistry, PostgresStatementId, operator_realm_statements, rls_session_statements,
    rls_write_statements,
};
pub use migrations::POSTGRES_MIGRATIONS;
pub use operator_store::{PairingIdentity, PostgresOperatorStore};
pub use outbox::{
    OUTBOX_JOB_KIND, OutboxEnqueue, OutboxFinalState, OutboxRecordRevision, OutboxSettlement,
};
pub use outbox_import::SealedOutboxImport;
pub use outbox_metadata::{
    OutboxCircuitRow, OutboxDestinationStatus, OutboxMetadata, OutboxMetadataKind,
};
pub use outbox_seal::{
    OpenedDeadLetter, OutboxSeal, OutboxSealDomain, endpoint_error as outbox_endpoint_error,
    protected_data_error as outbox_protected_data_error,
};
pub use outbox_suppression::OutboxSuppressedAddress;
pub use pool::{PgConnectionPool, PgPoolStats};
pub use schema_pg::{inspect_postgres_runtime_schema, inspect_postgres_schema};
pub use store::PostgresRelationalStore;
pub use tls::tls_server_end_point_binding;
pub use transport_policy::PostgresCaSource;
pub use wire::{PostgresWireState, TransactionStatus, WireConnParams};

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::thread;

    use grdr_ports::{KvSnapshotRepo, OrgId, RelationalStorePort, SingleCtx, TenantCtx};

    use super::*;

    fn read_pg_frame(sock: &mut TcpStream) -> (u8, Vec<u8>) {
        let mut hdr = [0u8; 5];
        sock.read_exact(&mut hdr).unwrap();
        let len = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
        let mut body = vec![0u8; len.saturating_sub(4)];
        sock.read_exact(&mut body).unwrap();
        (hdr[0], body)
    }

    fn send_auth_ok(sock: &mut TcpStream) {
        sock.write_all(&[b'R', 0, 0, 0, 8, 0, 0, 0, 0]).unwrap();
        sock.write_all(&[b'Z', 0, 0, 0, 5, b'I']).unwrap();
    }

    fn send_cmd_complete(sock: &mut TcpStream, tag: &[u8]) {
        let clen = 4usize.saturating_add(tag.len()) as u32;
        sock.write_all(b"C").unwrap();
        sock.write_all(&clen.to_be_bytes()).unwrap();
        sock.write_all(tag).unwrap();
        sock.write_all(&[b'Z', 0, 0, 0, 5, b'I']).unwrap();
    }

    fn send_single_row(sock: &mut TcpStream, val: &str) {
        let vbytes = val.as_bytes();
        let body_len = 6usize.saturating_add(vbytes.len());
        let frame_len = 4usize.saturating_add(body_len) as u32;
        sock.write_all(b"D").unwrap();
        sock.write_all(&frame_len.to_be_bytes()).unwrap();
        sock.write_all(&1u16.to_be_bytes()).unwrap();
        sock.write_all(&(vbytes.len() as i32).to_be_bytes())
            .unwrap();
        sock.write_all(vbytes).unwrap();
    }

    #[test]
    fn postgres_offline_passes_relational_port_contract() {
        let store = PostgresRelationalStore::open_offline().unwrap();
        grdr_ports_testkit::assert_relational_store_contract(&store).unwrap();
        grdr_ports_testkit::assert_kv_conditional_write_race(&store).unwrap();
        grdr_ports_testkit::assert_token_use_contract(&store).unwrap();
        grdr_ports_testkit::assert_token_use_race(&store).unwrap();
        assert_eq!(
            store.applied_migrations().unwrap().len(),
            POSTGRES_MIGRATIONS.len()
        );
    }

    #[test]
    fn server_storage_requires_full_tls_verification() {
        let policy = grdr_ports::transport::BackendTransportPolicy::RequireVerifiedTls;
        for mode in ["disable", "prefer", "require", "verify-ca"] {
            let dsn = format!("postgres://grdr@localhost:5432/grdr?sslmode={mode}");
            let config = PostgresConfig::parse_dsn(&dsn)
                .unwrap()
                .with_transport_policy(policy);
            assert_eq!(
                config.validate().unwrap_err().code,
                grdr_ports::transport::CODE_BACKEND_TLS
            );
        }
        let dsn = "postgres://grdr@localhost:5432/grdr?sslmode=verify-full";
        let config = PostgresConfig::parse_dsn(dsn)
            .unwrap()
            .with_transport_policy(policy);
        assert!(config.validate().is_ok());
        assert_eq!(
            config
                .with_ca_cert_pem("DSN roots")
                .with_default_ca_cert_pem(Some("deployment roots"))
                .ca_cert_pem
                .as_deref(),
            Some("DSN roots")
        );
    }

    #[test]
    fn postgres_dsn_and_rls_session_guards_validate() {
        let mut random_pw_bytes = [0u8; 12];
        grdr_crypto::fill_random(&mut random_pw_bytes).unwrap();
        let random_pw = grdr_crypto::sha256_hex(&random_pw_bytes);
        let dsn = format!(
            "postgres://grdr:{random_pw}@pg.internal.test:5432/guardrails?sslmode=verify-full"
        );
        let cfg = PostgresConfig::parse_dsn(&dsn).unwrap();
        assert_eq!(cfg.ssl_mode, PostgresSslMode::VerifyFull);
        assert!(cfg.validate().is_ok());

        let ipv6_cfg = PostgresConfig::parse_dsn("postgres://grdr@[::1]:5433/guardrails").unwrap();
        assert_eq!(ipv6_cfg.ssl_mode, PostgresSslMode::VerifyFull);
        assert!(matches!(
            ipv6_cfg.transport,
            PostgresTransport::TcpWire { ref endpoint, .. } if endpoint == "[::1]:5433"
        ));

        let dbg = format!("{cfg:?}");
        assert!(!dbg.contains(&random_pw));
        assert!(dbg.contains("[REDACTED]"));

        for bad_dsn in [
            "mysql://bad/db",
            "postgres://grdr@host:0/db",
            "postgres://grdr@host\0:5432/db",
            "postgres://grdr@host:5432/db\nextra",
            "postgres://grdr@host:5432/db#fragment",
            "postgres://grdr@host:5432/db/sub",
        ] {
            assert!(PostgresConfig::parse_dsn(bad_dsn).is_err());
        }

        let mut bad_cfg = ipv6_cfg.clone();
        if let PostgresTransport::TcpWire {
            ref mut endpoint, ..
        } = bad_cfg.transport
        {
            *endpoint = "missing_port_host".into();
        }
        assert!(bad_cfg.validate().is_err());

        let org_a = OrgId::new("org-pg-a").unwrap();
        let org_b = OrgId::new("org-pg-b").unwrap();
        let single = SingleCtx::new(org_a.clone());
        let write_sql = rls_write_statements(&single).unwrap();
        assert_eq!(
            write_sql,
            vec![
                "SET LOCAL app.org_id = 'org-pg-a'",
                "SET LOCAL grdr.orgs = 'org-pg-a'"
            ]
        );

        let set = TenantCtx::set("snap-pg-1", vec![org_a.clone(), org_b]).unwrap();
        let read_sql = rls_session_statements(&set).unwrap();
        assert_eq!(
            read_sql,
            vec![
                "SET LOCAL grdr.orgset = 'snap-pg-1'",
                "SET LOCAL grdr.orgs = 'org-pg-a,org-pg-b'"
            ]
        );

        let sqli_set = TenantCtx::set("snap'; DROP TABLE device;--", vec![org_a]).unwrap();
        assert_eq!(
            rls_session_statements(&sqli_set).unwrap_err().code,
            CODE_PG_RLS
        );
    }

    #[test]
    fn postgres_dialect_registry_and_migrations_cover_all_repos() {
        for stmt_id in PostgresSqlRegistry::ALL_STATEMENTS {
            let sql = PostgresSqlRegistry::sql_for(*stmt_id);
            assert!(!sql.trim().is_empty());
        }
        assert!(
            POSTGRES_MIGRATIONS
                .iter()
                .any(|m| m.sql.contains("ENABLE ROW LEVEL SECURITY"))
        );
        assert!(
            POSTGRES_MIGRATIONS
                .iter()
                .any(|m| m.sql.contains("WITH CHECK"))
        );
        let steps: Vec<grdr_ports::MigrationStep> =
            POSTGRES_MIGRATIONS.iter().map(|m| *m.step).collect();
        assert_eq!(steps, grdr_ports::RELATIONAL_SCHEMA_STEPS);
        let offline: Vec<grdr_ports::MigrationStep> = migrations::OFFLINE_MIGRATIONS
            .iter()
            .map(|m| *m.step)
            .collect();
        assert_eq!(offline, grdr_ports::RELATIONAL_SCHEMA_STEPS);
    }

    #[test]
    fn postgres_wire_v3_roundtrip_and_extended_repo_wire_tcp() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();

        let server = thread::spawn(move || {
            let (mut sock, _) = listener.accept().unwrap();
            let mut len_buf = [0u8; 4];
            sock.read_exact(&mut len_buf).unwrap();
            let len = u32::from_be_bytes(len_buf) as usize;
            let mut rest = vec![0u8; len.saturating_sub(4)];
            sock.read_exact(&mut rest).unwrap();
            send_auth_ok(&mut sock);

            let mut saw_put = false;
            let mut saw_get = false;
            loop {
                let (tag, body) = read_pg_frame(&mut sock);
                match tag {
                    b'Q' => {
                        let sql = String::from_utf8_lossy(&body);
                        if sql.contains("SET LOCAL app.org_id = 'org-wire-kv'") {
                            send_cmd_complete(&mut sock, b"BEGIN\0");
                        } else if sql.contains("SELECT 1") {
                            send_cmd_complete(&mut sock, b"SELECT 1\0");
                        } else if sql.contains("COMMIT") {
                            send_cmd_complete(&mut sock, b"COMMIT\0");
                        } else {
                            send_cmd_complete(&mut sock, b"OK\0");
                        }
                    }
                    b'P' => {
                        let sql = String::from_utf8_lossy(&body);
                        let (b_tag, b_body) = read_pg_frame(&mut sock);
                        assert_eq!(b_tag, b'B');
                        let (e_tag, _) = read_pg_frame(&mut sock);
                        assert_eq!(e_tag, b'E');
                        let (s_tag, _) = read_pg_frame(&mut sock);
                        assert_eq!(s_tag, b'S');
                        sock.write_all(&[b'1', 0, 0, 0, 4]).unwrap();
                        sock.write_all(&[b'2', 0, 0, 0, 4]).unwrap();
                        if sql.contains("INSERT INTO tenant_kv") {
                            assert!(String::from_utf8_lossy(&b_body).contains("{\"ok\":true}"));
                            saw_put = true;
                            send_cmd_complete(&mut sock, b"INSERT 0 1\0");
                        } else {
                            saw_get = true;
                            send_single_row(&mut sock, "{\"ok\":true}");
                            send_cmd_complete(&mut sock, b"SELECT 1\0");
                        }
                    }
                    b'X' => break,
                    other => panic!("unexpected frame tag {other}"),
                }
            }
            assert!(saw_put && saw_get);
        });

        let cfg = PostgresConfig::parse_dsn(&format!(
            "postgres://grdr@{addr}/guardrails?sslmode=disable"
        ))
        .unwrap()
        .with_transport_policy(grdr_ports::transport::BackendTransportPolicy::AdapterDefault);
        let store = PostgresRelationalStore::connect(cfg).unwrap();
        let ctx = SingleCtx::new(OrgId::new("org-wire-kv").unwrap());
        store.put_kv(&ctx, "ns", "k1", "{\"ok\":true}").unwrap();
        let val = store.get_kv(&TenantCtx::Single(ctx), "ns", "k1").unwrap();
        assert_eq!(val.as_deref(), Some("{\"ok\":true}"));
        let stats = store.pool_stats().unwrap().unwrap();
        assert_eq!(stats.total_connects, 1);
        assert!(stats.reused_checkouts >= 2);
        drop(store);
        server.join().unwrap();
    }

    #[test]
    fn postgres_wire_v3_tenant_kv_cas_uses_canonical_jsonb_predicate() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();

        let server = thread::spawn(move || {
            let (mut sock, _) = listener.accept().unwrap();
            let mut len_buf = [0u8; 4];
            sock.read_exact(&mut len_buf).unwrap();
            let len = u32::from_be_bytes(len_buf) as usize;
            let mut rest = vec![0u8; len.saturating_sub(4)];
            sock.read_exact(&mut rest).unwrap();
            send_auth_ok(&mut sock);

            let mut cas_calls = 0usize;
            loop {
                let (tag, body) = read_pg_frame(&mut sock);
                match tag {
                    b'Q' => {
                        let sql = String::from_utf8_lossy(&body);
                        if sql.contains("SET LOCAL app.org_id = 'org-wire-cas'") {
                            send_cmd_complete(&mut sock, b"BEGIN\0");
                        } else if sql.contains("SELECT 1") {
                            send_cmd_complete(&mut sock, b"SELECT 1\0");
                        } else if sql.contains("COMMIT") {
                            send_cmd_complete(&mut sock, b"COMMIT\0");
                        } else {
                            send_cmd_complete(&mut sock, b"OK\0");
                        }
                    }
                    b'P' => {
                        let sql = String::from_utf8_lossy(&body);
                        let (b_tag, b_body) = read_pg_frame(&mut sock);
                        assert_eq!(b_tag, b'B');
                        let (e_tag, _) = read_pg_frame(&mut sock);
                        assert_eq!(e_tag, b'E');
                        let (s_tag, _) = read_pg_frame(&mut sock);
                        assert_eq!(s_tag, b'S');
                        sock.write_all(&[b'1', 0, 0, 0, 4]).unwrap();
                        sock.write_all(&[b'2', 0, 0, 0, 4]).unwrap();
                        assert!(sql.contains("UPDATE tenant_kv SET value_json = $4::jsonb"));
                        assert!(sql.contains("AND value_json = $5::jsonb"));
                        assert!(!sql.contains("value_json::text"));
                        let bind = String::from_utf8_lossy(&b_body);
                        assert!(bind.contains("org-wire-cas"));
                        assert!(bind.contains("{\"b\":2,\"a\":1}"));
                        assert!(bind.contains("{\"a\":2,\"b\":2}"));
                        cas_calls = cas_calls.saturating_add(1);
                        if cas_calls == 1 {
                            send_single_row(&mut sock, "1");
                            send_cmd_complete(&mut sock, b"UPDATE 1\0");
                        } else {
                            send_cmd_complete(&mut sock, b"UPDATE 0\0");
                        }
                    }
                    b'X' => break,
                    other => panic!("unexpected frame tag {other}"),
                }
            }
            assert_eq!(cas_calls, 2);
        });

        let cfg = PostgresConfig::parse_dsn(&format!(
            "postgres://grdr@{addr}/guardrails?sslmode=disable"
        ))
        .unwrap()
        .with_transport_policy(grdr_ports::transport::BackendTransportPolicy::AdapterDefault);
        let store = PostgresRelationalStore::connect(cfg).unwrap();
        let ctx = SingleCtx::new(OrgId::new("org-wire-cas").unwrap());
        assert!(
            store
                .put_kv_if_unchanged(
                    &ctx,
                    "ns",
                    "k1",
                    Some("{\"b\":2,\"a\":1}"),
                    "{\"a\":2,\"b\":2}"
                )
                .unwrap()
        );
        assert!(
            !store
                .put_kv_if_unchanged(
                    &ctx,
                    "ns",
                    "k1",
                    Some("{\"b\":2,\"a\":1}"),
                    "{\"a\":2,\"b\":2}"
                )
                .unwrap()
        );
        drop(store);
        server.join().unwrap();
    }

    #[test]
    fn postgres_wire_token_use_ledger_exercises_rls_and_schedule() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();

        let server = thread::spawn(move || {
            let (mut sock, _) = listener.accept().unwrap();
            let mut len_buf = [0u8; 4];
            sock.read_exact(&mut len_buf).unwrap();
            let len = u32::from_be_bytes(len_buf) as usize;
            let mut rest = vec![0u8; len.saturating_sub(4)];
            sock.read_exact(&mut rest).unwrap();
            send_auth_ok(&mut sock);

            let mut consume_calls = 0usize;
            let mut saw_schedule_cte = false;
            let mut saw_check = false;
            let mut saw_list_orgs = false;
            let mut saw_prune_count = false;
            let mut saw_cleanup = false;
            let mut saw_batch_revoke = 0usize;
            let mut saw_target_check = 0usize;
            loop {
                let (tag, body) = read_pg_frame(&mut sock);
                match tag {
                    b'Q' => {
                        let sql = String::from_utf8_lossy(&body);
                        if sql.contains("SET LOCAL") {
                            send_cmd_complete(&mut sock, b"BEGIN\0");
                        } else if sql.contains("COMMIT") {
                            send_cmd_complete(&mut sock, b"COMMIT\0");
                        } else if sql.contains("SELECT 1") {
                            send_cmd_complete(&mut sock, b"SELECT 1\0");
                        } else {
                            send_cmd_complete(&mut sock, b"OK\0");
                        }
                    }
                    b'P' => {
                        let sql = String::from_utf8_lossy(&body);
                        let (b_tag, _) = read_pg_frame(&mut sock);
                        assert_eq!(b_tag, b'B');
                        let (e_tag, _) = read_pg_frame(&mut sock);
                        assert_eq!(e_tag, b'E');
                        let (s_tag, _) = read_pg_frame(&mut sock);
                        assert_eq!(s_tag, b'S');
                        sock.write_all(&[b'1', 0, 0, 0, 4]).unwrap();
                        sock.write_all(&[b'2', 0, 0, 0, 4]).unwrap();
                        if sql.contains("<= LEAST($5::bigint") {
                            assert!(!sql.contains("NOT EXISTS"));
                            assert!(sql.contains("INSERT INTO token_use_schedule"));
                            assert!(sql.contains("pg_advisory_xact_lock_shared"));
                            saw_schedule_cte = true;
                            consume_calls = consume_calls.saturating_add(1);
                            if consume_calls == 1 {
                                send_single_row(&mut sock, "1");
                                send_cmd_complete(&mut sock, b"SELECT 1\0");
                            } else {
                                send_cmd_complete(&mut sock, b"SELECT 0\0");
                            }
                        } else if sql.contains("GREATEST(token_use_ledger.expires_at_secs") {
                            saw_batch_revoke = saw_batch_revoke.saturating_add(1);
                            send_cmd_complete(&mut sock, b"INSERT 0 1\0");
                        } else if sql.contains("DELETE FROM token_use_schedule") {
                            saw_cleanup = true;
                            send_cmd_complete(&mut sock, b"DELETE 1\0");
                        } else if sql.contains("string_to_array($4, chr(31))") {
                            assert!(sql.contains("expires_at_secs >= $5::bigint"));
                            assert!(sql.contains("$2::text IS NOT NULL"));
                            saw_target_check = saw_target_check.saturating_add(1);
                            send_single_row(&mut sock, "1");
                            send_cmd_complete(&mut sock, b"SELECT 1\0");
                        } else if sql.contains("SELECT 1 FROM token_use_ledger") {
                            saw_check = true;
                            send_single_row(&mut sock, "1");
                            send_cmd_complete(&mut sock, b"SELECT 1\0");
                        } else if sql.contains("SELECT organisation_id FROM token_use_schedule") {
                            saw_list_orgs = true;
                            send_single_row(&mut sock, "org-wire-tok");
                            send_cmd_complete(&mut sock, b"SELECT 1\0");
                        } else if sql.contains("SELECT count(*)::bigint FROM deleted") {
                            assert!(sql.contains("pg_advisory_xact_lock("));
                            saw_prune_count = true;
                            send_single_row(&mut sock, "250000");
                            send_cmd_complete(&mut sock, b"SELECT 1\0");
                        } else {
                            send_cmd_complete(&mut sock, b"OK\0");
                        }
                    }
                    b'X' => break,
                    other => panic!("unexpected frame tag {other}"),
                }
            }
            assert!(
                saw_schedule_cte
                    && consume_calls == 2
                    && saw_batch_revoke == 2
                    && saw_check
                    && saw_target_check == 2
                    && saw_list_orgs
                    && saw_prune_count
                    && saw_cleanup
            );
        });

        let cfg = PostgresConfig::parse_dsn(&format!(
            "postgres://grdr@{addr}/guardrails?sslmode=disable"
        ))
        .unwrap()
        .with_transport_policy(grdr_ports::transport::BackendTransportPolicy::AdapterDefault);
        let store = PostgresRelationalStore::connect(cfg).unwrap();
        let ctx = SingleCtx::new(OrgId::new("org-wire-tok").unwrap());
        assert_eq!(
            grdr_ports::TokenUseRepo::consume_token_use(
                &store,
                &ctx,
                grdr_ports::TokenUseKind::IdJag,
                "wire-jti-1",
                2_000,
                1_000
            )
            .unwrap(),
            grdr_ports::TokenConsumeOutcome::Accepted
        );
        assert_eq!(
            grdr_ports::TokenUseRepo::consume_token_use(
                &store,
                &ctx,
                grdr_ports::TokenUseKind::IdJag,
                "wire-jti-1",
                2_000,
                1_000
            )
            .unwrap(),
            grdr_ports::TokenConsumeOutcome::AlreadyUsed
        );
        grdr_ports::TokenUseRepo::record_token_revocations(
            &store,
            &ctx,
            &[
                (grdr_ports::TokenUseKind::RevokedJti, "wire-rev-1", 2_000),
                (
                    grdr_ports::TokenUseKind::RevokedTarget,
                    "wire-target-1",
                    2_100,
                ),
            ],
        )
        .unwrap();
        assert!(
            grdr_ports::TokenUseRepo::is_token_use_active(
                &store,
                &ctx,
                grdr_ports::TokenUseKind::IdJag,
                "wire-jti-1",
                1_000
            )
            .unwrap()
        );
        assert!(
            grdr_ports::TokenUseRepo::is_token_revoked(
                &store,
                &ctx,
                &grdr_ports::TokenRevocationQuery {
                    jti: Some("wire-jti-unrevoked"),
                    now_secs: 1_000,
                    target_keys: &["wire-target-1"],
                    target_floor_secs: 2_100,
                },
            )
            .unwrap()
        );
        assert!(
            grdr_ports::TokenUseRepo::is_token_revoked(
                &store,
                &ctx,
                &grdr_ports::TokenRevocationQuery {
                    jti: None,
                    now_secs: 1_000,
                    target_keys: &["wire-target-1"],
                    target_floor_secs: 2_100,
                },
            )
            .unwrap()
        );
        assert_eq!(
            grdr_ports::TokenUseRepo::prune_expired_token_uses(&store, 2_500).unwrap(),
            250_000
        );
        drop(store);
        server.join().unwrap();
    }

    #[test]
    fn postgres_wire_adversarial_tls_cleartext_auth_and_nul_smuggling() {
        // sslmode=require/verify-ca/verify-full return CODE_PG_UNREACHABLE when TCP connect fails.
        for mode in [
            PostgresSslMode::Require,
            PostgresSslMode::VerifyCa,
            PostgresSslMode::VerifyFull,
        ] {
            let conn = WireConnParams {
                endpoint: "127.0.0.1:1",
                user: "grdr",
                database: "guardrails",
                app_name: "grdr-test",
                timeout_ms: 1_000,
                ssl_mode: mode,
                ca_cert_pem: None,
            };
            let err = wire::execute_simple_query_wire(&conn, None, "SELECT 1").unwrap_err();
            assert_eq!(err.code, CODE_PG_UNREACHABLE);
        }

        // NUL-byte smuggling must be rejected in encoders.
        assert_eq!(
            wire_codec::encode_startup_packet("grdr\0admin", "db", "app")
                .unwrap_err()
                .code,
            CODE_PG_WIRE
        );
        assert_eq!(
            wire_codec::encode_query_message("SELECT 1\0DROP TABLE device")
                .unwrap_err()
                .code,
            CODE_PG_WIRE
        );

        // Oversized wire frame rejected.
        let bad_frame = [b'D', 0x7f, 0xff, 0xff, 0xff];
        assert_eq!(
            wire_codec::decode_backend_message(&mut bad_frame.as_slice())
                .unwrap_err()
                .code,
            CODE_PG_WIRE
        );

        // Cleartext auth over non-TLS TCP refused both without AND with dynamic password.
        let mut pw_bytes = [0u8; 16];
        grdr_crypto::fill_random(&mut pw_bytes).unwrap();
        let dyn_pw = grdr_crypto::sha256_hex(&pw_bytes);
        for maybe_pw in [None, Some(dyn_pw.as_str())] {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            let srv = thread::spawn(move || {
                let (mut sock, _) = listener.accept().unwrap();
                let mut len_buf = [0u8; 4];
                sock.read_exact(&mut len_buf).unwrap();
                let len = u32::from_be_bytes(len_buf) as usize;
                let mut rest = vec![0u8; len - 4];
                sock.read_exact(&mut rest).unwrap();
                sock.write_all(&[b'R', 0, 0, 0, 8, 0, 0, 0, 3]).unwrap();
            });
            let addr_str = addr.to_string();
            let conn = WireConnParams {
                endpoint: &addr_str,
                user: "grdr",
                database: "guardrails",
                app_name: "grdr-test",
                timeout_ms: 2_000,
                ssl_mode: PostgresSslMode::Disable,
                ca_cert_pem: None,
            };
            let err = wire::execute_simple_query_wire(&conn, maybe_pw, "SELECT 1").unwrap_err();
            assert_eq!(err.code, CODE_PG_WIRE);
            srv.join().unwrap();
        }

        // Server skipping SCRAM with AuthenticationOk when password is configured must fail.
        {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            let srv = thread::spawn(move || {
                let (mut sock, _) = listener.accept().unwrap();
                let mut len_buf = [0u8; 4];
                sock.read_exact(&mut len_buf).unwrap();
                let len = u32::from_be_bytes(len_buf) as usize;
                let mut rest = vec![0u8; len - 4];
                sock.read_exact(&mut rest).unwrap();
                send_auth_ok(&mut sock);
            });
            let addr_str = addr.to_string();
            let conn = WireConnParams {
                endpoint: &addr_str,
                user: "grdr",
                database: "guardrails",
                app_name: "grdr-test",
                timeout_ms: 2_000,
                ssl_mode: PostgresSslMode::Disable,
                ca_cert_pem: None,
            };
            let err =
                wire::execute_simple_query_wire(&conn, Some(&dyn_pw), "SELECT 1").unwrap_err();
            assert_eq!(err.code, CODE_PG_WIRE);
            srv.join().unwrap();
        }

        // Truncated or non-UTF-8 DataRow / RowDescription must fail closed.
        let truncated_datarow = [b'D', 0, 0, 0, 10, 0, 1, 0, 0, 0, 16];
        assert_eq!(
            wire_codec::decode_backend_message(&mut truncated_datarow.as_slice())
                .unwrap_err()
                .code,
            CODE_PG_WIRE
        );
        let invalid_utf8_datarow = [b'D', 0, 0, 0, 12, 0, 1, 0, 0, 0, 2, 0xff, 0xfe];
        assert_eq!(
            wire_codec::decode_backend_message(&mut invalid_utf8_datarow.as_slice())
                .unwrap_err()
                .code,
            CODE_PG_WIRE
        );

        // ReadyForQuery before AuthenticationOk must be rejected.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = thread::spawn(move || {
            let (mut sock, _) = listener.accept().unwrap();
            let mut len_buf = [0u8; 4];
            sock.read_exact(&mut len_buf).unwrap();
            let len = u32::from_be_bytes(len_buf) as usize;
            let mut rest = vec![0u8; len - 4];
            sock.read_exact(&mut rest).unwrap();
            sock.write_all(&[b'Z', 0, 0, 0, 5, b'I']).unwrap();
        });
        let addr_str = addr.to_string();
        let conn = WireConnParams {
            endpoint: &addr_str,
            user: "grdr",
            database: "guardrails",
            app_name: "grdr-test",
            timeout_ms: 2_000,
            ssl_mode: PostgresSslMode::Disable,
            ca_cert_pem: None,
        };
        let err = wire::execute_simple_query_wire(&conn, None, "SELECT 1").unwrap_err();
        assert_eq!(err.code, CODE_PG_WIRE);
        srv.join().unwrap();

        // Notice/ParameterStatus flood must abort at MAX_WIRE_CONTROL_FRAMES.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = thread::spawn(move || {
            let (mut sock, _) = listener.accept().unwrap();
            let mut len_buf = [0u8; 4];
            sock.read_exact(&mut len_buf).unwrap();
            let len = u32::from_be_bytes(len_buf) as usize;
            let mut rest = vec![0u8; len.saturating_sub(4)];
            sock.read_exact(&mut rest).unwrap();
            for _ in 0..4_200 {
                if sock.write_all(&[b'N', 0, 0, 0, 5, 0]).is_err() {
                    break;
                }
            }
        });
        let addr_str = addr.to_string();
        let conn = WireConnParams {
            endpoint: &addr_str,
            user: "grdr",
            database: "guardrails",
            app_name: "grdr-test",
            timeout_ms: 2_000,
            ssl_mode: PostgresSslMode::Disable,
            ca_cert_pem: None,
        };
        let err = wire::execute_simple_query_wire(&conn, None, "SELECT 1").unwrap_err();
        assert_eq!(err.code, CODE_PG_WIRE);
        let _ = srv.join();
    }

    #[test]
    fn postgres_wire_distinguishes_unreachable_from_tls_and_auth_refusals() {
        let unreachable = WireConnParams {
            endpoint: "127.0.0.1:1",
            user: "grdr",
            database: "guardrails",
            app_name: "grdr-test",
            timeout_ms: 500,
            ssl_mode: PostgresSslMode::Disable,
            ca_cert_pem: None,
        };
        assert_eq!(
            wire::execute_simple_query_wire(&unreachable, None, "SELECT 1")
                .unwrap_err()
                .code,
            CODE_PG_UNREACHABLE
        );

        let tls_refused = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = tls_refused.local_addr().unwrap();
        let srv = thread::spawn(move || {
            let (mut sock, _) = tls_refused.accept().unwrap();
            let mut req = [0u8; 8];
            sock.read_exact(&mut req).unwrap();
            sock.write_all(b"N").unwrap();
        });
        let addr_str = addr.to_string();
        let conn = WireConnParams {
            endpoint: &addr_str,
            user: "grdr",
            database: "guardrails",
            app_name: "grdr-test",
            timeout_ms: 2_000,
            ssl_mode: PostgresSslMode::VerifyFull,
            ca_cert_pem: None,
        };
        assert_eq!(
            wire::execute_simple_query_wire(&conn, None, "SELECT 1")
                .unwrap_err()
                .code,
            CODE_PG_WIRE
        );
        srv.join().unwrap();

        for (name, frame) in [
            ("md5", vec![b'R', 0, 0, 0, 8, 0, 0, 0, 5]),
            (
                "startup-error",
                vec![b'E', 0, 0, 0, 12, b'M', b'b', b'a', b'd', 0, 0, 0, 0][..13].to_vec(),
            ),
            (
                "scram-no-password",
                vec![
                    b'R', 0, 0, 0, 23, 0, 0, 0, 10, b'S', b'C', b'R', b'A', b'M', b'-', b'S', b'H',
                    b'A', b'-', b'2', b'5', b'6', 0, 0,
                ],
            ),
        ] {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            let srv = thread::spawn(move || {
                let (mut sock, _) = listener.accept().unwrap();
                let mut len_buf = [0u8; 4];
                sock.read_exact(&mut len_buf).unwrap();
                let len = u32::from_be_bytes(len_buf) as usize;
                let mut rest = vec![0u8; len.saturating_sub(4)];
                sock.read_exact(&mut rest).unwrap();
                sock.write_all(&frame).unwrap();
            });
            let addr_str = addr.to_string();
            let conn = WireConnParams {
                endpoint: &addr_str,
                user: "grdr",
                database: "guardrails",
                app_name: "grdr-test",
                timeout_ms: 2_000,
                ssl_mode: PostgresSslMode::Disable,
                ca_cert_pem: None,
            };
            assert_eq!(
                wire::execute_simple_query_wire(&conn, None, "SELECT 1")
                    .unwrap_err()
                    .code,
                CODE_PG_WIRE,
                "{name}"
            );
            srv.join().unwrap();
        }
    }

    fn send_row(sock: &mut TcpStream, vals: &[&str]) {
        let mut body = Vec::new();
        body.extend_from_slice(&(vals.len() as u16).to_be_bytes());
        for v in vals {
            body.extend_from_slice(&(v.len() as i32).to_be_bytes());
            body.extend_from_slice(v.as_bytes());
        }
        sock.write_all(b"D").unwrap();
        sock.write_all(&(4usize.saturating_add(body.len()) as u32).to_be_bytes())
            .unwrap();
        sock.write_all(&body).unwrap();
    }

    #[test]
    fn postgres_apply_schema_locks_and_skips_already_applied_versions() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = thread::spawn(move || {
            let (mut sock, _) = listener.accept().unwrap();
            let mut len_buf = [0u8; 4];
            sock.read_exact(&mut len_buf).unwrap();
            let len = u32::from_be_bytes(len_buf) as usize;
            let mut rest = vec![0u8; len.saturating_sub(4)];
            sock.read_exact(&mut rest).unwrap();
            send_auth_ok(&mut sock);
            let mut seen = Vec::new();
            loop {
                let (tag, body) = read_pg_frame(&mut sock);
                match tag {
                    b'Q' => {
                        let sql = String::from_utf8_lossy(&body).into_owned();
                        if sql.contains("FROM schema_migrations") {
                            for step in grdr_ports::RELATIONAL_SCHEMA_STEPS {
                                send_row(
                                    &mut sock,
                                    &[
                                        &step.version.to_string(),
                                        step.name,
                                        step.phase.as_str(),
                                        step.release,
                                        "0",
                                        "t",
                                    ],
                                );
                            }
                        } else if sql.contains("FROM pg_attribute") {
                            send_row(&mut sock, &["false"]);
                        } else if sql.contains("pg_try_advisory_lock")
                            || sql.contains("to_regclass")
                        {
                            send_row(&mut sock, &["true"]);
                        }
                        send_cmd_complete(&mut sock, b"SELECT\0");
                        seen.push(sql);
                    }
                    b'X' => break,
                    other => panic!("unexpected frame tag {other}"),
                }
            }
            seen
        });
        let cfg = PostgresConfig::parse_dsn(&format!(
            "postgres://grdr@{addr}/guardrails?sslmode=disable"
        ))
        .unwrap()
        .with_transport_policy(grdr_ports::transport::BackendTransportPolicy::AdapterDefault);
        let store = PostgresRelationalStore::connect(cfg).unwrap();
        let report = store
            .apply_schema(grdr_ports::SchemaApply::Additive)
            .unwrap();
        assert!(report.applied_now.is_empty());
        assert_eq!(report.status.database_version, 9);
        drop(store);
        let seen = srv.join().unwrap();
        assert!(seen.iter().any(|q| q.contains("pg_try_advisory_lock")));
        assert!(!seen.iter().any(|q| q.contains("BEGIN;")));
    }

    #[test]
    fn postgres_outbox_sql_and_runtime_checks_harden_key_and_fence() {
        let outbox = POSTGRES_MIGRATIONS[3].sql;
        assert!(outbox.contains("CREATE SEQUENCE IF NOT EXISTS grdr_job_fence"));
        assert!(outbox.contains("grdr_delivery_key"));
        assert!(outbox.contains("DROP POLICY IF EXISTS tenant_write"));
        assert!(outbox.contains("privilege_type NOT IN ('SELECT', 'INSERT')"));
        assert!(outbox.contains("privilege_type NOT IN ('USAGE', 'SELECT')"));

        let runtime_sql = role_checks::runtime_role_sql_for_test();
        assert!(runtime_sql.contains("'outbox_schedule'"));
        assert!(runtime_sql.contains("'token_use_schedule'"));
        assert!(runtime_sql.contains("relname = 'grdr_delivery_key'"));
        assert!(runtime_sql.contains("relname = 'grdr_job_fence'"));
        assert!(runtime_sql.contains("op_tbl.relname = 'operator_kv'"));
        assert!(runtime_sql.contains("op_tbl.relrowsecurity"));
        assert!(runtime_sql.contains("op_tbl.relforcerowsecurity"));
        assert!(runtime_sql.contains("op_pol.polname = 'operator_kv_realm_rls'"));
        assert!(runtime_sql.contains("pg_get_expr(op_pol.polqual, op_tbl.oid)"));
        assert!(runtime_sql.contains("pg_get_expr(op_pol.polwithcheck, op_tbl.oid)"));
        assert!(
            runtime_sql
                .contains("current_setting(''grdr.realm''::text, true) = ''operator''::text")
        );
        assert!(runtime_sql.contains("extra_pol.polname <> 'operator_kv_realm_rls'"));
        assert!(runtime_sql.contains("pg_database AS db"));
        assert!(runtime_sql.contains("db.datdba"));
        assert!(runtime_sql.contains("has_database_privilege(reachable.oid, db.oid, 'CREATE')"));
        assert!(runtime_sql.contains("pg_namespace AS ns"));
        assert!(runtime_sql.contains("ns.nspowner"));
        assert!(runtime_sql.contains("has_schema_privilege(reachable.oid, ns.oid, 'CREATE')"));
        assert!(runtime_sql.contains("current_schemas(false)"));
        assert!(runtime_sql.contains("relkind IN ('r', 'p', 'S', 'v', 'm', 'f')"));
        assert!(runtime_sql.contains("FROM pg_class AS tbl"));
        assert!(runtime_sql.contains("AND tbl.relkind IN ('r', 'p')"));
        assert!(runtime_sql.contains("'TRUNCATE, TRIGGER, REFERENCES'"));
        assert!(!runtime_sql.contains("AND tenant.relrowsecurity"));
        assert!(!runtime_sql.contains("to_regclass('schema_migrations')"));
        assert!(
            schema_pg::ledger_sql_for_test()
                .contains("relnamespace = to_regnamespace(current_schema())")
        );

        let pin_sql = pool::pin_search_path_sql_for_test();
        assert!(pin_sql.contains("pg_catalog.set_config"));
        assert!(pin_sql.contains("pg_catalog.current_schemas(false)"));
        assert!(pin_sql.contains(", pg_catalog, pg_temp"));
    }

    #[test]
    fn inspect_postgres_runtime_schema_enforces_role_and_empty_ledger_behavior() {
        let current_rows = || -> Vec<Vec<Option<String>>> {
            POSTGRES_MIGRATIONS
                .iter()
                .map(|m| {
                    let s = m.step;
                    vec![
                        Some(s.version.to_string()),
                        Some(s.name.to_string()),
                        Some(s.phase.as_str().to_string()),
                        Some(s.release.to_string()),
                        Some(s.requires.to_string()),
                        Some("2026-01-01T00:00:00Z".into()),
                        Some("f".into()),
                    ]
                })
                .collect()
        };

        let status = inspect_postgres_runtime_schema(|sql| {
            if sql.contains("to_regclass('schema_migrations')") {
                Ok(vec![vec![Some("true".into())]])
            } else if sql.contains("FROM schema_migrations") {
                Ok(current_rows())
            } else if sql.contains("pg_roles AS reachable") {
                Ok(vec![vec![Some("true".into())]])
            } else {
                panic!("unexpected query: {sql}");
            }
        })
        .unwrap();
        assert_eq!(status.database_version, 9);

        let err = inspect_postgres_runtime_schema(|sql| {
            if sql.contains("to_regclass('schema_migrations')") {
                Ok(vec![vec![Some("true".into())]])
            } else if sql.contains("FROM schema_migrations") {
                Ok(current_rows())
            } else if sql.contains("pg_roles AS reachable") {
                Ok(vec![vec![Some("false".into())]])
            } else {
                panic!("unexpected query: {sql}");
            }
        })
        .unwrap_err();
        assert_eq!(err.code, CODE_PG_RLS);

        let mut checked_role_before_expand = false;
        let empty = inspect_postgres_runtime_schema(|sql| {
            if sql.contains("to_regclass('schema_migrations')") {
                Ok(vec![vec![Some("false".into())]])
            } else if sql.contains("pg_roles AS reachable") {
                checked_role_before_expand = true;
                Ok(vec![vec![Some("false".into())]])
            } else {
                panic!("unexpected query on empty ledger: {sql}");
            }
        })
        .unwrap();
        assert!(!checked_role_before_expand);
        assert_eq!(empty.pending.len(), 9);
    }

    #[test]
    fn postgres_wire_trusted_clock_reads_database_clock_ms() {
        let offline = PostgresRelationalStore::open_offline().unwrap();
        assert_eq!(offline.trusted_clock_ms().unwrap(), None);

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (mut sock, _) = listener.accept().unwrap();
            let mut len_buf = [0u8; 4];
            sock.read_exact(&mut len_buf).unwrap();
            let len = u32::from_be_bytes(len_buf) as usize;
            let mut rest = vec![0u8; len.saturating_sub(4)];
            sock.read_exact(&mut rest).unwrap();
            send_auth_ok(&mut sock);
            loop {
                let (tag, body) = read_pg_frame(&mut sock);
                match tag {
                    b'Q' => {
                        let sql = String::from_utf8_lossy(&body);
                        if sql.contains("SELECT 1") {
                            send_cmd_complete(&mut sock, b"SELECT 1\0");
                        } else if sql.contains("COMMIT") {
                            send_cmd_complete(&mut sock, b"COMMIT\0");
                        } else {
                            send_cmd_complete(&mut sock, b"OK\0");
                        }
                    }
                    b'P' => {
                        let sql = String::from_utf8_lossy(&body);
                        let (b_tag, _) = read_pg_frame(&mut sock);
                        assert_eq!(b_tag, b'B');
                        let (e_tag, _) = read_pg_frame(&mut sock);
                        assert_eq!(e_tag, b'E');
                        let (s_tag, _) = read_pg_frame(&mut sock);
                        assert_eq!(s_tag, b'S');
                        sock.write_all(&[b'1', 0, 0, 0, 4]).unwrap();
                        sock.write_all(&[b'2', 0, 0, 0, 4]).unwrap();
                        assert!(sql.contains("clock_timestamp()"), "{sql}");
                        send_single_row(&mut sock, "1796563200123");
                        send_cmd_complete(&mut sock, b"SELECT 1\0");
                    }
                    b'X' => break,
                    other => panic!("unexpected frame tag {other}"),
                }
            }
        });

        let cfg = PostgresConfig::parse_dsn(&format!(
            "postgres://grdr@{addr}/guardrails?sslmode=disable"
        ))
        .unwrap()
        .with_transport_policy(grdr_ports::transport::BackendTransportPolicy::AdapterDefault);
        let store = PostgresRelationalStore::connect(cfg).unwrap();
        assert_eq!(store.trusted_clock_ms().unwrap(), Some(1_796_563_200_123));
        drop(store);
        server.join().unwrap();
    }

    #[test]
    fn judge_verdict_cache_passes_contract_and_enforces_strict_rls() {
        let store = PostgresRelationalStore::connect(PostgresConfig::offline()).unwrap();
        grdr_ports_testkit::assert_judge_cache_contract(&store).unwrap();

        let sql = POSTGRES_MIGRATIONS
            .iter()
            .find(|m| m.step.version == grdr_ports::STEP_JUDGE_VERDICT_CACHE.version)
            .expect("judge cache migration")
            .sql;
        assert!(sql.contains("ALTER TABLE judge_verdict_cache ENABLE ROW LEVEL SECURITY;"));
        assert!(sql.contains("ALTER TABLE judge_verdict_cache FORCE ROW LEVEL SECURITY;"));
        assert!(sql.contains("CHECK (status IN ('pending', 'resolved'))"));
        assert!(sql.contains(
            "CHECK (verdict IS NULL OR verdict IN ('benign', 'suspicious', 'malicious'))"
        ));
        assert!(sql.contains("CHECK (could_not_look_cause IS NULL)"));
        assert!(sql.contains("content_digest ~ '^[0-9a-f]{64}$'"));
        assert!(sql.contains("(organisation_id, status, last_used_at_ms DESC)"));
        assert!(sql.contains("judge_verdict_cache_select_rls"));
        assert!(sql.contains("judge_verdict_cache_insert_rls"));
        assert!(sql.contains("judge_verdict_cache_update_rls"));
        assert!(sql.contains("judge_verdict_cache_delete_rls"));
        assert!(!sql.contains("grdr.orgs"));
        assert!(!sql.contains("delegation_snapshot"));
    }

    #[test]
    fn judge_verdict_cache_wire_tcp_sets_rls_and_exercises_all_seven_statements() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (mut sock, _) = listener.accept().unwrap();
            let mut len_buf = [0u8; 4];
            sock.read_exact(&mut len_buf).unwrap();
            let len = u32::from_be_bytes(len_buf) as usize;
            let mut rest = vec![0u8; len.saturating_sub(4)];
            sock.read_exact(&mut rest).unwrap();
            send_auth_ok(&mut sock);
            let mut rls_stmts = Vec::new();
            let mut parse_sqls = Vec::new();
            loop {
                let (tag, body) = read_pg_frame(&mut sock);
                match tag {
                    b'Q' => {
                        let sql = String::from_utf8_lossy(&body).into_owned();
                        if sql.contains("SET LOCAL") {
                            rls_stmts.push(sql.clone());
                            send_cmd_complete(&mut sock, b"SET\0");
                        } else if sql.contains("SELECT 1") {
                            send_cmd_complete(&mut sock, b"SELECT 1\0");
                        } else if sql.contains("COMMIT") {
                            send_cmd_complete(&mut sock, b"COMMIT\0");
                        } else {
                            send_cmd_complete(&mut sock, b"OK\0");
                        }
                    }
                    b'P' => {
                        let sql = String::from_utf8_lossy(&body).into_owned();
                        let (b_tag, _) = read_pg_frame(&mut sock);
                        assert_eq!(b_tag, b'B');
                        let (e_tag, _) = read_pg_frame(&mut sock);
                        assert_eq!(e_tag, b'E');
                        let (s_tag, _) = read_pg_frame(&mut sock);
                        assert_eq!(s_tag, b'S');
                        sock.write_all(&[b'1', 0, 0, 0, 4]).unwrap();
                        sock.write_all(&[b'2', 0, 0, 0, 4]).unwrap();
                        if sql.contains("RETURNING 1")
                            && sql.contains("INSERT INTO judge_verdict_cache")
                        {
                            send_single_row(&mut sock, "1");
                            send_cmd_complete(&mut sock, b"INSERT 0 1\0");
                        } else if sql.contains("RETURNING 1")
                            && sql.contains("DELETE FROM judge_verdict_cache")
                        {
                            send_single_row(&mut sock, "1");
                            send_cmd_complete(&mut sock, b"DELETE 1\0");
                        } else if sql.contains("count(*)::bigint::text") {
                            send_single_row(&mut sock, "1");
                            send_cmd_complete(&mut sock, b"SELECT 1\0");
                        } else if sql.contains("SELECT status, verdict, could_not_look_cause") {
                            send_row(
                                &mut sock,
                                &[
                                    "resolved",
                                    "suspicious",
                                    "",
                                    "judge.suspicious",
                                    "100",
                                    "110",
                                    "120",
                                ],
                            );
                            send_cmd_complete(&mut sock, b"SELECT 1\0");
                        } else {
                            send_cmd_complete(&mut sock, b"OK\0");
                        }
                        parse_sqls.push(sql);
                    }
                    b'X' => break,
                    other => panic!("unexpected frame tag {other}"),
                }
            }
            (rls_stmts, parse_sqls)
        });

        let cfg = PostgresConfig::parse_dsn(&format!(
            "postgres://grdr@{addr}/guardrails?sslmode=disable"
        ))
        .unwrap()
        .with_transport_policy(grdr_ports::transport::BackendTransportPolicy::AdapterDefault);
        let store = PostgresRelationalStore::connect(cfg).unwrap();
        let ctx = grdr_ports::SingleCtx::new(grdr_ports::OrgId::new("org-wire-judge").unwrap());
        let key = grdr_ports::JudgeCacheKey {
            org_id: ctx.organisation_id().clone(),
            purpose: grdr_ports::JudgePurpose::SkillVet,
            content_digest: std::iter::repeat_n('a', 64).collect(),
            prompt_pack_version: "1.0.0".into(),
            model_id: "gpt-4o-2024-08-06".into(),
        };
        use grdr_ports::JudgeVerdictCacheRepo;
        assert_eq!(
            store.claim_pending(&ctx, &key, 100, 500, 10).unwrap(),
            grdr_ports::JudgeCacheClaim::Acquired
        );
        store
            .store_verdict(
                &ctx,
                &key,
                &grdr_ports::JudgeVerdict::Suspicious,
                "judge.suspicious",
                110,
                10,
            )
            .unwrap();
        assert!(matches!(
            store.get_verdict(&ctx, &key, 120).unwrap(),
            grdr_ports::JudgeCacheLookup::Hit(_)
        ));
        assert_eq!(store.count_entries(&ctx).unwrap(), 1);
        assert!(store.release_pending(&ctx, &key, 100).unwrap());
        drop(store);

        let (rls_stmts, parse_sqls) = server.join().unwrap();
        assert!(
            rls_stmts
                .iter()
                .any(|q| q.contains("SET LOCAL app.org_id = 'org-wire-judge'"))
        );
        assert!(
            parse_sqls
                .iter()
                .any(|q| q.contains("DELETE FROM judge_verdict_cache")
                    && q.contains("OFFSET $3::bigint"))
        );
        assert!(parse_sqls.iter().any(|q| {
            q.contains("INSERT INTO judge_verdict_cache")
                && q.contains("NULL::text, NULL::text, 'pending', $6::bigint, NULL::bigint")
                && q.contains("RETURNING 1")
        }));
        assert!(
            parse_sqls
                .iter()
                .any(|q| q.contains("SET last_used_at_ms = GREATEST"))
        );
        assert!(
            parse_sqls
                .iter()
                .any(|q| q.contains("SELECT status, verdict, could_not_look_cause"))
        );
        assert!(
            parse_sqls
                .iter()
                .any(|q| q.contains("count(*)::bigint::text"))
        );
        assert!(
            parse_sqls.iter().any(
                |q| q.contains("EXCLUDED.recorded_at_ms >= judge_verdict_cache.recorded_at_ms")
            )
        );
        assert!(parse_sqls.iter().any(|q| {
            q.contains("AND status = 'pending'")
                && q.contains("AND started_at_ms = $6::bigint")
                && q.contains("RETURNING 1")
        }));
    }
}

// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The operator realm reaches PostgreSQL only through its own login. A fake server records which
//! login sent each statement, so a statement on the wrong connection is visible.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};

use grdr_ports::transport::BackendTransportPolicy;
use grdr_ports::{KvSnapshotRepo, OperatorKvRepo, OrgId, SingleCtx};

use crate::config::{CODE_PG_CONFIG, CODE_PG_RLS};
use crate::{OPERATOR_DATABASE_ROLE, PostgresConfig, PostgresRelationalStore};

type Seen = Arc<Mutex<Vec<(String, String)>>>;

struct FakePostgres {
    addr: std::net::SocketAddr,
    seen: Seen,
    accept: JoinHandle<()>,
}

fn read_frame(sock: &mut TcpStream) -> Option<(u8, Vec<u8>)> {
    let mut header = [0u8; 5];
    sock.read_exact(&mut header).ok()?;
    let len = u32::from_be_bytes([header[1], header[2], header[3], header[4]]) as usize;
    let mut body = vec![0u8; len.saturating_sub(4)];
    sock.read_exact(&mut body).ok()?;
    Some((header[0], body))
}

fn complete(sock: &mut TcpStream, tag: &[u8]) {
    let len = 4usize.saturating_add(tag.len()) as u32;
    sock.write_all(b"C").unwrap();
    sock.write_all(&len.to_be_bytes()).unwrap();
    sock.write_all(tag).unwrap();
    sock.write_all(&[b'Z', 0, 0, 0, 5, b'I']).unwrap();
}

fn row(sock: &mut TcpStream, value: &str) {
    let mut body = 1u16.to_be_bytes().to_vec();
    body.extend_from_slice(&(value.len() as i32).to_be_bytes());
    body.extend_from_slice(value.as_bytes());
    sock.write_all(b"D").unwrap();
    sock.write_all(&(4usize.saturating_add(body.len()) as u32).to_be_bytes())
        .unwrap();
    sock.write_all(&body).unwrap();
}

fn login_of(startup: &[u8]) -> String {
    let text = String::from_utf8_lossy(startup.get(4..).unwrap_or_default());
    let mut fields = text.split('\0');
    while let Some(key) = fields.next() {
        if key == "user" {
            return fields.next().unwrap_or_default().to_owned();
        }
    }
    String::new()
}

fn serve(mut sock: TcpStream, seen: Seen, role_answer: &'static str) {
    let mut len = [0u8; 4];
    sock.read_exact(&mut len).unwrap();
    let mut startup = vec![0u8; (u32::from_be_bytes(len) as usize).saturating_sub(4)];
    sock.read_exact(&mut startup).unwrap();
    let login = login_of(&startup);
    sock.write_all(&[b'R', 0, 0, 0, 8, 0, 0, 0, 0]).unwrap();
    sock.write_all(&[b'Z', 0, 0, 0, 5, b'I']).unwrap();
    while let Some((tag, body)) = read_frame(&mut sock) {
        match tag {
            b'Q' => {
                let sql = String::from_utf8_lossy(&body)
                    .trim_end_matches('\0')
                    .to_owned();
                seen.lock().unwrap().push((login.clone(), sql.clone()));
                if sql.contains("pg_roles AS reachable") {
                    row(&mut sock, role_answer);
                }
                complete(&mut sock, b"SELECT 1\0");
            }
            b'P' => {
                let sql = String::from_utf8_lossy(&body).into_owned();
                seen.lock().unwrap().push((login.clone(), sql.clone()));
                for expected in *b"BES" {
                    assert_eq!(read_frame(&mut sock).map(|f| f.0), Some(expected));
                }
                sock.write_all(&[b'1', 0, 0, 0, 4]).unwrap();
                sock.write_all(&[b'2', 0, 0, 0, 4]).unwrap();
                if sql.contains("SELECT value_json") {
                    row(&mut sock, "{\"v\":1}");
                } else if sql.contains("RETURNING 1") {
                    row(&mut sock, "1");
                }
                complete(&mut sock, b"INSERT 0 1\0");
            }
            b'X' => break,
            other => panic!("unexpected frame tag {other}"),
        }
    }
}

fn fake_postgres(role_answer: &'static str, logins: usize) -> FakePostgres {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let seen: Seen = Arc::default();
    let recorded = Arc::clone(&seen);
    let accept = thread::spawn(move || {
        let mut sessions = Vec::new();
        while let Ok((sock, _)) = listener.accept() {
            let seen = Arc::clone(&recorded);
            sessions.push(thread::spawn(move || serve(sock, seen, role_answer)));
            if sessions.len() == logins {
                break;
            }
        }
        for session in sessions {
            session.join().unwrap();
        }
    });
    FakePostgres { addr, seen, accept }
}

fn config(addr: std::net::SocketAddr, user: &str) -> PostgresConfig {
    PostgresConfig::parse_dsn(&format!(
        "postgres://{user}@{addr}/guardrails?sslmode=disable"
    ))
    .unwrap()
    .with_transport_policy(BackendTransportPolicy::AdapterDefault)
}

fn logins_running(seen: &Seen, needle: &str) -> Vec<String> {
    seen.lock()
        .unwrap()
        .iter()
        .filter(|(_, sql)| sql.contains(needle))
        .map(|(login, _)| login.clone())
        .collect()
}

#[test]
fn operator_statements_run_only_as_the_operator_role() {
    let server = fake_postgres("true", 2);
    let store = PostgresRelationalStore::connect_with_operator(
        config(server.addr, "grdr_runtime"),
        config(server.addr, OPERATOR_DATABASE_ROLE),
    )
    .unwrap();
    store.put_operator_kv("ns", "k", "{\"v\":1}").unwrap();
    assert!(
        store
            .put_operator_kv_if_unchanged("ns", "k", None, "{\"v\":1}")
            .unwrap()
    );
    assert_eq!(
        store.get_operator_kv("ns", "k").unwrap().as_deref(),
        Some("{\"v\":1}")
    );
    store.list_operator_kv("ns").unwrap();
    store.delete_operator_kv("ns", "k").unwrap();
    store
        .put_kv(
            &SingleCtx::new(OrgId::new("org-a").unwrap()),
            "ns",
            "k",
            "{}",
        )
        .unwrap();
    drop(store);
    server.accept.join().unwrap();

    let operator_kv = logins_running(&server.seen, "FROM operator_kv");
    let operator_writes = logins_running(&server.seen, "INTO operator_kv");
    assert!(!operator_kv.is_empty() && !operator_writes.is_empty());
    assert!(
        operator_kv
            .iter()
            .chain(&operator_writes)
            .all(|login| login == OPERATOR_DATABASE_ROLE),
        "an operator_kv statement left on another login: {:?}",
        server.seen.lock().unwrap()
    );
    assert!(
        logins_running(&server.seen, "tenant_kv")
            .iter()
            .all(|login| login == "grdr_runtime")
    );
    assert!(
        logins_running(&server.seen, "SET LOCAL grdr.realm = 'operator'")
            .iter()
            .all(|login| login == OPERATOR_DATABASE_ROLE)
    );
}

#[test]
fn a_store_without_an_operator_login_refuses_operator_statements() {
    let server = fake_postgres("true", 1);
    let store = PostgresRelationalStore::connect(config(server.addr, "grdr_runtime")).unwrap();
    for err in [
        store.put_operator_kv("ns", "k", "{}").unwrap_err(),
        store.get_operator_kv("ns", "k").unwrap_err(),
        store.list_operator_kv("ns").unwrap_err(),
        store.delete_operator_kv("ns", "k").unwrap_err(),
    ] {
        assert_eq!(err.code, CODE_PG_CONFIG);
    }
    drop(store);
    server.accept.join().unwrap();
    assert!(logins_running(&server.seen, "operator_kv").is_empty());
}

#[test]
fn a_role_with_more_than_the_operator_realm_needs_fails_the_runtime_check() {
    let server = fake_postgres("false", 2);
    let store = PostgresRelationalStore::connect_with_operator(
        config(server.addr, "grdr_runtime"),
        config(server.addr, OPERATOR_DATABASE_ROLE),
    )
    .unwrap();
    assert_eq!(store.check_operator_role().unwrap_err().code, CODE_PG_RLS);
    drop(store);
    server.accept.join().unwrap();
    assert_eq!(
        logins_running(&server.seen, "pg_roles AS reachable"),
        [OPERATOR_DATABASE_ROLE]
    );
}

#[test]
fn the_operator_role_check_names_every_privilege_it_denies() {
    let sql = crate::operator_role::operator_role_sql_for_test();
    for fragment in [
        "rolsuper OR rolbypassrls OR rolcreaterole OR rolreplication",
        "has_table_privilege(kv.oid, 'DELETE')",
        "'TRUNCATE, REFERENCES, TRIGGER'",
        "has_sequence_privilege(rel.oid, 'USAGE, SELECT, UPDATE')",
        "pg_has_role(rel.relowner, 'MEMBER')",
    ] {
        assert!(sql.contains(fragment), "{fragment}");
    }
}

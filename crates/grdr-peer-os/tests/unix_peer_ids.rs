// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![cfg(unix)]
#![allow(clippy::unwrap_used)]

use std::os::fd::AsFd;
use std::os::unix::net::UnixStream;

use grdr_peer_os::unix_peer::{current_effective_ids, read_unix_socket_peer_ids};

#[test]
fn a_socket_pair_reports_this_process_user() {
    let (a, b) = UnixStream::pair().unwrap();
    let ids = read_unix_socket_peer_ids(a.as_fd()).unwrap();
    assert_eq!(Some(ids), current_effective_ids());
    drop(b);
}

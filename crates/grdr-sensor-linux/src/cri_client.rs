// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#![deny(clippy::arithmetic_side_effects)]
#![forbid(unsafe_code)]

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::SensorError;
use crate::cri::{CriLimits, CriRuntimeKind, CriWorkloadIdentity};
use crate::cri_h2::encode_h2_frame;
pub use crate::cri_h2::{
    CRI_LIST_CONTAINERS_PATH, HTTP2_CLIENT_PREFACE, decode_grpc_list_containers_response,
    encode_container_proto_entry, encode_grpc_list_containers_request, encode_grpc_response_wire,
};
use crate::cri_hpack::HpackDecoder;
#[cfg(unix)]
use crate::fs_safe::{current_euid, verify_ancestor_chain_non_symlink, verify_unix_owner_and_mode};
use crate::fs_safe::{embedded_limit_u64, verify_non_symlink_dir};

pub const DEFAULT_CONTAINERD_SOCKS: &[&str] = &[
    "/run/containerd/containerd.sock",
    "/var/run/containerd/containerd.sock",
];
pub const DEFAULT_CRIO_SOCKS: &[&str] = &["/run/crio/crio.sock", "/var/run/crio/crio.sock"];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CriSocketEndpoint {
    pub path: PathBuf,
    pub runtime: CriRuntimeKind,
}

#[derive(Debug, Clone)]
pub struct CriClient {
    endpoint: CriSocketEndpoint,
    cluster: String,
    limits: CriLimits,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum H2StreamPhase {
    AwaitingInitialHeaders,
    ReceivingBody,
    Complete,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HeaderAccumState {
    Idle,
    AwaitingContinuation { end_stream: bool },
}

struct H2ExchangeState {
    hpack: HpackDecoder,
    grpc_payload: Vec<u8>,
    header_frag: Vec<u8>,
    phase: H2StreamPhase,
    hdr_accum: HeaderAccumState,
    max_payload_bytes: usize,
}

fn cri_io_limits() -> (Duration, usize) {
    let timeout_ms = embedded_limit_u64("endpoint.ipc", "read_timeout_ms")
        .unwrap_or(1_500)
        .clamp(250, 10_000);
    let max_frame = embedded_limit_u64("endpoint.ipc", "max_frame_bytes")
        .and_then(|v| usize::try_from(v).ok())
        .unwrap_or(1_048_576)
        .max(64 * 1024);
    (Duration::from_millis(timeout_ms), max_frame)
}

fn is_safe_unix_socket(path: &Path) -> Result<bool, SensorError> {
    let Some(parent) = path.parent() else {
        return Ok(false);
    };
    #[cfg(unix)]
    verify_ancestor_chain_non_symlink(parent, true, "CRI socket parent")?;
    let _ = verify_non_symlink_dir(parent, "CRI socket parent")?;
    let meta = match std::fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(err) => {
            return Err(SensorError::CriNormalize {
                detail: format!("stat CRI socket `{}`: {err}", path.display()),
            });
        }
    };
    if meta.file_type().is_symlink() {
        return Err(SensorError::CriNormalize {
            detail: format!("refusing symlinked CRI socket `{}`", path.display()),
        });
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileTypeExt;
        if !meta.file_type().is_socket() {
            return Err(SensorError::CriNormalize {
                detail: format!("CRI path `{}` is not a UNIX socket", path.display()),
            });
        }
        let euid = current_euid();
        let parent_meta =
            std::fs::symlink_metadata(parent).map_err(|err| SensorError::CriNormalize {
                detail: format!("stat CRI socket parent `{}`: {err}", parent.display()),
            })?;
        verify_unix_owner_and_mode(&parent_meta, euid, 0o022, parent, "CRI socket parent")?;
        verify_unix_owner_and_mode(&meta, euid, 0o002, path, "CRI socket")?;
    }
    Ok(true)
}

impl H2ExchangeState {
    fn new(max_payload_bytes: usize) -> Self {
        Self {
            hpack: HpackDecoder::default(),
            grpc_payload: Vec::new(),
            header_frag: Vec::new(),
            phase: H2StreamPhase::AwaitingInitialHeaders,
            hdr_accum: HeaderAccumState::Idle,
            max_payload_bytes,
        }
    }

    fn is_complete_for_eof(&self) -> bool {
        self.hdr_accum == HeaderAccumState::Idle
            && self.phase == H2StreamPhase::Complete
            && self.grpc_payload.len() >= 5
    }

    fn process_header_block(&mut self, end_stream: bool) -> Result<bool, SensorError> {
        let block = std::mem::take(&mut self.header_frag);
        let headers = self.hpack.decode_block(&block)?;
        if self.phase == H2StreamPhase::AwaitingInitialHeaders {
            let has_200 = headers.iter().any(|(k, v)| k == ":status" && v == "200");
            if !has_200 {
                return Err(SensorError::CriNormalize {
                    detail: "CRI HTTP/2 response HEADERS missing :status 200".into(),
                });
            }
            self.phase = H2StreamPhase::ReceivingBody;
        }
        if let Some((_, bad_status)) = headers
            .iter()
            .find(|(k, v)| k.eq_ignore_ascii_case("grpc-status") && v != "0")
        {
            return Err(SensorError::CriNormalize {
                detail: format!("CRI HTTP/2 grpc-status error ({bad_status})"),
            });
        }
        if end_stream && !self.grpc_payload.is_empty() {
            self.phase = H2StreamPhase::Complete;
            return Ok(true);
        }
        Ok(false)
    }

    fn handle_frame<W: Write>(
        &mut self,
        stream: &mut W,
        frame_type: u8,
        flags: u8,
        stream_id: u32,
        body: &[u8],
    ) -> Result<bool, SensorError> {
        let awaiting_cont = !matches!(self.hdr_accum, HeaderAccumState::Idle);
        if awaiting_cont && !(frame_type == 9 && stream_id == 1) {
            return Err(SensorError::CriNormalize {
                detail: "expected CRI HTTP/2 CONTINUATION before other frames".into(),
            });
        }
        if frame_type == 4 && (flags & 0x01) == 0 {
            let ack = encode_h2_frame(4, 0x01, 0, &[]);
            stream
                .write_all(&ack)
                .map_err(|err| SensorError::CriNormalize {
                    detail: format!("write CRI HTTP/2 SETTINGS ACK: {err}"),
                })?;
            return Ok(false);
        }
        if frame_type == 3 && stream_id == 1 {
            return Err(SensorError::CriNormalize {
                detail: "CRI stream reset by server".into(),
            });
        }
        if frame_type == 7 {
            return Err(SensorError::CriNormalize {
                detail: "CRI HTTP/2 server sent GOAWAY".into(),
            });
        }
        if frame_type == 0 && stream_id == 1 {
            return self.handle_data(flags, body);
        }
        if (frame_type == 1 || frame_type == 9) && stream_id == 1 {
            return self.handle_headers_or_cont(frame_type, flags, body);
        }
        Ok(false)
    }

    fn handle_data(&mut self, flags: u8, body: &[u8]) -> Result<bool, SensorError> {
        if self.phase == H2StreamPhase::AwaitingInitialHeaders {
            return Err(SensorError::CriNormalize {
                detail: "CRI HTTP/2 DATA received before :status 200 HEADERS".into(),
            });
        }
        if self.grpc_payload.len().saturating_add(body.len()) > self.max_payload_bytes {
            return Err(SensorError::CriNormalize {
                detail: "CRI gRPC cumulative payload exceeds max_frame_bytes limit".into(),
            });
        }
        self.grpc_payload.extend_from_slice(body);
        if (flags & 0x01) != 0 {
            self.phase = H2StreamPhase::Complete;
            return Ok(true);
        }
        Ok(false)
    }

    fn handle_headers_or_cont(
        &mut self,
        frame_type: u8,
        flags: u8,
        body: &[u8],
    ) -> Result<bool, SensorError> {
        let end_stream = match (frame_type, self.hdr_accum) {
            (9, HeaderAccumState::AwaitingContinuation { end_stream }) => end_stream,
            (9, HeaderAccumState::Idle) => {
                return Err(SensorError::CriNormalize {
                    detail: "unexpected CRI HTTP/2 CONTINUATION frame".into(),
                });
            }
            (_, HeaderAccumState::AwaitingContinuation { .. }) => {
                return Err(SensorError::CriNormalize {
                    detail: "unexpected HEADERS before previous CONTINUATION ended".into(),
                });
            }
            (1, HeaderAccumState::Idle) => (flags & 0x01) != 0,
            _ => (flags & 0x01) != 0,
        };
        let frag = strip_h2_header_prefix(frame_type, flags, body)?;
        if self.header_frag.len().saturating_add(frag.len()) > self.max_payload_bytes {
            return Err(SensorError::CriNormalize {
                detail: "CRI HTTP/2 HPACK block exceeds max_frame_bytes limit".into(),
            });
        }
        self.header_frag.extend_from_slice(frag);
        if (flags & 0x04) == 0 {
            self.hdr_accum = HeaderAccumState::AwaitingContinuation { end_stream };
            return Ok(false);
        }
        self.hdr_accum = HeaderAccumState::Idle;
        self.process_header_block(end_stream)
    }
}

fn strip_h2_header_prefix(frame_type: u8, flags: u8, body: &[u8]) -> Result<&[u8], SensorError> {
    if frame_type != 1 {
        return Ok(body);
    }
    let mut start = 0usize;
    let mut end = body.len();
    if (flags & 0x08) != 0 {
        let pad_len = usize::from(*body.first().ok_or_else(|| SensorError::CriNormalize {
            detail: "padded HTTP/2 HEADERS missing pad length".into(),
        })?);
        start = start.saturating_add(1);
        if start.saturating_add(pad_len) > end {
            return Err(SensorError::CriNormalize {
                detail: "padded HTTP/2 HEADERS invalid pad length".into(),
            });
        }
        end = end.saturating_sub(pad_len);
    }
    if (flags & 0x20) != 0 {
        start = start.saturating_add(5);
        if start > end {
            return Err(SensorError::CriNormalize {
                detail: "HTTP/2 PRIORITY HEADERS truncated".into(),
            });
        }
    }
    body.get(start..end)
        .ok_or_else(|| SensorError::CriNormalize {
            detail: "HTTP/2 HEADERS slice out of bounds".into(),
        })
}

impl CriClient {
    pub fn new(endpoint: CriSocketEndpoint, cluster: impl Into<String>, limits: CriLimits) -> Self {
        Self {
            endpoint,
            cluster: cluster.into(),
            limits,
        }
    }

    pub fn discover_default_endpoint() -> Option<CriSocketEndpoint> {
        for raw in DEFAULT_CONTAINERD_SOCKS {
            let p = Path::new(raw);
            if is_safe_unix_socket(p).unwrap_or(false) {
                return Some(CriSocketEndpoint {
                    path: p.to_path_buf(),
                    runtime: CriRuntimeKind::Containerd,
                });
            }
        }
        for raw in DEFAULT_CRIO_SOCKS {
            let p = Path::new(raw);
            if is_safe_unix_socket(p).unwrap_or(false) {
                return Some(CriSocketEndpoint {
                    path: p.to_path_buf(),
                    runtime: CriRuntimeKind::CriO,
                });
            }
        }
        None
    }

    pub fn list_containers_sync(&self) -> Result<Vec<CriWorkloadIdentity>, SensorError> {
        #[cfg(unix)]
        {
            use std::os::unix::net::UnixStream;
            if !is_safe_unix_socket(&self.endpoint.path)? {
                return Err(SensorError::CriNormalize {
                    detail: format!("CRI socket `{}` missing", self.endpoint.path.display()),
                });
            }
            let (timeout, _) = cri_io_limits();
            let mut stream = UnixStream::connect(&self.endpoint.path).map_err(|err| {
                SensorError::CriNormalize {
                    detail: format!(
                        "connect CRI socket `{}`: {err}",
                        self.endpoint.path.display()
                    ),
                }
            })?;
            stream
                .set_read_timeout(Some(timeout))
                .map_err(|err| SensorError::CriNormalize {
                    detail: format!("set CRI read timeout: {err}"),
                })?;
            stream
                .set_write_timeout(Some(timeout))
                .map_err(|err| SensorError::CriNormalize {
                    detail: format!("set CRI write timeout: {err}"),
                })?;
            self.exchange_list_containers(&mut stream)
        }
        #[cfg(not(unix))]
        {
            let _ = is_safe_unix_socket;
            Err(SensorError::CriNormalize {
                detail: format!(
                    "CRI unix domain sockets unsupported on non-Unix host (`{}`)",
                    self.endpoint.path.display()
                ),
            })
        }
    }

    pub fn exchange_list_containers<S: Read + Write>(
        &self,
        stream: &mut S,
    ) -> Result<Vec<CriWorkloadIdentity>, SensorError> {
        let (_, max_payload_bytes) = cri_io_limits();
        let req_wire = encode_grpc_list_containers_request();
        stream
            .write_all(&req_wire)
            .map_err(|err| SensorError::CriNormalize {
                detail: format!("write CRI HTTP/2 request: {err}"),
            })?;
        stream.flush().map_err(|err| SensorError::CriNormalize {
            detail: format!("flush CRI HTTP/2 request: {err}"),
        })?;

        let mut state = H2ExchangeState::new(max_payload_bytes);
        let mut h2_buf = [0u8; 9];
        for _ in 0..256 {
            match stream.read_exact(&mut h2_buf) {
                Ok(()) => {}
                Err(err)
                    if err.kind() == std::io::ErrorKind::UnexpectedEof
                        && state.is_complete_for_eof() =>
                {
                    break;
                }
                Err(err) => {
                    return Err(SensorError::CriNormalize {
                        detail: format!("read CRI HTTP/2 frame header: {err}"),
                    });
                }
            }
            let [l0, l1, l2, frame_type, flags, s0, s1, s2, s3] = h2_buf;
            let len = (usize::from(l0) << 16) | (usize::from(l1) << 8) | usize::from(l2);
            let stream_id = u32::from_be_bytes([s0 & 0x7f, s1, s2, s3]);
            if len > max_payload_bytes {
                return Err(SensorError::CriNormalize {
                    detail: format!("CRI HTTP/2 frame exceeds limit ({len} bytes)"),
                });
            }
            let mut body = vec![0u8; len];
            stream
                .read_exact(&mut body)
                .map_err(|err| SensorError::CriNormalize {
                    detail: format!("read CRI HTTP/2 frame payload: {err}"),
                })?;
            if state.handle_frame(stream, frame_type, flags, stream_id, &body)? {
                break;
            }
        }
        if state.hdr_accum != HeaderAccumState::Idle || state.phase != H2StreamPhase::Complete {
            return Err(SensorError::CriNormalize {
                detail: "CRI HTTP/2 stream did not reach valid :status 200 END_STREAM".into(),
            });
        }
        decode_grpc_list_containers_response(
            &state.grpc_payload,
            self.endpoint.runtime,
            &self.cluster,
            &self.limits,
        )
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::io::Cursor;

    use super::*;

    #[test]
    fn roundtrips_cri_http2_protobuf_list_containers_over_stream() {
        let mut labels = BTreeMap::new();
        labels.insert("io.kubernetes.pod.namespace".into(), "agents-prod".into());
        labels.insert("io.kubernetes.pod.name".into(), "coder-pod-1".into());
        labels.insert("io.kubernetes.container.name".into(), "claude".into());
        let mut annotations = BTreeMap::new();
        annotations.insert("agents.x-k8s.io/agent-name".into(), "claude-code".into());
        let pb = encode_container_proto_entry(
            "cont-abcdef012345",
            "ghcr.io/grdr/agent@sha256:1234",
            &labels,
            &annotations,
        );
        let wire_resp = encode_grpc_response_wire(&pb);

        struct MockH2Stream {
            tx: Vec<u8>,
            rx: Cursor<Vec<u8>>,
        }
        impl Read for MockH2Stream {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                self.rx.read(buf)
            }
        }
        impl Write for MockH2Stream {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.tx.extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        let client = CriClient::new(
            CriSocketEndpoint {
                path: PathBuf::from("/run/containerd/containerd.sock"),
                runtime: CriRuntimeKind::Containerd,
            },
            "prod-cluster",
            CriLimits {
                max_field_bytes: 512,
                max_annotations: 128,
            },
        );
        let mut stream = MockH2Stream {
            tx: Vec::new(),
            rx: Cursor::new(wire_resp),
        };
        let list = client.exchange_list_containers(&mut stream).unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].namespace, "agents-prod");
        assert_eq!(list[0].pod, "coder-pod-1");
        assert_eq!(list[0].agent_name, "claude-code");
        assert!(stream.tx.starts_with(HTTP2_CLIENT_PREFACE));
    }

    #[test]
    fn rejects_cri_goaway_and_cumulative_oversize_frames() {
        let mut goaway = encode_h2_frame(7, 0, 0, &[0u8; 8]);
        let client = CriClient::new(
            CriSocketEndpoint {
                path: PathBuf::from("/run/containerd/containerd.sock"),
                runtime: CriRuntimeKind::Containerd,
            },
            "prod-cluster",
            CriLimits {
                max_field_bytes: 512,
                max_annotations: 128,
            },
        );
        struct GoawayStream(Cursor<Vec<u8>>);
        impl Read for GoawayStream {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                self.0.read(buf)
            }
        }
        impl Write for GoawayStream {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let mut stream = GoawayStream(Cursor::new(std::mem::take(&mut goaway)));
        assert!(matches!(
            client.exchange_list_containers(&mut stream),
            Err(SensorError::CriNormalize { .. })
        ));

        let no_end = encode_h2_frame(1, 0x04, 1, &[0x88]);
        let mut trunc_stream = GoawayStream(Cursor::new(no_end));
        assert!(client.exchange_list_containers(&mut trunc_stream).is_err());

        let mut compressed = vec![1u8, 0, 0, 0, 0];
        let mut comp_wire = encode_h2_frame(1, 0x04, 1, &[0x88]);
        comp_wire.extend_from_slice(&encode_h2_frame(0, 0x01, 1, &compressed));
        compressed.clear();
        let mut comp_stream = GoawayStream(Cursor::new(comp_wire));
        assert!(client.exchange_list_containers(&mut comp_stream).is_err());

        // Reject :status 500 even if literal header value contains 0x88.
        let mut fake_500 = vec![0x8e, 0x00, 0x03];
        fake_500.extend_from_slice(b"foo");
        fake_500.extend_from_slice(&[0x01, 0x88]);
        let mut fake_wire = encode_h2_frame(1, 0x04, 1, &fake_500);
        fake_wire.extend_from_slice(&encode_h2_frame(0, 0x01, 1, &[0, 0, 0, 0, 0]));
        let mut fake_stream = GoawayStream(Cursor::new(fake_wire));
        assert!(client.exchange_list_containers(&mut fake_stream).is_err());

        // Accept literal cleartext :status: 200 + cleartext grpc-status: 0 trailer.
        let mut lit_ok = vec![0x08, 0x03];
        lit_ok.extend_from_slice(b"200");
        let mut trailer_zero = vec![0x00, 11];
        trailer_zero.extend_from_slice(b"grpc-status");
        trailer_zero.extend_from_slice(&[1, b'0']);
        let mut ok_wire = encode_h2_frame(1, 0x04, 1, &lit_ok);
        ok_wire.extend_from_slice(&encode_h2_frame(0, 0x00, 1, &[0, 0, 0, 0, 0]));
        ok_wire.extend_from_slice(&encode_h2_frame(1, 0x05, 1, &trailer_zero));
        let mut ok_stream = GoawayStream(Cursor::new(ok_wire));
        assert!(client.exchange_list_containers(&mut ok_stream).is_ok());

        // Reject Huffman-encoded grpc-status: 7 trailer after DATA.
        let huff_gs = crate::cri_hpack::encode_huffman_bytes(b"grpc-status");
        let huff_seven = crate::cri_hpack::encode_huffman_bytes(b"7");
        let mut trailer_err = vec![0x00, 0x80 | (huff_gs.len() as u8)];
        trailer_err.extend_from_slice(&huff_gs);
        trailer_err.push(0x80 | (huff_seven.len() as u8));
        trailer_err.extend_from_slice(&huff_seven);
        let mut err_wire = encode_h2_frame(1, 0x04, 1, &[0x88]);
        err_wire.extend_from_slice(&encode_h2_frame(0, 0x00, 1, &[0, 0, 0, 0, 0]));
        err_wire.extend_from_slice(&encode_h2_frame(1, 0x05, 1, &trailer_err));
        let mut err_stream = GoawayStream(Cursor::new(err_wire));
        assert!(client.exchange_list_containers(&mut err_stream).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn rejects_group_writable_cri_socket_parent_directory() {
        use std::os::unix::fs::PermissionsExt;
        use std::os::unix::net::UnixListener;
        let dir = std::env::temp_dir().join(format!("grdr-cri-perm-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let sock_path = dir.join("cri.sock");
        let _listener = UnixListener::bind(&sock_path).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o775)).unwrap();
        let err = is_safe_unix_socket(&sock_path).unwrap_err();
        assert!(err.to_string().contains("permissive mode"));
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(is_safe_unix_socket(&sock_path).unwrap());
        let _ = std::fs::remove_dir_all(&dir);
    }
}

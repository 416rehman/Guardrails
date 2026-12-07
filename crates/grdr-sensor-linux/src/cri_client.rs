// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#![deny(clippy::arithmetic_side_effects)]

//! A gRPC client for the CRI `Version`, `ListContainers` and `ListPodSandbox` calls over the
//! runtime UNIX socket. Each container is joined to its pod sandbox, which carries the pod uid,
//! the pod's annotations and labels, and the runtime handler (`runc`, `runsc`).
//! The runtime names itself in `Version`, so what kind it is never rests on the socket's path.
//! HTTP/2 comes from `h2` and the messages from `prost`; this file adds the socket checks, the
//! gRPC framing and the bounds of `[endpoint.linux_sensor]`.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

use bytes::Bytes;
use prost::Message;
use tokio::io::{AsyncRead, AsyncWrite};

use crate::SensorError;
use crate::cri::{
    CriLimits, CriRawContainerMeta, CriRuntimeKind, CriWorkloadIdentity, POD_ANNOTATIONS,
    normalize_cri_metadata,
};
use crate::cri_proto::{
    Container, LIST_CONTAINERS_PATH, LIST_POD_SANDBOX_PATH, ListContainersRequest,
    ListContainersResponse, ListPodSandboxRequest, ListPodSandboxResponse, PodSandbox,
    VERSION_PATH, VersionRequest, VersionResponse,
};
use crate::fs_safe::verify_non_symlink_dir;
#[cfg(unix)]
use crate::fs_safe::{
    current_euid, verify_ancestor_chain_non_symlink, verify_unix_owner_and_mode,
    verify_unix_stream_peer_owner,
};
use crate::limits::linux_sensor;

pub const DEFAULT_CONTAINERD_SOCKS: &[&str] = &[
    "/run/containerd/containerd.sock",
    "/var/run/containerd/containerd.sock",
];
pub const DEFAULT_CRIO_SOCKS: &[&str] = &["/run/crio/crio.sock", "/var/run/crio/crio.sock"];

const GRPC_FRAME_HEADER_LEN: usize = 5;
const GRPC_OK: &str = "0";
const CRI_API_VERSION: &str = "v1";
const RUNTIME_NAME_LOG_CHARS: usize = 64;

#[derive(Debug, Clone)]
pub struct CriClient {
    socket: PathBuf,
    cluster: String,
    limits: CriLimits,
    /// A pod label whose value `true` marks an agent pod.
    agent_pod_label: Option<String>,
}

/// What one exchange returns: the runtime's name, its containers and its pod sandboxes.
struct Listing {
    version: VersionResponse,
    containers: ListContainersResponse,
    sandboxes: ListPodSandboxResponse,
}

struct ExchangeBounds {
    timeout: Duration,
    message_max_bytes: usize,
    containers_max: usize,
}

fn cri_failure(detail: impl std::fmt::Display) -> SensorError {
    SensorError::CriNormalize {
        detail: detail.to_string(),
    }
}

fn exchange_bounds() -> Result<ExchangeBounds, SensorError> {
    let limits = linux_sensor()?;
    Ok(ExchangeBounds {
        timeout: Duration::from_millis(u64::from(limits.cri_request_timeout_ms)),
        message_max_bytes: usize::try_from(limits.cri_message_max_bytes).map_err(cri_failure)?,
        containers_max: usize::try_from(limits.cri_containers_max).map_err(cri_failure)?,
    })
}

fn is_safe_unix_socket(path: &Path) -> Result<bool, SensorError> {
    if !path.is_absolute() {
        return Err(cri_failure(format!(
            "CRI socket path `{}` must be absolute",
            path.display()
        )));
    }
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
            return Err(cri_failure(format!(
                "stat CRI socket `{}`: {err}",
                path.display()
            )));
        }
    };
    if meta.file_type().is_symlink() {
        return Err(cri_failure(format!(
            "refusing symlinked CRI socket `{}`",
            path.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileTypeExt;
        if !meta.file_type().is_socket() {
            return Err(cri_failure(format!(
                "CRI path `{}` is not a UNIX socket",
                path.display()
            )));
        }
        let euid = current_euid();
        for anc in parent.ancestors() {
            if anc.as_os_str().is_empty() {
                continue;
            }
            let anc_meta = std::fs::symlink_metadata(anc).map_err(|err| {
                cri_failure(format!(
                    "stat CRI socket ancestor `{}`: {err}",
                    anc.display()
                ))
            })?;
            verify_unix_owner_and_mode(&anc_meta, euid, 0o022, anc, "CRI socket ancestor")?;
        }
        verify_unix_owner_and_mode(&meta, euid, 0o002, path, "CRI socket")?;
    }
    Ok(true)
}

fn grpc_frame(message: &[u8]) -> Result<Bytes, SensorError> {
    let len = u32::try_from(message.len()).map_err(cri_failure)?;
    let mut frame = Vec::with_capacity(GRPC_FRAME_HEADER_LEN.saturating_add(message.len()));
    frame.push(0);
    frame.extend_from_slice(&len.to_be_bytes());
    frame.extend_from_slice(message);
    Ok(Bytes::from(frame))
}

fn grpc_message(payload: &[u8]) -> Result<&[u8], SensorError> {
    let (header, rest) = payload
        .split_first_chunk::<GRPC_FRAME_HEADER_LEN>()
        .ok_or_else(|| cri_failure("gRPC response frame truncated"))?;
    let [compressed, l0, l1, l2, l3] = *header;
    if compressed != 0 {
        return Err(cri_failure(format!(
            "compressed CRI gRPC frames unsupported (flag={compressed})"
        )));
    }
    let len = usize::try_from(u32::from_be_bytes([l0, l1, l2, l3])).map_err(cri_failure)?;
    if rest.len() != len {
        return Err(cri_failure(
            "gRPC message length does not match the received bytes",
        ));
    }
    Ok(rest)
}

fn check_grpc_status(headers: &http::HeaderMap) -> Result<(), SensorError> {
    match headers
        .get("grpc-status")
        .and_then(|value| value.to_str().ok())
    {
        Some(GRPC_OK) => Ok(()),
        Some(other) => Err(cri_failure(format!(
            "CRI call failed with grpc-status {other}"
        ))),
        None => Err(cri_failure("CRI response carried no grpc-status")),
    }
}

impl CriClient {
    pub fn new(socket: PathBuf, cluster: impl Into<String>, limits: CriLimits) -> Self {
        Self {
            socket,
            cluster: cluster.into(),
            limits,
            agent_pod_label: None,
        }
    }

    /// Marks pods that carry `label: "true"` as agent pods, beside the `agents.x-k8s.io` ones.
    #[must_use]
    pub fn with_agent_pod_label(mut self, label: Option<String>) -> Self {
        self.agent_pod_label = label;
        self
    }

    pub fn discover_default_socket() -> Option<PathBuf> {
        DEFAULT_CONTAINERD_SOCKS
            .iter()
            .chain(DEFAULT_CRIO_SOCKS)
            .map(Path::new)
            .find(|path| is_safe_unix_socket(path).unwrap_or(false))
            .map(Path::to_path_buf)
    }

    /// Connects to the runtime socket, checks that its owner is root or this user, and lists the
    /// containers. The call owns a small runtime of its own, so it can run from plain threads.
    #[cfg(unix)]
    pub fn list_containers_sync(&self) -> Result<Vec<CriWorkloadIdentity>, SensorError> {
        if !is_safe_unix_socket(&self.socket)? {
            return Err(cri_failure(format!(
                "CRI socket `{}` missing",
                self.socket.display()
            )));
        }
        let stream = std::os::unix::net::UnixStream::connect(&self.socket).map_err(|err| {
            cri_failure(format!(
                "connect CRI socket `{}`: {err}",
                self.socket.display()
            ))
        })?;
        let _peer_pid = verify_unix_stream_peer_owner(&stream, "CRI socket peer")?;
        stream
            .set_nonblocking(true)
            .map_err(|err| cri_failure(format!("set CRI socket non-blocking: {err}")))?;
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|err| cri_failure(format!("start CRI runtime: {err}")))?;
        runtime.block_on(async {
            let io = tokio::net::UnixStream::from_std(stream)
                .map_err(|err| cri_failure(format!("adopt CRI socket: {err}")))?;
            self.list_containers(io).await
        })
    }

    #[cfg(not(unix))]
    pub fn list_containers_sync(&self) -> Result<Vec<CriWorkloadIdentity>, SensorError> {
        Err(cri_failure(format!(
            "CRI unix domain sockets unsupported on non-Unix host (`{}`)",
            self.socket.display()
        )))
    }

    pub async fn list_containers<S>(&self, io: S) -> Result<Vec<CriWorkloadIdentity>, SensorError>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let bounds = exchange_bounds()?;
        let listing = tokio::time::timeout(bounds.timeout, exchange(io, bounds.message_max_bytes))
            .await
            .map_err(|_| cri_failure("CRI request timed out"))??;
        let runtime = runtime_kind(&listing.version.runtime_name)?;
        if listing.containers.containers.len() > bounds.containers_max
            || listing.sandboxes.items.len() > bounds.containers_max
        {
            return Err(cri_failure(format!(
                "CRI listing exceeds {} container limit",
                bounds.containers_max
            )));
        }
        let sandboxes: BTreeMap<String, PodSandbox> = listing
            .sandboxes
            .items
            .into_iter()
            .map(|sandbox| (sandbox.id.clone(), sandbox))
            .collect();
        listing
            .containers
            .containers
            .into_iter()
            .map(|container| {
                let raw = self.raw_meta(runtime, container, &sandboxes);
                normalize_cri_metadata(&raw, &self.limits)
            })
            .collect()
    }

    /// A container with what its pod sandbox adds: the uid, the runtime handler and the pod
    /// annotations the sensor reads. The container's own annotations win over the pod's.
    fn raw_meta(
        &self,
        runtime: CriRuntimeKind,
        container: Container,
        sandboxes: &BTreeMap<String, PodSandbox>,
    ) -> CriRawContainerMeta {
        let sandbox = sandboxes.get(&container.pod_sandbox_id);
        let mut annotations: BTreeMap<String, String> = sandbox
            .map(|sandbox| {
                POD_ANNOTATIONS
                    .iter()
                    .filter_map(|key| {
                        sandbox
                            .annotations
                            .get(*key)
                            .map(|value| ((*key).to_string(), value.clone()))
                    })
                    .collect()
            })
            .unwrap_or_default();
        annotations.extend(container.annotations);
        let agent_labelled = match (&self.agent_pod_label, sandbox) {
            (Some(label), Some(sandbox)) => sandbox
                .labels
                .get(label)
                .is_some_and(|value| value == "true"),
            _ => false,
        };
        CriRawContainerMeta {
            runtime,
            cluster: self.cluster.clone(),
            container_id: container.id,
            image_digest: container.image_ref,
            runtime_class: sandbox
                .map(|sandbox| sandbox.runtime_handler.clone())
                .unwrap_or_default(),
            cgroup_path: String::new(),
            cgroup_inode: 0,
            labels: container.labels.into_iter().collect(),
            annotations,
            pod_uid: sandbox
                .and_then(|sandbox| sandbox.metadata.as_ref())
                .map(|metadata| metadata.uid.clone())
                .unwrap_or_default(),
            agent_labelled,
        }
    }
}

/// The kind of runtime a `Version` reply names. A name this sensor does not know is refused: its
/// containers would be labelled with a runtime they do not run on.
fn runtime_kind(runtime_name: &str) -> Result<CriRuntimeKind, SensorError> {
    match runtime_name {
        "containerd" => Ok(CriRuntimeKind::Containerd),
        "cri-o" => Ok(CriRuntimeKind::CriO),
        "docker" => Ok(CriRuntimeKind::Docker),
        other => Err(cri_failure(format!(
            "CRI runtime `{}` is not one this sensor knows",
            other
                .chars()
                .take(RUNTIME_NAME_LOG_CHARS)
                .collect::<String>()
        ))),
    }
}

/// One gRPC call on an open connection: the reply payload, with its status checked.
async fn unary(
    sender: &h2::client::SendRequest<Bytes>,
    path: &str,
    request: &impl Message,
    message_max_bytes: usize,
) -> Result<Vec<u8>, SensorError> {
    let head = http::Request::builder()
        .method(http::Method::POST)
        .uri(format!("http://localhost{path}"))
        .header("content-type", "application/grpc")
        .header("te", "trailers")
        .body(())
        .map_err(cri_failure)?;
    let (response, mut request_body) = sender
        .clone()
        .ready()
        .await
        .map_err(|err| cri_failure(format!("CRI HTTP/2 not ready: {err}")))?
        .send_request(head, false)
        .map_err(|err| cri_failure(format!("send CRI request: {err}")))?;
    request_body
        .send_data(grpc_frame(&request.encode_to_vec())?, true)
        .map_err(|err| cri_failure(format!("send CRI request body: {err}")))?;
    let response = response
        .await
        .map_err(|err| cri_failure(format!("CRI response: {err}")))?;
    if response.status() != http::StatusCode::OK {
        return Err(cri_failure(format!(
            "CRI returned HTTP {}",
            response.status()
        )));
    }
    let (parts, mut body) = response.into_parts();
    let mut payload = Vec::new();
    while let Some(chunk) = body.data().await {
        let chunk = chunk.map_err(|err| cri_failure(format!("read CRI body: {err}")))?;
        if payload.len().saturating_add(chunk.len()) > message_max_bytes {
            return Err(cri_failure(format!(
                "CRI response exceeds {message_max_bytes} bytes"
            )));
        }
        payload.extend_from_slice(&chunk);
        body.flow_control()
            .release_capacity(chunk.len())
            .map_err(|err| cri_failure(format!("release CRI flow control: {err}")))?;
    }
    let trailers = body
        .trailers()
        .await
        .map_err(|err| cri_failure(format!("read CRI trailers: {err}")))?;
    check_grpc_status(trailers.as_ref().unwrap_or(&parts.headers))?;
    Ok(payload)
}

/// Asks the runtime what it is, then lists its containers and pod sandboxes, on one connection.
async fn exchange<S>(io: S, message_max_bytes: usize) -> Result<Listing, SensorError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (sender, connection) = h2::client::handshake(io)
        .await
        .map_err(|err| cri_failure(format!("CRI HTTP/2 handshake: {err}")))?;
    tokio::spawn(async move {
        let _ = connection.await;
    });
    let version = unary(
        &sender,
        VERSION_PATH,
        &VersionRequest {
            version: CRI_API_VERSION.into(),
        },
        message_max_bytes,
    )
    .await?;
    let version = VersionResponse::decode(grpc_message(&version)?)
        .map_err(|err| cri_failure(format!("decode CRI Version: {err}")))?;
    let containers = unary(
        &sender,
        LIST_CONTAINERS_PATH,
        &ListContainersRequest {},
        message_max_bytes,
    )
    .await?;
    let containers = decode_list_containers_response(&containers)?;
    let sandboxes = unary(
        &sender,
        LIST_POD_SANDBOX_PATH,
        &ListPodSandboxRequest {},
        message_max_bytes,
    )
    .await?;
    let sandboxes = ListPodSandboxResponse::decode(grpc_message(&sandboxes)?)
        .map_err(|err| cri_failure(format!("decode CRI ListPodSandbox: {err}")))?;
    Ok(Listing {
        version,
        containers,
        sandboxes,
    })
}

/// Decodes one gRPC frame holding a `ListContainersResponse`; the entry point the fuzz target uses.
pub fn decode_list_containers_response(
    payload: &[u8],
) -> Result<ListContainersResponse, SensorError> {
    ListContainersResponse::decode(grpc_message(payload)?)
        .map_err(|err| cri_failure(format!("decode CRI ListContainers: {err}")))
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use tokio::io::duplex;

    use super::*;
    use crate::cri_proto::PodSandboxMetadata;

    #[test]
    fn the_runtime_kind_is_the_name_the_runtime_gives() {
        assert_eq!(
            runtime_kind("containerd").ok(),
            Some(CriRuntimeKind::Containerd)
        );
        assert_eq!(runtime_kind("cri-o").ok(), Some(CriRuntimeKind::CriO));
        assert_eq!(runtime_kind("docker").ok(), Some(CriRuntimeKind::Docker));
        assert!(runtime_kind("").is_err());
        assert!(runtime_kind("containerd-impostor").is_err());
    }

    fn client() -> CriClient {
        CriClient::new(
            PathBuf::from("/run/containerd/containerd.sock"),
            "cluster-a",
            CriLimits {
                max_field_bytes: 512,
                max_annotations: 16,
            },
        )
    }

    fn agent_container() -> Container {
        Container {
            id: "cont-abcdef012345".into(),
            pod_sandbox_id: "sandbox-1".into(),
            image_ref: "ghcr.io/grdr/agent@sha256:1234".into(),
            labels: HashMap::from([
                ("io.kubernetes.pod.namespace".into(), "agents-prod".into()),
                ("io.kubernetes.pod.name".into(), "coder-pod-1".into()),
                ("io.kubernetes.container.name".into(), "claude".into()),
            ]),
            annotations: HashMap::from([(
                "agents.x-k8s.io/agent-name".into(),
                "claude-code".into(),
            )]),
        }
    }

    /// One reply of the test server: the status, the body and the trailing grpc-status.
    struct Reply {
        status: http::StatusCode,
        body: Vec<u8>,
        grpc_status: &'static str,
    }

    fn ok(body: Vec<u8>) -> Reply {
        Reply {
            status: http::StatusCode::OK,
            body,
            grpc_status: "0",
        }
    }

    /// Answers the calls of one connection in order, one reply each.
    async fn serve(io: tokio::io::DuplexStream, replies: Vec<Reply>) {
        let mut connection = h2::server::handshake(io).await.expect("handshake");
        for reply in replies {
            let Some(Ok((request, mut respond))) = connection.accept().await else {
                return;
            };
            let mut request_body = request.into_body();
            while request_body.data().await.is_some() {}
            let response = http::Response::builder()
                .status(reply.status)
                .header("content-type", "application/grpc")
                .body(())
                .expect("response");
            let mut stream = respond.send_response(response, false).expect("headers");
            stream
                .send_data(Bytes::from(reply.body), false)
                .expect("body");
            let mut trailers = http::HeaderMap::new();
            trailers.insert("grpc-status", reply.grpc_status.parse().expect("status"));
            stream.send_trailers(trailers).expect("trailers");
        }
        while connection.accept().await.is_some() {}
    }

    fn list_response(containers: Vec<Container>) -> Vec<u8> {
        let message = ListContainersResponse { containers }.encode_to_vec();
        grpc_frame(&message).expect("frame").to_vec()
    }

    fn sandbox_response(items: Vec<PodSandbox>) -> Vec<u8> {
        let message = ListPodSandboxResponse { items }.encode_to_vec();
        grpc_frame(&message).expect("frame").to_vec()
    }

    fn gvisor_sandbox() -> PodSandbox {
        PodSandbox {
            id: "sandbox-1".into(),
            metadata: Some(PodSandboxMetadata {
                name: "coder-pod-1".into(),
                uid: "8d7e1f2a-0b3c-4d5e-8f60-718293a4b5c6".into(),
                namespace: "agents-prod".into(),
            }),
            labels: HashMap::from([("grdr.internal/agent-sandbox".into(), "true".into())]),
            annotations: HashMap::from([
                ("agents.x-k8s.io/session-id".into(), "sess-pod".into()),
                (
                    "kubectl.kubernetes.io/last-applied-configuration".into(),
                    "{}".into(),
                ),
            ]),
            runtime_handler: "runsc".into(),
        }
    }

    fn version_response(runtime_name: &str) -> Vec<u8> {
        let message = VersionResponse {
            runtime_name: runtime_name.into(),
        }
        .encode_to_vec();
        grpc_frame(&message).expect("frame").to_vec()
    }

    #[tokio::test]
    async fn lists_containers_over_http2_and_normalises_the_identity() {
        let (client_io, server_io) = duplex(64 * 1024);
        let server = tokio::spawn(serve(
            server_io,
            vec![
                ok(version_response("cri-o")),
                ok(list_response(vec![agent_container()])),
                ok(sandbox_response(vec![gvisor_sandbox()])),
            ],
        ));
        let identities = client()
            .with_agent_pod_label(Some("grdr.internal/agent-sandbox".into()))
            .list_containers(client_io)
            .await
            .expect("list");
        server.abort();
        let identity = identities.first().expect("one identity");
        assert_eq!(identity.pod_uid, "8d7e1f2a-0b3c-4d5e-8f60-718293a4b5c6");
        assert_eq!(
            identity.runtime_class, "runsc",
            "the sandbox's runtime handler"
        );
        assert_eq!(
            identity.agent_session_id, "sess-pod",
            "pod annotations come from the sandbox"
        );
        assert!(identity.agent);
        assert_eq!(identity.namespace, "agents-prod");
        assert_eq!(identity.pod, "coder-pod-1");
        assert_eq!(identity.container_id, "cont-abcdef012345");
        assert_eq!(identity.image_digest, "ghcr.io/grdr/agent@sha256:1234");
        assert_eq!(identity.agent_name, "claude-code");
        assert_eq!(identity.runtime, CriRuntimeKind::CriO);
    }

    #[tokio::test]
    async fn an_unknown_runtime_name_is_refused() {
        let (client_io, server_io) = duplex(64 * 1024);
        let server = tokio::spawn(serve(
            server_io,
            vec![
                ok(version_response("something-else")),
                ok(list_response(vec![agent_container()])),
            ],
        ));
        let result = client().list_containers(client_io).await;
        server.abort();
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn a_failing_grpc_status_is_an_error() {
        let (client_io, server_io) = duplex(64 * 1024);
        let server = tokio::spawn(serve(
            server_io,
            vec![
                ok(version_response("containerd")),
                Reply {
                    grpc_status: "7",
                    ..ok(list_response(Vec::new()))
                },
            ],
        ));
        let result = client().list_containers(client_io).await;
        server.abort();
        assert!(matches!(result, Err(SensorError::CriNormalize { .. })));
    }

    #[tokio::test]
    async fn a_non_200_status_is_an_error() {
        let (client_io, server_io) = duplex(64 * 1024);
        let server = tokio::spawn(serve(
            server_io,
            vec![Reply {
                status: http::StatusCode::SERVICE_UNAVAILABLE,
                ..ok(Vec::new())
            }],
        ));
        let result = client().list_containers(client_io).await;
        server.abort();
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn a_response_over_the_message_limit_is_refused() {
        let (client_io, server_io) = duplex(64 * 1024);
        let server = tokio::spawn(serve(
            server_io,
            vec![
                ok(version_response("containerd")),
                ok(list_response(vec![agent_container()])),
            ],
        ));
        let result = exchange(client_io, 24).await;
        server.abort();
        assert!(result.is_err());
    }

    #[test]
    fn grpc_framing_rejects_a_wrong_length_and_compression() {
        assert!(grpc_message(&[0, 0, 0, 0]).is_err());
        assert!(grpc_message(&[0, 0, 0, 0, 3, 1]).is_err());
        assert!(grpc_message(&[1, 0, 0, 0, 0]).is_err());
        assert_eq!(
            grpc_message(&[0, 0, 0, 0, 2, 7, 9]).ok(),
            Some(&[7u8, 9][..])
        );
    }
}

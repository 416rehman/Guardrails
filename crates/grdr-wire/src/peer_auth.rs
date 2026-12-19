// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Endpoint peer authorization and single-step handshake protocol
//! (`docs/decisions/ADR-0051`, `docs/design/11`).

use grdr_crypto::fill_random;

use crate::frame::{
    ChannelCreditPolicy, CreditFlow, DEFAULT_INITIAL_CREDIT, IPC_WIRE_VERSION, IpcFrameError,
    MAX_CREDIT_WINDOW, WireFrame, WirePayload, decode_proto_payload, encode_proto_payload,
};
use crate::messages::{
    CreditGrantFrame, EndpointServiceKind, ErrorFrame, HandoverStage, HelloFrame, ReadyFrame,
};
use crate::peer_policy::{
    SERVER_NONCE_ENTROPY_LEN, profile_wire_id, validate_client_nonce, validate_max_frame_limit,
    validate_server_nonce, verify_client_peer, verify_server_peer,
};
pub use crate::peer_types::*;

pub trait FrameStream {
    fn send_frame_bytes(&mut self, payload: &[u8]) -> Result<(), IpcFrameError>;
    fn recv_frame_bytes(&mut self, max_bytes: usize) -> Result<Vec<u8>, IpcFrameError>;
}

#[derive(Debug)]
pub struct AuthenticatedChannel<S> {
    stream: S,
    peer: VerifiedPeer,
    credit: CreditFlow,
    credit_policy: ChannelCreditPolicy,
    next_seq: u64,
    max_frame_bytes: usize,
}

#[derive(Debug)]
pub struct PendingPeer<S> {
    stream: S,
    pre_peer: Option<VerifiedPeer>,
    policy: ServerIdentityPolicy,
    connected_at_ticks: u64,
}

impl<S: FrameStream> PendingPeer<S> {
    pub fn first_frame(
        self,
        expected_service: EndpointServiceKind,
        floor_digest: &str,
        epoch: u64,
        handover_stage: HandoverStage,
        max_frame_bytes: usize,
    ) -> Result<(AuthenticatedChannel<S>, HelloFrame), Refusal> {
        self.first_frame_with_claims(
            expected_service,
            floor_digest,
            epoch,
            handover_stage,
            max_frame_bytes,
            None::<fn(&mut S) -> Result<OsPeerClaims, Refusal>>,
        )
    }

    pub fn first_frame_with_claims<F>(
        self,
        expected_service: EndpointServiceKind,
        floor_digest: &str,
        epoch: u64,
        handover_stage: HandoverStage,
        max_frame_bytes: usize,
        post_read: Option<F>,
    ) -> Result<(AuthenticatedChannel<S>, HelloFrame), Refusal>
    where
        F: FnOnce(&mut S) -> Result<OsPeerClaims, Refusal>,
    {
        self.first_frame_with_hooks(
            expected_service,
            floor_digest,
            epoch,
            handover_stage,
            max_frame_bytes,
            post_read,
            None::<fn(&VerifiedPeer, &HelloFrame) -> Result<(), Refusal>>,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn first_frame_with_hooks<F, R>(
        mut self,
        expected_service: EndpointServiceKind,
        floor_digest: &str,
        epoch: u64,
        handover_stage: HandoverStage,
        max_frame_bytes: usize,
        post_read: Option<F>,
        before_ready: Option<R>,
    ) -> Result<(AuthenticatedChannel<S>, HelloFrame), Refusal>
    where
        F: FnOnce(&mut S) -> Result<OsPeerClaims, Refusal>,
        R: FnOnce(&VerifiedPeer, &HelloFrame) -> Result<(), Refusal>,
    {
        let bounded_max = validate_max_frame_limit(max_frame_bytes)?;
        let bytes = self.stream.recv_frame_bytes(bounded_max).map_err(|err| {
            Refusal::ProtocolRejected(Evidence::FrameError {
                detail: err.to_string(),
            })
        })?;
        let frame = decode_proto_payload(&bytes, bounded_max).map_err(|err| {
            Refusal::ProtocolRejected(Evidence::FrameError {
                detail: err.to_string(),
            })
        })?;
        let Some(WirePayload::Hello(hello)) = frame.payload else {
            return Err(Refusal::ProtocolRejected(Evidence::FrameError {
                detail: "first frame on channel must be HelloFrame".to_string(),
            }));
        };
        let peer = match self.validate_hello_and_peer(&hello, expected_service, post_read) {
            Ok(verified) => verified,
            Err(refusal) => {
                self.send_handshake_refusal(frame.stream_id, &refusal, bounded_max);
                return Err(refusal);
            }
        };
        if let Some(hook) = before_ready
            && let Err(refusal) = hook(&peer, &hello)
        {
            self.send_handshake_refusal(frame.stream_id, &refusal, bounded_max);
            return Err(refusal);
        }

        let mut server_entropy = [0u8; SERVER_NONCE_ENTROPY_LEN];
        fill_random(&mut server_entropy).map_err(|_| {
            Refusal::ProtocolRejected(Evidence::FrameError {
                detail: "server CSPRNG failure".to_string(),
            })
        })?;
        let mut server_nonce = Vec::with_capacity(
            hello
                .client_nonce
                .len()
                .saturating_add(SERVER_NONCE_ENTROPY_LEN),
        );
        server_nonce.extend_from_slice(&hello.client_nonce);
        server_nonce.extend_from_slice(&server_entropy);

        let max_u32 = u32::try_from(bounded_max).map_err(|_| {
            Refusal::ProtocolRejected(Evidence::FrameError {
                detail: "max_frame_bytes overflows u32".to_string(),
            })
        })?;
        let ready = WireFrame::with_payload(
            frame.stream_id,
            1,
            WirePayload::Ready(ReadyFrame {
                protocol_version: IPC_WIRE_VERSION,
                initial_credit: DEFAULT_INITIAL_CREDIT,
                max_frame_bytes: max_u32,
                server_nonce,
                floor_digest: floor_digest.to_string(),
                epoch,
                handover_stage: handover_stage as i32,
            }),
        );
        let encoded = encode_proto_payload(&ready, bounded_max).map_err(|err| {
            Refusal::ProtocolRejected(Evidence::FrameError {
                detail: err.to_string(),
            })
        })?;
        self.stream.send_frame_bytes(&encoded).map_err(|err| {
            Refusal::ProtocolRejected(Evidence::FrameError {
                detail: err.to_string(),
            })
        })?;
        Ok((
            AuthenticatedChannel {
                stream: self.stream,
                peer,
                credit: CreditFlow::new(DEFAULT_INITIAL_CREDIT),
                credit_policy: ChannelCreditPolicy::for_service(expected_service),
                next_seq: 2,
                max_frame_bytes: bounded_max,
            },
            hello,
        ))
    }

    fn validate_hello_and_peer<F>(
        &mut self,
        hello: &HelloFrame,
        expected_service: EndpointServiceKind,
        post_read: Option<F>,
    ) -> Result<VerifiedPeer, Refusal>
    where
        F: FnOnce(&mut S) -> Result<OsPeerClaims, Refusal>,
    {
        if hello.protocol_version != IPC_WIRE_VERSION {
            return Err(Refusal::ProtocolRejected(
                Evidence::ProtocolVersionMismatch {
                    expected: IPC_WIRE_VERSION,
                    found: hello.protocol_version,
                },
            ));
        }
        if hello.service != expected_service as i32 {
            return Err(Refusal::ProtocolRejected(Evidence::ChannelMismatch {
                expected: expected_service,
                found: hello.service,
            }));
        }
        let expected_profile_wire = profile_wire_id(self.policy.profile);
        if hello.profile != expected_profile_wire {
            return Err(Refusal::PolicyProfileMismatch(Evidence::ProfileRejected {
                profile: self.policy.profile,
                detail: "peer advertised unexpected profile".to_string(),
            }));
        }
        validate_client_nonce(&hello.client_nonce)?;

        let verified = match (self.pre_peer.take(), post_read) {
            (Some(verified), None) => verified,
            (_, Some(verify_fn)) => {
                let claims = verify_fn(&mut self.stream)?;
                verify_client_peer(&claims, self.connected_at_ticks, &self.policy)?
            }
            (None, None) => {
                return Err(Refusal::UnauthenticatedPeer(Evidence::MissingPeerToken {
                    detail: "deferred peer verification callback required".to_string(),
                }));
            }
        };
        verify_hello_pid(hello, &verified)?;
        Ok(verified)
    }

    fn send_handshake_refusal(&mut self, stream_id: u64, refusal: &Refusal, max_bytes: usize) {
        let err_frame = WireFrame::with_payload(
            stream_id,
            1,
            WirePayload::Error(ErrorFrame {
                code: refusal.code().to_string(),
                message: refusal.redacted_summary().to_string(),
                retryable: false,
            }),
        );
        if let Ok(encoded) = encode_proto_payload(&err_frame, max_bytes) {
            match self.stream.send_frame_bytes(&encoded) {
                Ok(()) | Err(_) => {}
            }
        }
    }
}

impl<S: FrameStream> AuthenticatedChannel<S> {
    #[must_use]
    pub const fn peer(&self) -> &VerifiedPeer {
        &self.peer
    }

    #[must_use]
    pub const fn credit(&self) -> &CreditFlow {
        &self.credit
    }

    #[must_use]
    pub const fn credit_policy(&self) -> ChannelCreditPolicy {
        self.credit_policy
    }

    #[must_use]
    pub const fn max_frame_bytes(&self) -> usize {
        self.max_frame_bytes
    }

    pub fn stream_mut(&mut self) -> &mut S {
        &mut self.stream
    }

    pub fn send_frame(&mut self, mut frame: WireFrame) -> Result<(), Refusal> {
        if matches!(
            frame.payload,
            Some(WirePayload::Hello(_) | WirePayload::Ready(_))
        ) {
            return Err(Refusal::ProtocolRejected(Evidence::FrameError {
                detail: "handshake frames prohibited after channel open".to_string(),
            }));
        }
        let mut next_credit = self.credit;
        next_credit
            .try_consume_send_with_policy(&frame, self.credit_policy)
            .map_err(|err| {
                Refusal::ProtocolRejected(Evidence::FrameError {
                    detail: err.to_string(),
                })
            })?;
        if !matches!(frame.payload, Some(WirePayload::CreditGrant(_)))
            && frame.credit_delta == 0
            && let Some(delta) = next_credit.recommended_inbound_grant()
        {
            next_credit.grant_inbound(delta).map_err(|err| {
                Refusal::ProtocolRejected(Evidence::FrameError {
                    detail: err.to_string(),
                })
            })?;
            frame.credit_delta = delta;
        }
        frame.seq = self.next_seq;
        let payload = encode_proto_payload(&frame, self.max_frame_bytes).map_err(|err| {
            Refusal::ProtocolRejected(Evidence::FrameError {
                detail: err.to_string(),
            })
        })?;
        self.stream.send_frame_bytes(&payload).map_err(|err| {
            Refusal::ProtocolRejected(Evidence::FrameError {
                detail: err.to_string(),
            })
        })?;
        self.credit = next_credit;
        self.next_seq = self.next_seq.saturating_add(1);
        Ok(())
    }

    pub fn send_credit_grant(&mut self, delta: u32) -> Result<(), Refusal> {
        let mut next_credit = self.credit;
        let granted = next_credit.grant_inbound(delta).map_err(|err| {
            Refusal::ProtocolRejected(Evidence::FrameError {
                detail: err.to_string(),
            })
        })?;
        let frame = WireFrame::with_payload(
            0,
            self.next_seq,
            WirePayload::CreditGrant(CreditGrantFrame { delta: granted }),
        );
        let payload = encode_proto_payload(&frame, self.max_frame_bytes).map_err(|err| {
            Refusal::ProtocolRejected(Evidence::FrameError {
                detail: err.to_string(),
            })
        })?;
        self.stream.send_frame_bytes(&payload).map_err(|err| {
            Refusal::ProtocolRejected(Evidence::FrameError {
                detail: err.to_string(),
            })
        })?;
        self.credit = next_credit;
        self.next_seq = self.next_seq.saturating_add(1);
        Ok(())
    }

    pub fn recv_frame(&mut self) -> Result<WireFrame, Refusal> {
        let bytes = self
            .stream
            .recv_frame_bytes(self.max_frame_bytes)
            .map_err(|err| {
                Refusal::ProtocolRejected(Evidence::FrameError {
                    detail: err.to_string(),
                })
            })?;
        let frame = decode_proto_payload(&bytes, self.max_frame_bytes).map_err(|err| {
            Refusal::ProtocolRejected(Evidence::FrameError {
                detail: err.to_string(),
            })
        })?;
        if matches!(
            frame.payload,
            Some(WirePayload::Hello(_) | WirePayload::Ready(_))
        ) {
            return Err(Refusal::ProtocolRejected(Evidence::FrameError {
                detail: "unexpected handshake frame after channel open".to_string(),
            }));
        }
        self.credit
            .record_inbound_with_policy(&frame, self.credit_policy)
            .map_err(|err| {
                Refusal::ProtocolRejected(Evidence::FrameError {
                    detail: err.to_string(),
                })
            })?;
        Ok(frame)
    }

    pub fn into_inner(self) -> S {
        self.stream
    }
}

pub fn accept<S: FrameStream>(
    stream: S,
    claims: &OsPeerClaims,
    connected_at_ticks: u64,
    policy: &ServerIdentityPolicy,
) -> Result<PendingPeer<S>, Refusal> {
    let peer = verify_client_peer(claims, connected_at_ticks, policy)?;
    Ok(PendingPeer {
        stream,
        pre_peer: Some(peer),
        policy: policy.clone(),
        connected_at_ticks,
    })
}

pub fn accept_deferred_windows<S: FrameStream>(
    stream: S,
    connected_at_ticks: u64,
    policy: &ServerIdentityPolicy,
) -> Result<PendingPeer<S>, Refusal> {
    if policy.profile == Profile::Inherited {
        return Err(Refusal::PolicyProfileMismatch(Evidence::ProfileRejected {
            profile: policy.profile,
            detail: "deferred windows peer invalid under Inherited profile".to_string(),
        }));
    }
    Ok(PendingPeer {
        stream,
        pre_peer: None,
        policy: policy.clone(),
        connected_at_ticks,
    })
}

pub fn open<S: FrameStream>(
    mut stream: S,
    claims: &OsPeerClaims,
    connected_at_ticks: u64,
    policy: &ClientIdentityPolicy,
    hello: HelloFrame,
    max_frame_bytes: usize,
) -> Result<(AuthenticatedChannel<S>, ReadyFrame), Refusal> {
    let bounded_max = validate_max_frame_limit(max_frame_bytes)?;
    let peer = verify_server_peer(claims, connected_at_ticks, policy)?;
    if hello.protocol_version != IPC_WIRE_VERSION {
        return Err(Refusal::ProtocolRejected(
            Evidence::ProtocolVersionMismatch {
                expected: IPC_WIRE_VERSION,
                found: hello.protocol_version,
            },
        ));
    }
    if hello.profile != profile_wire_id(policy.profile) {
        return Err(Refusal::PolicyProfileMismatch(Evidence::ProfileRejected {
            profile: policy.profile,
            detail: "client HelloFrame profile disagrees with policy".to_string(),
        }));
    }
    validate_client_nonce(&hello.client_nonce)?;
    let requested_service = hello.service;
    let credit_policy = EndpointServiceKind::try_from(requested_service).map_or(
        ChannelCreditPolicy::UnblockableDecide,
        ChannelCreditPolicy::for_service,
    );
    let sent_nonce = hello.client_nonce.clone();
    let frame = WireFrame::with_payload(1, 1, WirePayload::Hello(hello));
    let encoded = encode_proto_payload(&frame, bounded_max).map_err(|err| {
        Refusal::ProtocolRejected(Evidence::FrameError {
            detail: err.to_string(),
        })
    })?;
    stream.send_frame_bytes(&encoded).map_err(|err| {
        Refusal::ProtocolRejected(Evidence::FrameError {
            detail: err.to_string(),
        })
    })?;
    let reply_bytes = stream.recv_frame_bytes(bounded_max).map_err(|err| {
        Refusal::ProtocolRejected(Evidence::FrameError {
            detail: err.to_string(),
        })
    })?;
    let reply = decode_proto_payload(&reply_bytes, bounded_max).map_err(|err| {
        Refusal::ProtocolRejected(Evidence::FrameError {
            detail: err.to_string(),
        })
    })?;
    if reply.stream_id != 1 {
        return Err(Refusal::ProtocolRejected(Evidence::FrameError {
            detail: "server ReadyFrame stream_id mismatch".to_string(),
        }));
    }
    let ready = match reply.payload {
        Some(WirePayload::Ready(ready)) => ready,
        Some(WirePayload::Error(err)) => {
            return Err(Refusal::from_handshake_error(
                policy.profile,
                policy.minimum_integrity_rid,
                requested_service,
                &err.code,
                &err.message,
            ));
        }
        _ => {
            return Err(Refusal::ProtocolRejected(Evidence::FrameError {
                detail: "server reply to HelloFrame must be ReadyFrame".to_string(),
            }));
        }
    };
    if ready.protocol_version != IPC_WIRE_VERSION {
        return Err(Refusal::ProtocolRejected(
            Evidence::ProtocolVersionMismatch {
                expected: IPC_WIRE_VERSION,
                found: ready.protocol_version,
            },
        ));
    }
    if ready.initial_credit == 0 || ready.initial_credit > MAX_CREDIT_WINDOW {
        return Err(Refusal::ProtocolRejected(Evidence::FrameError {
            detail: "server ReadyFrame initial_credit out of bounds".to_string(),
        }));
    }
    if ready.max_frame_bytes == 0 {
        return Err(Refusal::ProtocolRejected(Evidence::FrameError {
            detail: "server ReadyFrame max_frame_bytes must be > 0".to_string(),
        }));
    }
    let server_max = usize::try_from(ready.max_frame_bytes).map_err(|_| {
        Refusal::ProtocolRejected(Evidence::FrameError {
            detail: "server max_frame_bytes overflows usize".to_string(),
        })
    })?;
    let negotiated_max = bounded_max.min(server_max);
    validate_server_nonce(&sent_nonce, &ready.server_nonce)?;
    Ok((
        AuthenticatedChannel {
            stream,
            peer,
            credit: CreditFlow::new(ready.initial_credit),
            credit_policy,
            next_seq: 2,
            max_frame_bytes: negotiated_max,
        },
        ready,
    ))
}

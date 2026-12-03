// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! Per-channel IPC credit accounting.

use crate::frame::{IpcFrameError, WireFrame, WirePayload};
use crate::messages::EndpointServiceKind;

pub const DEFAULT_INITIAL_CREDIT: u32 = 64;
pub const MAX_CREDIT_WINDOW: u32 = 4096;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChannelCreditPolicy {
    UnblockableDecide,
    CreditGatedObservations,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CreditFlow {
    outbound_available: u32,
    inbound_granted: u32,
    unblocked_sent: u64,
}

impl ChannelCreditPolicy {
    #[must_use]
    pub const fn for_service(service: EndpointServiceKind) -> Self {
        match service {
            EndpointServiceKind::SensorIngest => Self::CreditGatedObservations,
            _ => Self::UnblockableDecide,
        }
    }
}

impl CreditFlow {
    #[must_use]
    pub const fn new(initial_credit: u32) -> Self {
        let clamped = if initial_credit > MAX_CREDIT_WINDOW {
            MAX_CREDIT_WINDOW
        } else {
            initial_credit
        };
        Self {
            outbound_available: clamped,
            inbound_granted: clamped,
            unblocked_sent: 0,
        }
    }

    #[must_use]
    pub const fn outbound_available(&self) -> u32 {
        self.outbound_available
    }

    #[must_use]
    pub const fn inbound_granted(&self) -> u32 {
        self.inbound_granted
    }

    #[must_use]
    pub const fn unblocked_sent(&self) -> u64 {
        self.unblocked_sent
    }

    pub fn try_consume_send(&mut self, frame: &WireFrame) -> Result<(), IpcFrameError> {
        self.try_consume_send_with_policy(frame, ChannelCreditPolicy::UnblockableDecide)
    }

    pub fn try_consume_send_with_policy(
        &mut self,
        frame: &WireFrame,
        policy: ChannelCreditPolicy,
    ) -> Result<(), IpcFrameError> {
        if frame.is_unblockable_for(policy) {
            self.unblocked_sent = self.unblocked_sent.saturating_add(1);
            return Ok(());
        }
        let next =
            self.outbound_available
                .checked_sub(1)
                .ok_or(IpcFrameError::CreditExhausted {
                    available: self.outbound_available,
                    required: 1,
                })?;
        self.outbound_available = next;
        Ok(())
    }

    pub fn replenish_outbound(&mut self, delta: u32) -> Result<(), IpcFrameError> {
        let next = self
            .outbound_available
            .checked_add(delta)
            .ok_or(IpcFrameError::CreditOverflow)?;
        if next > MAX_CREDIT_WINDOW {
            return Err(IpcFrameError::CreditOverflow);
        }
        self.outbound_available = next;
        Ok(())
    }

    pub fn grant_inbound(&mut self, delta: u32) -> Result<u32, IpcFrameError> {
        if delta == 0 {
            return Err(IpcFrameError::InvalidProtobuf {
                detail: "inbound credit grant delta must be positive".to_string(),
            });
        }
        let next = self
            .inbound_granted
            .checked_add(delta)
            .ok_or(IpcFrameError::CreditOverflow)?;
        if next > MAX_CREDIT_WINDOW {
            return Err(IpcFrameError::CreditOverflow);
        }
        self.inbound_granted = next;
        Ok(delta)
    }

    #[must_use]
    pub const fn recommended_inbound_grant(&self) -> Option<u32> {
        let half = DEFAULT_INITIAL_CREDIT / 2;
        if self.inbound_granted <= half {
            Some(DEFAULT_INITIAL_CREDIT.saturating_sub(self.inbound_granted))
        } else {
            None
        }
    }

    pub fn record_inbound(&mut self, frame: &WireFrame) -> Result<(), IpcFrameError> {
        self.record_inbound_with_policy(frame, ChannelCreditPolicy::UnblockableDecide)
    }

    pub fn record_inbound_with_policy(
        &mut self,
        frame: &WireFrame,
        policy: ChannelCreditPolicy,
    ) -> Result<(), IpcFrameError> {
        let next_inbound = if frame.is_unblockable_for(policy) {
            self.inbound_granted
        } else {
            self.inbound_granted
                .checked_sub(1)
                .ok_or(IpcFrameError::CreditExhausted {
                    available: self.inbound_granted,
                    required: 1,
                })?
        };

        let delta = match &frame.payload {
            Some(WirePayload::CreditGrant(grant)) => {
                if frame.credit_delta > 0 {
                    return Err(IpcFrameError::InvalidProtobuf {
                        detail: "frame cannot combine credit_delta with CreditGrant".to_string(),
                    });
                }
                if grant.delta == 0 {
                    return Err(IpcFrameError::InvalidProtobuf {
                        detail: "CreditGrant delta must be > 0".to_string(),
                    });
                }
                grant.delta
            }
            _ => frame.credit_delta,
        };

        let next_outbound = self
            .outbound_available
            .checked_add(delta)
            .ok_or(IpcFrameError::CreditOverflow)?;
        if next_outbound > MAX_CREDIT_WINDOW {
            return Err(IpcFrameError::CreditOverflow);
        }

        self.outbound_available = next_outbound;
        self.inbound_granted = next_inbound;
        Ok(())
    }
}

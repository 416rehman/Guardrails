// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Decoder output that asks a caller-supplied gate before its allocation grows, so a
//! decompression never holds memory the caller has not accounted for.

use crate::error::ProtoError;

const OVER_BUDGET: ProtoError =
    ProtoError::DecompressionRejected("decompression ratio or byte budget exceeded");

/// Told how many more bytes a decoder is about to allocate; an `Err` stops the decode.
pub trait OutputGate {
    fn grow(&mut self, additional_bytes: usize) -> Result<(), ProtoError>;
}

/// Gate that accepts every allocation, for callers that only need the byte budget.
pub struct Ungated;

impl OutputGate for Ungated {
    fn grow(&mut self, _additional_bytes: usize) -> Result<(), ProtoError> {
        Ok(())
    }
}

pub(crate) struct OutBuf<'g> {
    bytes: Vec<u8>,
    budget: usize,
    size_hint: usize,
    gate: &'g mut dyn OutputGate,
}

impl<'g> OutBuf<'g> {
    pub(crate) fn new(budget: usize, gate: &'g mut dyn OutputGate) -> Self {
        Self {
            bytes: Vec::new(),
            budget,
            size_hint: 0,
            gate,
        }
    }

    /// The output size the stream itself declares. The first allocation jumps straight to it
    /// instead of doubling past it; a wrong hint only costs the ordinary doubling after it.
    pub(crate) fn with_size_hint(mut self, size_hint: usize) -> Self {
        self.size_hint = size_hint;
        self
    }

    pub(crate) fn len(&self) -> usize {
        self.bytes.len()
    }

    pub(crate) fn as_slice(&self) -> &[u8] {
        &self.bytes
    }

    pub(crate) fn get(&self, index: usize) -> Option<u8> {
        self.bytes.get(index).copied()
    }

    pub(crate) fn push(&mut self, byte: u8) -> Result<(), ProtoError> {
        self.make_room(1)?;
        self.bytes.push(byte);
        Ok(())
    }

    pub(crate) fn extend_from_slice(&mut self, slice: &[u8]) -> Result<(), ProtoError> {
        self.make_room(slice.len())?;
        self.bytes.extend_from_slice(slice);
        Ok(())
    }

    pub(crate) fn fill(&mut self, count: usize, byte: u8) -> Result<(), ProtoError> {
        self.make_room(count)?;
        self.bytes
            .resize(self.bytes.len().saturating_add(count), byte);
        Ok(())
    }

    pub(crate) fn into_vec(mut self) -> Vec<u8> {
        self.bytes.shrink_to_fit();
        self.bytes
    }

    fn make_room(&mut self, additional: usize) -> Result<(), ProtoError> {
        let needed = self.bytes.len().saturating_add(additional);
        if needed > self.budget {
            return Err(OVER_BUDGET);
        }
        let capacity = self.bytes.capacity();
        if needed <= capacity {
            return Ok(());
        }
        let next = if self.size_hint > capacity {
            self.size_hint
        } else {
            capacity.saturating_mul(2)
        };
        let target = needed.max(next).min(self.budget);
        let extra = target.saturating_sub(self.bytes.len());
        self.gate.grow(target.saturating_sub(capacity))?;
        self.bytes
            .try_reserve_exact(extra)
            .map_err(|_| ProtoError::DecompressionRejected("decoder allocation refused"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Counting {
        granted: usize,
        ceiling: usize,
    }

    impl OutputGate for Counting {
        fn grow(&mut self, additional_bytes: usize) -> Result<(), ProtoError> {
            let next = self.granted.saturating_add(additional_bytes);
            if next > self.ceiling {
                return Err(ProtoError::DecompressionRejected("gate refused"));
            }
            self.granted = next;
            Ok(())
        }
    }

    #[test]
    fn the_gate_is_told_about_every_byte_of_capacity_before_it_is_allocated() {
        let mut gate = Counting {
            granted: 0,
            ceiling: usize::MAX,
        };
        let mut out = OutBuf::new(1000, &mut gate);
        for byte in 0..=255_u8 {
            out.push(byte).unwrap();
        }
        out.extend_from_slice(&[7; 300]).unwrap();
        let capacity = out.bytes.capacity();
        assert!(capacity >= out.len());
        drop(out);
        assert_eq!(gate.granted, capacity);
    }

    #[test]
    fn a_declared_size_is_charged_once_instead_of_doubling_past_it() {
        let mut gate = Counting {
            granted: 0,
            ceiling: usize::MAX,
        };
        let mut out = OutBuf::new(10_000, &mut gate).with_size_hint(6_000);
        out.push(1).unwrap();
        out.extend_from_slice(&[2; 5_999]).unwrap();
        assert_eq!(out.len(), 6_000);
        drop(out);
        assert_eq!(gate.granted, 6_000);

        let mut lied = Counting {
            granted: 0,
            ceiling: usize::MAX,
        };
        let mut short = OutBuf::new(10_000, &mut lied).with_size_hint(100);
        short.extend_from_slice(&[0; 150]).unwrap();
        assert_eq!(short.len(), 150);
    }

    #[test]
    fn a_refusing_gate_stops_the_decode_and_the_budget_is_never_exceeded() {
        let mut gate = Counting {
            granted: 0,
            ceiling: 64,
        };
        let mut out = OutBuf::new(1000, &mut gate);
        assert!(out.extend_from_slice(&[1; 64]).is_ok());
        assert!(out.extend_from_slice(&[1; 64]).is_err());

        let mut open = Ungated;
        let mut capped = OutBuf::new(10, &mut open);
        assert!(capped.fill(10, 0).is_ok());
        assert!(capped.push(1).is_err());
    }
}

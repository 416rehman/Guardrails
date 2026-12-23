// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

/// SplitMix64: the same seed gives the same workload on every machine.
#[derive(Clone, Debug)]
pub struct Rng(u64);

const SPLITMIX_STEP: u64 = 0x9E37_79B9_7F4A_7C15;
const SPLITMIX_MIX1: u64 = 0xBF58_476D_1CE4_E5B9;
const SPLITMIX_MIX2: u64 = 0x94D0_49BB_1331_11EB;

impl Rng {
    pub fn new(seed: u64) -> Self {
        Self(seed)
    }

    pub fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(SPLITMIX_STEP);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(SPLITMIX_MIX1);
        z = (z ^ (z >> 27)).wrapping_mul(SPLITMIX_MIX2);
        z ^ (z >> 31)
    }

    /// A value in `0..bound`; zero when `bound` is zero.
    pub fn below(&mut self, bound: u64) -> u64 {
        self.next_u64().checked_rem(bound).unwrap_or(0)
    }
}

pub fn organisation_name(index: u32) -> String {
    format!("org-bench-{index}")
}

pub fn device_name(organisation: u32, device: u32) -> String {
    format!("dev-{organisation}-{device}")
}

/// The sizes of the batches that carry `total` events, `batch` at a time.
pub fn batch_sizes(total: u64, batch: u32) -> impl Iterator<Item = u64> {
    let batch = u64::from(batch).max(1);
    let full = total / batch;
    let rest = total % batch;
    std::iter::repeat_n(batch, usize::try_from(full).unwrap_or(usize::MAX))
        .chain((rest > 0).then_some(rest))
}

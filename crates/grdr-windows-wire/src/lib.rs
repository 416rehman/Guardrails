// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![forbid(unsafe_code)]
#![deny(clippy::arithmetic_side_effects)]

//! Wire formats shared by the Windows host sensor and its native helpers: the WSL guest
//! enrollment frame, the AMSI provider forward frames, the AMSI agent-lineage table and the
//! crash ring.

pub mod amsi_frame;
pub mod amsi_lineage;
pub mod wsl_frame;

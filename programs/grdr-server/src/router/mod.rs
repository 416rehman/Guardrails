// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The `router` target (design/21 section 3): a lookup service that answers which cell hosts an
//! organisation with a signed, cacheable route and never proxies traffic, plus the cell-side
//! check that answers a request for an organisation hosted elsewhere with 421.

mod client;
mod declaration;
mod directory;
mod fanout;
mod flags;
mod guard;
mod route;
mod serve;
mod service;

#[cfg(test)]
mod tests;

pub(crate) const CODE_ROUTER_DIRECTORY: &str = "GRDR-ROUTER-0001";
pub(crate) const CODE_ROUTER_UNKNOWN: &str = "GRDR-ROUTER-0002";
pub(crate) const CODE_ROUTER_UNAVAILABLE: &str = "GRDR-ROUTER-0003";
pub(crate) const CODE_ROUTER_WRONG_CELL: &str = "GRDR-ROUTER-0004";
pub(crate) const CODE_ROUTER_KEY: &str = "GRDR-ROUTER-0005";
pub(crate) const CODE_ROUTER_STORE: &str = "GRDR-ROUTER-0006";
pub(crate) const CODE_ROUTER_CONFIG: &str = "GRDR-ROUTER-0007";
pub(crate) const CODE_ROUTER_CLIENT: &str = "GRDR-ROUTER-0008";

pub(crate) use flags::RouterFlags;
pub(crate) use guard::CellGuard;
pub(crate) use serve::{
    CellGuardSettings, bind_embedded, cell_guard, import_directory, run_standalone, serve_embedded,
};

// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The organisation's list of email addresses its alerts no longer reach: reading it, and taking
//! an address off it so mail is tried again.

use axum::body::Body;
use axum::extract::State;
use axum::http::Request;
use axum::response::Response;
use grdr_proto::api::inventory::{
    DeleteSuppressedAddressRequest, DeleteSuppressedAddressResponse,
    ListSuppressedAddressesRequest, ListSuppressedAddressesResponse,
    SuppressedAddress as ProtoSuppressedAddress,
};

use crate::rpc::run_rpc_ctx;
use crate::store::AppState;
use crate::store::outbox::suppression::SuppressedAddress;

fn to_proto(entry: SuppressedAddress) -> ProtoSuppressedAddress {
    ProtoSuppressedAddress {
        address: entry.address,
        reason: entry.reason.as_str().to_owned(),
        suppressed_at: entry.suppressed_at.to_string(),
        ..Default::default()
    }
}

pub async fn list_suppressed_addresses(
    State(state): State<AppState>,
    request: Request<Body>,
) -> Response {
    run_rpc_ctx(
        "/grdr.api.inventory.v1alpha1.InventoryService/ListSuppressedAddresses",
        state,
        request,
        |state, auth, _req: ListSuppressedAddressesRequest| async move {
            let addresses = state
                .list_suppressed_addresses(&auth)?
                .into_iter()
                .map(to_proto)
                .collect();
            Ok((
                ListSuppressedAddressesResponse {
                    addresses,
                    ..Default::default()
                },
                None,
            ))
        },
    )
    .await
}

pub async fn delete_suppressed_address(
    State(state): State<AppState>,
    request: Request<Body>,
) -> Response {
    run_rpc_ctx(
        "/grdr.api.inventory.v1alpha1.InventoryService/DeleteSuppressedAddress",
        state,
        request,
        |state, auth, req: DeleteSuppressedAddressRequest| async move {
            state
                .clear_suppressed_address_as(&auth, &req.address)
                .await?;
            Ok((DeleteSuppressedAddressResponse::default(), None))
        },
    )
    .await
}

// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
// Navigation by route id, API paths and deep links to real ids pass the check.
import { CONSOLE_ROUTES, routePath } from "@grdr/i18n";
export const devices = routePath(CONSOLE_ROUTES["inventory.devices"]);
export const rpc = "/grdr.api.inventory.v1alpha1.InventoryService/ListDevices";
export const live = "/bff/live";
export const link = "grdr://open/settings.privacy";

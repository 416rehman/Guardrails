-- SPDX-License-Identifier: Apache-2.0
-- SPDX-FileCopyrightText: The Guardrails ADR Authors

CREATE TABLE IF NOT EXISTS outbox_local_organisation (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    organisation_id TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS outbox_local_revision (
    organisation_id TEXT NOT NULL,
    destination_id TEXT NOT NULL,
    route_fingerprint TEXT NOT NULL,
    stream TEXT NOT NULL,
    record_id TEXT NOT NULL,
    revision TEXT NOT NULL,
    PRIMARY KEY (organisation_id, destination_id, route_fingerprint, stream, record_id)
);

CREATE TABLE IF NOT EXISTS outbox_destination (
    organisation_id TEXT NOT NULL,
    destination_id TEXT NOT NULL,
    spec_json TEXT NOT NULL,
    PRIMARY KEY (organisation_id, destination_id)
);

CREATE TABLE IF NOT EXISTS outbox_dlq (
    organisation_id TEXT NOT NULL,
    item_id TEXT NOT NULL,
    entry_json TEXT NOT NULL,
    dead_lettered_at_secs INTEGER NOT NULL,
    PRIMARY KEY (organisation_id, item_id)
);

CREATE TABLE IF NOT EXISTS outbox_org_egress (
    organisation_id TEXT NOT NULL PRIMARY KEY,
    settings_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS outbox_delivery_stats (
    organisation_id TEXT NOT NULL,
    destination_id TEXT NOT NULL,
    delivered_count INTEGER NOT NULL DEFAULT 0,
    last_delivery_at_ms INTEGER,
    last_error TEXT,
    PRIMARY KEY (organisation_id, destination_id)
);

CREATE TABLE IF NOT EXISTS outbox_suppressed_address (
    organisation_id TEXT NOT NULL,
    address TEXT NOT NULL,
    reason TEXT NOT NULL,
    suppressed_at_ms INTEGER NOT NULL,
    PRIMARY KEY (organisation_id, address)
);

CREATE TABLE IF NOT EXISTS feed_log (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    organisation_id TEXT NOT NULL,
    stream TEXT NOT NULL,
    record_id TEXT NOT NULL,
    revision INTEGER NOT NULL,
    occurred_at_ms INTEGER NOT NULL,
    record_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS feed_floor (
    organisation_id TEXT PRIMARY KEY,
    removed_through_seq INTEGER NOT NULL,
    removed_through_ms INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS feed_cursor (
    organisation_id TEXT NOT NULL,
    destination_id TEXT NOT NULL,
    high_water_seq INTEGER NOT NULL,
    PRIMARY KEY (organisation_id, destination_id)
);

CREATE TABLE IF NOT EXISTS outbox_cursor (
    organisation_id TEXT NOT NULL,
    scope TEXT NOT NULL,
    cursor_key TEXT NOT NULL,
    value_json TEXT NOT NULL,
    PRIMARY KEY (organisation_id, scope, cursor_key)
);

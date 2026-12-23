#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: The Guardrails ADR Authors
# Runs inside `unshare -n` as root (see run-airgap-s31.sh): a network namespace with no external route.
# Imports a multi-blob OCI bundle, stages its registry content and runs the S-31 suite, then
# proves a tampered copy leaves the site untouched.
set -euo pipefail

: "${GRDR_BIN:?}" "${WORK_DIR:?}" "${OCI_TAR:?}" "${OCI_SHA:?}" "${PROJECT_ROOT:?}" "${ROOT_FP:?}"

if ! command -v ip >/dev/null 2>&1; then
  echo "ERROR: ip command is required to verify the isolated network namespace" >&2
  exit 1
fi
ip link set lo up
ROUTES_V4="$(ip route)"
if [ -n "$ROUTES_V4" ]; then
  echo "ERROR: the namespace has an IPv4 route: $ROUTES_V4" >&2
  exit 1
fi
ROUTES_V6="$(ip -6 route)"
if [ -n "$ROUTES_V6" ]; then
  echo "ERROR: the namespace has an IPv6 route: $ROUTES_V6" >&2
  exit 1
fi
python3 -I -c '
import socket, sys
for host in ("192.0.2.1", "2001:db8::1"):
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    s = socket.socket(family, socket.SOCK_STREAM)
    s.settimeout(1.0)
    try:
        s.connect((host, 443))
    except OSError:
        continue
    sys.exit("connected to " + host + " from an isolated namespace")
'

SITE="$WORK_DIR/netns-site"
rm -rf "$SITE"
mkdir -p "$SITE"

"$GRDR_BIN" egress --isolated --json > "$SITE/egress.json"
grep -q '"destinations": \[\]' "$SITE/egress.json"

"$GRDR_BIN" airgap verify \
  --bundle "$OCI_TAR" \
  --root "$PROJECT_ROOT" \
  --expected-fingerprint "$ROOT_FP" \
  --accept-terms "$OCI_SHA" \
  --extract "$SITE/extracted" \
  --json > "$SITE/verified.json"
test "$(find "$SITE/extracted/blobs/sha256" -type f | wc -l)" -ge 3

"$GRDR_BIN" server airgap import \
  --bundle "$OCI_TAR" \
  --root "$PROJECT_ROOT" \
  --expected-fingerprint "$ROOT_FP" \
  --accept-terms "$OCI_SHA" \
  --state-dir "$SITE/state" \
  --blob-store-dir "$SITE/blobs" \
  --registry-out "$SITE/registry" \
  --json > "$SITE/imported.json"
python3 -I - "$SITE/imported.json" <<'PY'
import json, sys
audit = json.load(open(sys.argv[1]))["audit"]
assert audit["outbound_requests"] == 0, audit
assert audit["imported_blobs"] > 0, audit
assert audit["registry_images_staged"] >= 3, audit
PY
test "$(find "$SITE/registry/blobs/sha256" -type f | wc -l)" -ge 3

"$GRDR_BIN" airgap s31 --work-dir "$SITE/s31" --json > "$SITE/s31.json"
python3 -I -c 'import json,sys; assert json.load(open(sys.argv[1]))["all_passed"] is True' "$SITE/s31.json"

cp "$OCI_TAR" "$SITE/tampered.tar"
python3 -I - "$SITE/tampered.tar" <<'PY'
import sys
path = sys.argv[1]
with open(path, "r+b") as f:
    f.seek(0, 2)
    middle = f.tell() // 2
    f.seek(middle)
    byte = f.read(1)
    f.seek(middle)
    f.write(bytes([byte[0] ^ 0xFF]))
PY
if "$GRDR_BIN" server airgap import \
  --bundle "$SITE/tampered.tar" \
  --root "$PROJECT_ROOT" \
  --expected-fingerprint "$ROOT_FP" \
  --accept-terms "$OCI_SHA" \
  --state-dir "$SITE/tampered-state" \
  --blob-store-dir "$SITE/tampered-blobs" \
  --json >/dev/null 2>&1; then
  echo "ERROR: a tampered multi-blob bundle was imported" >&2
  exit 1
fi
if [ -e "$SITE/tampered-blobs" ]; then
  echo "ERROR: the tampered import wrote to the blob store" >&2
  exit 1
fi
echo "  isolated namespace: verify, import, registry staging and S-31 suite passed; tampered bundle refused"

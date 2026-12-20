#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: The Guardrails ADR Authors
# Air-Gap S-31 Tier-A QA conformance script (`docs/design/24-deployment-and-packaging.md` S-31):
# a ceremony-signed bundle, its refusals, then a multi-blob OCI bundle imported in a network
# namespace with no external route.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/grdr-airgap-s31.XXXXXX")"
trap 'rm -rf "$WORK_DIR"' EXIT

export HOME="$WORK_DIR/home"
export XDG_DATA_HOME="$WORK_DIR/xdg"
mkdir -p "$HOME" "$XDG_DATA_HOME" "$WORK_DIR/state" "$WORK_DIR/keys"

echo "[1/8] Running grdr-conformance S-31 suite offline..."
cargo test --manifest-path "$ROOT_DIR/Cargo.toml" -p grdr-conformance --locked --test airgap_s31

echo "[2/8] Building grdr binary..."
cargo build --manifest-path "$ROOT_DIR/Cargo.toml" --bin grdr --locked
GRDR_BIN="$ROOT_DIR/target/debug/grdr"

echo "[3/8] Verifying isolated egress allow-list and authority-bypass refusal (GRDR-CFG-0020)..."
"$GRDR_BIN" egress --isolated --json > "$WORK_DIR/egress.json"
grep -q '"destinations": \[\]' "$WORK_DIR/egress.json"
if "$GRDR_BIN" server egress --isolated --allow ".airgap.test" --sink "https://outside.invalid/ingest" --json >/dev/null 2>&1; then
  echo "ERROR: isolated server egress allowed unlisted destination" >&2
  exit 1
fi
for BAD_URL in "https://evil.com?.airgap.test" "https://evil.com#x.airgap.test" "http://2130706433/"; do
  if "$GRDR_BIN" server egress --isolated --allow ".airgap.test" --sink "$BAD_URL" --json >/dev/null 2>&1; then
    echo "ERROR: isolated server egress accepted confused destination $BAD_URL" >&2
    exit 1
  fi
done

echo "[4/8] Building and verifying 2-of-2 ceremony-signed offline OCI/tar air-gap bundle..."
CEREMONY_DIR="$WORK_DIR/ceremony"
# The project root's keys (grdr_update::PROJECT_ROOT_KEYS): root, targets and binaries in both
# environments, every online role in the release-signer environment, each in its own directory.
CUSTODIANS="release-signer-root:env-release-signer release-signer-targets:env-release-signer
release-signer-binaries:env-release-signer release-signer-content:env-release-signer
release-signer-rollout:env-release-signer release-signer-snapshot:env-release-signer
release-signer-timestamp:env-release-signer rebuilder-root:env-rebuilder
rebuilder-targets:env-rebuilder rebuilder-binaries:env-rebuilder"
key_dir() { echo "$CEREMONY_DIR/envs/$2/$1"; }
DRAFT_ARGS=()
for PAIR in $CUSTODIANS; do
  ROLE="${PAIR%%:*}"
  ENV_NAME="${PAIR##*:}"
  "$GRDR_BIN" server keys init --ceremony \
    --phase contribute \
    --kind project \
    --ceremony-id s31-qa \
    --role "$ROLE" \
    --environment "$ENV_NAME" \
    --key-dir "$(key_dir "$ROLE" "$ENV_NAME")" \
    --out "$CEREMONY_DIR/contributions/$ROLE.json" >/dev/null
  DRAFT_ARGS+=(--contribution "$CEREMONY_DIR/contributions/$ROLE.json")
done
"$GRDR_BIN" server keys init --ceremony \
  --phase draft \
  --kind project \
  --ceremony-id s31-qa \
  "${DRAFT_ARGS[@]}" \
  --out "$CEREMONY_DIR/root.draft.json" >/dev/null
for PAIR in "release-signer-root:env-release-signer" "rebuilder-root:env-rebuilder"; do
  ROLE="${PAIR%%:*}"
  ENV_NAME="${PAIR##*:}"
  ENV_KEY_ARGS=()
  for ITEM in $CUSTODIANS; do
    ITEM_ROLE="${ITEM%%:*}"
    ITEM_ENV="${ITEM##*:}"
    if [ "$ITEM_ENV" = "$ENV_NAME" ]; then
      ENV_KEY_ARGS+=(--env-key "$ITEM_ROLE=$(key_dir "$ITEM_ROLE" "$ENV_NAME")/$ITEM_ROLE.key")
    fi
  done
  "$GRDR_BIN" server keys init --ceremony \
    --phase sign \
    --kind project \
    --ceremony-id s31-qa \
    --role "$ROLE" \
    --environment "$ENV_NAME" \
    --key-dir "$(key_dir "$ROLE" "$ENV_NAME")" \
    "${ENV_KEY_ARGS[@]}" \
    --draft "$CEREMONY_DIR/root.draft.json" \
    --out "$CEREMONY_DIR/signatures/$ROLE.json" >/dev/null
done
"$GRDR_BIN" server keys init --ceremony \
  --phase combine \
  --draft "$CEREMONY_DIR/root.draft.json" \
  --signature "$CEREMONY_DIR/signatures/release-signer-root.json" \
  --signature "$CEREMONY_DIR/signatures/rebuilder-root.json" \
  --out-dir "$CEREMONY_DIR/out" \
  --json > "$WORK_DIR/ceremony.json"
PROJECT_ROOT="$CEREMONY_DIR/out/1.root.json"
ROOT_FP="$(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["root_fingerprint"])' "$WORK_DIR/ceremony.json")"

# build_bundle <out.tar> [extra airgap build args]: stage, sign with both custodians, assemble.
# Sets MANIFEST_SHA to the signed manifest digest.
build_bundle() {
  local OUT="$1"
  shift
  local EXTRA_ARGS=("$@")
  "$GRDR_BIN" airgap build \
    --packs-dir "$ROOT_DIR/packs" \
    --version 1.0.0 \
    --tuf-version 2 \
    --created-at "$BUILD_TIME" \
    "${EXTRA_ARGS[@]}" \
    --out "$OUT" \
    --json > "$WORK_DIR/stage.json"
  STAGED_MANIFEST="$(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["manifest_path"])' "$WORK_DIR/stage.json")"
  MANIFEST_SHA="$(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["manifest_sha256"])' "$WORK_DIR/stage.json")"
  STAGED_TARGETS="$OUT.targets.json"
  for CUSTODIAN in "release-signer:env-release-signer" "rebuilder:env-rebuilder"; do
    NAME="${CUSTODIAN%%:*}"
    ENV_NAME="${CUSTODIAN##*:}"
    "$GRDR_BIN" airgap sign-manifest \
      --manifest "$STAGED_MANIFEST" \
      --expected-manifest-sha256 "$MANIFEST_SHA" \
      --key "$(key_dir "$NAME-binaries" "$ENV_NAME")/$NAME-binaries.key" \
      --out "$WORK_DIR/$NAME.manifest.sig.json" >/dev/null
    "$GRDR_BIN" airgap sign-targets \
      --targets "$STAGED_TARGETS" \
      --manifest "$STAGED_MANIFEST" \
      --expected-manifest-sha256 "$MANIFEST_SHA" \
      --key "$(key_dir "$NAME-targets" "$ENV_NAME")/$NAME-targets.key" \
      --out "$WORK_DIR/$NAME.targets.sig.json" >/dev/null
  done
  "$GRDR_BIN" airgap build \
    --packs-dir "$ROOT_DIR/packs" \
    --version 1.0.0 \
    --tuf-version 2 \
    --created-at "$BUILD_TIME" \
    --project-root "$PROJECT_ROOT" \
    --expected-root-fingerprint "$ROOT_FP" \
    --tuf-key "$(key_dir release-signer-snapshot env-release-signer)/release-signer-snapshot.key" \
    --tuf-key "$(key_dir release-signer-timestamp env-release-signer)/release-signer-timestamp.key" \
    --manifest-signature "$WORK_DIR/release-signer.manifest.sig.json" \
    --manifest-signature "$WORK_DIR/rebuilder.manifest.sig.json" \
    --targets-signature "$WORK_DIR/release-signer.targets.sig.json" \
    --targets-signature "$WORK_DIR/rebuilder.targets.sig.json" \
    "${EXTRA_ARGS[@]}" \
    --out "$OUT" \
    --json > "$WORK_DIR/build.json"
}

TAR_PATH="$WORK_DIR/grdr-airgap-1.0.0.tar"
BUILD_TIME="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
build_bundle "$TAR_PATH"

if "$GRDR_BIN" airgap verify --bundle "$TAR_PATH" --accept-terms "$MANIFEST_SHA" --json >/dev/null 2>&1; then
  echo "ERROR: airgap verify succeeded without trusted root" >&2
  exit 1
fi
if "$GRDR_BIN" airgap verify --bundle "$TAR_PATH" --expected-fingerprint "$ROOT_FP" --accept-terms "$MANIFEST_SHA" --json >/dev/null 2>&1; then
  echo "ERROR: airgap verify bootstrapped from embedded bundle root without --root" >&2
  exit 1
fi
if "$GRDR_BIN" airgap verify --bundle "$TAR_PATH" --root "$PROJECT_ROOT" --expected-fingerprint "$ROOT_FP" --json >/dev/null 2>&1; then
  echo "ERROR: airgap verify succeeded without --accept-terms" >&2
  exit 1
fi

# The site pins the project root at enrolment; the anchor never comes from the bundle under test.
AIRGAP_STATE="$WORK_DIR/airgap-state"
printf '{"token":"airgap-site-enrol-anchor-token","server_url":"https://server.airgap.test:8443","project_root_fingerprint":"%s"}\n' \
  "$ROOT_FP" > "$WORK_DIR/site-enrol.json"
"$GRDR_BIN" join "https://server.airgap.test:8443" \
  --enrol-file "$WORK_DIR/site-enrol.json" \
  --network-mode isolated \
  --allow ".airgap.test" \
  --state-dir "$AIRGAP_STATE" \
  --json >/dev/null
if "$GRDR_BIN" airgap verify --bundle "$TAR_PATH" --root "$PROJECT_ROOT" --expected-fingerprint "fp_not_the_enrolled_root" --state-dir "$AIRGAP_STATE" --accept-terms "$MANIFEST_SHA" --json >/dev/null 2>"$WORK_DIR/pin-conflict.err"; then
  echo "ERROR: airgap verify accepted a fingerprint that conflicts with the enrolment pin" >&2
  exit 1
fi
if ! grep -q "conflicts with enrolment project root pin" "$WORK_DIR/pin-conflict.err"; then
  echo "ERROR: the conflicting fingerprint was refused for another reason:" >&2
  cat "$WORK_DIR/pin-conflict.err" >&2
  exit 1
fi
"$GRDR_BIN" airgap verify \
  --bundle "$TAR_PATH" \
  --root "$PROJECT_ROOT" \
  --state-dir "$AIRGAP_STATE" \
  --accept-terms "$MANIFEST_SHA" \
  --extract "$WORK_DIR/extracted" \
  --json > "$WORK_DIR/verified.json"
"$GRDR_BIN" airgap verify --bundle "$TAR_PATH" --root "$AIRGAP_STATE/project-root.json" --print-root --json > "$WORK_DIR/pinned-root.json"
PINNED_FP="$(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["root_fingerprint"])' "$WORK_DIR/pinned-root.json")"
if [ "$PINNED_FP" != "$ROOT_FP" ]; then
  echo "ERROR: the state directory pinned $PINNED_FP, not the enrolled root $ROOT_FP" >&2
  exit 1
fi

cp "$TAR_PATH" "$WORK_DIR/tampered.tar"
python3 -I -c '
import sys
p = sys.argv[1]
data = bytearray(open(p, "rb").read())
data[len(data) // 2] ^= 0xff
open(p, "wb").write(data)
' "$WORK_DIR/tampered.tar"
if "$GRDR_BIN" airgap verify \
  --bundle "$WORK_DIR/tampered.tar" \
  --state-dir "$AIRGAP_STATE" \
  --accept-terms "$MANIFEST_SHA" \
  --json >/dev/null 2>&1; then
  echo "ERROR: tampered air-gap bundle was accepted" >&2
  exit 1
fi

echo "[5/8] Exercising offline Essentials enforcement and compliance evidence round-trip..."
set +e
"$GRDR_BIN" check --action file.write --target .claude/settings.json --agent claude-code > "$WORK_DIR/check.out"
CHECK_EC=$?
set -e
if [ "$CHECK_EC" -ne 2 ]; then
  echo "ERROR: expected exit code 2 (Deny) for control-file write, got $CHECK_EC" >&2
  exit 1
fi

python3 -I -c '
import hashlib, json, sys
out_path = sys.argv[1]
prev = "sha256:" + ("0" * 64)
rec = {"event": "decision", "prev_hash": prev, "receipt_id": "rcp_s31_verified_01", "seq": 0}
payload = json.dumps(rec, sort_keys=True, separators=(",", ":")).encode()
digest = hashlib.sha256(b"grdr.audit.chain.v1\x00" + prev.encode() + b"\x00" + payload).hexdigest()
rec["entry_hash"] = "sha256:" + digest
with open(out_path, "w", encoding="utf-8") as fh:
    fh.write(json.dumps(rec) + "\n")
' "$WORK_DIR/state/audit.log.jsonl"
"$GRDR_BIN" audit verify --path "$WORK_DIR/state/audit.log.jsonl" --json >/dev/null

KEY_FILE="$WORK_DIR/device.key"
"$GRDR_BIN" comply evidence --audit-log "$WORK_DIR/state/audit.log.jsonl" --key-file "$KEY_FILE" --json > "$WORK_DIR/evidence.json"
DEVICE_FP="$(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["deployment_fingerprint"])' "$WORK_DIR/evidence.json")"
"$GRDR_BIN" comply export --format bundle --audit-log "$WORK_DIR/state/audit.log.jsonl" --key-file "$KEY_FILE" --out "$WORK_DIR/ev-bundle.json" --json >/dev/null
"$GRDR_BIN" comply verify --bundle "$WORK_DIR/ev-bundle.json" --fingerprint "$DEVICE_FP" --json >/dev/null
"$GRDR_BIN" comply rfp --audit-log "$WORK_DIR/state/audit.log.jsonl" --json > "$WORK_DIR/rfp.json"
python3 -I -c '
import json, sys
doc = json.load(open(sys.argv[1]))
assert doc["release_gate_passed"] is False
assert all(it["test_green"] is False for it in doc["items"])
' "$WORK_DIR/rfp.json"

echo "[6/8] Building and inspecting redacted support-bundle..."
CANARY_TOKEN="sk-""airgap""canary""009988"
CANARY_PH="grdr_ph_""canary""9988"
CANARY_DSN="postgres://svc:""dbsecret""99@db.local:5432/grdr"
printf '{"note":"disk_free ok; task-123 ok","api_token":"%s","ph":"%s","kv":"password=kvsecret77","db_url":"%s","workspace":"%s/repo"}\n' "$CANARY_TOKEN" "$CANARY_PH" "$CANARY_DSN" "$HOME" > "$WORK_DIR/cfg.json"
"$GRDR_BIN" support-bundle --preview --config-file "$WORK_DIR/cfg.json" --state-dir "$WORK_DIR/state" --key-file "$KEY_FILE" --out "$WORK_DIR/support.tar" --json > "$WORK_DIR/support.json"
grep -q "disk_free ok; task-123 ok" "$WORK_DIR/support.json"
if grep -qE "$CANARY_TOKEN|$CANARY_PH|kvsecret77|dbsecret" "$WORK_DIR/support.json"; then
  echo "ERROR: support-bundle leaked secret before preview" >&2
  exit 1
fi
"$GRDR_BIN" support-bundle --inspect "$WORK_DIR/support.tar" --fingerprint "$DEVICE_FP" --json >/dev/null

echo "[7/8] Exercising join -> enrol deletion -> isolated egress -> leave history preservation -> protect..."
printf 'airgap-enrol-anchor-secret-token\n' > "$WORK_DIR/enrol.tok"
if "$GRDR_BIN" join "http://server.airgap.test" --enrol-file "$WORK_DIR/enrol.tok" --state-dir "$WORK_DIR/state" --json >/dev/null 2>&1; then
  echo "ERROR: plaintext http:// join origin was allowed" >&2
  exit 1
fi
if "$GRDR_BIN" join "https://[::ffff:169.254.169.254]/latest" --enrol-file "$WORK_DIR/enrol.tok" --state-dir "$WORK_DIR/state" --json >/dev/null 2>&1; then
  echo "ERROR: IPv6-mapped IMDS join origin was allowed" >&2
  exit 1
fi
"$GRDR_BIN" join "https://server.airgap.test:8443" \
  --enrol-file "$WORK_DIR/enrol.tok" \
  --network-mode isolated \
  --allow ".airgap.test" \
  --state-dir "$WORK_DIR/state" \
  --json >/dev/null
if [ -e "$WORK_DIR/enrol.tok" ]; then
  echo "ERROR: consumed enrol token file was not deleted after join" >&2
  exit 1
fi
"$GRDR_BIN" egress --isolated --allow ".airgap.test" --state-dir "$WORK_DIR/state" --json > "$WORK_DIR/joined-egress.json"
grep -q "server.airgap.test" "$WORK_DIR/joined-egress.json"
"$GRDR_BIN" leave --state-dir "$WORK_DIR/state" --json >/dev/null
grep -q "rcp_s31_verified_01" "$WORK_DIR/state/audit.log.jsonl"
"$GRDR_BIN" protect --from "$TAR_PATH" --root "$PROJECT_ROOT" --expected-fingerprint "$ROOT_FP" --accept-terms "$MANIFEST_SHA" --state-dir "$WORK_DIR/state" --apply --json >/dev/null

echo "[8/8] Importing a multi-blob OCI bundle inside an isolated network namespace with no external route..."
OCI_LAYOUT="$WORK_DIR/oci-layout"
python3 -I - "$OCI_LAYOUT" <<'PY'
import hashlib, json, os, sys

root = sys.argv[1]
blobs = os.path.join(root, "blobs", "sha256")
os.makedirs(blobs)

def put(data):
    digest = hashlib.sha256(data).hexdigest()
    with open(os.path.join(blobs, digest), "wb") as f:
        f.write(data)
    return digest, len(data)

config = put(b'{"architecture":"amd64","os":"linux","rootfs":{"type":"layers","diff_ids":[]}}')
layer = put(bytes(i % 251 for i in range(300_000)))
image = json.dumps({
    "schemaVersion": 2,
    "mediaType": "application/vnd.oci.image.manifest.v1+json",
    "config": {"mediaType": "application/vnd.oci.image.config.v1+json",
               "digest": "sha256:" + config[0], "size": config[1]},
    "layers": [{"mediaType": "application/vnd.oci.image.layer.v1.tar",
                "digest": "sha256:" + layer[0], "size": layer[1]}],
}).encode()
image_digest, image_size = put(image)
index = {"schemaVersion": 2, "manifests": [{
    "mediaType": "application/vnd.oci.image.manifest.v1+json",
    "digest": "sha256:" + image_digest, "size": image_size}]}
with open(os.path.join(root, "index.json"), "w") as f:
    json.dump(index, f)
PY
OCI_TAR="$WORK_DIR/grdr-airgap-oci-1.0.0.tar"
build_bundle "$OCI_TAR" --oci-layout-dir "$OCI_LAYOUT"
OCI_SHA="$MANIFEST_SHA"
export GRDR_BIN WORK_DIR OCI_TAR OCI_SHA PROJECT_ROOT ROOT_FP
# A user namespace hides the parent processes from the caller check, which then treats the command
# as an agent's, so the network namespace is made as root and the commands run in it as root.
KEEP_ENV=GRDR_BIN,WORK_DIR,OCI_TAR,OCI_SHA,PROJECT_ROOT,ROOT_FP,HOME,XDG_DATA_HOME
if sudo -n unshare -n true >/dev/null 2>&1; then
  status=0
  sudo -n --preserve-env="$KEEP_ENV" unshare -n bash "$ROOT_DIR/deploy/qa/airgap-s31-netns.sh" || status=$?
  sudo -n chown -Rh "$(id -u):$(id -g)" "$WORK_DIR"
  [ "$status" -eq 0 ] || exit "$status"
elif [ "${GRDR_REQUIRE_NETNS:-0}" = "1" ]; then
  echo "ERROR: GRDR_REQUIRE_NETNS=1 but a network namespace cannot be made here" >&2
  exit 1
else
  echo "  (no network namespace available here; set GRDR_REQUIRE_NETNS=1 to make that an error)"
fi
echo "S-31 Air-Gap QA verification PASSED."

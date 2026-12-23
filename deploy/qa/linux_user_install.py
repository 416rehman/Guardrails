#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: The Guardrails ADR Authors

"""End-to-end systemd user-install verification across Linux containers."""

from __future__ import annotations

import argparse
import base64
from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import struct
import subprocess
import sys
import tempfile
import time
import tomllib
from typing import Any
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[2]
_RELEASE_DIR = str(ROOT / "deploy" / "release")
if _RELEASE_DIR not in sys.path:
    sys.path.insert(0, _RELEASE_DIR)

import archive_tools as at  # noqa: E402
import component_tools as ct  # noqa: E402
import release_tools as rt  # noqa: E402

RUST_BUILDER_IMAGE = (
    "docker.io/library/rust:1.99.1-bookworm"
    "@sha256:e6f2cff35d0f309acf8433b4f05878ed77092602c5065cc81801177da0bb3a9c"
)
DISTRO_CONTAINERFILES: dict[str, Path] = {
    "ubuntu-26.04": ROOT / "deploy" / "qa" / "containers" / "systemd-ubuntu-26.04.Containerfile",
    "debian-13": ROOT / "deploy" / "qa" / "containers" / "systemd-debian-13.Containerfile",
    "fedora": ROOT / "deploy" / "qa" / "containers" / "systemd-fedora.Containerfile",
}
TEST_USER_NAME = "testuser"
TEST_USER_UID = "10001"
TEST_USER_HOME = f"/home/{TEST_USER_NAME}"
TEST_CLAUDE_SETTINGS = {
    "permissions": {"allow": ["Read"]},
    "customSetting": "preserved-before-install",
}
SOURCE_DATE_EPOCH = 1700000000
DEFAULT_SYSTEMD_BOOT_TIMEOUT_S = 60


def _detect_container_runtime(preferred: str | None = None) -> str:
    candidates = [preferred] if preferred else ["docker", "podman"]
    for cand in candidates:
        if cand and shutil.which(cand):
            return cand
    raise RuntimeError("Neither docker nor podman is installed on PATH")


def _run(
    argv: list[str],
    *,
    cwd: Path | None = None,
    check: bool = True,
    capture: bool = True,
) -> subprocess.CompletedProcess[str]:
    proc = subprocess.run(
        argv,
        cwd=str(cwd) if cwd else None,
        text=True,
        encoding="utf-8",
        errors="replace",
        capture_output=capture,
        check=False,
    )
    if check and proc.returncode != 0:
        detail = ((proc.stderr or "") + "\n" + (proc.stdout or "")).strip()
        raise RuntimeError(f"Command failed ({proc.returncode}): {' '.join(argv)}\n{detail}")
    return proc


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _der_length(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(raw)]) + raw


def _der_utf8(text: str) -> bytes:
    raw = text.encode("utf-8")
    return b"\x0c" + _der_length(len(raw)) + raw


def _der_octet_string(payload: bytes) -> bytes:
    return b"\x04" + _der_length(len(payload)) + payload


def _sign_archive_synthetic_bundle(
    archive_path: Path,
    oidc: dict[str, str],
    repo_uri: str,
) -> tuple[dict[str, Any], dict[str, Any]]:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID, ObjectIdentifier

    now = datetime.now(timezone.utc)
    valid_start = now - timedelta(seconds=300)
    not_before = now - timedelta(seconds=120)
    integrated_dt = now - timedelta(seconds=30)
    not_after = now + timedelta(seconds=900)
    integrated_s = int(integrated_dt.timestamp())
    ts_ms = integrated_s * 1000

    fulcio_key = ec.generate_private_key(ec.SECP256R1())
    ct_key = ec.generate_private_key(ec.SECP256R1())
    rekor_key = ec.generate_private_key(ec.SECP256R1())
    leaf_key = ec.generate_private_key(ec.SECP256R1())

    ca_name = x509.Name(
        [
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Guardrails Test"),
            x509.NameAttribute(NameOID.COMMON_NAME, "fulcio-qa-root"),
        ]
    )
    fulcio_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(fulcio_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(valid_start)
        .not_valid_after(now + timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(fulcio_key.public_key()),
            critical=False,
        )
        .sign(fulcio_key, hashes.SHA256())
    )

    wf_rel = oidc["workflow_path"].lstrip("/")
    signer_uri = f"{repo_uri.rstrip('/')}/{wf_rel}@{oidc['source_ref']}"
    serial = x509.random_serial_number()
    leaf_ski = x509.SubjectKeyIdentifier.from_public_key(leaf_key.public_key())
    fulcio_aki = x509.AuthorityKeyIdentifier.from_issuer_public_key(fulcio_key.public_key())
    fulcio_oids = [
        ("1.3.6.1.4.1.57264.1.8", _der_utf8(oidc["issuer"])),
        ("1.3.6.1.4.1.57264.1.9", _der_utf8(signer_uri)),
        ("1.3.6.1.4.1.57264.1.12", _der_utf8(repo_uri.rstrip("/"))),
        ("1.3.6.1.4.1.57264.1.14", _der_utf8(oidc["source_ref"])),
        ("1.3.6.1.4.1.57264.1.18", _der_utf8(signer_uri)),
    ]

    def _base_leaf_builder() -> Any:
        builder = (
            x509.CertificateBuilder()
            .subject_name(x509.Name([]))
            .issuer_name(fulcio_cert.issuer)
            .public_key(leaf_key.public_key())
            .serial_number(serial)
            .not_valid_before(not_before)
            .not_valid_after(not_after)
            .add_extension(x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ), critical=True)
            .add_extension(
                x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CODE_SIGNING]),
                critical=False,
            )
            .add_extension(
                x509.SubjectAlternativeName([x509.UniformResourceIdentifier(signer_uri)]),
                critical=True,
            )
            .add_extension(leaf_ski, critical=False)
            .add_extension(fulcio_aki, critical=False)
        )
        for oid_str, val_bytes in fulcio_oids:
            builder = builder.add_extension(
                x509.UnrecognizedExtension(ObjectIdentifier(oid_str), val_bytes),
                critical=False,
            )
        return builder

    precert = _base_leaf_builder().sign(fulcio_key, hashes.SHA256())
    tbs_precert_der = precert.tbs_certificate_bytes

    fulcio_spki_der = fulcio_key.public_key().public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    ct_spki_der = ct_key.public_key().public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    rekor_spki_der = rekor_key.public_key().public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    issuer_key_hash = hashlib.sha256(fulcio_spki_der).digest()
    ct_log_id = hashlib.sha256(ct_spki_der).digest()
    rekor_log_id = hashlib.sha256(rekor_spki_der).digest()

    digitally_signed = (
        b"\x00"
        + b"\x00"
        + struct.pack(">Q", ts_ms)
        + struct.pack(">H", 1)
        + issuer_key_hash
        + len(tbs_precert_der).to_bytes(3, "big")
        + tbs_precert_der
        + b"\x00\x00"
    )
    sct_sig = ct_key.sign(digitally_signed, ec.ECDSA(hashes.SHA256()))
    sct_raw = (
        b"\x00"
        + ct_log_id
        + struct.pack(">Q", ts_ms)
        + b"\x00\x00"
        + b"\x04\x03"
        + struct.pack(">H", len(sct_sig))
        + sct_sig
    )
    sct_entry = struct.pack(">H", len(sct_raw)) + sct_raw
    sct_list = struct.pack(">H", len(sct_entry)) + sct_entry

    leaf_cert = (
        _base_leaf_builder()
        .add_extension(
            x509.UnrecognizedExtension(
                ObjectIdentifier("1.3.6.1.4.1.11129.2.4.2"),
                _der_octet_string(sct_list),
            ),
            critical=False,
        )
        .sign(fulcio_key, hashes.SHA256())
    )

    archive_bytes = archive_path.read_bytes()
    archive_sha_raw = hashlib.sha256(archive_bytes).digest()
    archive_sha_hex = archive_sha_raw.hex()
    artifact_sig = leaf_key.sign(archive_bytes, ec.ECDSA(hashes.SHA256()))
    leaf_pem = leaf_cert.public_bytes(serialization.Encoding.PEM)

    rekor_body = {
        "apiVersion": "0.0.1",
        "kind": "hashedrekord",
        "spec": {
            "data": {"hash": {"algorithm": "sha256", "value": archive_sha_hex}},
            "signature": {
                "content": _b64(artifact_sig),
                "publicKey": {"content": _b64(leaf_pem)},
            },
        },
    }
    canonical_body_bytes = json.dumps(rekor_body, separators=(",", ":"), sort_keys=True).encode("utf-8")
    body_b64 = _b64(canonical_body_bytes)

    rekor_set_payload = {
        "body": body_b64,
        "integratedTime": integrated_s,
        "logID": rekor_log_id.hex(),
        "logIndex": 0,
    }
    rekor_set_canonical = json.dumps(
        rekor_set_payload, separators=(",", ":"), sort_keys=True
    ).encode("utf-8")
    set_sig = rekor_key.sign(rekor_set_canonical, ec.ECDSA(hashes.SHA256()))

    leaf_hash = hashlib.sha256(b"\x00" + canonical_body_bytes).digest()
    root_hash_b64 = _b64(leaf_hash)
    origin = "rekor.sigstore.test"
    checkpoint_body = f"{origin} - 1\n1\n{root_hash_b64}\n"
    ckpt_sig = rekor_key.sign(checkpoint_body.encode("utf-8"), ec.ECDSA(hashes.SHA256()))
    checkpoint_envelope = (
        f"{checkpoint_body}\n\u2014 {origin} {_b64(rekor_log_id[:4] + ckpt_sig)}\n"
    )

    bundle_doc = {
        "mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
        "verificationMaterial": {
            "certificate": {"rawBytes": _b64(leaf_cert.public_bytes(serialization.Encoding.DER))},
            "tlogEntries": [
                {
                    "logIndex": "0",
                    "logId": {"keyId": _b64(rekor_log_id)},
                    "kindVersion": {"kind": "hashedrekord", "version": "0.0.1"},
                    "integratedTime": str(integrated_s),
                    "inclusionPromise": {"signedEntryTimestamp": _b64(set_sig)},
                    "inclusionProof": {
                        "logIndex": "0",
                        "rootHash": root_hash_b64,
                        "treeSize": "1",
                        "hashes": [],
                        "checkpoint": {"envelope": checkpoint_envelope},
                    },
                    "canonicalizedBody": body_b64,
                }
            ],
        },
        "messageSignature": {
            "messageDigest": {
                "algorithm": "SHA2_256",
                "digest": _b64(archive_sha_raw),
            },
            "signature": _b64(artifact_sig),
        },
    }

    start_iso = valid_start.strftime("%Y-%m-%dT%H:%M:%SZ")
    end_iso = (now + timedelta(days=30)).strftime("%Y-%m-%dT%H:%M:%SZ")
    trusted_root_doc = {
        "mediaType": "application/vnd.dev.sigstore.trustedroot+json;version=0.1",
        "tlogs": [
            {
                "baseUrl": "https://rekor.sigstore.test",
                "hashAlgorithm": "SHA2_256",
                "publicKey": {
                    "rawBytes": _b64(rekor_spki_der),
                    "keyDetails": "PKIX_ECDSA_P256_SHA_256",
                    "validFor": {"start": start_iso, "end": end_iso},
                },
                "logId": {"keyId": _b64(rekor_log_id)},
            }
        ],
        "certificateAuthorities": [
            {
                "subject": {"organization": "Guardrails Test", "commonName": "fulcio-qa-root"},
                "uri": "https://fulcio.sigstore.test",
                "certChain": {
                    "certificates": [{"rawBytes": _b64(fulcio_cert.public_bytes(serialization.Encoding.DER))}]
                },
                "validFor": {"start": start_iso, "end": end_iso},
            }
        ],
        "ctlogs": [
            {
                "baseUrl": "https://ctfe.sigstore.test",
                "hashAlgorithm": "SHA2_256",
                "publicKey": {
                    "rawBytes": _b64(ct_spki_der),
                    "keyDetails": "PKIX_ECDSA_P256_SHA_256",
                    "validFor": {"start": start_iso, "end": end_iso},
                },
                "logId": {"keyId": _b64(ct_log_id)},
            }
        ],
        "timestampAuthorities": [],
    }
    return bundle_doc, trusted_root_doc


def _linux_arch_from_runtime(runtime: str) -> str:
    machine = platform.machine().lower()
    if platform.system() == "Linux":
        return "aarch64" if machine in ("aarch64", "arm64") else "x86_64"
    proc = _run([runtime, "info", "--format", "{{.Architecture}}"], check=False)
    arch_raw = (proc.stdout or machine).strip().lower()
    return "aarch64" if arch_raw in ("aarch64", "arm64") else "x86_64"


def _ensure_linux_musl_binaries(
    runtime: str,
    target_triple: str,
    packages: list[str],
    bin_dir_override: Path | None,
) -> Path:
    if bin_dir_override is not None:
        return bin_dir_override

    build_root = Path(os.environ.get("GRDR_BUILD_ROOT") or (ROOT / "target"))
    target_dir = build_root / "qa-linux-musl"
    target_dir.mkdir(parents=True, exist_ok=True)
    release_dir = target_dir / target_triple / "release"

    if platform.system() == "Linux" and shutil.which("cargo"):
        _run(["rustup", "target", "add", target_triple], check=False)
        pkg_flags: list[str] = []
        for pkg in packages:
            pkg_flags.extend(["-p", pkg])
        _run(
            [
                "cargo",
                "build",
                "--release",
                "--locked",
                "--target",
                target_triple,
                "--target-dir",
                str(target_dir),
                *pkg_flags,
            ],
            cwd=ROOT,
            capture=False,
        )
        return release_dir

    builder_tag = "grdr-qa-musl-builder:local"
    builder_df = (
        f"FROM {RUST_BUILDER_IMAGE}\n"
        "RUN apt-get update && apt-get install -y --no-install-recommends musl-tools cmake zstd "
        "&& rm -rf /var/lib/apt/lists/* "
        f"&& rustup target add {target_triple} wasm32-unknown-unknown\n"
    )
    with tempfile.TemporaryDirectory() as tmp:
        df_path = Path(tmp) / "Containerfile"
        df_path.write_text(builder_df, "utf-8")
        _run([runtime, "build", "-t", builder_tag, "-f", str(df_path), str(tmp)], capture=False)

    pkg_flags_str = " ".join(f"-p {pkg}" for pkg in packages)
    mounts = [
        "-v",
        f"{ROOT.as_posix()}:/src:ro",
        "-v",
        f"{target_dir.as_posix()}:/target",
    ]
    cargo_home = Path.home() / ".cargo"
    for sub in ("registry", "git"):
        if (cargo_home / sub).is_dir():
            mounts.extend(["-v", f"{(cargo_home / sub).as_posix()}:/usr/local/cargo/{sub}"])

    triple_env = target_triple.replace("-", "_")
    cc_env = f"CC_{triple_env}=musl-gcc AR_{triple_env}=ar"
    build_cmd = (
        f"export PATH=\"/usr/local/cargo/bin:$PATH\" CARGO_TARGET_DIR=/target {cc_env} && "
        f"cargo build --release --locked --target {target_triple} {pkg_flags_str}"
    )
    _run(
        [runtime, "run", "--rm", "-w", "/src", *mounts, builder_tag, "bash", "-c", build_cmd],
        capture=False,
    )
    return release_dir


def _pack_zstd_archive(
    runtime: str,
    tar_path: Path,
    zst_path: Path,
    helper_image: str,
) -> None:
    if shutil.which("zstd"):
        _run(["zstd", "-q", "-f", "-3", "--threads=0", str(tar_path), "-o", str(zst_path)])
        return
    work_dir = tar_path.parent.resolve()
    out_tmp = work_dir / zst_path.name
    _run(
        [
            runtime,
            "run",
            "--rm",
            "-v",
            f"{work_dir.as_posix()}:/work",
            helper_image,
            "zstd",
            "-q",
            "-f",
            "-3",
            "--threads=0",
            f"/work/{tar_path.name}",
            "-o",
            f"/work/{out_tmp.name}",
        ]
    )
    if out_tmp != zst_path:
        zst_path.parent.mkdir(parents=True, exist_ok=True)
        shutil.move(str(out_tmp), str(zst_path))


def _dist_repository_uri(dist_orig: dict[str, Any], oidc: dict[str, str]) -> str:
    repo_slug = oidc["repository"].strip("/")
    if "://" in repo_slug:
        return repo_slug
    targets_origin = ct.dist_targets_origin(dist_orig)
    origin_parsed = urlsplit(targets_origin)
    if not origin_parsed.scheme or not origin_parsed.netloc:
        raise ValueError(
            f"dist.toml targets update source missing scheme or host: {targets_origin!r}"
        )
    return f"{origin_parsed.scheme}://{origin_parsed.netloc}/{repo_slug}"


def _prepare_release_staging(
    work_dir: Path,
    runtime: str,
    target_arch: str,
    assets_dir: Path | None,
    bin_dir_override: Path | None,
    helper_image: str,
) -> dict[str, Any]:
    brand = ct.load_brand_contract(ROOT)
    namespace = str(brand["identity"]["namespace"])
    unit_prefix = str(brand["os_identity"]["linux_systemd_unit_prefix"])
    version = (ROOT / "deploy" / "release" / "VERSION").read_text("utf-8").strip()
    tag = ct.bundle_tag_for_version(version, root=ROOT)

    valid_dir = work_dir / "valid" / tag
    valid_dir.mkdir(parents=True, exist_ok=True)
    triples = {
        arch: triple
        for triple, (os_kind, arch) in ct.support_triple_map(ROOT).items()
        if os_kind == "linux" and triple.endswith("-musl")
    }
    target_triple = triples[target_arch]

    if assets_dir is not None:
        manifest_src = assets_dir / "release-manifest.json"
        if not manifest_src.is_file():
            raise FileNotFoundError(f"assets dir missing release-manifest.json: {manifest_src}")
        manifest = json.loads(manifest_src.read_text("utf-8"))
        for entry in manifest["artefacts"]:
            if entry.get("os") == "linux" and entry.get("kind") == "user-archive":
                name = str(entry["name"])
                bundle_name = str(entry.get("sigstore_bundle") or f"{name}.sigstore.json")
                shutil.copy2(assets_dir / name, valid_dir / name)
                shutil.copy2(assets_dir / bundle_name, valid_dir / bundle_name)
        if (assets_dir / "install.sh").is_file():
            shutil.copy2(assets_dir / "install.sh", valid_dir / "install.sh")
        else:
            rt.render_user_install(manifest_src, valid_dir, root=ROOT)
        archive_entry = next(
            e for e in manifest["artefacts"]
            if e.get("os") == "linux" and e.get("kind") == "user-archive" and e.get("arch") == target_arch
        )
        archive_name = str(archive_entry["name"])
        bundle_name = str(archive_entry.get("sigstore_bundle") or f"{archive_name}.sigstore.json")
    else:
        cfg = ct.load_components_config(ROOT)
        ws_pkgs = ct.list_packages_for(cfg, "linux", archive="user", scope="workspace")
        bin_dir = _ensure_linux_musl_binaries(runtime, target_triple, ws_pkgs, bin_dir_override)

        archive_stem = ct.archive_asset_stem(
            "user", version, target_triple, False, root=ROOT, components_cfg=cfg, brand=brand
        )
        archive_name = f"{archive_stem}.tar.zst"
        bundle_name = f"{archive_name}.sigstore.json"

        packed_files: list[tuple[str, Path, int]] = []
        for comp in ct.components_for_os(cfg, "linux", archive="user", scope="workspace"):
            fname = ct.component_filename(comp, "linux", cfg)
            src = bin_dir / fname
            if not src.is_file():
                raise FileNotFoundError(f"built Linux binary missing: {src}")
            packed_files.append((fname, src, 0o755))

        tar_tmp = work_dir / f"{archive_stem}.tar"
        archive_path = valid_dir / archive_name
        at.write_deterministic_tar(tar_tmp, archive_stem, packed_files, SOURCE_DATE_EPOCH)
        _pack_zstd_archive(runtime, tar_tmp, archive_path, helper_image)
        tar_tmp.unlink(missing_ok=True)

        dist_orig = ct.load_dist_contract(ROOT)
        oidc = rt._extract_dist_oidc(dist_orig, root=ROOT)
        repo_uri = _dist_repository_uri(dist_orig, oidc)

        bundle_doc, trusted_root_doc = _sign_archive_synthetic_bundle(archive_path, oidc, repo_uri)
        (valid_dir / bundle_name).write_bytes((json.dumps(bundle_doc, indent=2) + "\n").encode("utf-8"))

        qa_trust_dir = work_dir / "qa-trust"
        qa_trust_dir.mkdir(parents=True, exist_ok=True)
        qa_troot = qa_trust_dir / "trusted_root.json"
        qa_troot.write_bytes((json.dumps(trusted_root_doc, indent=2) + "\n").encode("utf-8"))

        dist_raw = (ROOT / "deploy" / "release" / "dist.toml").read_text("utf-8").replace("\r\n", "\n")
        targets_origin = ct.dist_targets_origin(dist_orig)
        dist_raw = dist_raw.replace(
            f'uri = "{targets_origin}"',
            'uri = "file:///var/tmp/grdr-qa/valid"',
        )
        dist_raw = dist_raw.replace(
            f'trusted_root_path = "{dist_orig["trust"]["trusted_root_path"]}"',
            'trusted_root_path = "trusted_root.json"',
        )
        qa_dist = qa_trust_dir / "dist.toml"
        qa_dist.write_bytes(dist_raw.encode("utf-8"))

        fixture = json.loads(
            (ROOT / "deploy" / "release" / "testdata" / "user-install-manifest.json").read_text("utf-8")
        )
        fixture["bundle_version"] = version
        fixture["trusted_root"]["sigstore_trusted_root_sha256"] = ct.sha256_file(qa_troot)
        fixture["artefacts"] = [
            {
                "name": archive_name,
                "kind": "user-archive",
                "os": "linux",
                "arch": target_arch,
                "uri": f"file:///var/tmp/grdr-qa/valid/{tag}/{archive_name}",
                "sha256": ct.sha256_file(archive_path),
                "size_bytes": archive_path.stat().st_size,
                "sigstore_bundle": bundle_name,
                "platform_signature_present": False,
            }
        ]
        manifest_path = qa_trust_dir / "release-manifest.json"
        manifest_path.write_bytes((json.dumps(fixture, indent=2) + "\n").encode("utf-8"))

        script_path, _ = rt.render_user_install(
            manifest_path, valid_dir, root=ROOT, dist_path=qa_dist
        )

    tampered_arc_dir = work_dir / "tampered-archive" / tag
    tampered_arc_dir.mkdir(parents=True, exist_ok=True)
    shutil.copy2(valid_dir / bundle_name, tampered_arc_dir / bundle_name)
    arc_bytes = bytearray((valid_dir / archive_name).read_bytes())
    arc_bytes[len(arc_bytes) // 2] ^= 0x01
    (tampered_arc_dir / archive_name).write_bytes(bytes(arc_bytes))
    valid_script = (valid_dir / "install.sh").read_text("utf-8")
    (tampered_arc_dir / "install.sh").write_bytes(
        valid_script.replace("/var/tmp/grdr-qa/valid", "/var/tmp/grdr-qa/tampered-archive").encode("utf-8")
    )

    tampered_bnd_dir = work_dir / "tampered-bundle" / tag
    tampered_bnd_dir.mkdir(parents=True, exist_ok=True)
    shutil.copy2(valid_dir / archive_name, tampered_bnd_dir / archive_name)
    bad_bundle = json.loads((valid_dir / bundle_name).read_text("utf-8"))
    if "messageSignature" in bad_bundle and "signature" in bad_bundle["messageSignature"]:
        sig_chars = list(bad_bundle["messageSignature"]["signature"])
        sig_chars[4] = "B" if sig_chars[4] != "B" else "C"
        bad_bundle["messageSignature"]["signature"] = "".join(sig_chars)
    elif "dsseEnvelope" in bad_bundle and bad_bundle["dsseEnvelope"].get("signatures"):
        sig_chars = list(bad_bundle["dsseEnvelope"]["signatures"][0]["sig"])
        sig_chars[4] = "B" if sig_chars[4] != "B" else "C"
        bad_bundle["dsseEnvelope"]["signatures"][0]["sig"] = "".join(sig_chars)
    (tampered_bnd_dir / bundle_name).write_bytes((json.dumps(bad_bundle, indent=2) + "\n").encode("utf-8"))
    (tampered_bnd_dir / "install.sh").write_bytes(
        valid_script.replace("/var/tmp/grdr-qa/valid", "/var/tmp/grdr-qa/tampered-bundle").encode("utf-8")
    )

    return {
        "namespace": namespace,
        "unit_name": f"{unit_prefix}-daemon.service",
        "version": version,
        "tag": tag,
        "archive_name": archive_name,
        "bundle_name": bundle_name,
        "staging_root": work_dir,
    }


def _container_exec(
    runtime: str,
    cid: str,
    cmd: list[str],
    *,
    as_user: bool = True,
    check: bool = True,
) -> subprocess.CompletedProcess[str]:
    prefix = [runtime, "exec"]
    if as_user:
        prefix.extend(
            [
                "-u",
                f"{TEST_USER_UID}:{TEST_USER_UID}",
                "-e",
                f"HOME={TEST_USER_HOME}",
                "-e",
                f"USER={TEST_USER_NAME}",
                "-e",
                f"XDG_RUNTIME_DIR=/run/user/{TEST_USER_UID}",
                "-e",
                f"DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/{TEST_USER_UID}/bus",
                "-e",
                "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
            ]
        )
    else:
        prefix.extend(["-u", "0:0", "-e", "HOME=/root"])
    return _run([*prefix, cid, *cmd], check=check)


def _wait_for_user_systemd(runtime: str, cid: str) -> None:
    deadline = time.monotonic() + DEFAULT_SYSTEMD_BOOT_TIMEOUT_S
    last_err = ""
    while time.monotonic() < deadline:
        proc = _container_exec(
            runtime, cid, ["systemctl", "--user", "show-environment"], as_user=True, check=False
        )
        if proc.returncode == 0:
            return
        last_err = (proc.stderr or proc.stdout).strip()
        time.sleep(1.0)
    raise RuntimeError(f"systemd --user session did not come ready within {DEFAULT_SYSTEMD_BOOT_TIMEOUT_S}s: {last_err}")


def _verify_distro(
    runtime: str,
    distro: str,
    release_info: dict[str, Any],
    *,
    keep_containers: bool,
) -> None:
    cfile = DISTRO_CONTAINERFILES[distro]
    image = f"grdr-qa-systemd-{distro}"
    print(f"[{distro}] Building image {image} from {cfile.relative_to(ROOT)}...")
    _run([runtime, "build", "-t", image, "-f", str(cfile), str(cfile.parent)], capture=False)

    tag = release_info["tag"]
    ns = release_info["namespace"]
    unit = release_info["unit_name"]
    version = release_info["version"]

    cid = _run(
        [
            runtime,
            "run",
            "-d",
            "--privileged",
            "--cgroupns=host",
            "-v",
            "/sys/fs/cgroup:/sys/fs/cgroup:rw",
            "--tmpfs",
            "/tmp",
            "--tmpfs",
            "/run",
            "--tmpfs",
            "/run/lock",
            image,
        ]
    ).stdout.strip()

    try:
        print(f"[{distro}] Waiting for lingering systemd --user session in container {cid[:12]}...")
        _wait_for_user_systemd(runtime, cid)

        _container_exec(runtime, cid, ["mkdir", "-p", "/var/tmp/grdr-qa"], as_user=False)
        for sub in ("valid", "tampered-archive", "tampered-bundle"):
            src = Path(release_info["staging_root"]) / sub
            _run([runtime, "cp", str(src), f"{cid}:/var/tmp/grdr-qa/{sub}"])
        _container_exec(runtime, cid, ["chmod", "-R", "a+rX", "/var/tmp/grdr-qa"], as_user=False)

        settings_json = json.dumps(TEST_CLAUDE_SETTINGS, indent=2, sort_keys=True) + "\n"
        seed_cmd = (
            f"cat <<'EOF' > {TEST_USER_HOME}/.claude/settings.json\n"
            f"{settings_json}EOF\n"
            f"chmod 0644 {TEST_USER_HOME}/.claude/settings.json\n"
            f"sha256sum {TEST_USER_HOME}/.claude/settings.json"
        )
        pre_sha_line = _container_exec(runtime, cid, ["sh", "-c", seed_cmd]).stdout.strip()
        pre_settings_sha = pre_sha_line.split()[0]

        root_res = _container_exec(
            runtime, cid, ["sh", f"/var/tmp/grdr-qa/valid/{tag}/install.sh"], as_user=False, check=False
        )
        if root_res.returncode == 0:
            raise AssertionError(f"[{distro}] Running install.sh as root unexpectedly succeeded")
        if "root" not in (root_res.stderr + root_res.stdout).lower():
            raise AssertionError(f"[{distro}] Root refusal message did not mention root: {root_res.stderr}")
        print(f"[{distro}] PASS root refusal")

        ver_res = _container_exec(
            runtime,
            cid,
            ["sh", f"/var/tmp/grdr-qa/valid/{tag}/install.sh", "--version", "99.99.99"],
            check=False,
        )
        if ver_res.returncode == 0 or "99.99.99/install.sh" not in (ver_res.stderr + ver_res.stdout):
            raise AssertionError(
                f"[{distro}] --version mismatch did not fail with target URL: rc={ver_res.returncode} err={ver_res.stderr}"
            )
        print(f"[{distro}] PASS --version mismatch refusal")

        bad_arc = _container_exec(
            runtime,
            cid,
            ["sh", f"/var/tmp/grdr-qa/tampered-archive/{tag}/install.sh"],
            check=False,
        )
        if bad_arc.returncode == 0 or "sha-256" not in (bad_arc.stderr + bad_arc.stdout).lower():
            raise AssertionError(
                f"[{distro}] Tampered archive did not fail at SHA-256 check: rc={bad_arc.returncode} err={bad_arc.stderr}"
            )
        _container_exec(
            runtime,
            cid,
            [
                "sh",
                "-c",
                f"test ! -e {TEST_USER_HOME}/.local/share/{ns} && test ! -e {TEST_USER_HOME}/.local/bin/{ns}",
            ],
        )
        print(f"[{distro}] PASS tampered archive rejection before unpack")

        bad_bnd = _container_exec(
            runtime,
            cid,
            ["sh", f"/var/tmp/grdr-qa/tampered-bundle/{tag}/install.sh"],
            check=False,
        )
        if bad_bnd.returncode == 0 or "verify-artefact" not in (bad_bnd.stderr + bad_bnd.stdout).lower():
            raise AssertionError(
                f"[{distro}] Altered bundle did not fail at verify-artefact: rc={bad_bnd.returncode} err={bad_bnd.stderr}"
            )
        _container_exec(
            runtime,
            cid,
            [
                "sh",
                "-c",
                f"test ! -e {TEST_USER_HOME}/.local/share/{ns} && "
                f"test ! -e {TEST_USER_HOME}/.local/bin/{ns} && "
                f"test ! -e {TEST_USER_HOME}/.config/systemd/user/{unit} && "
                f"test -z \"$(find {TEST_USER_HOME}/.local/share -maxdepth 1 -name '.{ns}.stage.*')\"",
            ],
        )
        print(f"[{distro}] PASS altered bundle rejection before install")

        install_res = _container_exec(
            runtime,
            cid,
            ["sh", f"/var/tmp/grdr-qa/valid/{tag}/install.sh", "--version", version],
        )
        if f"{TEST_USER_HOME}/.local/bin" not in install_res.stdout:
            raise AssertionError(f"[{distro}] Missing PATH hint for ~/.local/bin:\n{install_res.stdout}")

        active_out = _container_exec(runtime, cid, ["systemctl", "--user", "is-active", unit]).stdout.strip()
        if active_out != "active":
            raise AssertionError(f"[{distro}] Expected systemd unit active, got {active_out!r}")

        status_res = _container_exec(
            runtime,
            cid,
            [f"{TEST_USER_HOME}/.local/bin/{ns}", "status", "--profile", "user", "--json"],
            check=False,
        )
        if status_res.returncode != 0:
            unit_diag = _container_exec(
                runtime, cid, ["systemctl", "--user", "status", unit, "--no-pager"], check=False
            )
            journal_diag = _container_exec(
                runtime, cid, ["journalctl", "--user", "-u", unit, "-n", "40", "--no-pager"], check=False
            )
            raise AssertionError(
                f"[{distro}] grdr status failed (rc={status_res.returncode}): {status_res.stderr or status_res.stdout}\n"
                f"systemctl status:\n{unit_diag.stdout}\n{unit_diag.stderr}\n"
                f"journalctl:\n{journal_diag.stdout}\n{journal_diag.stderr}"
            )
        status_doc = json.loads(status_res.stdout)
        status_data = status_doc.get("data", {}) if isinstance(status_doc, dict) else {}
        if (
            status_doc.get("type") != "daemon.status"
            or not isinstance(status_data.get("pid"), int)
            or status_data["pid"] <= 0
            or status_data.get("profile") != "user"
            or status_data.get("engine") != "running"
        ):
            raise AssertionError(f"[{distro}] Unexpected grdr status payload: {status_res.stdout}")
        print(f"[{distro}] PASS install, systemd active, grdr status reachable (engine=running)")

        _container_exec(
            runtime,
            cid,
            [f"{TEST_USER_HOME}/.local/bin/{ns}", "hook", "install", "--agent", "claude-code", "--apply"],
        )
        mid_sha = _container_exec(
            runtime, cid, ["sha256sum", f"{TEST_USER_HOME}/.claude/settings.json"]
        ).stdout.split()[0]
        if mid_sha == pre_settings_sha:
            raise AssertionError(f"[{distro}] hook install --apply did not modify Claude settings")

        _container_exec(runtime, cid, ["sh", f"/var/tmp/grdr-qa/valid/{tag}/install.sh"])
        active_after_upgrade = _container_exec(
            runtime, cid, ["systemctl", "--user", "is-active", unit]
        ).stdout.strip()
        if active_after_upgrade != "active":
            raise AssertionError(f"[{distro}] Unit not active after upgrade: {active_after_upgrade!r}")
        _container_exec(
            runtime, cid, [f"{TEST_USER_HOME}/.local/bin/{ns}", "status", "--profile", "user", "--json"]
        )
        _container_exec(
            runtime,
            cid,
            [
                "sh",
                "-c",
                f"test -z \"$(find {TEST_USER_HOME}/.local/share -maxdepth 1 \\( -name '.{ns}.stage.*' -o -name '.{ns}.prev.*' \\))\"",
            ],
        )
        print(f"[{distro}] PASS upgrade by re-run keeps service active")

        _container_exec(runtime, cid, ["sh", f"/var/tmp/grdr-qa/valid/{tag}/install.sh", "--uninstall"])
        post_settings_sha = _container_exec(
            runtime, cid, ["sha256sum", f"{TEST_USER_HOME}/.claude/settings.json"]
        ).stdout.split()[0]
        if post_settings_sha != pre_settings_sha:
            raise AssertionError(
                f"[{distro}] Agent settings mismatch after --uninstall: {post_settings_sha} != {pre_settings_sha}"
            )
        _container_exec(
            runtime,
            cid,
            [
                "sh",
                "-c",
                f"test ! -e {TEST_USER_HOME}/.local/share/{ns} && "
                f"test ! -L {TEST_USER_HOME}/.local/bin/{ns} && test ! -e {TEST_USER_HOME}/.local/bin/{ns} && "
                f"test ! -L {TEST_USER_HOME}/.local/bin/{ns}-hook && test ! -e {TEST_USER_HOME}/.local/bin/{ns}-hook && "
                f"test ! -e {TEST_USER_HOME}/.config/systemd/user/{unit} && "
                f"test ! -e {TEST_USER_HOME}/.config/systemd/user/default.target.wants/{unit}",
            ],
        )
        inactive_check = _container_exec(
            runtime, cid, ["systemctl", "--user", "is-active", unit], check=False
        )
        if inactive_check.returncode == 0:
            raise AssertionError(f"[{distro}] systemd unit still active after --uninstall")

        _container_exec(
            runtime,
            cid,
            ["ln", "-sf", "/usr/bin/env", f"{TEST_USER_HOME}/.local/bin/{ns}-hook"],
        )
        _container_exec(runtime, cid, ["sh", f"/var/tmp/grdr-qa/valid/{tag}/install.sh", "--uninstall"])
        _container_exec(
            runtime,
            cid,
            [
                "sh",
                "-c",
                f"test -L {TEST_USER_HOME}/.local/bin/{ns}-hook && "
                f"test \"$(readlink {TEST_USER_HOME}/.local/bin/{ns}-hook)\" = /usr/bin/env",
            ],
        )
        _container_exec(runtime, cid, ["rm", "-f", f"{TEST_USER_HOME}/.local/bin/{ns}-hook"])
        print(f"[{distro}] PASS --uninstall zero residue, foreign link kept, and byte-identical settings")
    finally:
        if keep_containers:
            print(f"[{distro}] Keeping container {cid[:12]} (--keep-containers)")
        else:
            _run([runtime, "rm", "-f", cid], check=False)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Container verification for Linux user install")
    parser.add_argument(
        "--distro",
        action="append",
        choices=sorted(DISTRO_CONTAINERFILES),
        help="Distro container to verify (defaults to all three)",
    )
    parser.add_argument("--runtime", choices=["docker", "podman"])
    parser.add_argument("--assets-dir", type=Path, help="Prebuilt signed release assets directory")
    parser.add_argument("--bin-dir", type=Path, help="Prebuilt Linux static musl binary directory")
    parser.add_argument("--keep-containers", action="store_true")
    args = parser.parse_args(argv)

    distros = args.distro or ["ubuntu-26.04", "debian-13", "fedora"]
    runtime = _detect_container_runtime(args.runtime)
    target_arch = _linux_arch_from_runtime(runtime)

    with tempfile.TemporaryDirectory(prefix="grdr-qa-user-") as tmp:
        work_dir = Path(tmp)
        first_distro = distros[0]
        first_image = f"grdr-qa-systemd-{first_distro}"
        cfile = DISTRO_CONTAINERFILES[first_distro]
        _run([runtime, "build", "-t", first_image, "-f", str(cfile), str(cfile.parent)], capture=False)

        release_info = _prepare_release_staging(
            work_dir, runtime, target_arch, args.assets_dir, args.bin_dir, first_image
        )
        for distro in distros:
            _verify_distro(runtime, distro, release_info, keep_containers=args.keep_containers)

    print(f"linux_user_install PASS ({', '.join(distros)})")
    return 0


if __name__ == "__main__":
    sys.exit(main())

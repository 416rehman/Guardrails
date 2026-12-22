# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: The Guardrails ADR Authors
"""Tests for install_tool.py and minisign.py: python3 -I .github/actions/install-tool/test_install_tool.py [-k <name>]

Signature: the golden buf release files in security/supply-chain/fixtures/install-tool/buf-<version>/, made by
minisign with Buf's release key, and seeded mutations of them; a case that needs a valid signature over
other content uses a key the test makes with OpenSSL. Installer: seeded pins built from the real
security/supply-chain/build-tools.toml and served by a local fake opener. InstallerRealArchive: the pinned
archives, fetched over https through the installer's own checks, read against the system tar; the
only class that opens a connection. ProxyName: names built at run time from [install], and the host's
own command resolvers. NoBuildFetch: the tracked tree (git ls-files) and the seeded copies in
security/supply-chain/fixtures/install-tool/no-build-fetch.toml. CheckRelease: a fake gh runner.
"""

import ast
import base64
import contextlib
import dataclasses
import email.message
import fnmatch
import hashlib
import io
import json
import os
import pathlib
import re
import shutil
import socket
import stat
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import tomllib
import unittest
import unittest.mock
import urllib.parse
import urllib.request
import urllib.response

sys.dont_write_bytecode = True
HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import install_tool
import minisign
import release_check_scope

ROOT = HERE.parents[2]
PINS = ROOT / "security" / "supply-chain" / "build-tools.toml"
FIXTURES = ROOT / "security" / "supply-chain" / "fixtures" / "install-tool"
REAL = tomllib.loads(PINS.read_text(encoding="utf-8"))
INSTALL = REAL["install"]
BUF = REAL["tool"]["buf"]
PLUGIN = REAL["tool"]["protoc-gen-connect-openapi"]
GOLDEN = FIXTURES / f"buf-{BUF['version']}"
SEEDS = tomllib.loads((FIXTURES / "no-build-fetch.toml").read_text(encoding="utf-8"))
OPENSSL = ["openssl"]
HOST = "linux-x86_64"
OTHER_HOST = "linux-arm64"
SEEDED_TOOL = "seeded"
SEEDED_ASSET = "seeded-asset"
SEEDED_ARCHIVE = "seeded-asset.tar.gz"
SEEDED_MEMBER = "seeded"
SEEDED_VERSION = "v1.2.3"
SEEDED_CHECKSUMS = "checksums.txt"
SEEDED_SIGNATURE = "checksums.txt.minisig"
SEEDED_SOURCE = "https://github.com/example/seeded"
MIRROR = "https://mirror.example.com/{repo}/{version}/{name}"
TEST_KEY_ID = bytes(range(1, 9))
TEST_TRUSTED = b"timestamp:1\tfilename:checksums.txt"
WINDOWS_PATHEXT = ".COM;.EXE;.BAT;.CMD;.VBS;.VBE;.JS;.JSE;.WSF;.WSH;.MSC;.CPL"
TRAILING_FORMS = ("", ".", " ", ". ")
STALL_SECONDS = 10
FOLDERS_PER_BATCH = 200
DEADLINE_SECONDS = 1
REFUSED_WITHIN_SECONDS = 3
CONTROL_NAMES = ("buf", "buf.exe", "protoc-gen-connect-openapi", "protoc-gen-connect-openapi.exe")
PLATFORM_KEYS = {
    ("Linux", "x86_64"): "linux-x86_64", ("Linux", "aarch64"): "linux-arm64",
    ("Darwin", "arm64"): "macos-arm64", ("Darwin", "x86_64"): "macos-x86_64",
    ("Windows", "AMD64"): "windows-x86_64", ("Windows", "ARM64"): "windows-arm64",
}
GET_COMMAND = """$ErrorActionPreference = 'SilentlyContinue'
$names = Get-Content -LiteralPath '{names}'
foreach ($batch in Get-Content -LiteralPath '{batches}') {{
  $env:PATH = $batch
  foreach ($found in Get-Command -Name $names -All -CommandType Application, ExternalScript) {{ $found.Source }}
}}
exit 0
"""

FETCHES = [re.compile(pattern, re.I) for pattern in (
    r"releases/download", r"buf\.build", r"bufbuild/buf-action", r"bufbuild/buf-setup-action",
    r"buf\s+registry\s+login", r"\bgo\s+(?:install|run)\b[^\n]*(?:bufbuild/buf|protoc-gen-connect-openapi)",
)]
BUF_CONFIG_FETCHES = [re.compile(r"^\s*(?:-\s*)?remote\s*:", re.M), re.compile(r"^\s*deps\s*:", re.M)]
SCANNED_NAMES = ("build.rs", "Cargo.toml", "package.json", "pnpm-workspace.yaml")


@dataclasses.dataclass
class Case:
    table: dict
    files: dict
    install: dict | None = dataclasses.field(default_factory=lambda: dict(INSTALL))
    responses: dict = dataclasses.field(default_factory=dict)
    tool: str = SEEDED_TOOL


@dataclasses.dataclass
class Outcome:
    code: int
    stdout: str
    stderr: str
    left: list
    requests: list


@dataclasses.dataclass(frozen=True)
class TestKey:
    secret: pathlib.Path
    public: bytes

    def text(self, key_id=TEST_KEY_ID, algorithm=b"Ed"):
        return base64.b64encode(algorithm + key_id + self.public).decode("ascii")

    def sign(self, message):
        folder = self.secret.parent
        (folder / "message").write_bytes(message)
        run_openssl("pkeyutl", "-sign", "-rawin", "-inkey", self.secret, "-in", folder / "message",
                    "-out", folder / "signature")
        return (folder / "signature").read_bytes()

    def signature_file(self, data, trusted=TEST_TRUSTED):
        signature = self.sign(hashlib.blake2b(data, digest_size=64).digest())
        global_signature = self.sign(signature + trusted)
        return b"\n".join([
            b"untrusted comment: test key", base64.b64encode(b"ED" + TEST_KEY_ID + signature),
            b"trusted comment: " + trusted, base64.b64encode(global_signature),
        ]) + b"\n"


class CountingBody:
    closed = False

    def __init__(self, data):
        self.data, self.handed, self.requested = data, 0, []

    def read(self, size=-1):
        self.requested.append(size)
        end = len(self.data) if size is None or size < 0 else self.handed + size
        chunk = self.data[self.handed:end]
        self.handed += len(chunk)
        return chunk

    def close(self):
        pass


class StallingBody:
    closed = False

    def __init__(self, first, release):
        self.first, self.release = first, release

    def read(self, size=-1):
        if self.first:
            chunk, self.first = self.first, b""
            return chunk
        self.release.wait(STALL_SECONDS)
        return b""

    def close(self):
        pass


class FakeRelease(urllib.request.HTTPSHandler):
    # Ahead of urllib's own handlers, so a plain http hop is served here too and only the
    # installer's redirect check can refuse it.
    handler_order = urllib.request.HTTPSHandler.handler_order - 1

    def __init__(self, responses):
        super().__init__()
        self.responses = responses
        self.requests = []

    def http_open(self, req):
        return self.https_open(req)

    def https_open(self, req):
        self.requests.append(req.full_url)
        entry = self.responses.get(req.full_url, (404, {}, b""))
        status, headers, body = entry() if callable(entry) else entry
        message = email.message.Message()
        for name, value in headers.items():
            message[name] = value
        stream = io.BytesIO(body) if isinstance(body, bytes) else body
        response = urllib.response.addinfourl(stream, message, req.full_url, status)
        response.msg = "fake"
        return response


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def run_openssl(*arguments):
    return subprocess.run([*OPENSSL, *map(str, arguments)], capture_output=True, check=True).stdout


def make_test_key(folder):
    secret = folder / f"secret-{len(list(folder.glob('secret-*')))}.pem"
    run_openssl("genpkey", "-algorithm", "ed25519", "-out", secret)
    der = run_openssl("pkey", "-in", secret, "-pubout", "-outform", "DER")
    return TestKey(secret, der[-32:])


def toml_value(value):
    if isinstance(value, dict):
        return "{ " + ", ".join(f"{key} = {toml_value(item)}" for key, item in value.items()) + " }"
    if isinstance(value, list):
        return "[" + ", ".join(map(toml_value, value)) + "]"
    return json.dumps(value)


def pins_text(case):
    lines = [] if case.install is None else ["[install]", *(f"{k} = {toml_value(v)}" for k, v in case.install.items())]
    lines += [f"[tool.{case.tool}]", *(f"{k} = {toml_value(v)}" for k, v in case.table.items())]
    return "\n".join(lines) + "\n"


def url(case, name):
    install = INSTALL | (case.install or {})
    repo = case.table["source"].removeprefix(str(install["source_url"]).removesuffix("{repo}"))
    return str(install["release_url"]).replace("{repo}", repo).replace("{version}", case.table["version"]).replace("{name}", name)


def print_own_bytes(command, timeout):
    return subprocess.CompletedProcess(command, 0, pathlib.Path(command[0]).read_bytes(), b"")


def tar_gz(*members):
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as archive:
        for name, kind, data in members:
            info = tarfile.TarInfo(name)
            info.type = kind
            info.size = len(data)
            info.linkname = "" if kind == tarfile.REGTYPE else "elsewhere"
            archive.addfile(info, io.BytesIO(data) if kind == tarfile.REGTYPE else None)
    return buffer.getvalue()


def seeded_case(binary=SEEDED_MEMBER, body=b"seeded 1.2.3\n", archive=None):
    asset_name = SEEDED_ASSET if archive is None else SEEDED_ARCHIVE
    asset = body if archive is None else archive
    checksums = f"{'0' * 64}  other-asset\n{sha256(asset)}  {asset_name}\n".encode("ascii")
    row = {"file": asset_name, "size": len(asset), "sha256": sha256(asset), "binary": binary}
    if archive is not None:
        row |= {"member": SEEDED_MEMBER, "member_size": len(body)}
    table = {
        "version": SEEDED_VERSION, "licence": "MIT", "source": SEEDED_SOURCE,
        "version_flag": "--version", "checksums": SEEDED_CHECKSUMS, "checksums_size": len(checksums),
        "checksums_sha256": sha256(checksums), "assets": {HOST: row},
    }
    return Case(table, {SEEDED_CHECKSUMS: checksums, asset_name: asset})


def signed(case, key, signature=None):
    data = signature or key.signature_file(case.files[SEEDED_CHECKSUMS])
    case.table |= {"signature": SEEDED_SIGNATURE, "signature_size": len(data), "minisign_key": key.text()}
    case.files[SEEDED_SIGNATURE] = data
    return case


def archived(body=b"seeded 1.2.3\n", members=None):
    return seeded_case(body=body, archive=tar_gz(*(members or [(SEEDED_MEMBER, tarfile.REGTYPE, body)])))


def changed(case, key, value=None, row_key=None):
    target = case.table if row_key is None else case.table["assets"][HOST]
    name = key if row_key is None else row_key
    if value is None:
        del target[name]
    else:
        target[name] = value
    return case


def with_install(**values):
    case = seeded_case()
    case.install |= values
    return case


def run_case(case, folder, host=HOST, run=print_own_bytes):
    pins = folder / "pins.toml"
    pins.write_text(pins_text(case), encoding="utf-8")
    responses = {url(case, name): (200, {}, data) for name, data in case.files.items()} | case.responses
    fake = FakeRelease(responses)
    runtime = install_tool.Runtime(pins, host, install_tool.opener(fake), run, OPENSSL)
    dest = folder / "bin"
    stdout, stderr = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
        code = install_tool.main(["install_tool.py", case.tool, "--dest", str(dest)], runtime)
    left = sorted(os.listdir(dest)) if dest.exists() else []
    return Outcome(code, stdout.getvalue(), stderr.getvalue(), left, fake.requests)


def flip(data, at):
    return data[:at] + bytes([data[at] ^ 1]) + data[at + 1:]


def with_line(data, number, line):
    lines = data.split(b"\n")
    lines[number] = line
    return b"\n".join(lines)


def reencoded(data, number, change):
    raw = base64.b64decode(data.split(b"\n")[number])
    return with_line(data, number, base64.b64encode(change(raw)))


def scanned(path):
    parts = path.split("/")
    if path.startswith(".github/actions/install-tool/"):
        return False
    return (
        (len(parts) == 3 and path.startswith(".github/workflows/") and path.endswith((".yml", ".yaml")))
        or path.startswith((".github/actions/", ".cargo/"))
        or parts[-1] in SCANNED_NAMES
        or fnmatch.fnmatchcase(parts[-1], "buf*.yaml")
    )


def build_fetch_problems(root, paths):
    problems = []
    for path in filter(scanned, paths):
        content = (root / path).read_bytes().decode("utf-8", "replace")
        patterns = FETCHES + (BUF_CONFIG_FETCHES if fnmatch.fnmatchcase(path.split("/")[-1], "buf*.yaml") else [])
        problems += [f"{path}: {pattern.pattern}" for pattern in patterns if pattern.search(content)]
    return problems


def mixed_case(name):
    return "".join(letter.upper() if at % 2 else letter for at, letter in enumerate(name))


def typed_names():
    return [*INSTALL["refused_binaries"], *(prefix + "x" for prefix in INSTALL["refused_binary_prefixes"])]


def suffixes():
    listed = [extension for extension in (os.environ.get("PATHEXT") or WINDOWS_PATHEXT).split(";") if extension]
    return list(dict.fromkeys(["", ".exe", ".EXE", ".ps1", *listed, *(extension.lower() for extension in listed)]))


def spelled(names):
    return [form + suffix + trailing for name in names for form in dict.fromkeys([name, name.upper(), mixed_case(name)])
            for suffix in suffixes() for trailing in TRAILING_FORMS]


def refused_by_the_installer(binary):
    try:
        install_tool.validate(SEEDED_TOOL, seeded_case(binary=binary).table, INSTALL)
    except install_tool.Refusal as refusal:
        return refusal.code == "GRDR-SUPPLY-0002"
    return False


def resolved_by_which(folders):
    return {name for name, folder in folders.items() for typed in typed_names()
            if (found := shutil.which(typed, path=str(folder))) and pathlib.Path(found).parent == folder}


def resolved_by_get_command(folders, work):
    # One PATH of many folders, with -All, finds in each folder what that folder alone as PATH finds.
    by_folder = {os.path.normcase(str(folder)): name for name, folder in folders.items()}
    listed = list(by_folder)
    batches = [";".join(listed[at:at + FOLDERS_PER_BATCH]) for at in range(0, len(listed), FOLDERS_PER_BATCH)]
    (work / "names.txt").write_text("\n".join(typed_names()) + "\n", encoding="utf-8")
    (work / "batches.txt").write_text("\n".join(batches) + "\n", encoding="utf-8")
    script = GET_COMMAND.format(names=work / "names.txt", batches=work / "batches.txt")
    encoded = base64.b64encode(script.encode("utf-16-le")).decode("ascii")
    printed = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-EncodedCommand", encoded],
                             capture_output=True, text=True, check=True).stdout
    parents = (os.path.normcase(os.path.dirname(source)) for source in printed.splitlines() if source)
    return {by_folder[parent] for parent in parents if parent in by_folder}


def non_canonical(line):
    alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    last = alphabet.index(line[-3])
    return line[:-3] + alphabet[last ^ 1:(last ^ 1) + 1] + line[-2:]


def reports_pinned_version(command, timeout):
    return subprocess.CompletedProcess(command, 0, f"seeded {PLUGIN['version']}\n".encode("ascii"), b"")


def make_link(link, target):
    try:
        os.symlink(target, link, target_is_directory=True)
    except OSError:
        import _winapi
        _winapi.CreateJunction(str(target), str(link))


def real_archive_case(key):
    def test(self):
        self.check_row(key)
    return test


def release_listing(table):
    listed = []
    if "checksums" in table:
        listed.append({"name": table["checksums"], "size": table["checksums_size"], "digest": f"sha256:{table['checksums_sha256']}"})
    listed += [{"name": row["file"], "size": row["size"], "digest": f"sha256:{row['sha256']}"}
               for row in table["assets"].values()]
    if "signature" in table:
        listed.append({"name": table["signature"], "size": table["signature_size"], "digest": "sha256:" + "0" * 64})
    return listed


def changed_entry(name, key, change):
    return lambda listed: [dict(entry, **{key: change(entry[key])}) if entry["name"] == name else entry for entry in listed]


def gh_printing(listed):
    stdout = json.dumps({"assets": listed}).encode("utf-8")
    return lambda command, timeout: subprocess.CompletedProcess(command, 0, stdout, b"")


class Offline(unittest.TestCase):
    def setUp(self):
        refuse = unittest.mock.patch.object(socket.socket, "connect", side_effect=AssertionError("a test opened a connection"))
        refuse.start()
        self.addCleanup(refuse.stop)


class Folder(Offline):
    def setUp(self):
        super().setUp()
        self.folder = pathlib.Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.folder, True)

    def run_in(self, case, **options):
        folder = pathlib.Path(tempfile.mkdtemp(dir=self.folder))
        return folder, run_case(case, folder, **options)

    def assert_refused(self, case, code, **options):
        _, outcome = self.run_in(case, **options)
        self.assertEqual(outcome.code, 1, outcome.stderr)
        self.assertTrue(outcome.stderr.startswith(f"::error::{code} "), outcome.stderr)
        self.assertEqual(outcome.left, [], outcome.stderr)
        self.assertEqual(outcome.stdout, "")
        return outcome

    def assert_refused_before_any_request(self, case, code):
        outcome = self.assert_refused(case, code)
        self.assertEqual(outcome.requests, [])
        return outcome

    def assert_installs(self, case, **options):
        folder, outcome = self.run_in(case, **options)
        self.assertEqual(outcome.code, 0, outcome.stderr)
        binary = case.table["assets"][options.get("host", HOST)]["binary"]
        installed = folder / "bin" / binary
        self.assertEqual(outcome.left, [binary])
        self.assertEqual(os.path.basename(os.path.abspath(installed)), binary)
        self.assertTrue(outcome.stdout.startswith(f"installed {case.tool} {case.table['version']} "), outcome.stdout)
        if os.name != "nt":
            self.assertEqual(stat.S_IMODE(installed.stat().st_mode), install_tool.EXECUTABLE_MODE)
        return installed, outcome


class SignatureTest(Folder):
    def setUp(self):
        super().setUp()
        self.pin = install_tool.validate("buf", BUF, INSTALL)
        self.data = (GOLDEN / BUF["checksums"]).read_bytes()
        self.signature = (GOLDEN / BUF["signature"]).read_bytes()

    def check(self, data, signature, key=None, openssl=OPENSSL):
        pinned = self.pin.minisign if key is None else dataclasses.replace(self.pin.minisign, key=key)
        signed_value = install_tool.Signed(pinned, signature)
        install_tool.check_signature(signed_value, self.pin.checksums.download.name, data, openssl, self.pin.timeout)

    def assert_signature_refused(self, data, signature, key=None, openssl=OPENSSL):
        with self.assertRaises(install_tool.Refusal) as refused:
            self.check(data, signature, key, openssl)
        self.assertEqual(refused.exception.code, "GRDR-SUPPLY-0008")
        return refused.exception.reason

    def test_golden_files_verify_with_the_pinned_key(self):
        self.check(self.data, self.signature)

    def test_golden_files_follow_the_pin(self):
        self.assertEqual((sha256(self.data), len(self.data)), (BUF["checksums_sha256"], BUF["checksums_size"]))
        self.assertEqual(len(self.signature), BUF["signature_size"])
        for platform_key, row in BUF["assets"].items():
            with self.subTest(platform=platform_key):
                self.assertEqual(install_tool.listed_digest(self.data, row["file"], "-"), row["sha256"])

    def test_seeded_signatures_are_refused(self):
        key = minisign.read_public_key(BUF["minisign_key"])
        other_key = base64.b64encode(b"Ed" + key.key_id + flip(key.key, 0)).decode("ascii")
        other_prefix = base64.b64encode(b"Ee" + key.key_id + key.key).decode("ascii")
        cases = {
            "flipped byte in the checksum file": (flip(self.data, 0), self.signature, None),
            "flipped byte in the signature": (self.data, reencoded(self.signature, 1, lambda raw: flip(raw, 20)), None),
            "flipped byte in the trusted comment": (self.data, flip(self.signature, self.signature.index(b"timestamp:") + 10), None),
            "flipped byte in the global signature": (self.data, reencoded(self.signature, 3, lambda raw: flip(raw, 5)), None),
            "legacy Ed algorithm": (self.data, reencoded(self.signature, 1, lambda raw: b"Ed" + raw[2:]), None),
            "another key id": (self.data, reencoded(self.signature, 1, lambda raw: raw[:2] + flip(raw, 2)[2:10] + raw[10:]), None),
            "same key id with other key bytes": (self.data, self.signature, other_key),
            "a key without the Ed prefix": (self.data, self.signature, other_prefix),
            "a fifth line": (self.data, self.signature + b"untrusted comment: more\n", None),
            "non-canonical base64": (self.data, with_line(self.signature, 3, non_canonical(self.signature.split(b"\n")[3])), None),
        }
        for name, (data, signature, pinned_key) in cases.items():
            with self.subTest(case=name):
                self.assertNotEqual((data, signature, pinned_key), (self.data, self.signature, None))
                self.assert_signature_refused(data, signature, pinned_key)

    def test_a_trusted_comment_naming_another_file_is_refused(self):
        key = make_test_key(self.folder)
        named = TEST_TRUSTED.replace(b"checksums.txt", BUF["checksums"].encode("ascii"))
        self.check(self.data, key.signature_file(self.data, named), key.text())
        other = named.replace(BUF["checksums"].encode("ascii"), b"other.txt")
        cases = {"another file": other, "two filename fields": named + b"\tfilename:other.txt"}
        for name, trusted in cases.items():
            with self.subTest(case=name):
                refused = self.assert_signature_refused(self.data, key.signature_file(self.data, trusted), key.text())
                self.assertIn("does not name", refused)

    def test_an_openssl_older_than_3_is_refused(self):
        for printed in ("LibreSSL 3.3.6", "OpenSSL 1.1.1w  11 Sep 2023"):
            with self.subTest(version=printed):
                fake = [sys.executable, "-I", "-c", f"print({printed!r})"]
                self.assertIn("OpenSSL 3", self.assert_signature_refused(self.data, self.signature, openssl=fake))


class InstallerTest(Folder):
    def test_controls_install(self):
        self.assert_installs(seeded_case())
        self.assert_installs(archived())
        self.assert_installs(signed(seeded_case(), make_test_key(self.folder)))
        redirected = seeded_case()
        target = url(redirected, SEEDED_ASSET)
        redirected.responses = {target: (302, {"Location": target + "-moved"}, b""),
                                target + "-moved": (200, {}, redirected.files[SEEDED_ASSET])}
        self.assert_installs(redirected)
        shared = seeded_case()
        shared.table["assets"][OTHER_HOST] = dict(shared.table["assets"][HOST])
        self.assert_installs(shared)

    def test_a_mirror_in_release_url_is_the_only_host_asked(self):
        _, outcome = self.assert_installs(with_install(release_url=MIRROR))
        self.assertEqual({urllib.parse.urlsplit(request).netloc for request in outcome.requests}, {"mirror.example.com"})

    def test_only_verify_builds_a_verified_value(self):
        tree = ast.parse((HERE / "install_tool.py").read_text(encoding="utf-8"))
        builders = [function.name for function in ast.walk(tree) if isinstance(function, ast.FunctionDef)
                    for call in ast.walk(function) if isinstance(call, ast.Call)
                    and isinstance(call.func, ast.Name) and call.func.id == "Verified"]
        self.assertEqual(builders, ["verify"])

    def test_host_platforms_map_to_platform_keys(self):
        for (system, machine), key in PLATFORM_KEYS.items():
            with self.subTest(system=system, machine=machine):
                self.assertEqual(install_tool.platform_key(system, machine), key)

    def test_malformed_or_missing_pins_are_refused_before_any_request(self):
        cases = {
            "missing checksums_sha256": (changed(seeded_case(), "checksums_sha256"), "GRDR-SUPPLY-0003"),
            "missing row sha256": (changed(seeded_case(), None, row_key="sha256"), "GRDR-SUPPLY-0003"),
            "malformed digest": (changed(seeded_case(), "checksums_sha256", "AB" * 32), "GRDR-SUPPLY-0002"),
            "source on another host": (changed(seeded_case(), "source", "https://example.com/example/seeded"), "GRDR-SUPPLY-0002"),
            "source over http": (changed(seeded_case(), "source", "http://github.com/example/seeded"), "GRDR-SUPPLY-0002"),
            "source with a path": (changed(seeded_case(), "source", SEEDED_SOURCE + "/x"), "GRDR-SUPPLY-0002"),
            "file name with a folder": (changed(seeded_case(), None, "x/seeded-asset", "file"), "GRDR-SUPPLY-0002"),
            "file name with ..": (changed(seeded_case(), None, "..seeded-asset", "file"), "GRDR-SUPPLY-0002"),
            "file name with ?": (changed(seeded_case(), None, "seeded-asset?x=1", "file"), "GRDR-SUPPLY-0002"),
            "size that is not positive": (changed(seeded_case(), None, 0, "size"), "GRDR-SUPPLY-0002"),
            "unknown row key": (changed(seeded_case(), None, "x", "membr"), "GRDR-SUPPLY-0002"),
        }
        for name, (case, code) in cases.items():
            with self.subTest(case=name):
                self.assert_refused_before_any_request(case, code)

    def test_install_addresses_not_of_their_form_are_refused_before_any_request(self):
        release = INSTALL["release_url"]
        source = INSTALL["source_url"]
        cases = {
            "release_url over http": {"release_url": release.replace("https://", "http://")},
            "source_url over http": {"source_url": source.replace("https://", "http://")},
            "release_url with a user name": {"release_url": release.replace("https://", "https://user@")},
            "release_url with a query": {"release_url": release + "?x=1"},
            "release_url with a fragment": {"release_url": release + "#x"},
            "release_url without {name}": {"release_url": release.replace("{name}", "x")},
            "release_url with {version} twice": {"release_url": release + "/{version}"},
            "release_url with another field": {"release_url": release + "/{other}"},
            "release_url with a stray brace": {"release_url": release + "/}"},
            "source_url without {repo} at its end": {"source_url": source + "/x"},
            "release_url with a tab": {"release_url": release.replace("/releases", "/\treleases")},
            "release_url with a newline": {"release_url": release.replace("/releases", "/\nreleases")},
            "release_url with a leading space": {"release_url": " " + release},
            "release_url with {repo} in its host": {"release_url": "https://{repo}/{version}/{name}"},
            "source_url of https://github.com{repo}": {"source_url": "https://github.com{repo}"},
            "source_url that is not text": {"source_url": 1},
        }
        for name, values in cases.items():
            with self.subTest(case=name):
                outcome = self.assert_refused_before_any_request(with_install(**values), "GRDR-SUPPLY-0002")
                self.assertIn("[install]", outcome.stderr)
        for key in ("source_url", "release_url"):
            with self.subTest(missing=key):
                case = seeded_case()
                del case.install[key]
                self.assert_refused_before_any_request(case, "GRDR-SUPPLY-0003")

    def test_a_file_name_in_two_roles_is_refused_before_any_request(self):
        key = make_test_key(self.folder)
        diverging = seeded_case()
        diverging.table["assets"][OTHER_HOST] = dict(diverging.table["assets"][HOST], sha256="1" * 64)
        cases = {
            "checksums is a row's file": changed(seeded_case(), "checksums", SEEDED_ASSET),
            "signature is a row's file": changed(signed(seeded_case(), key), "signature", SEEDED_ASSET),
            "checksums and signature are one file": changed(signed(seeded_case(), key), "signature", SEEDED_CHECKSUMS),
            "two rows pin one file differently": diverging,
        }
        for name, case in cases.items():
            with self.subTest(case=name):
                self.assert_refused_before_any_request(case, "GRDR-SUPPLY-0002")

    def test_a_half_pinned_signature_is_refused_before_any_request(self):
        key = make_test_key(self.folder)
        keys = install_tool.SIGNATURE_KEYS
        for dropped in [(key_name,) for key_name in keys] + [(a, b) for a in keys for b in keys if a < b]:
            with self.subTest(dropped=dropped):
                case = signed(seeded_case(), key)
                for key_name in dropped:
                    del case.table[key_name]
                self.assert_refused_before_any_request(case, "GRDR-SUPPLY-0003")

    def test_a_bad_signature_is_refused_through_the_installer(self):
        key, other = make_test_key(self.folder), make_test_key(self.folder)
        flipped = signed(seeded_case(), key)
        flipped.files[SEEDED_SIGNATURE] = flip(flipped.files[SEEDED_SIGNATURE], len(flipped.files[SEEDED_SIGNATURE]) - 10)
        foreign = seeded_case()
        signed(foreign, key, other.signature_file(foreign.files[SEEDED_CHECKSUMS]))
        for name, case in {"one flipped byte": flipped, "another key under the pinned key id": foreign}.items():
            with self.subTest(case=name):
                self.assert_refused(case, "GRDR-SUPPLY-0008")

    def test_an_unpinned_platform_is_refused(self):
        outcome = self.assert_refused(seeded_case(), "GRDR-SUPPLY-0005", host="plan9-mips")
        self.assertIn(HOST, outcome.stderr)

    def test_fetch_failures_are_refused(self):
        plain_hop = "http://example.com/seeded-asset"

        def served(change):
            case = seeded_case()
            body = case.files[SEEDED_ASSET]
            case.responses = {url(case, SEEDED_ASSET): change(body), plain_hop: (200, {}, body)}
            return case
        cases = {
            "http redirect hop": served(lambda body: (302, {"Location": plain_hop}, b"")),
            "oversize body": served(lambda body: (200, {}, body + b"x")),
            "undersize body": served(lambda body: (200, {}, body[:-1])),
            "status 404": served(lambda body: (404, {}, body)),
            "status 203": served(lambda body: (203, {}, body)),
        }
        for name, case in cases.items():
            with self.subTest(case=name):
                self.assert_refused(case, "GRDR-SUPPLY-0006")

    def test_at_most_the_pinned_size_and_one_byte_is_read(self):
        case = seeded_case()
        pinned = case.table["assets"][HOST]["size"]
        body = CountingBody(case.files[SEEDED_ASSET] + b"x" * pinned * 4)
        case.responses = {url(case, SEEDED_ASSET): (200, {}, body)}
        self.assert_refused(case, "GRDR-SUPPLY-0006")
        self.assertLessEqual(body.handed, pinned + 1)
        self.assertTrue(all(size is not None and 0 <= size <= pinned + 1 for size in body.requested), body.requested)

    def test_a_request_past_its_deadline_is_refused(self):
        release = threading.Event()
        self.addCleanup(release.set)
        stalled = lambda: (release.wait(STALL_SECONDS), (200, {}, b""))[1]
        for name, response in {"headers never come": stalled,
                               "one body byte then a wait": (200, {}, StallingBody(b"s", release))}.items():
            with self.subTest(case=name):
                case = with_install(timeout_seconds=DEADLINE_SECONDS)
                case.responses = {url(case, SEEDED_ASSET): response}
                started = time.monotonic()
                outcome = self.assert_refused(case, "GRDR-SUPPLY-0006")
                self.assertLess(time.monotonic() - started, REFUSED_WITHIN_SECONDS)
                self.assertIn("did not end within", outcome.stderr)

    def test_digest_and_checksum_line_failures_are_refused(self):
        def checksums(lines):
            case = seeded_case()
            data = "".join(f"{line}\n" for line in lines).encode("ascii")
            case.files[SEEDED_CHECKSUMS] = data
            case.table |= {"checksums_size": len(data), "checksums_sha256": sha256(data)}
            return case
        pinned = seeded_case().table["assets"][HOST]["sha256"]
        tampered = seeded_case()
        tampered.files[SEEDED_CHECKSUMS] = flip(tampered.files[SEEDED_CHECKSUMS], 0)
        swapped = seeded_case()
        swapped.files[SEEDED_ASSET] = flip(swapped.files[SEEDED_ASSET], 0)
        cases = {
            "checksum file digest": tampered,
            "missing checksum line": checksums([f"{pinned}  other-asset"]),
            "duplicated checksum line": checksums([f"{pinned}  {SEEDED_ASSET}", f"{pinned} *{SEEDED_ASSET}"]),
            "different checksum line": checksums([f"{'1' * 64}  {SEEDED_ASSET}"]),
            "asset digest": swapped,
        }
        for name, case in cases.items():
            with self.subTest(case=name):
                self.assert_refused(case, "GRDR-SUPPLY-0007")

    def test_archive_failures_are_refused(self):
        body = b"seeded 1.2.3\n"
        regular = (SEEDED_MEMBER, tarfile.REGTYPE, body)
        cases = {
            "member missing": archived(members=[("other", tarfile.REGTYPE, body)]),
            "member duplicated": archived(members=[regular, regular]),
            "symlink member": archived(members=[(SEEDED_MEMBER, tarfile.SYMTYPE, body)]),
            "hardlink member": archived(members=[(SEEDED_MEMBER, tarfile.LNKTYPE, body)]),
            "../ path": archived(members=[(f"../{SEEDED_MEMBER}", tarfile.REGTYPE, body)]),
            "absolute path": archived(members=[(f"/{SEEDED_MEMBER}", tarfile.REGTYPE, body)]),
            "wrong size": archived(members=[(SEEDED_MEMBER, tarfile.REGTYPE, body + b"x")]),
        }
        for name, case in cases.items():
            with self.subTest(case=name):
                self.assert_refused(case, "GRDR-SUPPLY-0009")

    def test_the_archive_member_is_read_bounded(self):
        streams = []
        original = tarfile.TarFile.extractfile

        def counted(archive, member):
            streams.append(CountingBody(original(archive, member).read()))
            return streams[-1]
        with unittest.mock.patch.object(tarfile.TarFile, "extractfile", counted):
            self.assert_installs(archived())
        self.assertEqual(len(streams), 1)
        limit = len(b"seeded 1.2.3\n") + 1
        self.assertTrue(all(size is not None and 0 <= size <= limit for size in streams[0].requested), streams[0].requested)

    def test_a_link_or_folder_at_the_target_is_refused(self):
        for kind in ("link", "folder"):
            with self.subTest(kind=kind):
                folder = pathlib.Path(tempfile.mkdtemp(dir=self.folder))
                target = folder / "bin" / SEEDED_MEMBER
                target.parent.mkdir()
                elsewhere = folder / "elsewhere"
                elsewhere.mkdir()
                make_link(target, elsewhere) if kind == "link" else target.mkdir()
                outcome = run_case(seeded_case(), folder)
                self.assertEqual(outcome.code, 1, outcome.stderr)
                self.assertTrue(outcome.stderr.startswith("::error::GRDR-SUPPLY-0009 "), outcome.stderr)
                self.assertEqual(outcome.left, [SEEDED_MEMBER])
                self.assertEqual(list(elsewhere.iterdir()), [])

    def test_a_write_that_fails_after_the_temporary_file_leaves_nothing(self):
        with unittest.mock.patch.object(install_tool.os, "replace", side_effect=OSError("disk full")):
            self.assert_refused(seeded_case(), "GRDR-SUPPLY-0009")

    def test_a_binary_that_reports_another_version_is_removed(self):
        self.assert_refused(seeded_case(body=b"seeded 1.2.30\n"), "GRDR-SUPPLY-0010")
        self.assert_refused(seeded_case(body=b"seeded 9.9.9\n"), "GRDR-SUPPLY-0010")

        def cannot_run(command, timeout):
            raise OSError("not an executable")
        self.assert_refused(seeded_case(), "GRDR-SUPPLY-0010", run=cannot_run)

    def test_a_tool_without_checksums_file_installs_and_checks_asset_digest(self):
        case = seeded_case()
        for key in install_tool.CHECKSUMS_KEYS:
            del case.table[key]
        del case.files[SEEDED_CHECKSUMS]
        self.assert_installs(case)

        tampered = seeded_case()
        for key in install_tool.CHECKSUMS_KEYS:
            del tampered.table[key]
        del tampered.files[SEEDED_CHECKSUMS]
        tampered.files[SEEDED_ASSET] = flip(tampered.files[SEEDED_ASSET], 0)
        self.assert_refused(tampered, "GRDR-SUPPLY-0007")

        signed_no_checksums = seeded_case()
        for key in install_tool.CHECKSUMS_KEYS:
            del signed_no_checksums.table[key]
        signed_no_checksums.table |= {
            "signature": SEEDED_SIGNATURE,
            "signature_size": 4,
            "minisign_key": BUF["minisign_key"],
        }
        self.assert_refused_before_any_request(signed_no_checksums, "GRDR-SUPPLY-0003")

        bad_ext = seeded_case(archive=b"raw")
        bad_ext.table["assets"][HOST]["file"] = "seeded-asset.tar.bz2"
        bad_ext.files["seeded-asset.tar.bz2"] = b"raw"
        bad_ext.table["assets"][HOST]["size"] = 3
        bad_ext.table["assets"][HOST]["sha256"] = sha256(b"raw")
        bad_ext.table["checksums"] = "c.txt"
        checksums = f"{sha256(b'raw')}  seeded-asset.tar.bz2\n".encode("ascii")
        bad_ext.files["c.txt"] = checksums
        bad_ext.table |= {"checksums_size": len(checksums), "checksums_sha256": sha256(checksums)}
        self.assert_refused(bad_ext, "GRDR-SUPPLY-0009")

    def test_tar_zst_archives_extract_or_fail_closed(self):
        body = b"seeded 1.2.3\n"
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w:") as tar_out:
            info = tarfile.TarInfo(SEEDED_MEMBER)
            info.type = tarfile.REGTYPE
            info.size = len(body)
            tar_out.addfile(info, io.BytesIO(body))
        raw_tar = buf.getvalue()

        fake_popen = unittest.mock.MagicMock()
        proc = fake_popen.return_value
        proc.stdin = io.BytesIO()
        proc.stdout = io.BytesIO(raw_tar)
        proc.poll.return_value = 0
        proc.wait.return_value = 0
        with unittest.mock.patch.object(install_tool.subprocess, "Popen", fake_popen):
            extracted = install_tool._extract_zst_stream(b"zst", install_tool.Member(SEEDED_MEMBER, len(body)), "x.tar.zst", 10)
        self.assertEqual(extracted, body)

        zst_mod = install_tool._stdlib_zstd if "zst" in tarfile.TarFile.OPEN_METH else None
        if zst_mod is not None or shutil.which("zstd") is not None:
            compressed = (
                zst_mod.compress(raw_tar)
                if zst_mod is not None
                else subprocess.run(["zstd", "-q", "-c"], input=raw_tar, capture_output=True, check=True).stdout
            )
            case = seeded_case(body=body, archive=compressed)
            for key in install_tool.CHECKSUMS_KEYS:
                del case.table[key]
            del case.files[SEEDED_CHECKSUMS]
            zst_name = "seeded-asset.tar.zst"
            case.table["assets"][HOST]["file"] = zst_name
            case.files[zst_name] = compressed
            self.assert_installs(case)

            corrupt = seeded_case(body=body, archive=b"not-valid-zstd-stream")
            for key in install_tool.CHECKSUMS_KEYS:
                del corrupt.table[key]
            del corrupt.files[SEEDED_CHECKSUMS]
            corrupt.table["assets"][HOST]["file"] = zst_name
            corrupt.files[zst_name] = b"not-valid-zstd-stream"
            self.assert_refused(corrupt, "GRDR-SUPPLY-0009")


class InstallerRealArchiveTest(Folder):
    @classmethod
    def setUpClass(cls):
        cls.pin = install_tool.validate("protoc-gen-connect-openapi", PLUGIN, INSTALL)
        cls.store = pathlib.Path(tempfile.mkdtemp())
        cls.addClassCleanup(shutil.rmtree, cls.store, True)
        fetch = install_tool.opener()
        for row in cls.pin.rows.values():
            fetched = install_tool.fetch(cls.pin, row, fetch)
            install_tool.verify(fetched, OPENSSL)
            (cls.store / cls.pin.checksums.download.name).write_bytes(fetched.checksums)
            (cls.store / row.asset.name).write_bytes(fetched.asset)

    def check_row(self, key):
        row = self.pin.rows[key]
        tar = shutil.which("tar")
        self.assertIsNotNone(tar, "a system tar is the reference")
        data = (self.store / row.asset.name).read_bytes()
        printed = subprocess.run([tar, "-xOzf", row.asset.name, row.member.name], cwd=self.store,
                                 capture_output=True, check=True).stdout
        self.assertEqual(install_tool.archive_member(data, row.member, row.asset.name), printed)
        self.assertEqual(len(printed), row.member.size)
        files = {self.pin.checksums.download.name: (self.store / self.pin.checksums.download.name).read_bytes(), row.asset.name: data}
        run = install_tool.run_command if key == install_tool.host_platform() else reports_pinned_version
        installed, _ = self.assert_installs(Case(PLUGIN, files, tool=self.pin.tool), host=key, run=run)
        self.assertEqual(installed.read_bytes(), printed)


for row_key in PLUGIN["assets"]:
    setattr(InstallerRealArchiveTest, f"test_{row_key.replace('-', '_')}", real_archive_case(row_key))


class ProxyNameTest(Folder):
    def test_every_candidate_is_refused_before_any_request(self):
        for binary in spelled(typed_names()):
            with self.subTest(binary=binary):
                self.assert_refused_before_any_request(seeded_case(binary=binary), "GRDR-SUPPLY-0002")

    def test_the_controls_pass_and_keep_their_stored_name(self):
        for binary in [*CONTROL_NAMES, *INSTALL["refused_binary_prefixes"]]:
            with self.subTest(binary=binary):
                self.assert_installs(seeded_case(binary=binary))

    def test_other_forms_of_a_control_are_refused(self):
        forms = [f"buf{suffix}{trailing}" for suffix in suffixes() for trailing in TRAILING_FORMS]
        forms = [name for name in forms if name not in ("buf", "buf.exe")]
        for binary in forms:
            with self.subTest(binary=binary):
                self.assert_refused_before_any_request(seeded_case(binary=binary), "GRDR-SUPPLY-0002")

    def test_every_name_a_resolver_runs_for_a_typed_name_is_refused(self):
        near = [name[:-1] for name in typed_names()] + [name + "x" for name in typed_names()]
        controls = [f"buf{suffix}{trailing}" for suffix in suffixes() for trailing in TRAILING_FORMS]
        written = dict.fromkeys(spelled(typed_names()) + controls + list(CONTROL_NAMES)
                                + list(INSTALL["refused_binary_prefixes"]) + near)
        folders = {}
        for at, name in enumerate(written):
            folder = self.folder / f"f{at}"
            folder.mkdir()
            (folder / name).write_bytes(b"seeded")
            if os.name != "nt":
                os.chmod(folder / name, install_tool.EXECUTABLE_MODE)
            folders[name] = folder
        resolved = resolved_by_which(folders)
        if os.name == "nt":
            resolved |= resolved_by_get_command(folders, self.folder)
        self.assertGreater(len(resolved), 0)
        self.assertEqual(sorted(name for name in resolved if not refused_by_the_installer(name)), [])

    def test_install_without_either_name_list_is_refused(self):
        for key in ("refused_binaries", "refused_binary_prefixes"):
            with self.subTest(missing=key):
                case = seeded_case()
                del case.install[key]
                self.assert_refused(case, "GRDR-SUPPLY-0003")
        missing = seeded_case()
        missing.install = None
        self.assert_refused(missing, "GRDR-SUPPLY-0003")

    def test_a_name_list_entry_not_of_its_form_is_refused(self):
        first = INSTALL["refused_binaries"][0]
        for entries in ([], [first, 1], [first + "\n"], [first.upper()]):
            with self.subTest(entries=entries):
                case = seeded_case()
                case.install["refused_binaries"] = entries
                self.assert_refused(case, "GRDR-SUPPLY-0002")


class NoBuildFetchTest(Offline):
    def test_the_tracked_tree_passes(self):
        listed = subprocess.run(["git", "ls-files", "-z"], cwd=ROOT, capture_output=True, check=True).stdout
        paths = [path for path in listed.decode("utf-8").split("\0") if path]
        self.assertGreater(len([path for path in paths if scanned(path)]), 0)
        self.assertEqual(build_fetch_problems(ROOT, paths), [])

    def test_each_seeded_copy_fails_naming_its_file(self):
        for group, expected in (("case", True), ("control", False)):
            for seed in SEEDS[group]:
                with self.subTest(case=seed["name"]), tempfile.TemporaryDirectory() as folder:
                    path = pathlib.Path(folder) / seed["path"]
                    path.parent.mkdir(parents=True, exist_ok=True)
                    path.write_text(seed["text"], encoding="utf-8")
                    problems = build_fetch_problems(pathlib.Path(folder), [seed["path"]])
                    self.assertEqual(bool(problems), expected, problems)
                    self.assertTrue(all(problem.startswith(f"{seed['path']}: ") for problem in problems))


class CheckReleaseTest(Offline):
    def check(self, tool, run):
        return install_tool.check_release(install_tool.validate(tool, REAL["tool"][tool], INSTALL), run)

    def test_the_matching_listing_passes(self):
        for tool in ("buf", "protoc-gen-connect-openapi", "protoc-gen-buffa", "protoc-gen-buffa-packaging", "bpf-linker"):
            with self.subTest(tool=tool):
                line = self.check(tool, gh_printing(release_listing(REAL["tool"][tool])))
                self.assertEqual(line, f"release matches {tool} {REAL['tool'][tool]['version']}")

    def test_a_seeded_listing_is_refused_naming_the_file(self):
        asset, checksums, signature = BUF["assets"][HOST]["file"], BUF["checksums"], BUF["signature"]
        other_digest = "sha256:" + "1" * 64
        cases = {
            "pinned asset missing": (asset, lambda listed: [entry for entry in listed if entry["name"] != asset]),
            "pinned asset duplicated": (asset, lambda listed: listed + [entry for entry in listed if entry["name"] == asset]),
            "asset with another size": (asset, changed_entry(asset, "size", lambda size: size + 1)),
            "asset with another digest": (asset, changed_entry(asset, "digest", lambda digest: other_digest)),
            "checksum file with another digest": (checksums, changed_entry(checksums, "digest", lambda digest: other_digest)),
            "signature with another size": (signature, changed_entry(signature, "size", lambda size: size + 1)),
        }
        for name, (file, change) in cases.items():
            with self.subTest(case=name), self.assertRaises(install_tool.Refusal) as refused:
                self.check("buf", gh_printing(change(release_listing(BUF))))
            self.assertEqual((refused.exception.code, refused.exception.file), ("GRDR-SUPPLY-0007", file))
            self.assertIn(file, refused.exception.reason)

    def test_a_failing_gh_is_refused(self):
        def missing(command, timeout):
            raise FileNotFoundError(command[0])
        cases = {
            "gh missing": (missing, "FileNotFoundError"),
            "gh exiting 1": (
                lambda command, timeout: subprocess.CompletedProcess(command, 1, b"", b"secret-token-value"),
                "exited 1",
            ),
            "gh rate limited": (
                lambda command, timeout: subprocess.CompletedProcess(
                    command, 1, b"", b"API rate limit exceeded for installation secret-token-value"
                ),
                "rate limit exceeded",
            ),
            "gh http 429 text": (
                lambda command, timeout: subprocess.CompletedProcess(command, 1, b"", b"HTTP 429: too many requests"),
                "HTTP 429",
            ),
            "gh 429 too many": (
                lambda command, timeout: subprocess.CompletedProcess(command, 1, b"", b"429 too many requests"),
                "HTTP 429",
            ),
            "gh http 403": (
                lambda command, timeout: subprocess.CompletedProcess(command, 1, b"", b"HTTP 403: Forbidden"),
                "HTTP 403",
            ),
            "gh http 401": (
                lambda command, timeout: subprocess.CompletedProcess(command, 1, b"", b"HTTP 401: Unauthorized"),
                "HTTP 401",
            ),
            "gh http 404": (
                lambda command, timeout: subprocess.CompletedProcess(command, 1, b"", b"release not found"),
                "HTTP 404",
            ),
            "gh http 503": (
                lambda command, timeout: subprocess.CompletedProcess(command, 1, b"", b"HTTP 503: Service Unavailable"),
                "HTTP 503",
            ),
            "gh unicode 5xx digits": (
                lambda command, timeout: subprocess.CompletedProcess(command, 1, b"", "HTTP 5\u0660\u0663".encode("utf-8")),
                "exited 1",
            ),
            "gh timeout": (
                lambda command, timeout: subprocess.CompletedProcess(command, 1, b"", b"request timeout"),
                "timeout",
            ),
            "gh timed out": (
                lambda command, timeout: subprocess.CompletedProcess(command, 1, b"", b"connection timed out"),
                "timeout",
            ),
            "gh str stderr": (
                lambda command, timeout: subprocess.CompletedProcess(command, 1, b"", "HTTP 403 forbidden secret-token-value"),
                "HTTP 403",
            ),
            "gh none stderr": (
                lambda command, timeout: subprocess.CompletedProcess(command, 2, b"", None),
                "exited 2",
            ),
            "gh http 400 has no suffix": (
                lambda command, timeout: subprocess.CompletedProcess(command, 1, b"", b"HTTP 400: Bad Request"),
                "exited 1",
            ),
            "output that is not JSON": (
                lambda command, timeout: subprocess.CompletedProcess(command, 0, b"assets", b""),
                "invalid JSON",
            ),
            "JSON without assets": (
                lambda command, timeout: subprocess.CompletedProcess(command, 0, b'{"tagName": "v1"}', b""),
                "no asset list",
            ),
            "malformed asset entry": (
                lambda command, timeout: subprocess.CompletedProcess(command, 0, b'{"assets": [{}]}', b""),
                "invalid asset entry",
            ),
        }
        no_suffix_cases = {"gh exiting 1", "gh unicode 5xx digits", "gh none stderr", "gh http 400 has no suffix"}
        for name, (run, expected_reason) in cases.items():
            with self.subTest(case=name), self.assertRaises(install_tool.Refusal) as refused:
                self.check("buf", run)
            self.assertEqual(refused.exception.code, "GRDR-SUPPLY-0006")
            self.assertIn(expected_reason, refused.exception.reason)
            self.assertNotIn("secret-token-value", refused.exception.reason)
            if name in no_suffix_cases:
                self.assertNotIn("(", refused.exception.reason)


class ReleaseCheckScopeTest(Folder):
    def run_scope(self, *args):
        stdout, stderr = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            code = release_check_scope.main(list(args))
        return code, stdout.getvalue(), stderr.getvalue()

    def git(self, repo, *args, stdin=b"", env=None):
        run_env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
        if env:
            run_env.update(env)
        return subprocess.run(
            ["git", "--no-replace-objects", "-C", str(repo), *args],
            input=stdin,
            env=run_env,
            capture_output=True,
            check=True,
        ).stdout.decode("utf-8").strip()

    def commit_tree(self, repo, paths, parents=()):
        index = self.folder / f"idx-{len(list(self.folder.glob('idx-*')))}"
        blob = self.git(repo, "hash-object", "-w", "--stdin", stdin=b"fixture\n")
        entries = "".join(f"100644 {blob}\t{path}\0" for path in sorted(paths)).encode("utf-8")
        self.git(repo, "update-index", "--add", "-z", "--index-info", stdin=entries, env={"GIT_INDEX_FILE": str(index)})
        tree = self.git(repo, "write-tree", env={"GIT_INDEX_FILE": str(index)})
        parent_args = [arg for parent in parents for arg in ("-p", parent)]
        return self.git(
            repo,
            "-c",
            "user.name=fixture",
            "-c",
            "user.email=fixture@example.test",
            "commit-tree",
            tree,
            *parent_args,
            "-m",
            "fixture",
        )

    def test_unrelated_paths_exit_zero(self):
        for paths in (
            [],
            ["crates/grdr-core/src/lib.rs", "docs/README.md"],
            [".github/workflows/scan.yml", ".github/zizmor.yml"],
            [".github/actions/install-tool-extra/file.py"],
        ):
            with self.subTest(paths=paths):
                code, out, err = self.run_scope("--watch", ".github/workflows/verify.yml", "--paths", *paths)
                self.assertEqual((code, out, err), (0, "", ""))

    def test_watched_paths_exit_one_printing_matches(self):
        cases = {
            "pins file": ("security/supply-chain/build-tools.toml", "security/supply-chain/build-tools.toml"),
            "pins file mixed case": ("SECURITY/SUPPLY-CHAIN/BUILD-TOOLS.TOML", "SECURITY/SUPPLY-CHAIN/BUILD-TOOLS.TOML"),
            "install-tool action": (".github/actions/install-tool/install_tool.py", ".github/actions/install-tool/install_tool.py"),
            "pins action": (".github/actions/pins/read_pins.py", ".github/actions/pins/read_pins.py"),
            "verify workflow": (".github/workflows/verify.yml", ".github/workflows/verify.yml"),
        }
        for name, (changed_path, expected) in cases.items():
            with self.subTest(case=name):
                code, out, err = self.run_scope(
                    "--watch",
                    ".github/workflows/verify.yml",
                    "--paths",
                    "docs/README.md",
                    changed_path,
                )
                self.assertEqual((code, out.splitlines(), err), (1, [expected], ""))

    def test_watch_glob_matches_only_its_folder(self):
        self.assertEqual(self.run_scope("--watch", "deploy/ci/**", "--paths", "deploy/ci/dast.toml")[0], 1)
        self.assertEqual(self.run_scope("--watch", "deploy/ci/**", "--paths", "deploy/ci-extra/dast.toml")[0], 0)

    def test_invalid_inputs_exit_two_fail_closed(self):
        for args in (
            ["--paths", "../escape"],
            ["--paths", "/abs/path"],
            ["--diff", "main", "HEAD"],
            ["--diff", "0" * 40, "0" * 40],
        ):
            with self.subTest(args=args):
                code, out, err = self.run_scope(*args)
                self.assertEqual((code, out), (2, ""))
                self.assertTrue(err.strip())

    def test_diff_mode_checks_only_pr_changes_and_fails_closed_on_errors(self):
        repo = self.folder / "repo"
        repo.mkdir()
        self.git(repo, "init", "-q")
        base0 = self.commit_tree(repo, ["README.md", "security/supply-chain/build-tools.toml"])
        base1 = self.commit_tree(repo, ["README.md", "security/supply-chain/build-tools.toml", "docs/other.md"], parents=(base0,))
        pr_unrelated = self.commit_tree(repo, ["README.md", "security/supply-chain/build-tools.toml", "crates/a.rs"], parents=(base0,))
        # Advance main with a pins change after branch point; unrelated PR still skips check-release.
        blob2 = self.git(repo, "hash-object", "-w", "--stdin", stdin=b"changed\n")
        idx = self.folder / "idx-base2"
        entries = (
            f"100644 {blob2}\tsecurity/supply-chain/build-tools.toml\0"
            f"100644 {blob2}\tREADME.md\0"
        ).encode("utf-8")
        self.git(repo, "update-index", "--add", "-z", "--index-info", stdin=entries, env={"GIT_INDEX_FILE": str(idx)})
        tree2 = self.git(repo, "write-tree", env={"GIT_INDEX_FILE": str(idx)})
        base2 = self.git(
            repo, "-c", "user.name=fixture", "-c", "user.email=fixture@example.test",
            "commit-tree", tree2, "-p", base1, "-m", "main pins bump",
        )
        pr_verify = self.commit_tree(repo, ["README.md", "security/supply-chain/build-tools.toml", ".github/workflows/verify.yml"], parents=(base0,))

        self.assertEqual(
            self.run_scope("--root", str(repo), "--watch", ".github/workflows/verify.yml", "--diff", base2, pr_unrelated),
            (0, "", ""),
        )
        code_verify, out_verify, _ = self.run_scope(
            "--root", str(repo), "--watch", ".github/workflows/verify.yml", "--diff", base1, pr_verify,
        )
        self.assertEqual((code_verify, out_verify.splitlines()), (1, [".github/workflows/verify.yml"]))

        pr_mod_pins = self.git(
            repo, "-c", "user.name=fixture", "-c", "user.email=fixture@example.test",
            "commit-tree", tree2, "-p", base0, "-m", "pr pins bump",
        )
        code_mod, out_mod, _ = self.run_scope(
            "--root", str(repo), "--watch", ".github/workflows/verify.yml", "--diff", base0, pr_mod_pins,
        )
        self.assertEqual((code_mod, out_mod.splitlines()), (1, ["security/supply-chain/build-tools.toml"]))

        self.assertEqual(self.run_scope("--root", str(repo), "--diff", "1" * 40, pr_unrelated)[0], 2)

        self.git(repo, "replace", base0, base1)
        self.assertEqual(self.run_scope("--root", str(repo), "--diff", base0, pr_unrelated)[0], 2)

    def test_workflows_gate_github_api_calls_on_pull_requests(self):
        scan_yml = (ROOT / ".github" / "workflows" / "scan.yml").read_text(encoding="utf-8")
        self.assertIn("zizmorcore/zizmor-action@", scan_yml)
        self.assertIn("online-audits: ${{ github.event_name == 'push' || github.event_name == 'schedule' || github.event_name == 'workflow_dispatch' }}", scan_yml)

        verify_yml = (ROOT / ".github" / "workflows" / "verify.yml").read_text(encoding="utf-8")
        self.assertIn("check_release: ${{ steps.plan.outputs.check_release }}", verify_yml)
        self.assertIn("release_check_scope.py", verify_yml)
        self.assertIn("--watch .github/workflows/verify.yml", verify_yml)
        self.assertIn("if: matrix.os == 'ubuntu-26.04' && (github.event_name != 'pull_request' || needs.plan.outputs.check_release == 'true')", verify_yml)


if __name__ == "__main__":
    unittest.main()

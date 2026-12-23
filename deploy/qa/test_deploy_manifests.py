# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: The Guardrails ADR Authors
"""Manifest, packaging, container, Helm, Terraform, and QA security tests for W5-2."""

import fnmatch
import inspect
import io
import json
import os
import pathlib
import plistlib
import re
import shutil
import subprocess
import sys
import tempfile
import tomllib
import unittest
import unittest.mock
import xml.etree.ElementTree as ET


ROOT = pathlib.Path(__file__).resolve().parents[2]
TEST_DIGEST = "sha256:1111111111111111111111111111111111111111111111111111111111111111"
CONSOLE_ORIGIN = "https://grdr.example.invalid"
SERVER_PUBLIC_URL = f"publicUrl={CONSOLE_ORIGIN}"
SERVER_HELM_VALUES = [
    "--set", "profile=ha",
    "--set", SERVER_PUBLIC_URL,
    "--set", "existingSecret=server-sec",
    "--set", "secrets.tlsExistingSecret=api-tls",
    "--set", "operator.tlsExistingSecret=ops-tls",
    "--set", "storage.database.existingSecret=db-sec",
    "--set", "networkPolicy.allowEgressNamespaces[0]=postgres",
]
BOOT_DEFAULTS = ROOT / "contracts/server-boot.toml"


def boot_keys() -> set[str]:
    """Dotted boot keys documented in the schema defaults table."""
    keys = set()
    for line in BOOT_DEFAULTS.read_text("utf-8").splitlines():
        parts = line.split()
        if len(parts) >= 3 and parts[0] == "#" and parts[2].startswith("GRDR_"):
            keys.add(parts[1])
    return keys


def flatten(table: dict, prefix: str = "") -> set[str]:
    out = set()
    for key, value in table.items():
        dotted = f"{prefix}{key}"
        if isinstance(value, dict):
            out |= flatten(value, f"{dotted}.")
        else:
            out.add(dotted)
    return out


def rendered_boot_file(rendered: str) -> dict:
    block = rendered.split("server.toml: |\n", 1)[1].split("\n---", 1)[0]
    lines = [line[4:] if line.startswith("    ") else line.strip() for line in block.splitlines()]
    return tomllib.loads("\n".join(lines))


def skip_rust_non_code(src: str, pos: int) -> int | None:
    """Return end index if pos starts a comment, string, raw string, or char literal."""
    n = len(src)
    ch = src[pos]
    nxt = src[pos + 1] if pos + 1 < n else ""
    if ch == "/" and nxt == "/":
        end = src.find("\n", pos + 2)
        return n if end == -1 else end
    if ch == "/" and nxt == "*":
        depth = 1
        k = pos + 2
        while k < n and depth > 0:
            if src[k : k + 2] == "/*":
                depth += 1
                k += 2
            elif src[k : k + 2] == "*/":
                depth -= 1
                k += 2
            else:
                k += 1
        return k
    if ch == '"':
        k = pos + 1
        while k < n:
            if src[k] == "\\":
                k += 2
            elif src[k] == '"':
                return k + 1
            else:
                k += 1
        return n
    if ch == "'" and pos + 1 < n:
        if src[pos + 1] == "\\":
            end = src.find("'", pos + 2, min(n, pos + 16))
            if end != -1 and "\n" not in src[pos:end]:
                return end + 1
        elif pos + 2 < n and src[pos + 2] == "'" and src[pos + 1] != "\n":
            return pos + 3
    if ch in ("r", "b", "c") and (pos == 0 or not (src[pos - 1].isalnum() or src[pos - 1] == "_")):
        raw_pos = pos + 1 if ch in ("b", "c") and nxt == "r" else pos
        if src[raw_pos] == "r":
            k = raw_pos + 1
            while k < n and src[k] == "#":
                k += 1
            if k < n and src[k] == '"':
                closing = '"' + ("#" * (k - raw_pos - 1))
                end = src.find(closing, k + 1)
                return n if end == -1 else end + len(closing)
    return None


def skip_cfg_test_item(src: str, start: int) -> int:
    """Advance past a #[cfg(test)] attribute and its annotated item."""
    n = len(src)
    j = start + len("#[cfg(test)]")
    while j < n and src[j] not in "{;":
        if src[j : j + 2] == "#[":
            attr_depth = 1
            j += 2
            while j < n and attr_depth > 0:
                skipped = skip_rust_non_code(src, j)
                if skipped is not None:
                    j = skipped
                    continue
                if src[j] == "[":
                    attr_depth += 1
                elif src[j] == "]":
                    attr_depth -= 1
                j += 1
            continue
        skipped = skip_rust_non_code(src, j)
        j = skipped if skipped is not None else j + 1
    if j >= n:
        return n
    if src[j] == ";":
        return j + 1
    depth = 1
    k = j + 1
    while k < n and depth > 0:
        skipped = skip_rust_non_code(src, k)
        if skipped is not None:
            k = skipped
            continue
        if src[k] == "{":
            depth += 1
        elif src[k] == "}":
            depth -= 1
        k += 1
    return k


def strip_rust_comments_and_cfg_tests(src: str) -> str:
    """Return Rust source with comments and #[cfg(test)] items removed."""
    out: list[str] = []
    i = 0
    n = len(src)
    while i < n:
        if src.startswith("#[cfg(test)]", i):
            i = skip_cfg_test_item(src, i)
            continue
        if src[i : i + 2] in ("//", "/*"):
            i = skip_rust_non_code(src, i) or n
            continue
        skipped = skip_rust_non_code(src, i)
        if skipped is not None:
            out.append(src[i:skipped])
            i = skipped
            continue
        out.append(src[i])
        i += 1
    return "".join(out)


def parse_dockerignore_rules(text: str) -> list[tuple[bool, str]]:
    rules: list[tuple[bool, str]] = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        negated = line.startswith("!")
        pat = (line[1:] if negated else line).strip().strip("/")
        if pat:
            rules.append((negated, pat))
    return rules


def dockerignore_includes(rules: list[tuple[bool, str]], rel_path: str) -> bool:
    included = True
    parts = rel_path.split("/")
    prefixes = ["/".join(parts[: idx + 1]) for idx in range(len(parts))]
    for negated, pat in rules:
        if pat == "*":
            matched = True
        elif pat.startswith("**/"):
            sub = pat[3:]
            matched = any(
                prefix == sub
                or prefix.endswith("/" + sub)
                or fnmatch.fnmatchcase(prefix, pat)
                or fnmatch.fnmatchcase(prefix.rsplit("/", 1)[-1], sub)
                for prefix in prefixes
            )
        else:
            matched = (
                rel_path == pat
                or rel_path.startswith(pat + "/")
                or fnmatch.fnmatchcase(rel_path, pat)
            )
        if matched:
            included = negated
    return included


class DeployManifestTests(unittest.TestCase):
    def test_daemon_manifests_reject_forbidden_protected_flags_and_align_permissions(self) -> None:
        systemd_daemon = (ROOT / "deploy/packaging/systemd/grdr-daemon.service").read_text("utf-8")
        exec_line = next(ln for ln in systemd_daemon.splitlines() if ln.startswith("ExecStart="))
        self.assertIn("--profile protected", exec_line)
        for bad in ("--data-dir", "--state-dir", "--bind", "--service"):
            self.assertNotIn(bad, exec_line)
        self.assertIn("User=root", systemd_daemon)
        self.assertIn("ConfigurationDirectoryMode=0750", systemd_daemon)
        self.assertIn("ReadWritePaths=/var/lib/grdr /run/guardrails", systemd_daemon)

        decide_sock = (ROOT / "deploy/packaging/systemd/grdr-decide.socket").read_text("utf-8")
        local_sock = (ROOT / "deploy/packaging/systemd/grdr-local.socket").read_text("utf-8")
        self.assertIn("ListenStream=/run/guardrails/decide.sock", decide_sock)
        self.assertIn("SocketMode=0666", decide_sock)
        self.assertIn("SocketUser=root", decide_sock)
        self.assertIn("SocketGroup=root", decide_sock)
        self.assertIn("ListenStream=/run/guardrails/local.sock", local_sock)
        self.assertIn("SocketMode=0660", local_sock)
        self.assertIn("SocketGroup=grdr", local_sock)

        launchd_daemon = plistlib.loads(
            (ROOT / "deploy/packaging/launchd/com.guardrailshq.grdr.daemon.plist").read_bytes()
        )
        self.assertEqual(
            launchd_daemon["ProgramArguments"],
            ["/Library/Application Support/grdr/bin/grdr-daemon", "--profile", "protected"],
        )
        self.assertIn("decide", launchd_daemon["Sockets"])
        self.assertIn("local", launchd_daemon["Sockets"])
        self.assertEqual(launchd_daemon["Sockets"]["decide"]["SockPathMode"], 0o666)
        self.assertEqual(launchd_daemon["Sockets"]["local"]["SockPathMode"], 0o660)
        self.assertEqual(launchd_daemon["Sockets"]["local"]["SockPathGroup"], 80)

        win_svc = json.loads((ROOT / "deploy/packaging/windows/grdr-services.json").read_text("utf-8"))
        brand = tomllib.loads((ROOT / "contracts/interface/brand/brand.toml").read_text("utf-8"))
        os_id = brand["os_identity"]
        self.assertEqual(win_svc["pipes"]["decide"], r"\\.\pipe\grdr-protected-decide")
        self.assertEqual(win_svc["pipes"]["local"], r"\\.\pipe\grdr-protected-local")
        self.assertNotIn("child_workers", win_svc)
        by_role = {s["role"]: s for s in win_svc["services"]}
        self.assertEqual(set(by_role), {"daemon"})
        self.assertEqual(by_role["daemon"]["brand_key"], "windows_daemon_service")
        self.assertEqual(by_role["daemon"]["args"], ["--service", "--profile", "protected"])
        self.assertEqual(by_role["daemon"]["account_kind"], "local_system")
        self.assertEqual(by_role["daemon"]["start_type"], "auto")
        self.assertEqual(by_role["daemon"]["sid_type"], "unrestricted")
        self.assertFalse(by_role["daemon"]["outbound_network"])
        for retired in ("engine", "uplink", "proxy"):
            self.assertNotIn(f"windows_{retired}_service", os_id)

    def test_every_daemon_launch_definition_leaves_enrolment_to_the_record(self) -> None:
        brand = tomllib.loads((ROOT / "contracts/interface/brand/brand.toml").read_text("utf-8"))
        namespace = brand["identity"]["namespace"]
        windows_data_dir = brand["os_identity"]["windows_data_dir"]

        launch_definitions = (
            "deploy/packaging/systemd/grdr-daemon.service",
            "deploy/packaging/launchd/com.guardrailshq.grdr.daemon.plist",
            "deploy/packaging/windows/grdr-services.json",
            "deploy/packaging/wix/Package.wxs",
            "deploy/helm/grdr-node-sensor/templates/daemonset.yaml",
        )
        helm_chart = "deploy/helm/grdr-node-sensor/templates/daemonset.yaml"
        for rel in launch_definitions:
            text = (ROOT / rel).read_text("utf-8")
            flags = ["--uplink-bin", "--server", "--spki-pin", "--deployment-id"]
            if rel != helm_chart:
                flags.append("--pinned-key")
            for flag in flags:
                self.assertNotIn(flag, text, f"{rel} hands the daemon {flag}")

        helm_text = (ROOT / helm_chart).read_text("utf-8")
        helm_lines = helm_text.splitlines()
        for idx, line in enumerate(helm_lines):
            if "--pinned-key" not in line:
                continue
            self.assertEqual(line.strip(), '- "--pinned-key"', f"{helm_chart}:{idx + 1}")
            prev_line = helm_lines[idx - 1].strip() if idx > 0 else ""
            next_line = helm_lines[idx + 1].strip() if idx + 1 < len(helm_lines) else ""
            is_values_pinned_key = (
                prev_line == "{{- range .Values.server.pinnedKeys }}"
                and next_line == "- {{ . | quote }}"
            )
            is_kernel_object_key = (
                prev_line == "{{- if .Values.daemonset.kernelObject.path }}"
                and "kernel-object:grdr-kernel-object-manifest=" in next_line
                and ".Values.daemonset.kernelObject.manifestPublicKey" in next_line
            )
            self.assertTrue(
                is_values_pinned_key or is_kernel_object_key,
                f"{helm_chart}:{idx + 1} passes unexpected --pinned-key: {prev_line} | {next_line}",
            )

        helm_args = re.search(r'args:\n((?:\s+- "[^"]+"\n)+)', helm_text)
        self.assertIsNotNone(helm_args)
        self.assertEqual(re.findall(r'"([^"]+)"', helm_args.group(1)), ["--profile", "protected"])

        win_svc = json.loads((ROOT / "deploy/packaging/windows/grdr-services.json").read_text("utf-8"))
        os_id = brand["os_identity"]
        expected_roles = ["daemon"]
        self.assertEqual([s["role"] for s in win_svc["services"]], expected_roles)
        wxs_tree = ET.parse(ROOT / "deploy/packaging/wix/Package.wxs")
        ns = {"w": "http://wixtoolset.org/schemas/v4/wxs"}
        wxs_text = (ROOT / "deploy/packaging/wix/Package.wxs").read_text("utf-8")
        for svc_literal in (os_id["windows_daemon_service"], "grdr-engine", "grdr-uplink", "grdr-proxy"):
            self.assertIsNone(
                re.search(rf'(?:Name|Account|User|ServiceSid)\s*=\s*"[^"]*{re.escape(svc_literal)}', wxs_text),
                f"Package.wxs must not hardcode {svc_literal}",
            )
        for literal in ("LocalSystem", "NT SERVICE\\", '"unrestricted"', '"restricted"'):
            self.assertNotIn(literal, wxs_text, f"Package.wxs must not hardcode {literal}")

        self.assertIn("grdr-services.wxi", wxs_text)
        self.assertIn("grdr-uplink.exe", wxs_text)

        data_dir = wxs_tree.find(".//w:Directory[@Id='DataDir']", ns)
        self.assertEqual(data_dir.attrib["Name"], "$(var.WindowsDataDir)")
        self.assertEqual(data_dir.find("w:Directory", ns).attrib["Name"], "state")
        self.assertEqual(win_svc["data_dir"], rf"C:\ProgramData\{windows_data_dir}")

        systemd_daemon = (ROOT / "deploy/packaging/systemd/grdr-daemon.service").read_text("utf-8")
        self.assertIn(f"StateDirectory={namespace}\n", systemd_daemon)
        self.assertIn(f"ReadWritePaths=/var/lib/{namespace} ", systemd_daemon)
        for pkg in ("deb", "rpm"):
            nfpm_txt = (ROOT / f"deploy/packaging/{pkg}/nfpm.yaml").read_text("utf-8")
            self.assertIn(f'dst: "/var/lib/{namespace}"', nfpm_txt)
            self.assertIn(f"/var/lib/{namespace} root root", (ROOT / f"deploy/packaging/{pkg}/scripts/postinstall.sh").read_text("utf-8"))

        launchd_daemon = plistlib.loads(
            (ROOT / "deploy/packaging/launchd/com.guardrailshq.grdr.daemon.plist").read_bytes()
        )
        self.assertEqual(launchd_daemon["WorkingDirectory"], f"/Library/Application Support/{namespace}")

    def test_server_manifests_isolate_dedicated_service_accounts(self) -> None:
        systemd_srv = (ROOT / "deploy/packaging/systemd/grdr-server.service").read_text("utf-8")
        self.assertIn("User=grdr-server", systemd_srv)
        self.assertIn("Group=grdr-server", systemd_srv)
        self.assertNotIn("EnvironmentFile", systemd_srv)
        self.assertIn("Environment=GRDR_CONFIG=/etc/grdr-server/server.toml", systemd_srv)
        self.assertIn("ConfigurationDirectory=grdr-server", systemd_srv)
        self.assertIn("ConfigurationDirectoryMode=0750", systemd_srv)
        for flag in ("--data-dir", "--bind", "--operator-bind", "--web-dir", "--profile"):
            self.assertNotIn(flag, systemd_srv)
        pkg_boot = tomllib.loads((ROOT / "deploy/packaging/systemd/server.toml").read_text("utf-8"))
        self.assertEqual(pkg_boot["server"]["data_dir"], "/var/lib/grdr-server")
        self.assertEqual(pkg_boot["server"]["operator"]["web_dir"], "/usr/share/grdr/operator-web")
        self.assertLessEqual(flatten(pkg_boot), boot_keys())

        launchd_srv = plistlib.loads(
            (ROOT / "deploy/packaging/launchd/com.guardrailshq.grdr.server.plist").read_bytes()
        )
        args = launchd_srv["ProgramArguments"]
        self.assertIn("--operator-bind", args)
        self.assertIn("127.0.0.1:44444", args)
        self.assertIn("--operator-web-dir", args)
        self.assertIn("/usr/local/share/grdr/operator-web", args)
        self.assertEqual(launchd_srv["StandardOutPath"], "/Library/Logs/grdr/server/server.log")

        macos_post = (ROOT / "deploy/packaging/macos-pkg/scripts/postinstall").read_text("utf-8")
        self.assertIn("refuse_if_symlink", macos_post)
        self.assertIn("_grdr-server", macos_post)

    def test_wix_and_nfpm_harden_binaries_acls_and_scripts(self) -> None:
        import subprocess
        import tempfile

        brand = tomllib.loads((ROOT / "contracts/interface/brand/brand.toml").read_text("utf-8"))
        os_id = brand["os_identity"]
        win_svc = json.loads((ROOT / "deploy/packaging/windows/grdr-services.json").read_text("utf-8"))

        wxs_text = (ROOT / "deploy/packaging/wix/Package.wxs").read_text("utf-8")
        self.assertIn("ServerRdsh", wxs_text)
        self.assertIn('Id="StateDir"', wxs_text)
        for inc in (
            "grdr-services.wxi",
            "core-installdir-aces.wxi",
            "core-datadir-aces.wxi",
            "core-statedir-aces.wxi",
            "daemon-service-aces.wxi",
        ):
            self.assertIn(inc, wxs_text, f"Package.wxs missing generated include {inc}")
        for retired in (
            "proxy-datadir-aces.wxi",
            "engine-service-aces.wxi",
            "uplink-service-aces.wxi",
            "proxy-service-aces.wxi",
            "worker-service-aces.wxi",
        ):
            self.assertNotIn(retired, wxs_text)

        wxs_tree = ET.parse(ROOT / "deploy/packaging/wix/Package.wxs")
        ns = {
            "w": "http://wixtoolset.org/schemas/v4/wxs",
            "util": "http://wixtoolset.org/schemas/v4/wxs/util",
        }
        pkg_el = wxs_tree.find("w:Package", ns)
        self.assertEqual(pkg_el.attrib["Name"], "$(var.ProductName)")
        self.assertEqual(pkg_el.attrib["Manufacturer"], "$(var.Manufacturer)")
        self.assertEqual(pkg_el.attrib["UpgradeCode"], "$(var.WindowsMsiUpgradeCode)")
        install_dir = wxs_tree.find(".//w:Directory[@Id='INSTALLDIR']", ns)
        self.assertEqual(install_dir.attrib["Name"], "$(var.WindowsProgramDir)")
        svc_installs = wxs_tree.findall(".//w:ServiceInstall", ns)
        self.assertEqual(
            [el.attrib["Name"] for el in svc_installs],
            [f"$(var.{s['var_prefix']}ServiceName)" for s in win_svc["services"]],
        )
        for svc, install in zip(win_svc["services"], svc_installs):
            prefix = svc["var_prefix"]
            self.assertEqual(install.attrib["Start"], f"$(var.{prefix}StartType)")
            self.assertEqual(install.attrib["Account"], f"$(var.{prefix}Account)")
            self.assertEqual(install.attrib["Arguments"], f"$(var.{prefix}MsiArgs)")
            sid_cfg = install.find("w:ServiceConfig", ns)
            self.assertIsNotNone(sid_cfg, f"{install.attrib['Id']} missing ServiceConfig ServiceSid")
            self.assertEqual(sid_cfg.attrib["ServiceSid"], f"$(var.{prefix}SidType)")
            self.assertEqual(sid_cfg.attrib["OnInstall"], "yes")
            self.assertEqual(sid_cfg.attrib["OnReinstall"], "yes")

        control = wxs_tree.find(".//w:ServiceControl[@Id='GrdrDaemonCtrl']", ns)
        self.assertEqual(control.attrib["Name"], "$(var.DaemonServiceName)")
        uninstall_seq = wxs_tree.find(".//w:InstallExecuteSequence/w:Custom[@Action='GrdrUninstall']", ns)
        self.assertIsNotNone(uninstall_seq)
        self.assertEqual(uninstall_seq.attrib.get("After"), "StopServices")
        self.assertNotIn("Before", uninstall_seq.attrib)
        uninstall_manifest = tomllib.loads((ROOT / "deploy/packaging/uninstall.toml").read_text("utf-8"))
        mac_cfg = uninstall_manifest["macos"]
        self.assertGreater(mac_cfg["service_stop_timeout_ms"], 0)
        self.assertGreater(mac_cfg["service_stop_poll_ms"], 0)
        self.assertLessEqual(mac_cfg["service_stop_poll_ms"], mac_cfg["service_stop_timeout_ms"])
        win_cfg = uninstall_manifest["windows"]
        self.assertEqual(
            win_cfg["services"],
            [os_id[s["brand_key"]] for s in win_svc["services"]],
        )
        self.assertGreater(win_cfg["service_stop_timeout_ms"], 0)
        self.assertGreater(win_cfg["service_stop_poll_ms"], 0)
        self.assertLessEqual(win_cfg["service_stop_poll_ms"], win_cfg["service_stop_timeout_ms"])
        recovery = svc_installs[0].find("util:ServiceConfig", ns)
        self.assertEqual(
            [recovery.attrib[f"{attempt}FailureActionType"] for attempt in ("First", "Second", "Third")],
            ["restart", "restart", "none"],
        )

        path_env = wxs_tree.find(".//w:Environment[@Id='GrdrMachinePath']", ns)
        self.assertIsNotNone(path_env)
        self.assertEqual(path_env.attrib["Name"], "PATH")
        self.assertEqual(path_env.attrib["Value"], "[BinDir]")
        self.assertEqual(path_env.attrib["System"], "yes")
        self.assertEqual(path_env.attrib["Part"], "last")
        self.assertEqual(path_env.attrib["Permanent"], "no")
        self.assertEqual(path_env.attrib["Action"], "set")

        with tempfile.TemporaryDirectory() as tmpdir:
            subprocess.run(
                [
                    "node",
                    str(ROOT / "deploy/packaging/wix/generate-services-wxi.mjs"),
                    "--platform",
                    "x64",
                    "--out-dir",
                    tmpdir,
                ],
                check=True,
                capture_output=True,
                text=True,
            )
            wxi_text = (pathlib.Path(tmpdir) / "grdr-services.wxi").read_text("utf-8")
            flat_defines = {
                k: (v1 or v2)
                for k, v1, v2 in re.findall(
                    r'<\?define\s+(\w+)\s*=\s*(?:"([^"]*)"|\'([^\']*)\')\s*\?>', wxi_text
                )
            }
            self.assertEqual(flat_defines["ProductName"], brand["identity"]["product_name"])
            self.assertEqual(flat_defines["ProductShortName"], brand["identity"]["short_name"])
            self.assertEqual(flat_defines["Manufacturer"], brand["identity"]["publisher"])
            self.assertEqual(flat_defines["WindowsMsiUpgradeCode"], os_id["windows_msi_upgrade_code"])
            self.assertEqual(flat_defines["WindowsProgramDir"], os_id["windows_program_dir"])
            self.assertEqual(flat_defines["WindowsDataDir"], os_id["windows_data_dir"])
            self.assertEqual(flat_defines["WindowsProductRegistryKey"], r"SOFTWARE\GuardrailsADR")
            self.assertEqual(
                flat_defines["WindowsWslPluginRegistryKey"],
                win_svc["wsl_plugin"]["registry_key"].removeprefix("HKLM\\"),
            )
            self.assertEqual(flat_defines["WindowsWslPluginDll"], win_svc["wsl_plugin"]["dll_name"])
            self.assertEqual(flat_defines["WindowsWslPluginName"], win_svc["wsl_plugin"]["name"])
            self.assertEqual(flat_defines["WindowsAmsiProviderDll"], win_svc["amsi_provider"]["dll_name"])
            self.assertEqual(flat_defines["WindowsAmsiProviderClsid"], win_svc["amsi_provider"]["clsid"].upper())
            self.assertEqual(flat_defines["WindowsAmsiDisplayName"], brand["windows_display"]["amsi_display_name"])
            self.assertEqual(
                flat_defines["WindowsAmsiStateRegistryKey"],
                rf"SOFTWARE\{brand['identity']['product_name']}\Amsi",
            )
            self.assertEqual(flat_defines["WindowsWslGuestInstallDir"], os_id["windows_wsl_guest_install_dir"])
            self.assertEqual(flat_defines["WindowsWslGuestFile"], os_id["windows_wsl_guest_path"].rsplit("/", 1)[1])
            self.assertEqual(flat_defines["WslGuestPackage"], win_svc["wsl_guest"]["package"])
            self.assertEqual(flat_defines["WslGuestTarget"], win_svc["wsl_guest"]["targets"]["x64"])
            self.assertEqual(flat_defines["WindowsTrayRunName"], "GuardrailsADRTray")
            for svc in win_svc["services"]:
                p = svc["var_prefix"]
                svc_name = os_id[svc["brand_key"]]
                self.assertEqual(flat_defines[f"{p}ServiceName"], svc_name)
                expected_account = "LocalSystem" if svc["account_kind"] == "local_system" else rf"NT SERVICE\{svc_name}"
                self.assertEqual(flat_defines[f"{p}Account"], expected_account)
                self.assertEqual(flat_defines[f"{p}StartType"], svc["start_type"])
                self.assertEqual(flat_defines[f"{p}SidType"], svc["sid_type"])
                self.assertNotIn("--data-dir", flat_defines[f"{p}MsiArgs"])
                self.assertNotIn("[DataDir].", flat_defines[f"{p}MsiArgs"])
            self.assertEqual(flat_defines["DaemonMsiArgs"], "--service --profile protected")

            install_aces = ET.parse(pathlib.Path(tmpdir) / "core-installdir-aces.wxi").findall("util:PermissionEx", ns)
            self.assertEqual(
                {(el.get("Domain"), el.get("User")) for el in install_aces},
                {
                    ("NT SERVICE", os_id["windows_daemon_service"]),
                    (None, "ALL APPLICATION PACKAGES"),
                },
            )
            for ace in install_aces:
                self.assertEqual(ace.get("Read"), "yes")
                self.assertEqual(ace.get("GenericExecute"), "yes")
                self.assertEqual(ace.get("Traverse"), "yes")

            data_aces = ET.parse(pathlib.Path(tmpdir) / "core-datadir-aces.wxi").findall("util:PermissionEx", ns)
            self.assertEqual({el.attrib["User"] for el in data_aces}, {os_id["windows_daemon_service"]})
            state_aces = ET.parse(pathlib.Path(tmpdir) / "core-statedir-aces.wxi").findall("util:PermissionEx", ns)
            self.assertEqual({el.attrib["User"] for el in state_aces}, {os_id["windows_daemon_service"]})
            self.assertFalse((pathlib.Path(tmpdir) / "proxy-datadir-aces.wxi").exists())
            for svc in win_svc["services"]:
                svc_aces = ET.parse(pathlib.Path(tmpdir) / f"{svc['role']}-service-aces.wxi").findall("util:PermissionEx", ns)
                self.assertGreaterEqual(len(svc_aces), 2, f"{svc['role']}-service-aces.wxi must have ACEs")

        self.assertEqual(
            wxs_tree.findall(".//w:Permission", ns),
            [],
            "Package.wxs must use PermissionEx (MsiLockPermissionsEx) instead of LockPermissions",
        )
        install_sddl = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)(A;OICI;0x1200a9;;;AC)(A;OICI;0x1200a9;;;S-1-15-2-2)"
        data_sddl = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"
        for comp_id, expected_sddl in (
            ("InstallDirSecurity", install_sddl),
            ("BinDirSecurity", install_sddl),
            ("WslGuest", install_sddl),
            ("DataDirSecurity", data_sddl),
            ("StateDirSecurity", data_sddl),
        ):
            perm = wxs_tree.find(f".//w:Component[@Id='{comp_id}']/w:CreateFolder/w:PermissionEx", ns)
            self.assertIsNotNone(perm, f"missing PermissionEx on {comp_id}")
            self.assertEqual(perm.attrib["Sddl"], expected_sddl, comp_id)

        wxs_sources = {el.attrib["Source"] for el in wxs_tree.findall(".//w:File", ns)}
        for exe in (
            r"$(var.BinDir)\grdr.exe",
            r"$(var.BinDir)\grdr-daemon.exe",
            r"$(var.BinDir)\grdr-engine.exe",
            r"$(var.BinDir)\grdr-uplink.exe",
            r"$(var.BinDir)\grdr-hook.exe",
            r"$(var.BinDir)\grdr-updater.exe",
            r"$(var.BinDir)\grdr-run.exe",
            r"$(var.BinDir)\grdr-mcp.exe",
            r"$(var.BinDir)\grdr-acp.exe",
            r"$(var.BinDir)\grdr-approve.exe",
            r"$(var.BinDir)\grdr-infer.exe",
            r"$(var.BinDir)\grdr-proxy.exe",
            r"$(var.BinDir)\grdr-tray.exe",
            r"$(var.TufProjectRoot)",
        ):
            self.assertIn(exe, wxs_sources)
        wixproj = (ROOT / "deploy/packaging/wix/Package.wixproj").read_text("utf-8")
        self.assertIn(r"TufProjectRoot=$(MSBuildThisFileDirectory)..\..\release\tuf\1.root.json", wixproj)
        self.assertIn('Name="project-root.json"', wxs_text)

        expected_bins = (
            "grdr",
            "grdr-daemon",
            "grdr-engine",
            "grdr-hook",
            "grdr-uplink",
            "grdr-updater",
            "grdr-proxy",
            "grdr-run",
            "grdr-mcp",
            "grdr-acp",
            "grdr-approve",
            "grdr-tray",
            "grdr-infer",
        )
        sys_grdr = (ROOT / "deploy/packaging/systemd/sysusers.d/grdr.conf").read_text("utf-8")
        self.assertIn("u grdr 65532", sys_grdr)
        self.assertIn("u grdr-engine", sys_grdr)
        self.assertIn("u grdr-uplink", sys_grdr)
        self.assertNotIn("grdr-server", sys_grdr)

        sys_srv = (ROOT / "deploy/packaging/systemd/sysusers.d/grdr-server.conf").read_text("utf-8")
        self.assertIn("u grdr-server", sys_srv)
        self.assertNotIn("grdr-engine", sys_srv)

        for pkg in ("deb", "rpm"):
            nfpm_txt = (ROOT / f"deploy/packaging/{pkg}/nfpm.yaml").read_text("utf-8")
            for b in expected_bins:
                self.assertIn(f"${{GRDR_BIN_DIR}}/{b}", nfpm_txt)
            self.assertIn('src: "deploy/release/tuf/1.root.json"', nfpm_txt)
            self.assertIn('dst: "/etc/grdr/project-root.json"', nfpm_txt)
            self.assertIn("/var/lib/grdr", nfpm_txt)
            self.assertIn("owner: root", nfpm_txt)
            self.assertNotIn("owner: grdr", nfpm_txt)

            srv_txt = (ROOT / f"deploy/packaging/{pkg}/nfpm-server.yaml").read_text("utf-8")
            self.assertIn("${GRDR_BIN_DIR}/grdr-server", srv_txt)
            self.assertIn("sysusers.d/grdr-server.conf", srv_txt)
            self.assertNotIn("sysusers.d/grdr.conf", srv_txt)
            self.assertIn("/usr/share/grdr/operator-web", srv_txt)
            self.assertIn("/etc/grdr-server", srv_txt)
            self.assertIn("owner: grdr-server", srv_txt)
            self.assertIn("postinstall-server.sh", srv_txt)
            self.assertIn('dst: "/etc/grdr-server/server.toml"', srv_txt)
            self.assertIn("type: config|noreplace", srv_txt)

            for script in ("postinstall.sh", "postinstall-server.sh"):
                post_txt = (ROOT / f"deploy/packaging/{pkg}/scripts/{script}").read_text("utf-8")
                self.assertNotIn("chown -R", post_txt)
                self.assertIn("if [ -L", post_txt)
            ep_post = (ROOT / f"deploy/packaging/{pkg}/scripts/postinstall.sh").read_text("utf-8")
            self.assertIn("/etc/grdr/project-root.json", ep_post)
            srv_post = (ROOT / f"deploy/packaging/{pkg}/scripts/postinstall-server.sh").read_text("utf-8")
            self.assertIn("/usr/lib/sysusers.d/grdr-server.conf", srv_post)
            self.assertNotIn("/usr/lib/sysusers.d/grdr.conf", srv_post)
            for script in ("preremove.sh", "preremove-server.sh"):
                pre_txt = (ROOT / f"deploy/packaging/{pkg}/scripts/{script}").read_text("utf-8")
                self.assertIn("|| true", pre_txt)
        macos_ep_post = (ROOT / "deploy/packaging/macos-pkg/scripts/postinstall").read_text("utf-8")
        self.assertIn("/Library/Application Support/grdr/project-root.json", macos_ep_post)
        pkg_tools_txt = (ROOT / "deploy/packaging/package_tools.py").read_text("utf-8")
        self.assertIn("project-root.json", pkg_tools_txt)
        self.assertIn("1.root.json", pkg_tools_txt)

    def test_wix_generator_handles_dollar_sid_types_order_and_service_dacls(self) -> None:
        import subprocess
        import tempfile

        gen_src = (ROOT / "deploy/packaging/wix/generate-services-wxi.mjs").read_text("utf-8")
        for match in re.finditer(r"`([^`\\]|\\.)*`", gen_src):
            self.assertNotIn("<", match.group(0), "avoid XML tags inside JS template literals (Semgrep)")

        ns = {"util": "http://wixtoolset.org/schemas/v4/wxs/util"}
        custom_brand = """
schema = "grdr.brand.v1alpha1"
[__proto__]
polluted = "nope"
[identity]
__proto__ = "polluted"
constructor = "polluted"
prototype = "polluted"
product_name = "Acme & Guard (ADR)"
short_name = "Acme"
publisher = "Acme$(Corp)"
[os_identity]
__proto__ = "polluted"
windows_daemon_service = "acme-daemon"
windows_engine_service = "acme-engine"
windows_uplink_service = "acme-uplink"
windows_program_dir = "Acme$Dir"
windows_data_dir = "acme"
windows_msi_upgrade_code = "11111111-2222-3333-4444-555555555555"
windows_wsl_guest_path = "/mnt/wsl/acme-guest/acme-wsl-guest"
windows_wsl_guest_install_dir = "acme-guest"
[windows_display]
amsi_display_name = "Acme AMSI Provider"
"""
        custom_services = {
            "schema": "grdr.windows.services.v1alpha1",
            "wsl_plugin": {
                "name": "acme-wsl",
                "dll_name": "acme-wsl.dll",
                "registry_key": r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Lxss\Plugins",
            },
            "wsl_guest": {
                "package": "acme-wsl-guest",
                "targets": {"x64": "x86_64-unknown-linux-musl", "arm64": "aarch64-unknown-linux-musl"},
            },
            "amsi_provider": {
                "dll_name": "acme_amsi.dll",
                "clsid": "{11111111-2222-3333-4444-555555555555}",
            },
            "services": [
                {
                    "role": "uplink",
                    "var_prefix": "Uplink",
                    "brand_key": "windows_uplink_service",
                    "feature": "Core",
                    "display_name": "Uplink",
                    "description": "Uplink $(Bin)",
                    "account_kind": "local_service",
                    "start_type": "demand",
                    "sid_type": "restricted",
                    "dir_acls": {"DataDir": "read"},
                    "service_dacl": {
                        "allow_system": False,
                        "allow_administrators": False,
                        "allow_service_sid_query": True,
                        "allow_daemon_service_sid": True,
                    },
                },
                {
                    "role": "engine",
                    "var_prefix": "Engine",
                    "brand_key": "windows_engine_service",
                    "feature": "Core",
                    "display_name": "Engine",
                    "description": "Engine",
                    "account_kind": "local_service",
                    "start_type": "demand",
                    "sid_type": "none",
                    "dir_acls": {"StateDir": "read"},
                    "service_dacl": {
                        "allow_system": True,
                        "allow_administrators": True,
                        "allow_service_sid_query": False,
                        "allow_daemon_service_sid": True,
                    },
                },
                {
                    "role": "daemon",
                    "var_prefix": "Daemon",
                    "brand_key": "windows_daemon_service",
                    "feature": "Core",
                    "display_name": "Daemon",
                    "description": "Daemon",
                    "account_kind": "local_system",
                    "start_type": "auto",
                    "sid_type": "none",
                    "dir_acls": {"DataDir": "generic_all"},
                    "service_dacl": {
                        "allow_system": True,
                        "allow_administrators": True,
                        "allow_service_sid_query": False,
                        "allow_daemon_service_sid": True,
                    },
                },
            ],
        }
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = pathlib.Path(tmpdir)
            brand_path = tmp / "brand.toml"
            services_path = tmp / "services.json"
            out_dir = tmp / "out"
            brand_path.write_text(custom_brand, encoding="utf-8")
            services_path.write_text(json.dumps(custom_services), encoding="utf-8")
            subprocess.run(
                [
                    "node",
                    str(ROOT / "deploy/packaging/wix/generate-services-wxi.mjs"),
                    "--brand",
                    str(brand_path),
                    "--services",
                    str(services_path),
                    "--platform",
                    "arm64",
                    "--out-dir",
                    str(out_dir),
                ],
                check=True,
                capture_output=True,
                text=True,
            )
            wxi_text = (out_dir / "grdr-services.wxi").read_text("utf-8")
            self.assertIn('<?define WslGuestTarget = "aarch64-unknown-linux-musl" ?>', wxi_text)
            self.assertIn('<?define WindowsWslGuestFile = "acme-wsl-guest" ?>', wxi_text)
            self.assertIn('<?define WindowsAmsiProviderDll = "acme_amsi.dll" ?>', wxi_text)
            self.assertIn('<?define WindowsAmsiProviderClsid = "{11111111-2222-3333-4444-555555555555}" ?>', wxi_text)
            self.assertIn('<?define WindowsAmsiDisplayName = "Acme AMSI Provider" ?>', wxi_text)
            self.assertIn('<?define WindowsAmsiStateRegistryKey = "SOFTWARE\\Acme & Guard (ADR)\\Amsi" ?>', wxi_text)
            for platform in ("ia64", "__proto__"):
                refused = subprocess.run(
                    [
                        "node",
                        str(ROOT / "deploy/packaging/wix/generate-services-wxi.mjs"),
                        "--brand",
                        str(brand_path),
                        "--services",
                        str(services_path),
                        "--platform",
                        platform,
                        "--out-dir",
                        str(tmp / "refused"),
                    ],
                    capture_output=True,
                    text=True,
                )
                self.assertNotEqual(refused.returncode, 0, platform)
                self.assertIn("wsl_guest.targets", refused.stderr)
            self.assertIn('<?define ProductName = "Acme & Guard (ADR)" ?>', wxi_text)
            self.assertIn('<?define Manufacturer = "Acme$$(Corp)" ?>', wxi_text)
            self.assertIn('<?define WindowsProgramDir = "Acme$$Dir" ?>', wxi_text)
            self.assertIn('<?define UplinkDescription = "Uplink $$(Bin)" ?>', wxi_text)

            core_data = ET.parse(out_dir / "core-datadir-aces.wxi").findall("util:PermissionEx", ns)
            self.assertEqual(
                [(el.get("Domain"), el.get("User")) for el in core_data],
                [("NT SERVICE", "acme-uplink"), (None, "SYSTEM")],
            )
            core_state = ET.parse(out_dir / "core-statedir-aces.wxi").findall("util:PermissionEx", ns)
            self.assertEqual(
                [(el.get("Domain"), el.get("User")) for el in core_state],
                [(None, r"NT AUTHORITY\LocalService")],
            )
            self.assertFalse((out_dir / "proxy-datadir-aces.wxi").exists())

            uplink_aces = ET.parse(out_dir / "uplink-service-aces.wxi").findall("util:PermissionEx", ns)
            self.assertEqual(
                [(el.get("Domain"), el.get("User"), el.get("ServiceQueryConfig"), el.get("GenericAll")) for el in uplink_aces],
                [
                    ("NT SERVICE", "acme-uplink", "yes", None),
                    ("NT SERVICE", "acme-daemon", None, "yes"),
                ],
            )
            daemon_aces = ET.parse(out_dir / "daemon-service-aces.wxi").findall("util:PermissionEx", ns)
            self.assertEqual(
                [(el.get("Domain"), el.get("User")) for el in daemon_aces],
                [(None, "SYSTEM"), (None, "Administrators"), ("NT SERVICE", "acme-daemon")],
            )

            gen_uri = (ROOT / "deploy/packaging/wix/generate-services-wxi.mjs").as_uri()
            probe = subprocess.run(
                [
                    "node",
                    "--input-type=module",
                    "-e",
                    (
                        f"import {{ generateIncludes }} from {json.dumps(gen_uri)};\n"
                        f"generateIncludes({json.dumps(str(brand_path))}, {json.dumps(str(services_path))}, {json.dumps(str(out_dir / 'inproc'))}, 'x64');\n"
                        "if (Object.prototype.polluted !== undefined) throw new Error('prototype polluted');\n"
                    ),
                ],
                check=True,
                capture_output=True,
                text=True,
            )
            self.assertEqual(probe.returncode, 0)

    def test_macos_mobileconfig_hardens_sysext_and_tcc_and_gates_vpn(self) -> None:
        raw_bytes = (
            ROOT / "deploy/packaging/macos-pkg/mobileconfig/com.guardrailshq.grdr.mobileconfig"
        ).read_bytes()
        raw_text = raw_bytes.decode("utf-8")
        self.assertNotIn("TEAMID0000", raw_text)
        self.assertNotIn("example.invalid", raw_text)

        profile = plistlib.loads(raw_bytes)
        payloads = profile["PayloadContent"]
        payload_types = {p["PayloadType"] for p in payloads}
        for req in (
            "com.guardrailshq.grdr",
            "com.apple.servicemanagement",
            "com.apple.system-extension-policy",
            "com.apple.webcontent-filter",
            "com.apple.TCC.configuration-profile-policy",
        ):
            self.assertIn(req, payload_types)
        self.assertNotIn("com.apple.dnsProxy.managed", payload_types)
        self.assertNotIn("com.apple.vpn.managed", payload_types)

        sysext = next(p for p in payloads if p["PayloadType"] == "com.apple.system-extension-policy")
        self.assertIs(sysext["AllowUserOverrides"], False)
        allowed_exts = sysext["AllowedSystemExtensions"]["__APPLE_TEAM_ID__"]
        self.assertEqual(
            allowed_exts,
            ["com.guardrailshq.grdr.esext", "com.guardrailshq.grdr.netext"],
        )

        wcf = next(p for p in payloads if p["PayloadType"] == "com.apple.webcontent-filter")
        self.assertEqual(wcf["FilterGrade"], "inspector")
        self.assertEqual(wcf["FilterDataProviderBundleIdentifier"], "com.guardrailshq.grdr.netext")

        tcc = next(p for p in payloads if p["PayloadType"] == "com.apple.TCC.configuration-profile-policy")
        for entries in tcc["Services"].values():
            for entry in entries:
                self.assertIn("CodeRequirement", entry)
                self.assertIn("__APPLE_TEAM_ID__", entry["CodeRequirement"])

        net_tpl = plistlib.loads(
            (
                ROOT
                / "deploy/packaging/macos-pkg/mobileconfig/com.guardrailshq.grdr.network-proxy.mobileconfig.template"
            ).read_bytes()
        )
        vpn = next(p for p in net_tpl["PayloadContent"] if p["PayloadType"] == "com.apple.vpn.managed")
        self.assertTrue(vpn["VendorConfig"]["TransparentProxy"])

    def test_web_builder_stages_copy_every_file_the_web_build_imports_from_outside_web(self) -> None:
        brand_ts = ROOT / "web/packages/ui/src/generated-brand.ts"
        imports = re.findall(r'from "([^"]+)"', brand_ts.read_text("utf-8"))
        outside = sorted(
            (brand_ts.parent / rel).resolve().relative_to(ROOT).as_posix()
            for rel in imports
            if not (brand_ts.parent / rel).resolve().is_relative_to(ROOT / "web")
        )
        self.assertTrue(outside, "generated-brand.ts imports the brand logos from contracts/")
        for rel in ("deploy/docker/Containerfile.server", "deploy/release/fips/Containerfile.server-fips", "deploy/qa/Dockerfile"):
            text = (ROOT / rel).read_text("utf-8")
            stage = text.split("AS web-builder", 1)[1].split("\nFROM ", 1)[0]
            build_at = stage.index("run build")
            sources = [
                line.split()[1].rstrip("/") + "/"
                for line in stage[:build_at].splitlines()
                if line.startswith("COPY ") and not line.startswith("COPY --")
            ]
            for path in outside:
                with self.subTest(file=rel, path=path):
                    self.assertTrue(any(path.startswith(src) for src in sources), sources)

    def test_containers_compose_and_helm_wire_isolation_and_hardening(self) -> None:
        cf_srv = (ROOT / "deploy/docker/Containerfile.server").read_text("utf-8")
        self.assertIn("COPY --from=web-builder /src/web/dist /rootfs/usr/share/grdr/web", cf_srv)
        self.assertIn(
            "COPY --from=web-builder /src/web/dist-operator /rootfs/usr/share/grdr/operator-web",
            cf_srv,
        )
        self.assertIn("EXPOSE 8443 44444", cf_srv)
        self.assertIn("ENV GRDR_CONFIG=/etc/grdr/server.toml", cf_srv)
        self.assertIn("deploy/docker/server.toml /etc/grdr/server.toml", cf_srv)
        self.assertNotIn("CMD [", cf_srv)
        image_boot = tomllib.loads((ROOT / "deploy/docker/server.toml").read_text("utf-8"))
        self.assertEqual(image_boot["server"]["data_dir"], "/var/lib/grdr")
        self.assertEqual(image_boot["server"]["api"]["listen"], "0.0.0.0:8443")
        self.assertEqual(image_boot["server"]["operator"]["listen"], "0.0.0.0:44444")
        self.assertEqual(image_boot["server"]["operator"]["web_dir"], "/usr/share/grdr/operator-web")
        self.assertLessEqual(flatten(image_boot), boot_keys())
        self.assertIn("/var/lib/grdr-objects", cf_srv)

        cf_srv_fips = (ROOT / "deploy/release/fips/Containerfile.server-fips").read_text("utf-8")
        self.assertIn("ENV GRDR_CONFIG=/etc/grdr/server.toml", cf_srv_fips)
        self.assertIn("deploy/docker/server.toml /etc/grdr/server.toml", cf_srv_fips)
        self.assertNotIn("CMD [", cf_srv_fips)

        cf_sensor = (ROOT / "deploy/docker/Containerfile.node-sensor").read_text("utf-8")
        self.assertIn("-p grdr-uplink", cf_sensor)
        self.assertIn("-p grdr-updater", cf_sensor)
        self.assertIn("-p grdr-run", cf_sensor)
        self.assertIn("--chown=0:0 /rootfs/run/guardrails /run/guardrails", cf_sensor)
        self.assertIn('CMD ["--profile", "user"', cf_sensor)

        compose_ha = (ROOT / "deploy/compose/ha.yml").read_text("utf-8")
        self.assertIn("GRDR_OBJECT_STORE_DIR: /var/lib/grdr-objects", compose_ha)
        self.assertIn("GRDR_OUTBOX_KEY_FILE: /run/secrets/grdr_outbox_key", compose_ha)
        self.assertIn("grdr_outbox_key:", compose_ha)
        self.assertEqual(compose_ha.count("GRDR_OBJECT_STORE_DIR:"), 1)
        self.assertEqual(compose_ha.count("environment: *grdr-server-environment"), 1)
        compose_embedded = (ROOT / "deploy/compose/embedded.yml").read_text("utf-8")
        for shape in (cf_srv, cf_srv_fips, compose_ha, compose_embedded):
            for repeated in ("GRDR_DATA_DIR", "--data-dir", "GRDR_SERVER_BIND", "GRDR_WEB_DIR"):
                self.assertNotIn(repeated, shape)
        self.assertNotIn("GRDR_OBJECT_STORE_DIR: /var/lib/grdr/objects", compose_ha)
        self.assertIn('uid: "70"', compose_ha)
        self.assertIn('gid: "70"', compose_ha)
        self.assertIn("mode: 0400", compose_ha)
        self.assertIn("  GRDR_OPERATOR_TOKEN: ${GRDR_OPERATOR_TOKEN:?", compose_ha)
        self.assertIn("grdr-server:", compose_ha)
        self.assertNotIn("grdr-server-2:", compose_ha)
        self.assertGreaterEqual(compose_ha.count("healthcheck:"), 3)

        for chart_np in (
            "deploy/helm/grdr-server/templates/networkpolicy.yaml",
            "deploy/helm/grdr-node-sensor/templates/networkpolicy.yaml",
        ):
            self.assertNotIn("169.0.0.0/8", (ROOT / chart_np).read_text("utf-8"))

        helm_bin = shutil.which("helm")
        if helm_bin is None:
            self.skipTest("helm CLI not available")

        srv_rendered = subprocess.check_output(
            [
                helm_bin,
                "template",
                "w5",
                "deploy/helm/grdr-server",
                "--set",
                f"image.digest={TEST_DIGEST}",
                *SERVER_HELM_VALUES,
                "--set",
                SERVER_PUBLIC_URL,
                "--set",
                "storage.objectStore.endpoint=https://s3.example.invalid",
                "--set",
                "storage.objectStore.bucket=grdr-data",
                "--set",
                "storage.objectStore.backupBucket=grdr-backup",
                "--set",
                "storage.objectStore.region=eu-central-1",
                "--set",
                "storage.objectStore.pathStyle=true",
                "--set",
                "storage.objectStore.dir= /var/lib/grdr-objects ",
            ],
            cwd=ROOT,
            text=True,
        )
        boot = rendered_boot_file(srv_rendered)
        self.assertLessEqual(flatten(boot), boot_keys())
        self.assertEqual(boot["server"]["profile"], "ha")
        self.assertEqual(boot["server"]["public_url"], CONSOLE_ORIGIN)
        self.assertNotIn("--public-url", srv_rendered)
        self.assertEqual(boot["server"]["operator"]["listen"], "0.0.0.0:44444")
        self.assertEqual(boot["server"]["management"]["listen"], "0.0.0.0:9091")
        self.assertRegex(srv_rendered, r"path: /livez\n +port: management")
        self.assertRegex(srv_rendered, r"path: /readyz\n +port: management")
        self.assertEqual(srv_rendered.count("mountPath: /etc/grdr/server.toml"), 3)
        self.assertIn("GRDR_SCHEMA_POSTGRES_DSN", srv_rendered)
        self.assertIn("key: migration-url", srv_rendered)
        self.assertIn("GRDR_OPERATOR_POSTGRES_DSN", srv_rendered)
        self.assertIn("key: operator-url", srv_rendered)
        self.assertEqual(boot["storage"]["outbox"]["key_file"], "/etc/grdr/secrets/outbox-key")
        self.assertEqual(srv_rendered.count("mountPath: /etc/grdr/secrets/outbox-key"), 2)
        self.assertNotIn("GRDR_OUTBOX_KEY_FILE", srv_rendered)
        self.assertEqual(boot["server"]["operator"]["web_dir"], "/usr/share/grdr/operator-web")
        self.assertNotIn("dir", boot["storage"]["object_store"])
        self.assertEqual(boot["storage"]["object_store"]["bucket"], "grdr-data")
        self.assertEqual(boot["storage"]["object_store"]["region"], "eu-central-1")
        self.assertIs(boot["storage"]["object_store"]["path_style"], True)
        self.assertEqual(srv_rendered.count("/var/lib/grdr\""), 1)
        self.assertNotIn("--data-dir", srv_rendered)
        self.assertNotIn("GRDR_DATA_DIR", srv_rendered)
        self.assertNotIn("GRDR_OBJECT_STORE_REGION", srv_rendered)
        self.assertIn("checksum/boot-config:", srv_rendered)
        self.assertIn("--strict", srv_rendered)
        self.assertIn("--check-pg-clock", srv_rendered)
        self.assertNotIn('dir = "/var/lib/grdr-objects"', srv_rendered)
        self.assertIn("memory: 256Mi", srv_rendered)
        self.assertIn("cpu: 250m", srv_rendered)
        self.assertIn("GRDR_OPERATOR_TOKEN", srv_rendered)
        self.assertEqual(boot["tls"]["cert_file"], "/etc/grdr/tls/console/tls.crt")
        self.assertEqual(boot["tls"]["operator_cert_file"], "/etc/grdr/tls/operator/tls.crt")
        for mount in (
            "/etc/grdr/tls/console/tls.crt",
            "/etc/grdr/tls/console/tls.key",
            "/etc/grdr/tls/operator/tls.crt",
            "/etc/grdr/tls/operator/tls.key",
        ):
            self.assertEqual(srv_rendered.count(f"mountPath: {mount}\n"), 2)
        self.assertEqual(srv_rendered.count("subPath: tls.crt\n"), 4)
        self.assertEqual(srv_rendered.count("subPath: tls.key\n"), 4)
        self.assertNotIn("mountPath: /etc/grdr/tls/console\n", srv_rendered)
        self.assertNotIn("mountPath: /etc/grdr/tls/operator\n", srv_rendered)
        self.assertEqual(boot["server"]["operator"]["host"], "w5-grdr-server-operator")
        self.assertIn("appProtocol: https", srv_rendered)
        self.assertNotIn("name: w5-grdr-server-metrics", srv_rendered)
        self.assertNotIn("containerPort: 9090", srv_rendered)
        self.assertNotIn("--object-store-path-style", srv_rendered)

        srv_metrics_rendered = subprocess.check_output(
            [
                helm_bin,
                "template",
                "w5",
                "deploy/helm/grdr-server",
                "--set",
                f"image.digest={TEST_DIGEST}",
                *SERVER_HELM_VALUES,
                "--set",
                SERVER_PUBLIC_URL,
                "--set",
                "metrics.enabled=true",
            ],
            cwd=ROOT,
            text=True,
        )
        self.assertIn("name: w5-grdr-server-metrics", srv_metrics_rendered)
        self.assertIn("containerPort: 9090", srv_metrics_rendered)
        self.assertIn("port: 9090", srv_metrics_rendered)

        srv_ca_rendered = subprocess.check_output(
            [
                helm_bin,
                "template",
                "w5-ca",
                "deploy/helm/grdr-server",
                "--set",
                f"image.digest={TEST_DIGEST}",
                *SERVER_HELM_VALUES,
                "--set",
                SERVER_PUBLIC_URL,
                "--set",
                "secrets.privateCAConfigMap=corp-ca",
            ],
            cwd=ROOT,
            text=True,
        )
        self.assertIn("mountPath: /etc/grdr/certs/ca.crt", srv_ca_rendered)
        self.assertIn("subPath: ca.crt", srv_ca_rendered)
        self.assertEqual(srv_ca_rendered.count("subPath: ca.crt"), 3)
        ca_boot = rendered_boot_file(srv_ca_rendered)
        self.assertLessEqual(flatten(ca_boot), boot_keys())
        self.assertEqual(ca_boot["tls"]["ca_file"], "/etc/grdr/certs/ca.crt")
        self.assertNotIn("--cert-file", srv_ca_rendered)

        srv_embedded_rendered = subprocess.check_output(
            [
                helm_bin,
                "template",
                "w5-emb",
                "deploy/helm/grdr-server",
                "--set",
                f"image.digest={TEST_DIGEST}",
                "--set",
                "profile=embedded",
                "--set",
                "operator.enabled=false",
                "--set",
                "existingSecret=server-sec",
                "--set",
                "secrets.tlsExistingSecret=api-tls",
                "--set",
                SERVER_PUBLIC_URL,
                "--set",
                "operator.listenPort=45123",
            ],
            cwd=ROOT,
            text=True,
        )
        emb_boot = rendered_boot_file(srv_embedded_rendered)
        self.assertLessEqual(flatten(emb_boot), boot_keys())
        self.assertNotIn("profile", emb_boot["server"])
        self.assertNotIn("storage", emb_boot)
        self.assertEqual(
            emb_boot["server"]["operator"],
            {"listen": "127.0.0.1:45123"},
        )

        common = [
            helm_bin, "template", "w5-invalid", "deploy/helm/grdr-server",
            "--set", f"image.digest={TEST_DIGEST}",
            "--set", "profile=embedded",
            "--set", "existingSecret=server-sec",
            "--set", "secrets.tlsExistingSecret=api-tls",
            "--set", f"publicUrl={CONSOLE_ORIGIN}",
        ]
        for settings, detail in [
            (["operator.enabled=false", "probes.port=44444"], "probes.port must be distinct"),
            (["operator.enabled=false", "service.targetPort=44444"], "service.targetPort must be distinct"),
            (["operator.tlsExistingSecret=ops-tls", "metrics.enabled=true", "metrics.port=44444"], "metrics.port must be distinct"),
            (["operator.enabled=false", "metrics.enabled=true", "metrics.port=8443"], "metrics.port must be distinct"),
            (["profile=distributed", "operator.enabled=false", "storage.database.existingSecret=db-sec", "storage.nats.url=tls://name:secret@nats:4222"], "storage.nats.url must be a tls://host:port address"),
            (["operator.enabled=false", "storage.objectStore.endpoint=https://storage.example.invalid/?token=secret"], "storage.objectStore.endpoint must omit credentials"),
            (["operator.tlsExistingSecret=ops-tls", "operator.ingress.enabled=true", "operator.ingress.host=app.example.invalid", "operator.ingress.tls.secretName=ops-tls", "operator.ingress.proxyTlsExistingSecret=ops-proxy-ca", "publicUrl=https://APP.example.invalid.:443"], "publicUrl must use a hostname distinct"),
        ]:
            with self.subTest(settings=settings):
                flags = [arg for setting in settings for arg in ("--set", setting)]
                failure = subprocess.run(common + flags, cwd=ROOT, capture_output=True, text=True, check=False)
                self.assertNotEqual(failure.returncode, 0)
                self.assertIn(detail, failure.stderr)

        tls_required = subprocess.run(
            [
                helm_bin, "template", "w5-no-tls", "deploy/helm/grdr-server",
                "--set", f"image.digest={TEST_DIGEST}",
                "--set", "profile=embedded",
                "--set", "operator.enabled=false",
                "--set", "existingSecret=server-sec",
                "--set", f"publicUrl={CONSOLE_ORIGIN}",
            ],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotEqual(tls_required.returncode, 0)
        self.assertIn("secrets.tlsExistingSecret", tls_required.stderr)

        distributed = subprocess.check_output(
            common + [
                "--set", "profile=distributed",
                "--set", "operator.enabled=false",
                "--set", "storage.database.existingSecret=db-sec",
                "--set", "networkPolicy.allowEgressNamespaces[0]=postgres",
                "--set", "storage.nats.url=tls://nats.example.invalid:4222",
                "--set", "storage.nats.existingSecret=bus-auth",
            ],
            cwd=ROOT,
            text=True,
        )
        self.assertEqual(rendered_boot_file(distributed)["storage"]["bus"], {
            "url": "tls://nats.example.invalid:4222",
            "credentials_file": "/etc/grdr/secrets/nats/nats.creds",
        })
        self.assertEqual(distributed.count("mountPath: /etc/grdr/secrets/nats"), 2)
        self.assertIn("key: nats.creds", distributed)

        sensor_rendered = subprocess.check_output(
            [
                helm_bin,
                "template",
                "ns",
                "deploy/helm/grdr-node-sensor",
                "--set",
                f"image.digest={TEST_DIGEST}",
                "--set",
                "mode=hybrid",
                "--set",
                "sidecar.enabled=true",
                "--set",
                "server.endpoint=https://grdr.example.invalid:8443",
                "--set",
                "server.caConfigMap=corp-ca",
            ],
            cwd=ROOT,
            text=True,
        )
        daemon_block = sensor_rendered.split("kind: DaemonSet", 1)[1]
        self.assertNotIn("--data-dir", daemon_block.split("volumes:", 1)[0])
        self.assertNotIn("sensor.toml", daemon_block)
        self.assertIn("mountPath: /var/lib/grdr", daemon_block)
        self.assertIn("mountPath: /run/guardrails", daemon_block)
        self.assertIn("mountPath: /etc/grdr/certs/ca.crt", daemon_block)
        self.assertEqual(sensor_rendered.count("subPath: ca.crt"), 2)
        self.assertIn("/var/lib/grdr/run", sensor_rendered)
        self.assertIn("GRDR_SERVER_URL", sensor_rendered)

    def test_airgap_overlay_renders_the_boot_file(self) -> None:
        helm_bin = shutil.which("helm")
        if helm_bin is None:
            self.skipTest("helm CLI not available")
        rendered = subprocess.check_output(
            [
                helm_bin, "template", "w5-airgap", "deploy/helm/grdr-server",
                "--namespace", "guardrails",
                "--values", "deploy/airgap/values-airgap.yaml",
                "--set", f"image.digest={TEST_DIGEST}",
                "--set", SERVER_PUBLIC_URL,
                "--set", "existingSecret=site-server",
                "--set", "secrets.tlsExistingSecret=site-tls",
                "--set", "operator.tlsExistingSecret=site-ops-tls",
                "--set", "storage.database.existingSecret=site-db",
            ],
            cwd=ROOT,
            text=True,
        )
        boot = rendered_boot_file(rendered)
        self.assertEqual(boot["server"]["public_url"], CONSOLE_ORIGIN)
        self.assertEqual(boot["storage"]["object_store"]["dir"], "/var/lib/grdr-objects")
        self.assertEqual(boot["tls"]["ca_file"], "/etc/grdr/certs/ca.crt")
        self.assertIn("name: grdr-airgap-ca", rendered)

    def test_terraform_modules_enforce_d70_wif_and_tls(self) -> None:
        srv_main = (ROOT / "deploy/terraform/modules/server/main.tf").read_text("utf-8")
        srv_helm = (ROOT / "deploy/terraform/modules/server/helm.tf").read_text("utf-8")
        srv_vars = (ROOT / "deploy/terraform/modules/server/variables.tf").read_text("utf-8")
        srv_test = (ROOT / "deploy/terraform/modules/server/tests/server.tftest.hcl").read_text("utf-8")
        for txt in (srv_main, srv_helm, srv_vars, srv_test):
            self.assertEqual(txt.count("{"), txt.count("}"))
        self.assertIn("server_existing_secret", srv_vars)
        self.assertIn("egress_allow_cidrs", srv_vars)
        self.assertIn("existingSecret = local.server_secret_name", srv_helm)
        self.assertIn("allowEgressCidrs           = var.egress_allow_cidrs", srv_helm)
        self.assertNotIn("bootstrapExistingSecret", srv_helm)
        self.assertIn('dir            = "/var/lib/grdr-objects"', srv_helm)
        self.assertIn("trimsuffix(lower(trimspace(", srv_main)
        self.assertIn("precondition", srv_helm)
        self.assertIn("reject_same_operator_host_precondition", srv_test)

        for cloud in ("aws", "azure", "gcp"):
            main_txt = (ROOT / f"deploy/terraform/{cloud}/main.tf").read_text("utf-8")
            vars_txt = (ROOT / f"deploy/terraform/{cloud}/variables.tf").read_text("utf-8")
            test_txt = (ROOT / f"deploy/terraform/{cloud}/tests/module.tftest.hcl").read_text("utf-8")
            self.assertEqual(main_txt.count("{"), main_txt.count("}"))
            self.assertEqual(vars_txt.count("{"), vars_txt.count("}"))
            self.assertEqual(test_txt.count("{"), test_txt.count("}"))
            self.assertIn("server_existing_secret", vars_txt)
            self.assertIn("egress_allow_cidrs", vars_txt)
            self.assertIn('source = "../modules/server"', main_txt)
            self.assertIn("server_existing_secret", main_txt)
            self.assertIn("egress_allow_cidrs", main_txt)
            self.assertIn("reject_same_operator_host_d70", test_txt)
            self.assertIn("reject_case_normalized_operator_host_d70", test_txt)
            self.assertIn("reject_empty_server_secret", test_txt)

        aws_main = (ROOT / "deploy/terraform/aws/main.tf").read_text("utf-8")
        self.assertIn("aws:SourceAccount", aws_main)
        self.assertIn("aws:SourceArn", aws_main)
        self.assertIn("aws:SecureTransport", aws_main)

        azure_main = (ROOT / "deploy/terraform/azure/main.tf").read_text("utf-8")
        self.assertEqual(azure_main.count("Storage Blob Data Contributor"), 2)

        gcp_main = (ROOT / "deploy/terraform/gcp/main.tf").read_text("utf-8")
        self.assertIn(".svc.id.goog[${var.kubernetes_namespace}/${var.service_account_name}]", gcp_main)
        self.assertIn("roles/storage.objectViewer", gcp_main)

    def test_qa_scripts_have_no_removed_flags_or_insecure_defaults(self) -> None:
        qa_files = (
            "deploy/qa/run-slice0-e2e.sh",
            "deploy/qa/run_slice0_lab.py",
            "deploy/qa/vm/linux-guest-e2e.sh",
            "deploy/qa/vm/win-guest-e2e.ps1",
        )
        removed_patterns = (
            r"--interval-secs",
            r"--floor-table",
            r"--floor-key",
            r"--device-name",
            r"/local/v1/status",
            r"grdr-hook[^\n]*--daemon",
        )
        for rel in qa_files:
            txt = (ROOT / rel).read_text("utf-8")
            for pat in removed_patterns:
                self.assertIsNone(re.search(pat, txt), f"{rel} still matches {pat}")
            self.assertIn("--decide-endpoint", txt)
            self.assertIn("--local-endpoint", txt)
            self.assertIn("--sensor-ingest-endpoint", txt)

        qa_compose = (ROOT / "deploy/qa/docker-compose.yml").read_text("utf-8")
        self.assertNotIn("-dev", qa_compose)
        self.assertNotIn("/tmp/grdr-qa-decide.sock", qa_compose)

        qa_dockerfile = (ROOT / "deploy/qa/Dockerfile").read_text("utf-8")
        self.assertIn("--ignore-scripts", qa_dockerfile)
        self.assertIn("@sha256:", qa_dockerfile)
        self.assertEqual(qa_dockerfile.count("USER "), 3)

        slice0_sh = (ROOT / "deploy/qa/run-slice0-e2e.sh").read_text("utf-8")
        self.assertNotIn("/tmp/grdr-qa-decide.sock", slice0_sh)
        self.assertNotIn("/tmp/grdr-missing-decide.sock", slice0_sh)

        linux_e2e = (ROOT / "deploy/qa/vm/linux-guest-e2e.sh").read_text("utf-8")
        self.assertNotIn("urlopen('${SERVER_URL}", linux_e2e)
        self.assertIn("is_shared_tmp_path", linux_e2e)
        self.assertNotIn("${TMPDIR:-/tmp}", linux_e2e)
        self.assertIn("mktemp -d", linux_e2e)

        lab_py = (ROOT / "deploy/qa/run_slice0_lab.py").read_text("utf-8")
        self.assertIn("--ignore-scripts", lab_py)
        self.assertIn("_safe_lab_parent", lab_py)
        self.assertNotIn("TemporaryDirectory()", lab_py)

        wsl_ps1 = (ROOT / "deploy/qa/vm/wsl-e2e.ps1").read_text("utf-8")
        self.assertNotIn("/tmp/grdr-wsl", wsl_ps1)

        vmware_ps1 = (ROOT / "deploy/qa/vm/vmware-e2e.ps1").read_text("utf-8")
        self.assertNotIn('"-vp"', vmware_ps1)
        self.assertNotIn('"-gp"', vmware_ps1)
        self.assertNotIn("Windows/Temp", vmware_ps1)
        self.assertNotIn(r"Windows\Temp", vmware_ps1)
        self.assertNotIn("/tmp/grdr-wsl-cargo-target", vmware_ps1)
        self.assertIn("ReparsePoint", vmware_ps1)

        smoke_py = (ROOT / "deploy/qa/smoke_cell.py").read_text("utf-8")
        self.assertIn("--decide-endpoint", smoke_py)
        self.assertIn("--local-endpoint", smoke_py)
        self.assertIn("--sensor-ingest-endpoint", smoke_py)
        self.assertIn("--state-dir", smoke_py)
        self.assertIn('hook_cmd = str(paths["hook_bin"])', smoke_py)
        self.assertIn("_verify_claude_deny(block_res,", smoke_py)
        self.assertIn("_verify_claude_deny(fail_closed_res,", smoke_py)

        helm_bin = shutil.which("helm")
        if helm_bin is not None:
            bad_ipv6_supernets = (
                "::1/128",
                "::0:1/128",
                "fd00::/8",
                "fd00::/16",
                "fd00:e00::/24",
                "fd00:ec0::/30",
                "fe00::/8",
                "::fffe:0:0/95",
                "0:0:0:0:0:fffe:0:0/95",
                "0:0:0:0:0:8000:0:0/81",
            )
            for chart in ("grdr-server", "grdr-node-sensor"):
                extra = SERVER_HELM_VALUES if chart == "grdr-server" else []
                for bad in bad_ipv6_supernets:
                    res = subprocess.run(
                        [
                            helm_bin,
                            "template",
                            "t",
                            f"deploy/helm/{chart}",
                            "--set",
                            f"image.digest={TEST_DIGEST}",
                            *extra,
                            "--set",
                            f"networkPolicy.allowEgressCidrs={{{bad}}}",
                        ],
                        cwd=ROOT,
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                    self.assertNotEqual(res.returncode, 0, f"{chart} unexpectedly allowed {bad}")
                ok_res = subprocess.run(
                    [
                        helm_bin,
                        "template",
                        "t",
                        f"deploy/helm/{chart}",
                        "--set",
                        f"image.digest={TEST_DIGEST}",
                        *extra,
                        "--set",
                        "networkPolicy.allowEgressCidrs={10.0.0.0/8,2001:db8::/32,fd12:3456::/48,fd00:1234::/48}",
                    ],
                    cwd=ROOT,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(ok_res.returncode, 0, f"{chart} rejected valid CIDRs: {ok_res.stderr}")

        win_ps1 = (ROOT / "deploy/qa/vm/win-guest-e2e.ps1").read_text("utf-8")
        self.assertIn("$1$1", win_ps1)

    def test_embedded_rust_inputs_are_in_docker_build_context(self) -> None:
        dockerignore_files = (
            ".dockerignore",
            ".clusterfuzzlite/Dockerfile.dockerignore",
        )
        parsed_rules = {
            rel: parse_dockerignore_rules((ROOT / rel).read_text("utf-8"))
            for rel in dockerignore_files
        }
        include_re = re.compile(r'include_(?:str|bytes)!\s*\(\s*"([^"]+)"\s*,?\s*\)')
        missing_files: list[str] = []
        excluded_files: dict[str, list[str]] = {rel: [] for rel in dockerignore_files}
        checked = 0

        for top in ("crates", "programs"):
            base = ROOT / top
            for rs_file in sorted(base.rglob("*.rs")):
                if (
                    rs_file.name == "tests.rs"
                    or rs_file.name.endswith(("_tests.rs", "_test.rs"))
                    or "tests" in rs_file.relative_to(base).parts[1:]
                ):
                    continue
                stripped = strip_rust_comments_and_cfg_tests(rs_file.read_text("utf-8"))
                for match in include_re.finditer(stripped):
                    checked += 1
                    target = (rs_file.parent / match.group(1)).resolve()
                    rel_src = rs_file.relative_to(ROOT).as_posix()
                    try:
                        rel_target = target.relative_to(ROOT).as_posix()
                    except ValueError:
                        missing_files.append(f"{rel_src} -> {match.group(1)} (outside repo)")
                        continue
                    if not target.is_file():
                        missing_files.append(f"{rel_src} -> {rel_target}")
                        continue
                    for rel_ignore, rules in parsed_rules.items():
                        if not dockerignore_includes(rules, rel_target):
                            excluded_files[rel_ignore].append(f"{rel_src} -> {rel_target}")

        self.assertGreater(checked, 0)
        self.assertEqual(missing_files, [], f"missing embedded targets: {missing_files}")
        for rel_ignore, entries in excluded_files.items():
            self.assertEqual(entries, [], f"embedded targets excluded by {rel_ignore}: {entries}")

        cfl_rules = parsed_rules[".clusterfuzzlite/Dockerfile.dockerignore"]
        for idx, (negated, pat) in enumerate(cfl_rules):
            if not negated:
                continue
            parts = pat.split("/")
            for depth in range(1, len(parts)):
                ancestor = "/".join(parts[:depth])
                for prev_neg, prev_pat in cfl_rules[:idx]:
                    if not prev_neg and prev_pat == ancestor:
                        self.fail(
                            f".clusterfuzzlite/Dockerfile.dockerignore prunes parent {ancestor!r} before !{pat}"
                        )
        for excluded in (
            "deploy/packaging/windows/guardrails.admx",
            "deploy/packaging/wix/Package.wxs",
            "docs/ops/hosted-gate.md",
        ):
            self.assertFalse(dockerignore_includes(cfl_rules, excluded), f"unexpectedly included: {excluded}")

    def test_nfpm_workers_match_daemon_install_layout(self) -> None:
        workers = (
            "grdr-daemon",
            "grdr-engine",
            "grdr-uplink",
            "grdr-updater",
            "grdr-proxy",
            "grdr-infer",
        )
        layout_rs = (ROOT / "crates/grdr-wire/src/install_layout.rs").read_text("utf-8")
        self.assertIn('PathBuf::from("/usr/bin")', layout_rs)
        self.assertIn('PathBuf::from("/usr/libexec").join(ns)', layout_rs)
        loops_rs = (ROOT / "programs/grdr-daemon/src/runtime_loops/worker_discovery.rs").read_text("utf-8")
        self.assertIn("discover_trusted_worker_with_layout", loops_rs)

        for pkg in ("deb", "rpm"):
            nfpm_txt = (ROOT / f"deploy/packaging/{pkg}/nfpm.yaml").read_text("utf-8")
            for worker in workers:
                match = re.search(
                    rf'src:\s*"\$\{{GRDR_BIN_DIR\}}/{re.escape(worker)}"\s*\n\s*dst:\s*"([^"]+)"',
                    nfpm_txt,
                )
                self.assertIsNotNone(match, f"{pkg}/nfpm.yaml missing {worker}")
                dst = match.group(1)
                self.assertIn(
                    dst,
                    (f"/usr/bin/{worker}", f"/usr/libexec/grdr/{worker}"),
                    f"{pkg}/nfpm.yaml worker {worker} destination {dst} unresolved",
                )

    def test_linux_package_scripts_handle_fresh_upgrade_no_start_and_erase(self) -> None:
        rpm_pre = (ROOT / "deploy/packaging/rpm/scripts/preremove.sh").read_text("utf-8")
        rpm_pre_code = "\n".join(line for line in rpm_pre.splitlines() if not line.lstrip().startswith("#"))
        self.assertIn("-eq 0", rpm_pre_code)
        self.assertNotIn("-ge 1", rpm_pre_code)

        for pkg in ("deb", "rpm"):
            post = (ROOT / f"deploy/packaging/{pkg}/scripts/postinstall.sh").read_text("utf-8")
            self.assertIn(
                "systemctl start grdr-decide.socket grdr-local.socket grdr-daemon.service",
                post,
            )
            self.assertIn("systemctl restart grdr-daemon.service", post)
            self.assertIn("--prepare-handover", post)
            self.assertIn("install.toml", post)
            self.assertIn("GRDR_INSTALL_NO_START", post)

        if sys.platform == "win32":
            return
        bash = shutil.which("bash")
        self.assertIsNotNone(bash, "POSIX test host requires bash")

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = pathlib.Path(tmp)
            mock_bin = tmp_path / "bin"
            mock_bin.mkdir()
            systemd_dir = tmp_path / "systemd"
            systemd_dir.mkdir()
            log_file = tmp_path / "calls.log"
            install_cfg = tmp_path / "install.toml"

            def write_exe(name: str, body: str) -> pathlib.Path:
                target = mock_bin / name
                target.write_text(body, encoding="utf-8")
                target.chmod(0o755)
                return target

            for noop in ("install", "chown", "chmod", "systemd-sysusers"):
                write_exe(noop, "#!/usr/bin/env bash\nexit 0\n")

            write_exe(
                "systemctl",
                "#!/usr/bin/env bash\n"
                "echo \"systemctl $*\" >> \"$MOCK_LOG\"\n"
                "if [ \"${1:-}\" = \"is-active\" ] && [ \"${2:-}\" = \"--quiet\" ]; then\n"
                "  if [ \"${3:-}\" = \"grdr-daemon.service\" ]; then\n"
                "    [ \"${MOCK_DAEMON_ACTIVE:-0}\" = \"1\" ]\n"
                "    exit $?\n"
                "  fi\n"
                "  [ \"${MOCK_SOCKETS_ACTIVE:-0}\" = \"1\" ]\n"
                "  exit $?\n"
                "fi\n"
                "exit 0\n",
            )
            daemon_bin = write_exe(
                "grdr-daemon",
                "#!/usr/bin/env bash\n"
                "if [ \"${1:-}\" = \"--help\" ]; then\n"
                "  echo \"--prepare-handover\"\n"
                "  exit 0\n"
                "fi\n"
                "echo \"grdr-daemon $*\" >> \"$MOCK_LOG\"\n",
            )

            base_env = os.environ.copy()
            base_env.update({
                "PATH": f"{mock_bin}:{base_env.get('PATH', '')}",
                "MOCK_LOG": str(log_file),
                "GRDR_SYSTEMD_RUNTIME_DIR": str(systemd_dir),
                "GRDR_DAEMON_BIN": str(daemon_bin),
                "GRDR_BIN": str(tmp_path / "absent-grdr"),
                "GRDR_INSTALL_FILE": str(install_cfg),
            })

            # RPM upgrade ($1 = 1) must not stop or disable the service.
            log_file.write_text("", encoding="utf-8")
            res = subprocess.run(
                [bash, str(ROOT / "deploy/packaging/rpm/scripts/preremove.sh"), "1"],
                env=base_env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertEqual(log_file.read_text("utf-8"), "")

            # RPM erase ($1 = 0) must disable and stop daemon + sockets.
            res = subprocess.run(
                [bash, str(ROOT / "deploy/packaging/rpm/scripts/preremove.sh"), "0"],
                env=base_env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertIn(
                "systemctl disable --now grdr-daemon.service grdr-decide.socket grdr-local.socket",
                log_file.read_text("utf-8"),
            )

            for pkg in ("deb", "rpm"):
                post_script = str(ROOT / f"deploy/packaging/{pkg}/scripts/postinstall.sh")

                # Fresh install starts sockets and daemon.
                log_file.write_text("", encoding="utf-8")
                if install_cfg.exists():
                    install_cfg.unlink()
                fresh_env = dict(base_env, MOCK_DAEMON_ACTIVE="0", MOCK_SOCKETS_ACTIVE="0")
                res = subprocess.run([bash, post_script], env=fresh_env, capture_output=True, text=True, check=False)
                self.assertEqual(res.returncode, 0, res.stderr)
                self.assertIn(
                    "systemctl start grdr-decide.socket grdr-local.socket grdr-daemon.service",
                    log_file.read_text("utf-8"),
                )

                # Upgrade prepares handover and restarts daemon while keeping active sockets open.
                log_file.write_text("", encoding="utf-8")
                up_env = dict(base_env, MOCK_DAEMON_ACTIVE="1", MOCK_SOCKETS_ACTIVE="1")
                res = subprocess.run([bash, post_script], env=up_env, capture_output=True, text=True, check=False)
                self.assertEqual(res.returncode, 0, res.stderr)
                calls = log_file.read_text("utf-8")
                self.assertIn("grdr-daemon --prepare-handover", calls)
                self.assertIn("systemctl restart grdr-daemon.service", calls)
                self.assertNotIn("systemctl start grdr-decide.socket grdr-local.socket grdr-daemon.service", calls)

                # install.toml start = false keeps services stopped.
                log_file.write_text("", encoding="utf-8")
                applier = write_exe("grdr-apply", "#!/usr/bin/env bash\necho \"grdr $*\" >> \"$MOCK_LOG\"\n")
                failing = write_exe("grdr-apply-fails", "#!/usr/bin/env bash\nexit 1\n")
                install_cfg.write_text("[install]\nstart = false\n", encoding="utf-8")
                res = subprocess.run(
                    [bash, post_script],
                    env=dict(fresh_env, GRDR_BIN=str(applier)),
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(res.returncode, 0, res.stderr)
                nostart_calls = log_file.read_text("utf-8")
                self.assertNotIn("systemctl start", nostart_calls)
                self.assertNotIn("systemctl restart", nostart_calls)
                self.assertNotIn("install apply", nostart_calls, "a stopped service cannot enrol")

                # An install settings file is applied once the service is up; a failed apply
                # leaves the package installed.
                install_cfg.write_text('schema = "grdr.install.v1alpha1"\n', encoding="utf-8")
                log_file.write_text("", encoding="utf-8")
                res = subprocess.run(
                    [bash, post_script],
                    env=dict(fresh_env, GRDR_BIN=str(applier)),
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(res.returncode, 0, res.stderr)
                self.assertIn(f"grdr install apply --install-file {install_cfg}", log_file.read_text("utf-8"))
                res = subprocess.run(
                    [bash, post_script],
                    env=dict(fresh_env, GRDR_BIN=str(failing)),
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(res.returncode, 0, res.stderr)
                self.assertIn("stays standalone", res.stderr)

    def test_wix_applies_the_install_file_property_after_the_services_start(self) -> None:
        ns = {"w": "http://wixtoolset.org/schemas/v4/wxs"}
        wxs_root = ET.parse(ROOT / "deploy/packaging/wix/Package.wxs").getroot()
        prop = wxs_root.find(".//w:Property[@Id='GRDR_INSTALL_FILE']", ns)
        self.assertIsNotNone(prop)
        self.assertEqual(prop.attrib.get("Hidden"), "yes", "the path stays out of the MSI log")
        action = wxs_root.find(".//w:CustomAction[@Id='GrdrInstallApply']", ns)
        self.assertIsNotNone(action)
        self.assertEqual(action.attrib["FileRef"], "GrdrCliExe")
        self.assertEqual(action.attrib["Execute"], "deferred")
        self.assertEqual(action.attrib["Return"], "ignore", "a bad file must not roll the install back")
        self.assertTrue(action.attrib["ExeCommand"].startswith("install apply "))
        arg = wxs_root.find(".//w:SetProperty[@Id='GrdrInstallFileArg']", ns)
        self.assertIsNotNone(arg)
        self.assertIn("[GRDR_INSTALL_FILE]", arg.attrib["Value"])
        self.assertEqual(arg.attrib["Before"], "GrdrInstallApply")
        step = wxs_root.find(".//w:InstallExecuteSequence/w:Custom[@Action='GrdrInstallApply']", ns)
        self.assertIsNotNone(step)
        self.assertEqual(step.attrib["After"], "StartServices")
        self.assertIn("GRDR_INSTALL_FILE", step.attrib["Condition"])

    def test_macos_postinstall_applies_the_fixed_path_install_file(self) -> None:
        post = (ROOT / "deploy/packaging/macos-pkg/scripts/postinstall").read_text("utf-8")
        self.assertIn('install apply --install-file "${INSTALL_FILE}"', post)
        self.assertIn("/Library/Application Support/grdr/install.toml", post)

    def test_wix_optional_features_are_opt_in_via_addlocal(self) -> None:
        wxs_root = ET.parse(ROOT / "deploy/packaging/wix/Package.wxs").getroot()
        features = {
            f.attrib["Id"]: f
            for f in wxs_root.iter()
            if (f.tag.endswith("}Feature") or f.tag == "Feature") and "Id" in f.attrib
        }
        self.assertIn("Core", features)
        self.assertEqual(features["Core"].attrib.get("Level"), "1")
        self.assertEqual(features["Core"].attrib.get("AllowAbsent"), "no")
        for opt_id in ("Amsi", "Proxy", "Tray", "Desktop"):
            self.assertIn(opt_id, features)
            self.assertGreater(
                int(features[opt_id].attrib["Level"]),
                1,
                f"WiX feature {opt_id} must be opt-in (Level > 1)",
            )

    def test_wix_installs_wsl_plugin_guest_helper_and_opt_in_amsi_provider(self) -> None:
        ns = {"w": "http://wixtoolset.org/schemas/v4/wxs"}
        wxs_path = ROOT / "deploy/packaging/wix/Package.wxs"
        wxs = ET.parse(wxs_path).getroot()
        win_svc = json.loads((ROOT / "deploy/packaging/windows/grdr-services.json").read_text("utf-8"))

        def component(comp_id: str) -> ET.Element:
            found = wxs.find(f".//w:Component[@Id='{comp_id}']", ns)
            self.assertIsNotNone(found, comp_id)
            return found

        def feature_of(comp_id: str) -> set[str]:
            groups = {
                g.attrib["Id"]
                for g in wxs.iter("{%s}ComponentGroup" % ns["w"])
                if g.find(f"w:Component[@Id='{comp_id}']", ns) is not None
            }
            return {
                f.attrib["Id"]
                for f in wxs.iter("{%s}Feature" % ns["w"])
                if any(r.attrib["Id"] in groups for r in f.findall("w:ComponentGroupRef", ns))
            }

        plugin = component("WslPlugin")
        self.assertEqual(
            plugin.find("w:File", ns).attrib["Source"], r"$(var.BinDir)\$(var.WindowsWslPluginDll)"
        )
        reg = plugin.find("w:RegistryKey", ns)
        self.assertEqual(reg.attrib["Key"], "$(var.WindowsWslPluginRegistryKey)")
        value = reg.find("w:RegistryValue", ns)
        self.assertEqual(value.attrib["Name"], "$(var.WindowsWslPluginName)")
        self.assertEqual(value.attrib["Value"], "[BinDir]$(var.WindowsWslPluginDll)")
        self.assertTrue(
            win_svc["wsl_plugin"]["registry_key"].endswith(r"\Lxss\Plugins"),
            "WSL reads one value per plug-in from the Plugins key, not a subkey",
        )
        self.assertEqual(feature_of("WslPlugin"), {"Wsl"})

        guest_dir = wxs.find(".//w:Directory[@Id='WslGuestDir']", ns)
        self.assertEqual(guest_dir.attrib["Name"], "$(var.WindowsWslGuestInstallDir)")
        self.assertEqual(wxs.find(".//w:Directory[@Id='BinDir']", ns).find("w:Directory", ns), guest_dir)
        guest = component("WslGuest")
        self.assertEqual(guest.attrib["Directory"], "WslGuestDir")
        guest_file = guest.find("w:File", ns)
        self.assertEqual(guest_file.attrib["Name"], "$(var.WindowsWslGuestFile)")
        self.assertEqual(
            guest_file.attrib["Source"],
            r"$(var.WslGuestStageDir)\$(var.WslGuestTarget)\$(var.WslGuestPackage)",
        )
        self.assertEqual(feature_of("WslGuest"), {"Wsl"})

        guest_decl = win_svc["wsl_guest"]
        guest_manifest = tomllib.loads(
            (ROOT / "programs" / guest_decl["package"] / "Cargo.toml").read_text("utf-8")
        )
        self.assertEqual(guest_manifest["package"]["name"], guest_decl["package"])
        self.assertEqual(
            guest_decl["targets"],
            {"x64": "x86_64-unknown-linux-musl", "arm64": "aarch64-unknown-linux-musl"},
        )

        amsi = component("AmsiProvider")
        self.assertEqual(
            amsi.find("w:File", ns).attrib["Source"], r"$(var.BinDir)\$(var.WindowsAmsiProviderDll)"
        )
        self.assertEqual(feature_of("AmsiProvider"), {"Amsi"})
        wxs_text = wxs_path.read_text("utf-8")
        self.assertNotIn("regsvr32", wxs_text.lower())
        self.assertNotIn("WixQuietExec", wxs_text)
        com_rs = (ROOT / "programs/grdr-amsi/src/com.rs").read_text("utf-8")
        clsid_match = re.search(
            r"CLSID_GRDR_PROVIDER:\s*GUID\s*=\s*GUID::from_u128\(0x([0-9a-fA-F_]+)\)", com_rs
        )
        self.assertIsNotNone(clsid_match)
        clsid_hex = clsid_match.group(1).replace("_", "").upper()
        expected_clsid = (
            f"{{{clsid_hex[0:8]}-{clsid_hex[8:12]}-{clsid_hex[12:16]}-"
            f"{clsid_hex[16:20]}-{clsid_hex[20:32]}}}"
        )
        self.assertEqual(win_svc["amsi_provider"]["clsid"].upper(), expected_clsid)

        clsid_key = amsi.find(
            "w:RegistryKey[@Root='HKLM'][@Key='SOFTWARE\\Classes\\CLSID\\$(var.WindowsAmsiProviderClsid)']",
            ns,
        )
        self.assertIsNotNone(clsid_key)
        self.assertEqual(clsid_key.find("w:RegistryValue", ns).attrib["Value"], "$(var.WindowsAmsiDisplayName)")
        inproc_key = clsid_key.find("w:RegistryKey[@Key='InprocServer32']", ns)
        self.assertIsNotNone(inproc_key)
        inproc_values = {v.attrib.get("Name"): v.attrib["Value"] for v in inproc_key.findall("w:RegistryValue", ns)}
        self.assertEqual(
            inproc_values,
            {None: "[BinDir]$(var.WindowsAmsiProviderDll)", "ThreadingModel": "Both"},
        )
        provider_key = amsi.find(
            "w:RegistryKey[@Root='HKLM'][@Key='SOFTWARE\\Microsoft\\AMSI\\Providers\\$(var.WindowsAmsiProviderClsid)']",
            ns,
        )
        self.assertIsNotNone(provider_key)
        self.assertEqual(
            provider_key.find("w:RegistryValue", ns).attrib["Value"],
            "$(var.WindowsAmsiDisplayName)",
        )
        remove_actions = {
            (el.attrib["Root"], el.attrib["Key"], el.attrib["Action"])
            for el in amsi.findall("w:RemoveRegistryKey", ns)
        }
        self.assertEqual(
            remove_actions,
            {
                ("HKLM", "$(var.WindowsAmsiStateRegistryKey)", "removeOnInstall"),
                ("HKLM", "$(var.WindowsAmsiStateRegistryKey)", "removeOnUninstall"),
            },
        )
        for action in ("GrdrAmsiRegister", "GrdrAmsiRegisterRollback", "GrdrAmsiUnregister", "GrdrAmsiUnregisterRollback"):
            self.assertIsNone(wxs.find(f".//w:CustomAction[@Id='{action}']", ns), action)

        packaging_text = wxs_text + (ROOT / "deploy/packaging/windows/grdr-services.json").read_text("utf-8")
        self.assertNotIn("grdr-wsl.dll", packaging_text, "Cargo emits grdr_wsl.dll")
        guest_main = (ROOT / "programs/grdr-wsl-guest/src/main.rs").read_text("utf-8")
        self.assertNotIn("grdr-wsl.dll", guest_main)
        self.assertIn("grdr_wsl.dll", guest_main)

    def test_wsl_guest_build_script_refuses_unknown_platforms_and_missing_output(self) -> None:
        import hashlib
        import subprocess
        import tempfile

        script = str(ROOT / "deploy/packaging/wix/build-wsl-guest.mjs")
        validator_uri = (ROOT / "deploy/packaging/wix/validate-wix-decl.mjs").as_uri()
        build_uri = (ROOT / "deploy/packaging/wix/build-wsl-guest.mjs").as_uri()
        with tempfile.TemporaryDirectory() as tmpdir:
            for args, expected in (
                ([], "--out-dir is required"),
                (["--out-dir", tmpdir, "--platform", "ia64"], "no entry for platform `ia64`"),
                (["--out-dir", tmpdir, "--platform", "__proto__"], "no entry for platform `__proto__`"),
                (["--out-dir", tmpdir, "--platform", "-bad"], "no entry for platform `-bad`"),
                (["--out-dir", tmpdir, "--unknown"], "unknown argument: --unknown"),
                (["--out-dir", tmpdir, "--verify-stage", tmpdir], "mutually exclusive"),
            ):
                run = subprocess.run(["node", script, *args], capture_output=True, text=True)
                self.assertEqual(run.returncode, 1, args)
                self.assertIn(expected, run.stderr)

            def fake_elf64(e_machine: int) -> bytes:
                buf = bytearray(64)
                buf[0:4] = b"\x7fELF"
                buf[4] = 2
                buf[5] = 1
                buf[18:20] = e_machine.to_bytes(2, "little")
                return bytes(buf)

            stage_dir = pathlib.Path(tmpdir) / "stage"
            target_dir = stage_dir / "x86_64-unknown-linux-musl"
            target_dir.mkdir(parents=True)
            bin_path = target_dir / "grdr-wsl-guest"
            sha_path = target_dir / "grdr-wsl-guest.sha256"

            # Missing binary fails verification.
            missing_bin = subprocess.run(
                ["node", script, "--verify-stage", str(stage_dir), "--platform", "x64"],
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(missing_bin.returncode, 0)

            # Wrong ELF architecture fails verification.
            wrong_bytes = fake_elf64(183)
            bin_path.write_bytes(wrong_bytes)
            sha_path.write_text(f"{hashlib.sha256(wrong_bytes).hexdigest()}  grdr-wsl-guest\n", encoding="utf-8")
            wrong_arch = subprocess.run(
                ["node", script, "--verify-stage", str(stage_dir), "--platform", "x64"],
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(wrong_arch.returncode, 0)
            self.assertIn("e_machine", wrong_arch.stderr)

            # Valid x86_64 ELF64 + matching SHA-256 passes.
            good_bytes = fake_elf64(62)
            bin_path.write_bytes(good_bytes)
            sha_path.write_text(f"{hashlib.sha256(good_bytes).hexdigest()}  grdr-wsl-guest\n", encoding="utf-8")
            ok_run = subprocess.run(
                ["node", script, "--verify-stage", str(stage_dir), "--platform", "x64"],
                capture_output=True,
                text=True,
            )
            self.assertEqual(ok_run.returncode, 0, ok_run.stderr)

            # Tampered binary fails SHA-256 check.
            bin_path.write_bytes(good_bytes + b"\x00")
            tampered = subprocess.run(
                ["node", script, "--verify-stage", str(stage_dir), "--platform", "x64"],
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(tampered.returncode, 0)
            self.assertIn("SHA-256 mismatch", tampered.stderr)

            # Missing digest file fails.
            bin_path.write_bytes(good_bytes)
            sha_path.unlink()
            missing_sha = subprocess.run(
                ["node", script, "--verify-stage", str(stage_dir), "--platform", "x64"],
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(missing_sha.returncode, 0)

            # Symlinked target parent directory fails verification (skip if OS denies symlink creation).
            sym_stage = pathlib.Path(tmpdir) / "sym-stage"
            sym_stage.mkdir()
            sym_target = sym_stage / "x86_64-unknown-linux-musl"
            try:
                sym_target.symlink_to(target_dir, target_is_directory=True)
            except OSError:
                pass
            else:
                sha_path.write_text(f"{hashlib.sha256(good_bytes).hexdigest()}  grdr-wsl-guest\n", encoding="utf-8")
                sym_run = subprocess.run(
                    ["node", script, "--verify-stage", str(sym_stage), "--platform", "x64"],
                    capture_output=True,
                    text=True,
                )
                self.assertNotEqual(sym_run.returncode, 0)
                self.assertIn("regular directory", sym_run.stderr)

            probe = subprocess.run(
                [
                    "node",
                    "--input-type=module",
                    "-e",
                    (
                        f"import assert from 'node:assert/strict';\n"
                        f"import * as v from {json.dumps(validator_uri)};\n"
                        f"import {{ builtExecutable }} from {json.dumps(build_uri)};\n"
                        "for (const bad of ['-x.dll', '../x.dll', 'a/b.dll', 'a\\\\b.dll', 'x.exe', 'bad[1].dll']) {\n"
                        "  assert.throws(() => v.validateDllName(bad, 'dll'));\n"
                        "}\n"
                        "for (const bad of ['-pkg', '../pkg', 'a/b', 'a b', 'bad[1]']) {\n"
                        "  assert.throws(() => v.validatePackageName(bad, 'pkg'));\n"
                        "  assert.throws(() => v.validateTargetTriple(bad, 'target'));\n"
                        "}\n"
                        "for (const bad of ['-dir', '../dir', 'a/b', 'a\\\\b', 'd\"q', 'd\\'q', 'd[x]']) {\n"
                        "  assert.throws(() => v.validateDirSegment(bad, 'dir'));\n"
                        "  assert.throws(() => v.validatePluginName(bad, 'name'));\n"
                        "}\n"
                        "for (const bad of ['HKCU\\\\SOFTWARE\\\\x', 'HKLM\\\\SOFTWARE\\\\..\\\\x', 'HKLM\\\\SOFTWARE\\\\[x]', 'HKLM\\\\SOFTWARE\\\\\"x\"']) {\n"
                        "  assert.throws(() => v.validateHklmRegistryKey(bad, 'key'));\n"
                        "}\n"
                        "for (const bad of ['rel/a/b', '/onlyfile', '/mnt/../b', '/mnt/d/a b', '/mnt/d/-bad']) {\n"
                        "  assert.throws(() => v.validateWslGuestPath(bad));\n"
                        "}\n"
                        "assert.throws(() => v.validateClsid('9D4B6C21-3E7A-4F8B-9C12-7A1E4D5B8F01', 'clsid'));\n"
                        "assert.equal(v.validateRegistryKeySegment('Acme & Guard (ADR)', 'product_name'), 'Acme & Guard (ADR)');\n"
                        "for (const bad of ['A\\\\B', 'A/B', 'A..B', 'A[B]', 'A\"B', \"A'B\", 'A$B', 'A\\nB', 'A\\x00B', '.']) {\n"
                        "  assert.throws(() => v.validateRegistryKeySegment(bad, 'product_name'));\n"
                        "}\n"
                        "const lines = [\n"
                        "  JSON.stringify({reason:'compiler-artifact',target:{name:'grdr-wsl-guest',kind:['bin']},profile:{test:true},executable:'/tmp/test-bin'}),\n"
                        "  JSON.stringify({reason:'compiler-artifact',target:{name:'grdr-wsl-guest',kind:['lib']},profile:{test:false},executable:'/tmp/lib-bin'}),\n"
                        "  JSON.stringify({reason:'compiler-artifact',target:{name:'grdr-wsl-guest',kind:['bin']},profile:{test:false},executable:'/tmp/real-bin'}),\n"
                        "].join('\\n');\n"
                        "assert.equal(builtExecutable(lines, 'grdr-wsl-guest'), '/tmp/real-bin');\n"
                    ),
                ],
                capture_output=True,
                text=True,
            )
            self.assertEqual(probe.returncode, 0, probe.stderr)

    def test_macos_entitlements_use_systemextension_and_team_prefix_app_group(self) -> None:
        expected_group = "$(TeamIdentifierPrefix)com.guardrailshq.grdr"
        expected_ne = [
            "content-filter-provider-systemextension",
            "dns-proxy-systemextension",
            "app-proxy-provider-systemextension",
        ]
        ent_paths = [
            ROOT / "platform/macos/ContainerApp/GuardrailsADR.entitlements",
            ROOT / "platform/macos/NetworkExtension/NetworkExtension.entitlements",
            ROOT / "platform/macos/EndpointSecurityExtension/EndpointSecurity.entitlements",
        ]
        for ent_path in ent_paths:
            with ent_path.open("rb") as fh:
                plist = plistlib.load(fh)
            self.assertEqual(
                plist.get("com.apple.security.application-groups"),
                [expected_group],
                f"{ent_path} must declare shared TeamIdentifierPrefix app group",
            )
            if ent_path.name in ("GuardrailsADR.entitlements", "NetworkExtension.entitlements"):
                self.assertEqual(
                    plist.get("com.apple.developer.networking.networkextension"),
                    expected_ne,
                    f"{ent_path} must declare -systemextension NetworkExtension capabilities",
                )

    def test_package_tools_versions_and_distribution_xml(self) -> None:
        pkg_dir = str(ROOT / "deploy" / "packaging")
        if pkg_dir not in sys.path:
            sys.path.insert(0, pkg_dir)
        import package_tools as pt

        manifest = json.loads((ROOT / "deploy" / "release" / ".release-please-manifest.json").read_text("utf-8"))
        base = manifest["programs/grdr"]
        v_old, v_new = pt.compute_smoke_versions(ROOT)
        self.assertEqual(v_old, base)
        major, minor, patch = (int(x) for x in base.split("."))
        self.assertEqual(v_new, f"{major}.{minor}.{patch + 1}")

        xml_text, pkg_ids = pt._stamp_distribution_xml(
            ROOT / "deploy" / "packaging" / "macos-pkg" / "distribution.xml",
            "9.8.7",
        )
        self.assertIn("grdr-core.pkg", pkg_ids)
        self.assertIn("grdr-desktop.pkg", pkg_ids)
        parsed = ET.fromstring(xml_text)
        versions = [el.attrib.get("version") for el in parsed.findall("pkg-ref")]
        self.assertTrue(versions and all(v == "9.8.7" for v in versions))

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = pathlib.Path(tmp)
            rendered = pt._render_nfpm_manifest(
                ROOT / "deploy" / "packaging" / "deb" / "nfpm.yaml",
                {"NFPM_ARCH": "amd64", "GRDR_VERSION": "0.1.0", "GRDR_BIN_DIR": "/staged/bin"},
                tmp_path / "nfpm.rendered.yaml",
                root=ROOT,
            )
            rendered_text = rendered.read_text("utf-8")
            self.assertIn('arch: "amd64"', rendered_text)
            self.assertIn('version: "0.1.0"', rendered_text)
            self.assertIn('src: "/staged/bin/grdr"', rendered_text)
            self.assertIn("maintainer: \"Guardrails ADR Packagers <packaging@localhost>\"", rendered_text)
            self.assertNotIn("${GRDR_BIN_DIR}", rendered_text)
            with self.assertRaises(ValueError):
                pt._render_nfpm_manifest(
                    ROOT / "deploy" / "packaging" / "deb" / "nfpm.yaml",
                    {"NFPM_ARCH": "amd64", "GRDR_VERSION": "0.1.0"},
                    tmp_path / "nfpm.bad.yaml",
                    root=ROOT,
                )
            with self.assertRaises(FileNotFoundError):
                pt.build_nfpm_package(
                    fmt="deb",
                    version="0.1.0",
                    arch="amd64",
                    target_triple="x86_64-unknown-linux-musl",
                    out_dir=tmp_path / "out",
                    bin_dirs=[tmp_path / "empty-bins"],
                    nfpm_bin=tmp_path / "missing-nfpm",
                )

        with tempfile.TemporaryDirectory() as tmp:
            import msi_tools as mt

            tmp_path = pathlib.Path(tmp)
            with self.assertRaisesRegex(FileNotFoundError, "WSL2 guest stage directory"):
                pt.build_msi_package(
                    version="0.1.0",
                    arch="x64",
                    target_triple="x86_64-pc-windows-msvc",
                    out_dir=tmp_path / "out",
                    bin_dirs=[tmp_path],
                    wsl_guest_stage_dir=tmp_path / "missing-guest-stage",
                    verify_arch=False,
                    root=ROOT,
                )

            guest_stage = tmp_path / "guest-stage"
            guest_stage.mkdir()
            captured_cmds: list[list[str]] = []
            orig_stage = mt.stage_installer_bins
            orig_run = mt.run_checked

            def fake_stage(**kwargs: object) -> list[pathlib.Path]:
                return []

            def fake_run(cmd: list[str], env: dict[str, str] | None = None, cwd: pathlib.Path = ROOT) -> None:
                captured_cmds.append(cmd)
                out_arg = next(a for a in cmd if a.startswith("-p:OutputPath="))
                out_dir = pathlib.Path(out_arg.split("=", 1)[1])
                out_dir.mkdir(parents=True, exist_ok=True)
                (out_dir / "GuardrailsADR.msi").write_bytes(b"msi")

            mt.stage_installer_bins = fake_stage  # type: ignore[assignment]
            mt.run_checked = fake_run  # type: ignore[assignment]
            try:
                built = pt.build_msi_package(
                    version="0.1.0",
                    arch="x64",
                    target_triple="x86_64-pc-windows-msvc",
                    out_dir=tmp_path / "msi-out",
                    bin_dirs=[tmp_path],
                    wsl_guest_stage_dir=guest_stage,
                    verify_arch=False,
                    root=ROOT,
                )
            finally:
                mt.stage_installer_bins = orig_stage
                mt.run_checked = orig_run
            self.assertTrue(built.is_file())
            self.assertEqual(len(captured_cmds), 1)
            self.assertIn(f"-p:WslGuestStageDir={guest_stage.resolve()}", captured_cmds[0])

        smoke_wf = (ROOT / ".github" / "workflows" / "install-smoke.yml").read_text("utf-8")
        self.assertIn("ensure-rust-target --target x86_64-unknown-linux-musl", smoke_wf)
        self.assertIn('build-wsl-guest.mjs --out-dir "$wsl_guest_stage" --platform x64', smoke_wf)
        self.assertEqual(smoke_wf.count('--wsl-guest-stage-dir "$wsl_guest_stage"'), 2)

    def test_daemon_unit_memory_follows_the_endpoint_budget(self) -> None:
        # The unit's cgroup holds the daemon and the engine it starts; the ceiling is the whole
        # endpoint target, so both come from contracts/limits.toml.
        budget = tomllib.loads((ROOT / "contracts/limits.toml").read_text("utf-8"))["endpoint"]["memory_mb"]
        unit = (ROOT / "deploy/packaging/systemd/grdr-daemon.service").read_text("utf-8")
        high = re.search(r"^MemoryHigh=(\d+)M$", unit, re.MULTILINE)
        ceiling = re.search(r"^MemoryMax=(\d+)M$", unit, re.MULTILINE)
        self.assertIsNotNone(high)
        self.assertIsNotNone(ceiling)
        self.assertEqual(int(high.group(1)), budget["daemon"] + budget["engine"])
        self.assertEqual(int(ceiling.group(1)), budget["total_resident_target"])

    def test_package_smoke_doctor_payload_and_linux_scripts(self) -> None:
        qa_dir = str(ROOT / "deploy" / "qa")
        if qa_dir not in sys.path:
            sys.path.insert(0, qa_dir)
        import package_smoke as ps

        for verdict, daemon_state in (("ready", "pass"), ("degraded", "advisory")):
            payload = json.dumps({
                "data": {
                    "verdict": verdict,
                    "sections": [
                        {"id": "service", "state": "pass", "details": {}},
                        {"id": "profile", "state": "pass", "details": {"detected_profile": "protected"}},
                        {
                            "id": "daemon",
                            "state": daemon_state,
                            "details": {"kind": "reachable", "engine": "running"},
                        },
                    ],
                }
            })
            parsed = ps._check_doctor_payload(payload, "protected")
            self.assertEqual(parsed["verdict"], verdict)

        bad_payload = json.dumps({
            "data": {
                "verdict": "not_protected",
                "sections": [
                    {"id": "service", "state": "pass", "details": {}},
                    {"id": "profile", "state": "pass", "details": {"detected_profile": "protected"}},
                    {"id": "daemon", "state": "fail", "details": {"kind": "reachable", "engine": "stopped"}},
                ],
            }
        })
        with self.assertRaises(AssertionError):
            ps._check_doctor_payload(bad_payload, "protected")

        with tempfile.TemporaryDirectory(prefix="grdr-env-test-") as tmp:
            clean_home = pathlib.Path(tmp) / "doctor-home"
            isolated_env = ps._isolated_doctor_env(clean_home)
            for key in (
                "HOME",
                "USERPROFILE",
                "APPDATA",
                "LOCALAPPDATA",
                "XDG_CONFIG_HOME",
                "XDG_DATA_HOME",
            ):
                self.assertIn(str(clean_home), isolated_env[key])
                self.assertTrue(pathlib.Path(isolated_env[key]).is_dir())

        meta = ps._load_meta()
        deb_sh = ps._linux_smoke_script(meta, "deb", "0.1.0", "0.1.1")
        rpm_sh = ps._linux_smoke_script(meta, "rpm", "0.1.0", "0.1.1")
        self.assertIn("doctor --profile protected", deb_sh)
        self.assertIn("dpkg --purge grdr", deb_sh)
        self.assertIn("systemctl restart grdr-daemon.service", deb_sh)
        self.assertIn("rpm -Uvh /work/new.rpm", rpm_sh)
        self.assertIn("rpm -e grdr", rpm_sh)

        md = ps.render_summary_markdown([
            {
                "target": "linux-debian-deb",
                "package_new": "grdr_0.1.1_amd64.deb",
                "version_old": "0.1.0",
                "version_new": "0.1.1",
                "checks": ["fresh-install", "upgrade", "remove-and-purge"],
                "status": "pass",
            }
        ])
        self.assertIn("| `linux-debian-deb` | `grdr_0.1.1_amd64.deb` | `0.1.0 -> 0.1.1` | fresh-install, upgrade, remove-and-purge | **PASS** |", md)

        attempts = 0

        def transient_then_ready(bin_path: pathlib.Path, wd: pathlib.Path, profile: str) -> dict:
            nonlocal attempts
            attempts += 1
            if attempts < 3:
                raise RuntimeError("daemon GRDR-DOC-0022 transient startup")
            return {"verdict": "ready", "profile": profile, "bin": str(bin_path), "wd": str(wd)}

        converged = ps._wait_doctor_protected(
            pathlib.Path("grdr"),
            pathlib.Path("."),
            "protected",
            timeout_s=5.0,
            doctor_fn=transient_then_ready,
        )
        self.assertEqual(converged["verdict"], "ready")
        self.assertEqual(attempts, 3)

        def always_fail(*_args) -> dict:
            raise RuntimeError("GRDR-WIRE-0024")

        with self.assertRaises(RuntimeError) as ctx:
            ps._wait_doctor_protected(
                pathlib.Path("grdr"),
                pathlib.Path("."),
                "protected",
                timeout_s=0.05,
                diagnostic_fn=lambda: "daemon.err.log tail here",
                doctor_fn=always_fail,
            )
        self.assertIn("daemon.err.log tail here", str(ctx.exception))

        with self.assertRaises(RuntimeError) as wait_ctx:
            ps._wait_until(
                lambda: False,
                0,
                "service timed out",
                diagnostic_fn=lambda: "launchctl print details",
            )
        self.assertIn("launchctl print details", str(wait_ctx.exception))
        ps_src = (ROOT / "deploy/qa/smoke_windows.py").read_text("utf-8")
        self.assertIn("ConvertTo-Json -Compress -InputObject @(", ps_src)

    def test_homebrew_formula_template_release_tap_and_smoke_cell(self) -> None:
        qa_dir = str(ROOT / "deploy" / "qa")
        if qa_dir not in sys.path:
            sys.path.insert(0, qa_dir)
        import homebrew_cell as hc  # noqa: PLC0415

        manifest = hc.build_test_manifest(
            "0.4.2",
            "aarch64-apple-darwin",
            "aarch64",
            ROOT / "grdr-0.4.2-aarch64-apple-darwin-user.tar.zst",
            "a" * 64,
        )
        self.assertEqual(manifest["bundle_version"], "0.4.2")
        arches = {item["arch"]: item for item in manifest["artefacts"]}
        self.assertEqual(set(arches), {"aarch64", "x86_64"})
        self.assertEqual(arches["aarch64"]["sha256"], "a" * 64)

        sample_doctor = {
            "data": {
                "install_profile": "user",
                "verdict": "ready",
                "sections": [
                    {
                        "id": "service",
                        "state": "pass",
                        "details": {"service_name": "homebrew.mxcl.grdr"},
                    },
                    {
                        "id": "daemon",
                        "state": "pass",
                        "summary": "Daemon (pid 42) is reachable over peer-verified User decide and local IPC.",
                        "details": {"engine": "running", "updater": "running"},
                    },
                    {
                        "id": "updates",
                        "state": "pass",
                        "details": {"update_authority": "managed"},
                    },
                ],
            }
        }
        hc.validate_doctor_report_for_brew(sample_doctor, "grdr", "homebrew.mxcl.grdr")
        bad_doctor = json.loads(json.dumps(sample_doctor))
        bad_doctor["data"]["sections"][2]["details"]["update_authority"] = "self"
        with self.assertRaises(AssertionError):
            hc.validate_doctor_report_for_brew(bad_doctor, "grdr", "homebrew.mxcl.grdr")

        seen_cmds: list[tuple[list[str], bool]] = []

        def fake_run_supported(cmd: list[str], *, env: dict[str, str] | None = None, check: bool = True):
            seen_cmds.append((cmd, check))
            return subprocess.CompletedProcess(cmd, 0, "", "")

        self.assertTrue(
            hc.trust_ephemeral_formula(
                "416rehman/guardrails/grdr",
                env={"HOMEBREW_NO_AUTO_UPDATE": "1"},
                run_fn=fake_run_supported,
            )
        )
        hc.untrust_ephemeral_formula(
            "416rehman/guardrails/grdr",
            env={"HOMEBREW_NO_AUTO_UPDATE": "1"},
            run_fn=fake_run_supported,
        )
        self.assertEqual(
            seen_cmds,
            [
                (["brew", "command", "trust"], False),
                (["brew", "trust", "--formula", "416rehman/guardrails/grdr"], True),
                (["brew", "untrust", "--formula", "416rehman/guardrails/grdr"], False),
            ],
        )

        unsupported_cmds: list[list[str]] = []

        def fake_run_unsupported(cmd: list[str], *, env: dict[str, str] | None = None, check: bool = True):
            unsupported_cmds.append(cmd)
            return subprocess.CompletedProcess(cmd, 1, "", "Error: Unknown command: brew trust")

        self.assertFalse(
            hc.trust_ephemeral_formula("416rehman/guardrails/grdr", run_fn=fake_run_unsupported)
        )
        self.assertEqual(unsupported_cmds, [["brew", "command", "trust"]])

        self.assertEqual(
            hc.launchd_user_targets(501, "homebrew.mxcl.grdr"),
            ("gui/501/homebrew.mxcl.grdr", "user/501/homebrew.mxcl.grdr"),
        )

        probed_targets: list[str] = []

        def fake_launchd_user_fallback(cmd: list[str], *, check: bool = True):
            del check
            probed_targets.append(cmd[-1])
            if cmd[-1].startswith("gui/"):
                return subprocess.CompletedProcess(cmd, 113, "", "Could not find service")
            return subprocess.CompletedProcess(cmd, 0, "state = running\n\tpid = 8812\n", "")

        self.assertEqual(
            hc._wait_launchd_running(
                "homebrew.mxcl.grdr",
                timeout_s=1.0,
                uid=501,
                run_fn=fake_launchd_user_fallback,
            ),
            "8812",
        )
        self.assertEqual(
            probed_targets,
            ["gui/501/homebrew.mxcl.grdr", "user/501/homebrew.mxcl.grdr"],
        )

        doctor_cwds: list[object] = []
        expected_cwd = ROOT / "deploy" / "qa"

        def fake_doctor_ok(cmd: list[str], *, cwd: object = None, check: bool = True):
            del check
            doctor_cwds.append(cwd)
            return subprocess.CompletedProcess(cmd, 0, json.dumps(sample_doctor), "")

        hc._wait_doctor_ready(
            expected_cwd / "grdr",
            "grdr",
            "homebrew.mxcl.grdr",
            timeout_s=1.0,
            cwd=expected_cwd,
            run_fn=fake_doctor_ok,
        )
        self.assertEqual(doctor_cwds, [expected_cwd])

        release_yml = (ROOT / ".github/workflows/release.yml").read_text("utf-8")
        self.assertIn("publish-homebrew-tap:", release_yml)
        self.assertIn("brew style", release_yml)
        self.assertIn("brew trust --formula", release_yml)
        self.assertIn("brew audit --strict --formula", release_yml)
        self.assertIn("HOMEBREW_TAP_TOKEN", release_yml)

        smoke_yml = (ROOT / ".github/workflows/install-smoke.yml").read_text("utf-8")
        self.assertIn("homebrew-smoke:", smoke_yml)
        self.assertIn("aarch64-apple-darwin", smoke_yml)
        self.assertIn("x86_64-apple-darwin", smoke_yml)
        self.assertIn("macos-26", smoke_yml)
        self.assertIn("macos-15-intel", smoke_yml)
        self.assertIn("python3 -u -I -B deploy/qa/homebrew_cell.py", smoke_yml)

    def test_homebrew_cell_timeout_noninteractive_env_and_fast_archive(self) -> None:
        qa_dir = str(ROOT / "deploy" / "qa")
        if qa_dir not in sys.path:
            sys.path.insert(0, qa_dir)
        release_dir = str(ROOT / "deploy" / "release")
        if release_dir not in sys.path:
            sys.path.insert(0, release_dir)
        import archive_tools as at  # noqa: PLC0415
        import component_tools as ct  # noqa: PLC0415
        import homebrew_cell as hc  # noqa: PLC0415

        self.assertEqual(
            inspect.signature(hc.pack_local_user_archive).parameters["zstd_level"].default,
            1,
        )
        self.assertEqual(
            inspect.signature(at.write_reproducible_archive).parameters["zstd_level"].default,
            19,
        )
        for key in (
            "HOMEBREW_NO_AUTO_UPDATE",
            "HOMEBREW_NO_INSTALL_CLEANUP",
            "HOMEBREW_NO_ENV_HINTS",
            "HOMEBREW_NO_ANALYTICS",
            "HOMEBREW_NO_INSTALLED_DEPENDENTS_CHECK",
            "HOMEBREW_NO_INSTALL_UPGRADE",
            "CI",
        ):
            self.assertEqual(hc.BREW_ENV.get(key), "1")

        seen_run_kwargs: list[dict[str, object]] = []

        def fake_subproc_ok(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
            seen_run_kwargs.append(dict(kwargs))
            return subprocess.CompletedProcess(cmd, 0, "ok", "")

        with unittest.mock.patch.object(hc.subprocess, "run", side_effect=fake_subproc_ok):
            proc = hc._run(["brew", "--prefix"], timeout_s=42.0)
        self.assertEqual(proc.stdout, "ok")
        self.assertEqual(seen_run_kwargs[0]["stdin"], subprocess.DEVNULL)
        self.assertEqual(seen_run_kwargs[0]["timeout"], 42.0)

        def fake_subproc_timeout_bytes(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
            del kwargs
            raise subprocess.TimeoutExpired(
                cmd=cmd,
                timeout=12.5,
                output=b"partial stdout",
                stderr=b"partial stderr",
            )

        with unittest.mock.patch.object(hc.subprocess, "run", side_effect=fake_subproc_timeout_bytes):
            with self.assertRaises(RuntimeError) as ctx:
                hc._run(["brew", "install", "416rehman/guardrails/grdr"], timeout_s=12.5)
        msg = str(ctx.exception)
        self.assertIn("brew install 416rehman/guardrails/grdr", msg)
        self.assertIn("12.5", msg)
        self.assertIn("partial stdout", msg)
        self.assertIn("partial stderr", msg)

        cfg = ct.load_components_config(ROOT)
        expected_bins = [
            ct.component_filename(comp, "macos", cfg)
            for comp in ct.components_for_os(cfg, "macos", archive="user", scope="workspace")
        ]
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = pathlib.Path(tmp)
            bin_dir = tmp_path / "bin"
            out_dir = tmp_path / "out"
            bin_dir.mkdir()
            out_dir.mkdir()
            for fname in expected_bins:
                (bin_dir / fname).write_bytes(b"stub-macho")

            captured_levels: list[int] = []

            def fake_write_archive(
                archive_path: pathlib.Path,
                fmt: str,
                top_dir: str,
                files: list[tuple[str, pathlib.Path, int]],
                source_date_epoch: int,
                *,
                zstd_level: int = 19,
            ) -> None:
                del fmt, top_dir, files, source_date_epoch
                captured_levels.append(zstd_level)
                archive_path.write_bytes(f"zstd-{zstd_level}".encode("utf-8"))

            with unittest.mock.patch.object(hc.at, "write_reproducible_archive", side_effect=fake_write_archive):
                arc_path, arc_sha, bin_names = hc.pack_local_user_archive(
                    "x86_64-apple-darwin",
                    "0.4.2",
                    bin_dir,
                    out_dir,
                )
            self.assertEqual(bin_names, expected_bins)
            self.assertEqual(captured_levels, [1])
            self.assertEqual(arc_sha, ct.sha256_file(arc_path))

            brew_prefix = tmp_path / "homebrew"
            self.assertEqual(
                hc._brew_install_cmd("416rehman/guardrails/grdr", brew_prefix),
                ["brew", "install", "416rehman/guardrails/grdr"],
            )
            unzstd_bin = brew_prefix / "opt" / "zstd" / "bin" / "unzstd"
            unzstd_bin.parent.mkdir(parents=True)
            unzstd_bin.write_bytes(b"stub-unzstd")
            self.assertEqual(
                hc._brew_install_cmd("416rehman/guardrails/grdr", brew_prefix),
                ["brew", "install", "--ignore-dependencies", "416rehman/guardrails/grdr"],
            )

            pass_calls: list[list[str]] = []

            def fake_brew_test_pass(cmd: list[str], *, env: dict[str, str] | None = None, check: bool = True):
                del env, check
                pass_calls.append(cmd)
                return subprocess.CompletedProcess(cmd, 0, "ok", "")

            hc._run_brew_test_step(
                "416rehman/guardrails/grdr",
                brew_prefix,
                "grdr",
                "0.4.2",
                tmp_path / "brew-test-pass",
                env={"CI": "1"},
                run_fn=fake_brew_test_pass,
            )
            self.assertEqual(pass_calls, [["brew", "test", "416rehman/guardrails/grdr"]])

            fallback_calls: list[tuple[list[str], object]] = []

            def fake_brew_test_outdated_deps(
                cmd: list[str],
                *,
                env: dict[str, str] | None = None,
                cwd: object = None,
                check: bool = True,
            ):
                del env, check
                fallback_calls.append((cmd, cwd))
                if cmd[:2] == ["brew", "test"]:
                    return subprocess.CompletedProcess(cmd, 1, "", "Error: grdr has outdated test dependencies: lz4 xz zstd")
                if cmd[-1] == "--version":
                    return subprocess.CompletedProcess(cmd, 0, "grdr 0.4.2\n", "")
                return subprocess.CompletedProcess(
                    cmd,
                    1,
                    json.dumps({"data": {"schema_version": "grdr.doctor.v1", "install_profile": "user"}}),
                    "",
                )

            test_dir = tmp_path / "brew-test-fallback"
            hc._run_brew_test_step(
                "416rehman/guardrails/grdr",
                brew_prefix,
                "grdr",
                "0.4.2",
                test_dir,
                env={"CI": "1"},
                run_fn=fake_brew_test_outdated_deps,
            )
            expected_cli = str(brew_prefix / "bin" / "grdr")
            self.assertEqual(
                fallback_calls,
                [
                    (["brew", "test", "416rehman/guardrails/grdr"], None),
                    ([expected_cli, "--version"], test_dir),
                    ([expected_cli, "doctor", "--json", "--profile", "user"], test_dir),
                ],
            )

            def fake_brew_test_real_failure(cmd: list[str], *, env: dict[str, str] | None = None, check: bool = True):
                del env, check
                return subprocess.CompletedProcess(cmd, 1, "", "Error: assertion failed in formula test")

            with self.assertRaisesRegex(RuntimeError, "brew test 416rehman/guardrails/grdr"):
                hc._run_brew_test_step(
                    "416rehman/guardrails/grdr",
                    brew_prefix,
                    "grdr",
                    "0.4.2",
                    tmp_path / "brew-test-fail",
                    env={"CI": "1"},
                    run_fn=fake_brew_test_real_failure,
                )

            unzstd_bin.unlink()
            with self.assertRaisesRegex(RuntimeError, "brew test 416rehman/guardrails/grdr"):
                hc._run_brew_test_step(
                    "416rehman/guardrails/grdr",
                    brew_prefix,
                    "grdr",
                    "0.4.2",
                    tmp_path / "brew-test-no-zstd",
                    env={"CI": "1"},
                    run_fn=fake_brew_test_outdated_deps,
                )

    def test_user_install_templates_and_systemd_containers(self) -> None:
        install_tpl = (ROOT / "deploy/packaging/user-install/install.sh.in").read_text("utf-8")
        self.assertTrue(install_tpl.startswith("#!/bin/sh\n"))
        self.assertIn("verify-artefact", install_tpl)
        self.assertIn("uninstall", install_tpl)

        unit_tpl = (ROOT / "deploy/packaging/systemd/user/grdr-daemon.service.in").read_text("utf-8")
        self.assertIn("@PRODUCT_NAME@", unit_tpl)
        self.assertIn("@DAEMON_BIN@", unit_tpl)

        for distro in ("ubuntu-26.04", "debian-13", "fedora"):
            cfile = ROOT / f"deploy/qa/containers/systemd-{distro}.Containerfile"
            txt = cfile.read_text("utf-8")
            self.assertIn("@sha256:", txt, f"{cfile} must pin base image by digest")
            self.assertIn("/var/lib/systemd/linger/testuser", txt)
            self.assertIn("zstd", txt)

        qa_dir = str(ROOT / "deploy" / "qa")
        if qa_dir not in sys.path:
            sys.path.insert(0, qa_dir)
        release_dir = str(ROOT / "deploy" / "release")
        if release_dir not in sys.path:
            sys.path.insert(0, release_dir)
        import component_tools as ct  # noqa: PLC0415
        import linux_user_install as lui  # noqa: PLC0415
        import release_tools as rt  # noqa: PLC0415

        dist_cfg = ct.load_dist_contract(ROOT)
        oidc = rt._extract_dist_oidc(dist_cfg, root=ROOT)
        self.assertEqual(
            lui._dist_repository_uri(dist_cfg, oidc),
            "https://github.com/416rehman/Guardrails",
        )
        self.assertEqual(
            lui._dist_repository_uri(dist_cfg, {**oidc, "repository": "https://git.example.invalid/acme/shield"}),
            "https://git.example.invalid/acme/shield",
        )

    def test_browser_native_host_manifests_match_single_declaration(self) -> None:
        decl = json.loads(
            (ROOT / "contracts/browser/native-messaging-host.json").read_text("utf-8")
        )
        host_name = decl["host_name"]
        expected = {
            "chrome": ("allowed_origins", [f"chrome-extension://{i}/" for i in decl["allowed_extensions"]["chrome"]]),
            "edge": ("allowed_origins", [f"chrome-extension://{i}/" for i in decl["allowed_extensions"]["edge"]]),
            "firefox": ("allowed_extensions", list(decl["allowed_extensions"]["firefox"])),
        }
        chromium_id_re = re.compile(r"^[a-p]{32}$")
        for browser in ("chrome", "edge"):
            for ext_id in decl["allowed_extensions"][browser]:
                self.assertRegex(ext_id, chromium_id_re, f"invalid {browser} extension ID: {ext_id}")
        active_browsers = {browser: spec for browser, spec in expected.items() if spec[1]}
        self.assertIn("firefox", active_browsers)

        wxs_text = (ROOT / "deploy/packaging/wix/Package.wxs").read_text("utf-8")
        macos_post = (ROOT / "deploy/packaging/macos-pkg/scripts/postinstall").read_text("utf-8")
        nfpm_texts = {
            pkg: (ROOT / f"deploy/packaging/{pkg}/nfpm.yaml").read_text("utf-8")
            for pkg in ("deb", "rpm")
        }
        for platform_name in ("windows", "macos", "linux"):
            expected_path = decl["install_targets"][platform_name]["binary_path"]
            for browser, (field, allowed) in expected.items():
                manifest_file = (
                    ROOT
                    / "deploy/packaging/browser-native-hosts"
                    / platform_name
                    / f"{host_name}.{browser}.json"
                )
                if browser not in active_browsers:
                    self.assertFalse(manifest_file.exists(), f"Unexpected manifest {manifest_file}")
                    continue
                self.assertTrue(manifest_file.is_file(), f"Missing manifest {manifest_file}")
                manifest = json.loads(manifest_file.read_text("utf-8"))
                self.assertEqual(manifest["name"], host_name)
                self.assertEqual(manifest["description"], decl["description"])
                self.assertEqual(manifest["path"], expected_path)
                self.assertEqual(manifest["type"], "stdio")
                self.assertEqual(manifest[field], allowed)

        for browser, cfg in decl["install_targets"]["windows"]["browsers"].items():
            if browser in active_browsers:
                self.assertIn(cfg["registry_key"].removeprefix("HKLM\\"), wxs_text)
                self.assertIn(cfg["manifest_filename"], wxs_text)
                self.assertEqual(cfg["manifest_filename"], f"{host_name}.{browser}.json")
            else:
                self.assertNotIn(cfg["manifest_filename"], wxs_text)

        for pkg, nfpm_text in nfpm_texts.items():
            for browser, cfg in decl["install_targets"]["linux"]["browsers"].items():
                if browser in active_browsers:
                    self.assertIn(f"browser-native-hosts/linux/{host_name}.{browser}.json", nfpm_text)
                    self.assertIn(cfg["manifest_path"], nfpm_text)
                else:
                    self.assertNotIn(f"browser-native-hosts/linux/{host_name}.{browser}.json", nfpm_text)

        for browser, cfg in decl["install_targets"]["macos"]["browsers"].items():
            if browser in active_browsers:
                self.assertIn(f"{host_name}.{browser}.json", macos_post)
                self.assertIn(str(pathlib.PurePosixPath(cfg["manifest_path"]).parent), macos_post)
            else:
                self.assertNotIn(f"{host_name}.{browser}.json", macos_post)

    def test_smoke_cell_choose_command_and_reply_denial_contract(self) -> None:
        qa_dir = str(ROOT / "deploy" / "qa")
        if qa_dir not in sys.path:
            sys.path.insert(0, qa_dir)
        import smoke_cell  # noqa: PLC0415

        valid_deny = subprocess.CompletedProcess(
            args=["grdr-hook"],
            returncode=0,
            stdout=json.dumps({
                "hookSpecificOutput": {
                    "hookEventName": "PreToolUse",
                    "permissionDecision": "deny",
                    "permissionDecisionReason": "blocked by policy",
                }
            }),
            stderr="blocked by policy\n",
        )
        self.assertIsNone(smoke_cell._verify_claude_deny(valid_deny, "block"))

        bad_cases = [
            subprocess.CompletedProcess(["grdr-hook"], 2, valid_deny.stdout, "blocked"),
            subprocess.CompletedProcess(
                ["grdr-hook"],
                0,
                json.dumps({
                    "hookSpecificOutput": {
                        "hookEventName": "PreToolUse",
                        "permissionDecision": "allow",
                        "permissionDecisionReason": "allowed",
                    }
                }),
                "reason",
            ),
            subprocess.CompletedProcess(
                ["grdr-hook"],
                0,
                json.dumps({
                    "hookSpecificOutput": {
                        "hookEventName": "PostToolUse",
                        "permissionDecision": "deny",
                        "permissionDecisionReason": "blocked",
                    }
                }),
                "blocked",
            ),
            subprocess.CompletedProcess(
                ["grdr-hook"],
                0,
                json.dumps({
                    "hookSpecificOutput": {
                        "hookEventName": "PreToolUse",
                        "permissionDecision": "deny",
                        "permissionDecisionReason": "   ",
                    }
                }),
                "blocked",
            ),
            subprocess.CompletedProcess(["grdr-hook"], 0, valid_deny.stdout, "   "),
            subprocess.CompletedProcess(["grdr-hook"], 0, "{}", "blocked"),
            subprocess.CompletedProcess(["grdr-hook"], 0, "not-json", "blocked"),
        ]
        for case in bad_cases:
            self.assertIsNotNone(smoke_cell._verify_claude_deny(case, "block"), repr(case))

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            bin_dir = root / "Program Files" / "grdr" / "bin"
            state_dir = root / "state"
            claude_dir = root / ".claude"
            bin_dir.mkdir(parents=True)
            state_dir.mkdir(parents=True)
            claude_dir.mkdir(parents=True)
            hook_bin = bin_dir / ("grdr-hook.exe" if os.name == "nt" else "grdr-hook")
            hook_journal = state_dir / "hook-backup-claude-code.json"
            hook_journal.write_text("{}", encoding="utf-8")
            paths = {
                "grdr_bin": bin_dir / ("grdr.exe" if os.name == "nt" else "grdr"),
                "hook_bin": hook_bin,
                "hook_journal": hook_journal,
                "claude_settings": claude_dir / "settings.json",
            }
            calls: list[list[str]] = []

            def fake_run(argv: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
                calls.append(argv)
                if argv[1:3] == ["hook", "install"]:
                    return subprocess.CompletedProcess(argv, 0, "", "")
                if argv[1:3] == ["hook", "status"]:
                    return subprocess.CompletedProcess(
                        argv,
                        1,
                        json.dumps({"data": {"installed": False, "state": "not-configured"}}),
                        "",
                    )
                raise AssertionError(f"unexpected argv: {argv}")

            stderr_buf = io.StringIO()
            with (
                unittest.mock.patch.object(smoke_cell.subprocess, "run", side_effect=fake_run),
                unittest.mock.patch.object(sys, "stderr", stderr_buf),
            ):
                rc = smoke_cell._cmd_choose(paths)
            self.assertEqual(rc, 1)
            install_cmd = calls[0]
            cmd_idx = install_cmd.index("--command")
            self.assertEqual(install_cmd[cmd_idx + 1], str(hook_bin))
            self.assertIn("not-configured", stderr_buf.getvalue())


if __name__ == "__main__":
    unittest.main()

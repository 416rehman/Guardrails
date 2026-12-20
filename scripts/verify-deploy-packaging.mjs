// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
// Verifies OS packaging units: systemd, nfpm (deb/rpm), WiX MSI, macOS launchd/mobileconfig.

export function checkPackagingUnits(readRel, errors) {
  for (const svc of [
    "deploy/packaging/systemd/grdr-daemon.service",
    "deploy/packaging/systemd/grdr-server.service",
    "deploy/packaging/systemd/user/grdr-daemon.service",
  ]) {
    const txt = readRel(svc);
    if (!txt.includes("[Unit]") || !txt.includes("[Service]") || !txt.includes("[Install]")) {
      errors.push(`${svc}: missing required systemd sections`);
    }
    const execLine = txt.match(/^ExecStart=(.+)$/m);
    if (!execLine || !execLine[1].startsWith("/")) errors.push(`${svc}: ExecStart must be an absolute path`);
    if (!txt.includes("NoNewPrivileges=true")) errors.push(`${svc}: missing NoNewPrivileges=true`);
  }
  const decideSock = readRel("deploy/packaging/systemd/grdr-decide.socket");
  if (!decideSock.includes("SocketMode=0666") || !decideSock.includes("SocketUser=root") || !decideSock.includes("SocketGroup=root") || !decideSock.includes("FileDescriptorName=decide")) {
    errors.push("deploy/packaging/systemd/grdr-decide.socket: must enforce SocketMode=0666, root:root, and FileDescriptorName=decide matching peer_transport.rs");
  }
  const localSock = readRel("deploy/packaging/systemd/grdr-local.socket");
  if (!localSock.includes("SocketMode=0660") || !localSock.includes("SocketGroup=grdr") || !localSock.includes("FileDescriptorName=local")) {
    errors.push("deploy/packaging/systemd/grdr-local.socket: must enforce SocketMode=0660, SocketGroup=grdr, and FileDescriptorName=local");
  }
  const sysusers = readRel("deploy/packaging/systemd/sysusers.d/grdr.conf");
  if (!sysusers.includes("u grdr 65532") || !sysusers.includes("u grdr-engine") || !sysusers.includes("u grdr-uplink") || sysusers.includes("grdr-server")) {
    errors.push("deploy/packaging/systemd/sysusers.d/grdr.conf: must define grdr, grdr-engine, and grdr-uplink only");
  }
  const sysusersServer = readRel("deploy/packaging/systemd/sysusers.d/grdr-server.conf");
  if (!sysusersServer.includes("u grdr-server") || sysusersServer.includes("grdr-engine")) {
    errors.push("deploy/packaging/systemd/sysusers.d/grdr-server.conf: must define grdr-server account cleanly");
  }
  for (const nfpm of ["deploy/packaging/deb/nfpm.yaml", "deploy/packaging/rpm/nfpm.yaml"]) {
    const txt = readRel(nfpm);
    if (!txt.includes("bubblewrap") || !txt.includes("socat") || !txt.includes("owner: root")) {
      errors.push(`${nfpm}: missing bubblewrap/socat weak deps or root ownership on /run/guardrails and /var/lib/grdr`);
    }
  }
  for (const nfpmSrv of ["deploy/packaging/deb/nfpm-server.yaml", "deploy/packaging/rpm/nfpm-server.yaml"]) {
    const txt = readRel(nfpmSrv);
    if (!txt.includes("owner: grdr-server") || !txt.includes("/etc/grdr-server")) {
      errors.push(`${nfpmSrv}: must isolate /etc/grdr-server and /var/lib/grdr-server under grdr-server`);
    }
    if (!txt.includes('dst: "/usr/libexec/grdr-server/grdr"')) {
      errors.push(`${nfpmSrv}: must include the server setup CLI`);
    }
  }
  const mc = readRel("deploy/packaging/macos-pkg/mobileconfig/com.guardrailshq.grdr.mobileconfig");
  if (mc.includes("TEAMID0000") || mc.includes("example.invalid")) {
    errors.push("com.guardrailshq.grdr.mobileconfig: must not contain TEAMID0000 or example.invalid placeholders");
  }
  const wxs = readRel("deploy/packaging/wix/Package.wxs");
  if (
    !wxs.includes('Hidden="yes"')
    || wxs.includes("MsiHiddenProperties")
    || wxs.includes("<Permission ")
    || !wxs.includes("FA;;;SY")
    || !wxs.includes("FA;;;BA")
  ) {
    errors.push("deploy/packaging/wix/Package.wxs: missing Hidden properties, no duplicate MsiHiddenProperties, or SDDL DataDir ACLs");
  }
  if (!/<Environment\b[^>]*Name="PATH"[^>]*Value="\[BinDir\]"[^>]*System="yes"/.test(wxs)) {
    errors.push('deploy/packaging/wix/Package.wxs: missing machine PATH Environment element for [BinDir]');
  }
  const decl = JSON.parse(readRel("deploy/packaging/windows/grdr-services.json"));
  const wxsServiceInstallCount = (wxs.match(/<ServiceInstall\b/g) || []).length;
  const wxsServiceSidCount = (wxs.match(/<ServiceConfig\b[^>]*ServiceSid=/g) || []).length;
  if (wxsServiceInstallCount !== decl.services.length || wxsServiceSidCount !== decl.services.length) {
    errors.push("deploy/packaging/wix/Package.wxs: ServiceInstall and ServiceConfig ServiceSid count must match grdr-services.json");
  }
  if (/\b(?:Account|Name|User|ServiceSid)="(?:LocalSystem|NT SERVICE\\|grdr-daemon|grdr-engine|grdr-uplink|grdr-proxy|restricted|unrestricted)/.test(wxs)
    || /worker-service-aces\.wxi/.test(wxs)
    || wxs.includes('Name="Guardrails ADR"')
    || wxs.includes('Manufacturer="Loonaro"')) {
    errors.push("deploy/packaging/wix/Package.wxs: must derive service names, accounts, SID types, brand metadata, and per-service ACEs from generated .wxi");
  }
  if (!/<Feature[^>]*Id="Core"[^>]*Level="1"[^>]*AllowAbsent="no"/.test(wxs)) {
    errors.push('deploy/packaging/wix/Package.wxs: Feature Core must require Level="1" AllowAbsent="no"');
  }
  const features = new Map();
  for (const [, attrs] of wxs.matchAll(/<Feature\b([^>]*)>/g)) {
    const id = attrs.match(/\bId="([^"]+)"/)?.[1];
    const level = attrs.match(/\bLevel="(\d+)"/)?.[1];
    if (id && level !== undefined) features.set(id, Number(level));
  }
  for (const opt of ["Proxy", "Tray", "Desktop", "Wsl", "Amsi"]) {
    const level = features.get(opt);
    if (level === undefined || level <= 1) {
      errors.push(`deploy/packaging/wix/Package.wxs: optional feature ${opt} must use opt-in Level > 1`);
    }
  }
  const installLayoutRs = readRel("crates/grdr-wire/src/install_layout.rs");
  const daemonLoopsRs = readRel("programs/grdr-daemon/src/runtime_loops/worker_discovery.rs");
  if (!installLayoutRs.includes('"/usr/libexec"') || !daemonLoopsRs.includes("discover_trusted_worker_with_layout")) {
    errors.push("daemon worker lookup: missing /usr/libexec layout integration");
  }
  for (const nfpmPath of ["deploy/packaging/deb/nfpm.yaml", "deploy/packaging/rpm/nfpm.yaml"]) {
    const txt = readRel(nfpmPath);
    for (const worker of ["grdr-daemon", "grdr-engine", "grdr-uplink", "grdr-updater", "grdr-proxy", "grdr-infer"]) {
      const m = txt.match(new RegExp(`src:\\s*"\\$\\{GRDR_BIN_DIR\\}/${worker}"\\s*\\n\\s*dst:\\s*"([^"]+)"`));
      if (!m) {
        errors.push(`${nfpmPath}: missing ${worker} packaging entry`);
      } else if (m[1] !== `/usr/bin/${worker}` && m[1] !== `/usr/libexec/grdr/${worker}`) {
        errors.push(`${nfpmPath}: ${worker} dst ${m[1]} is outside daemon search layout`);
      }
    }
  }
  const rpmPre = readRel("deploy/packaging/rpm/scripts/preremove.sh");
  const rpmPreCode = rpmPre.replace(/^\s*#.*$/gm, "");
  if (!rpmPreCode.includes("-eq 0") || rpmPreCode.includes("-ge 1")) {
    errors.push("deploy/packaging/rpm/scripts/preremove.sh: must only stop/disable on erase ($1 -eq 0), never on upgrade");
  }
  for (const postPath of ["deploy/packaging/deb/scripts/postinstall.sh", "deploy/packaging/rpm/scripts/postinstall.sh"]) {
    const postTxt = readRel(postPath);
    for (const req of [
      "systemctl start grdr-decide.socket grdr-local.socket grdr-daemon.service",
      "systemctl restart grdr-daemon.service",
      "--prepare-handover",
      "install.toml",
      "start",
    ]) {
      if (!postTxt.includes(req)) {
        errors.push(`${postPath}: missing lifecycle requirement ${req}`);
      }
    }
  }
  const launchdDaemon = readRel("deploy/packaging/launchd/com.guardrailshq.grdr.daemon.plist");
  if (launchdDaemon.includes("--config")) {
    errors.push("deploy/packaging/launchd/com.guardrailshq.grdr.daemon.plist: remove unsupported --config flag");
  }
}

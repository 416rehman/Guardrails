#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: The Guardrails ADR Authors
set -euo pipefail

# $1 is the number of installs left: 0 is a removal, 1 or more an upgrade. A removal runs the one
# uninstall routine: it restores agent settings, stops the services, removes the data and accounts
# and, on an enrolled Protected machine, asks for the console-signed authorisation
# (GRDR_UNINSTALL_AUTHORISATION). If it refuses, the package stays installed.
# During RPM upgrades, the new package's %post runs before the old package's %preun, so
# stopping the daemon on non-zero install count would stop the newly upgraded service.
if [ "${1:-0}" -eq 0 ]; then
  grdr_bin="${GRDR_BIN:-/usr/bin/grdr}"
  systemd_dir="${GRDR_SYSTEMD_RUNTIME_DIR:-/run/systemd/system}"
  if [ -x "$grdr_bin" ]; then
    "$grdr_bin" uninstall --package-removal
  elif command -v systemctl >/dev/null 2>&1 && [ -d "$systemd_dir" ]; then
    systemctl disable --now grdr-daemon.service grdr-decide.socket grdr-local.socket || true
  fi
  if [ -x /usr/bin/grdr-updater ]; then
    /usr/bin/grdr-updater remove-journal-key --install-profile protected || true
  fi
fi

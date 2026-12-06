#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: The Guardrails ADR Authors
set -euo pipefail

# $1 is the number of installs left: 0 is a removal, 1 or more an upgrade. A removal runs the one
# uninstall routine: it restores agent settings, stops the services, removes the data and accounts
# and, on an enrolled Protected machine, asks for the console-signed authorisation
# (GRDR_UNINSTALL_AUTHORISATION). If it refuses, the package stays installed.
if [ "${1:-0}" -ge 1 ]; then
  if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
    systemctl stop grdr-daemon.service || true
  fi
elif [ "${1:-0}" -eq 0 ]; then
  if [ -x /usr/bin/grdr ]; then
    /usr/bin/grdr uninstall --package-removal
  elif command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
    systemctl disable --now grdr-daemon.service grdr-decide.socket grdr-local.socket || true
  fi
  if [ -x /usr/bin/grdr-updater ]; then
    /usr/bin/grdr-updater remove-journal-key --install-profile protected || true
  fi
fi

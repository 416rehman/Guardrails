#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: The Guardrails ADR Authors
set -euo pipefail

# One routine restores agent settings, stops the services and, on an enrolled Protected machine,
# asks for the console-signed authorisation (GRDR_UNINSTALL_AUTHORISATION). If it refuses, the
# package stays installed. A purge removes the data afterwards (postrm).
case "${1:-}" in
  upgrade)
    if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
      systemctl stop grdr-daemon.service || true
    fi
    ;;
  remove)
    if [ -x /usr/bin/grdr ]; then
      /usr/bin/grdr uninstall --package-removal --keep-data
    elif command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
      systemctl disable --now grdr-daemon.service grdr-decide.socket grdr-local.socket || true
    fi
    ;;
esac

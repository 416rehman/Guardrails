#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: The Guardrails ADR Authors
set -euo pipefail

# `grdr` is gone by now, so a purge removes what `grdr uninstall` removes on Linux. The lists
# match deploy/packaging/uninstall.toml; a test in programs/grdr checks that they do.
case "${1:-}" in
  purge)
    rm -rf /etc/grdr /var/lib/grdr /var/lib/grdr-engine /run/guardrails
    for account in grdr grdr-engine grdr-uplink; do
      if getent passwd "$account" >/dev/null 2>&1; then
        userdel "$account" || true
      fi
      if getent group "$account" >/dev/null 2>&1; then
        groupdel "$account" || true
      fi
    done
    ;;
esac

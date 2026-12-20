#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: The Guardrails ADR Authors
set -euo pipefail

ensure_safe_dir() {
  local d="$1" owner="$2" grp="$3" mode="$4"
  if [ -L "$d" ]; then
    echo "GRDR-PKG-0001: refusing to follow symlink directory $d" >&2
    exit 1
  fi
  install -d -o "$owner" -g "$grp" -m "$mode" "$d"
  chown "$owner:$grp" "$d"
  chmod "$mode" "$d"
}

install_start_disabled() {
  case "${GRDR_INSTALL_NO_START:-}" in
    1|true|TRUE|yes|YES) return 0 ;;
  esac
  local cfg="${GRDR_INSTALL_FILE:-/etc/grdr/install.toml}"
  if [ -f "$cfg" ] && [ ! -L "$cfg" ]; then
    if grep -Eq '^[[:space:]]*start[[:space:]]*=[[:space:]]*false([[:space:]]*(#.*)?)?$' "$cfg"; then
      return 0
    fi
  fi
  return 1
}

apply_install_file() {
  local cfg="${GRDR_INSTALL_FILE:-/etc/grdr/install.toml}"
  local grdr_bin="${GRDR_BIN:-/usr/bin/grdr}"
  [ -x "$grdr_bin" ] || return 0
  [ -f "$cfg" ] && [ ! -L "$cfg" ] || return 0
  if ! "$grdr_bin" install apply --install-file "$cfg"; then
    echo "The install settings file was not applied and this machine stays standalone; run 'grdr doctor' for the reason." >&2
  fi
}

if command -v systemd-sysusers >/dev/null 2>&1; then
  systemd-sysusers /usr/lib/sysusers.d/grdr.conf
fi

ensure_safe_dir /etc/grdr root root 0750
if [ -L /etc/grdr/project-root.json ]; then
  echo "GRDR-PKG-0001: refusing to follow symlink /etc/grdr/project-root.json" >&2
  exit 1
fi
ensure_safe_dir /var/lib/grdr root root 0750
ensure_safe_dir /run/guardrails root root 0755

systemd_dir="${GRDR_SYSTEMD_RUNTIME_DIR:-/run/systemd/system}"
daemon_bin="${GRDR_DAEMON_BIN:-/usr/bin/grdr-daemon}"

if command -v systemctl >/dev/null 2>&1 && [ -d "$systemd_dir" ]; then
  systemctl daemon-reload
  systemctl preset grdr-decide.socket grdr-local.socket grdr-daemon.service
  if ! install_start_disabled; then
    if systemctl is-active --quiet grdr-daemon.service; then
      if [ -x "$daemon_bin" ] && "$daemon_bin" --help 2>/dev/null | grep -q -- '--prepare-handover'; then
        "$daemon_bin" --prepare-handover || true
      fi
      for sock in grdr-decide.socket grdr-local.socket; do
        if ! systemctl is-active --quiet "$sock"; then
          systemctl start "$sock"
        fi
      done
      systemctl restart grdr-daemon.service
    else
      systemctl start grdr-decide.socket grdr-local.socket grdr-daemon.service
    fi
    apply_install_file
  fi
fi

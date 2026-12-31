#!/usr/bin/env bash
set -euo pipefail

INSTALL_DIR="/opt/pasarguard-max-user"
CONFIG_DIR="/etc/pasarguard-max-user"
STATE_DIR="/var/lib/pasarguard-max-user"
SERVICE_NAME="pasarguard-max-user"
UNIT_FILE="/etc/systemd/system/${SERVICE_NAME}.service"
BIN_WRAPPER="/usr/local/bin/pg-max-user"

say() { printf '\033[1;34m[pg-max-user]\033[0m %s\n' "$*"; }
err() { printf '\033[1;31m[error]\033[0m %s\n' "$*" >&2; }

if [[ "${EUID}" -ne 0 ]]; then
  err "Please run as root (sudo)."
  exit 1
fi

say "Stopping and disabling ${SERVICE_NAME}..."
if [[ -x "$BIN_WRAPPER" ]]; then
  "$BIN_WRAPPER" unpatch-ui 2>/dev/null || true
fi
systemctl disable --now "$SERVICE_NAME" 2>/dev/null || true
rm -f "$UNIT_FILE" "$BIN_WRAPPER"
rm -rf "$INSTALL_DIR"
systemctl daemon-reload

TTY="/dev/tty"
[[ ! -r "$TTY" ]] && TTY="/dev/stdin"
printf 'Also delete config (%s) and state database (%s)? [y/N]: ' "$CONFIG_DIR" "$STATE_DIR"
ans=""
IFS= read -r ans <"$TTY" || true
ans="$(echo "${ans:-n}" | tr '[:upper:]' '[:lower:]')"
if [[ "$ans" == "y" || "$ans" == "yes" ]]; then
  rm -rf "$CONFIG_DIR" "$STATE_DIR"
  say "Removed config and state data."
else
  say "Kept ${CONFIG_DIR} and ${STATE_DIR}."
fi

say "Uninstall complete."

#!/usr/bin/env bash
set -euo pipefail

REPO_URL="${REPO_URL:-https://github.com/ahhb58290-debug/pasarguard-max-user}"
BRANCH="${BRANCH:-main}"
INSTALL_DIR="/opt/pasarguard-max-user"
SERVICE_NAME="pasarguard-max-user"
UNIT_FILE="/etc/systemd/system/${SERVICE_NAME}.service"
BIN_WRAPPER="/usr/local/bin/pg-max-user"

say() { printf '\033[1;34m[pg-max-user]\033[0m %s\n' "$*"; }
err() { printf '\033[1;31m[error]\033[0m %s\n' "$*" >&2; }

if [[ "${EUID}" -ne 0 ]]; then
  err "Please run as root (sudo)."
  exit 1
fi

OLD_VER="none"
if [[ -f "${INSTALL_DIR}/VERSION" ]]; then
  OLD_VER="$(tr -d '[:space:]' <"${INSTALL_DIR}/VERSION")"
fi

say "Updating pasarguard-max-user (current: ${OLD_VER})..."
say "Your /etc/pasarguard-max-user/config.json and state database will be preserved."

if [[ -d "${INSTALL_DIR}/.git" ]] && command -v git >/dev/null 2>&1; then
  git -C "$INSTALL_DIR" fetch --depth 1 origin "$BRANCH"
  git -C "$INSTALL_DIR" reset --hard "origin/${BRANCH}"
elif command -v curl >/dev/null 2>&1; then
  tmp_dir="$(mktemp -d)"
  trap 'rm -rf "$tmp_dir"' EXIT
  curl -fsSL "${REPO_URL}/archive/refs/heads/${BRANCH}.tar.gz" -o "${tmp_dir}/src.tar.gz"
  mkdir -p "$INSTALL_DIR"
  find "$INSTALL_DIR" -mindepth 1 -maxdepth 1 -exec rm -rf {} +
  tar -xzf "${tmp_dir}/src.tar.gz" -C "$INSTALL_DIR" --strip-components=1
else
  err "Neither git repository nor curl is available to update."
  exit 1
fi

chmod +x "${INSTALL_DIR}/install.sh" "${INSTALL_DIR}/update.sh" "${INSTALL_DIR}/uninstall.sh" 2>/dev/null || true

cat >"$BIN_WRAPPER" <<'EOF'
#!/usr/bin/env bash
export PYTHONPATH=/opt/pasarguard-max-user/src
exec /usr/bin/python3 -m pg_max_user.cli --config /etc/pasarguard-max-user/config.json "$@"
EOF
chmod 755 "$BIN_WRAPPER"

if [[ -f "${INSTALL_DIR}/systemd/${SERVICE_NAME}.service" ]]; then
  cp "${INSTALL_DIR}/systemd/${SERVICE_NAME}.service" "$UNIT_FILE"
fi

NEW_VER="unknown"
if [[ -f "${INSTALL_DIR}/VERSION" ]]; then
  NEW_VER="$(tr -d '[:space:]' <"${INSTALL_DIR}/VERSION")"
fi

systemctl daemon-reload
systemctl restart "$SERVICE_NAME"
if [[ -f /etc/pasarguard-max-user/config.json ]]; then
  if python3 -c "import json; d=json.load(open('/etc/pasarguard-max-user/config.json')); raise SystemExit(0 if d.get('ui_patch',{}).get('enabled') else 1)" 2>/dev/null; then
    say "Re-applying UI patch to Official PasarGuard dashboard..."
    "$BIN_WRAPPER" patch-ui || true
  fi
fi
say "Updated: ${OLD_VER} -> ${NEW_VER}"
systemctl --no-pager --lines=5 status "$SERVICE_NAME" || true

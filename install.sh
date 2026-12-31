#!/usr/bin/env bash
set -euo pipefail

REPO_URL="${REPO_URL:-https://github.com/ahhb58290-debug/pasarguard-max-user}"
BRANCH="${BRANCH:-main}"
INSTALL_DIR="/opt/pasarguard-max-user"
CONFIG_DIR="/etc/pasarguard-max-user"
CONFIG_FILE="${CONFIG_DIR}/config.json"
STATE_DIR="/var/lib/pasarguard-max-user"
SERVICE_NAME="pasarguard-max-user"
UNIT_FILE="/etc/systemd/system/${SERVICE_NAME}.service"
BIN_WRAPPER="/usr/local/bin/pg-max-user"

say() { printf '\033[1;34m[pg-max-user]\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m[warn]\033[0m %s\n' "$*"; }
err() { printf '\033[1;31m[error]\033[0m %s\n' "$*" >&2; }

if [[ "${EUID}" -ne 0 ]]; then
  err "Please run as root (sudo)."
  exit 1
fi

for cmd in python3 systemctl; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    err "Required command missing: $cmd"
    exit 1
  fi
done

if ! python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3, 9) else 1)'; then
  err "Python 3.9+ is required."
  exit 1
fi

if ! command -v git >/dev/null 2>&1 && ! command -v curl >/dev/null 2>&1; then
  err "Either git or curl is required."
  exit 1
fi

TTY="/dev/tty"
if [[ ! -r "$TTY" ]]; then
  TTY="/dev/stdin"
fi

prompt_default() {
  local label="$1"
  local default="$2"
  local val=""
  printf '%s [%s]: ' "$label" "$default" >/dev/tty 2>/dev/null || printf '%s [%s]: ' "$label" "$default"
  IFS= read -r val <"$TTY" || true
  if [[ -z "$val" ]]; then
    printf '%s' "$default"
  else
    printf '%s' "$val"
  fi
}

prompt_secret() {
  local label="$1"
  local val=""
  printf '%s: ' "$label" >/dev/tty 2>/dev/null || printf '%s: ' "$label"
  IFS= read -r -s val <"$TTY" || true
  printf '\n' >/dev/tty 2>/dev/null || printf '\n'
  printf '%s' "$val"
}

prompt_yn() {
  local label="$1"
  local default="$2"
  local hint="y/N"
  [[ "$default" == "y" ]] && hint="Y/n"
  local val=""
  printf '%s [%s]: ' "$label" "$hint" >/dev/tty 2>/dev/null || printf '%s [%s]: ' "$label" "$hint"
  IFS= read -r val <"$TTY" || true
  val="$(echo "${val:-$default}" | tr '[:upper:]' '[:lower:]')"
  [[ "$val" == "y" || "$val" == "yes" ]]
}

fetch_source() {
  say "Fetching source from ${REPO_URL} (${BRANCH})..."
  if [[ -d "${INSTALL_DIR}/.git" ]] && command -v git >/dev/null 2>&1; then
    git -C "$INSTALL_DIR" fetch --depth 1 origin "$BRANCH"
    git -C "$INSTALL_DIR" reset --hard "origin/${BRANCH}"
  elif command -v git >/dev/null 2>&1; then
    rm -rf "$INSTALL_DIR"
    git clone --depth 1 --branch "$BRANCH" "$REPO_URL" "$INSTALL_DIR"
  else
    local tmp_dir
    tmp_dir="$(mktemp -d)"
    trap 'rm -rf "$tmp_dir"' RETURN
    curl -fsSL "${REPO_URL}/archive/refs/heads/${BRANCH}.tar.gz" -o "${tmp_dir}/src.tar.gz"
    rm -rf "$INSTALL_DIR"
    mkdir -p "$INSTALL_DIR"
    tar -xzf "${tmp_dir}/src.tar.gz" -C "$INSTALL_DIR" --strip-components=1
  fi
  chmod +x "${INSTALL_DIR}/install.sh" "${INSTALL_DIR}/update.sh" "${INSTALL_DIR}/uninstall.sh" 2>/dev/null || true
}

install_wrapper_and_unit() {
  cat >"$BIN_WRAPPER" <<'EOF'
#!/usr/bin/env bash
export PYTHONPATH=/opt/pasarguard-max-user/src
exec /usr/bin/python3 -m pg_max_user.cli --config /etc/pasarguard-max-user/config.json "$@"
EOF
  chmod 755 "$BIN_WRAPPER"
  cp "${INSTALL_DIR}/systemd/${SERVICE_NAME}.service" "$UNIT_FILE"
  mkdir -p "$CONFIG_DIR" "$STATE_DIR"
  chmod 700 "$CONFIG_DIR" "$STATE_DIR"
}

run_wizard() {
  say "Configuring pasarguard-max-user..."
  local main_url main_auth main_user main_pass main_key
  main_url="$(prompt_default "Official PasarGuard URL" "https://127.0.0.1:8000")"
  main_auth="$(prompt_default "Main panel auth type (password / api_key)" "password")"
  main_user=""
  main_pass=""
  main_key=""
  if [[ "$main_auth" == "api_key" ]]; then
    main_key="$(prompt_secret "Main panel API key")"
  else
    main_auth="password"
    main_user="$(prompt_default "Main panel admin username" "admin")"
    main_pass="$(prompt_secret "Main panel admin password")"
  fi

  local dorna_enabled="false"
  local dorna_url="https://127.0.0.1:8443"
  local dorna_auth="password"
  local dorna_user=""
  local dorna_pass=""
  local dorna_key=""
  local combine_vpn="false"

  if prompt_yn "Sync per-user max_connections from a forked/Dorna panel?" "n"; then
    dorna_enabled="true"
    dorna_url="$(prompt_default "Dorna panel URL" "https://127.0.0.1:8443")"
    dorna_auth="$(prompt_default "Dorna auth type (password / api_key)" "password")"
    if [[ "$dorna_auth" == "api_key" ]]; then
      dorna_key="$(prompt_secret "Dorna API key")"
    else
      dorna_auth="password"
      dorna_user="$(prompt_default "Dorna admin username" "admin")"
      dorna_pass="$(prompt_secret "Dorna admin password")"
    fi
    if prompt_yn "Combine Dorna VPN online IPs with Official Xray IPs?" "n"; then
      combine_vpn="true"
    fi
  fi

  local default_limit poll_sec cooldown_sec ignored_raw dry_run
  default_limit="$(prompt_default "Default max concurrent IPs (0 = only per-user/Dorna limits)" "0")"
  poll_sec="$(prompt_default "Poll interval in seconds (>= 5)" "10")"
  cooldown_sec="$(prompt_default "Kick cooldown in seconds (>= 5)" "20")"
  ignored_raw="$(prompt_default "Ignored relay/tunnel IPs or CIDRs (comma-separated, optional)" "")"
  dry_run="false"
  if prompt_yn "Start in dry-run mode (log violations without kicking)?" "n"; then
    dry_run="true"
  fi

  local ui_patch_enabled="false"
  local ui_container="pasarguard-main-pasarguard-1"
  if command -v docker >/dev/null 2>&1; then
    local detected=""
    detected="$(docker ps --format '{{.Names}} {{.Image}}' 2>/dev/null | awk '$1 ~ /pasarguard-main/ {print $1; exit}')"
    if [[ -z "$detected" ]]; then
      detected="$(docker ps --format '{{.Names}} {{.Image}}' 2>/dev/null | awk '$2 ~ /pasarguard\/panel/ {print $1; exit}')"
    fi
    if [[ -n "$detected" ]]; then
      ui_container="$detected"
      if prompt_yn "Add native 'Max Connections (IP)' field inside ${ui_container} Users modal (no backend/DB change)?" "y"; then
        ui_patch_enabled="true"
        ui_container="$(prompt_default "Official PasarGuard container name" "$ui_container")"
      fi
    fi
  fi

  CFG_FILE="$CONFIG_FILE" \
  MAIN_URL="$main_url" MAIN_AUTH="$main_auth" MAIN_USER="$main_user" MAIN_PASS="$main_pass" MAIN_KEY="$main_key" \
  DORNA_ENABLED="$dorna_enabled" DORNA_URL="$dorna_url" DORNA_AUTH="$dorna_auth" DORNA_USER="$dorna_user" DORNA_PASS="$dorna_pass" DORNA_KEY="$dorna_key" COMBINE_VPN="$combine_vpn" \
  DEFAULT_LIMIT="$default_limit" POLL_SEC="$poll_sec" COOLDOWN_SEC="$cooldown_sec" IGNORED_RAW="$ignored_raw" DRY_RUN="$dry_run" \
  UI_PATCH_ENABLED="$ui_patch_enabled" UI_CONTAINER="$ui_container" \
  PYTHONPATH="${INSTALL_DIR}/src" python3 - <<'PY'
import os
from pg_max_user.config import (
    AppConfig, DornaSyncConfig, EnforcementConfig, PanelConfig, StateConfig, TelegramConfig, UIPatchConfig, save_config
)

ignored = ["127.0.0.1", "::1"]
for part in os.environ.get("IGNORED_RAW", "").split(","):
    s = part.strip()
    if s and s not in ignored:
        ignored.append(s)

cfg = AppConfig(
    panel=PanelConfig(
        url=os.environ["MAIN_URL"],
        auth_type=os.environ["MAIN_AUTH"],
        username=os.environ["MAIN_USER"],
        password=os.environ["MAIN_PASS"],
        api_key=os.environ["MAIN_KEY"],
        verify_ssl=False,
    ),
    dorna_sync=DornaSyncConfig(
        enabled=os.environ["DORNA_ENABLED"] == "true",
        panel=PanelConfig(
            url=os.environ["DORNA_URL"],
            auth_type=os.environ["DORNA_AUTH"],
            username=os.environ["DORNA_USER"],
            password=os.environ["DORNA_PASS"],
            api_key=os.environ["DORNA_KEY"],
            verify_ssl=False,
        ),
        combine_dorna_vpn_ips=os.environ["COMBINE_VPN"] == "true",
    ),
    enforcement=EnforcementConfig(
        default_max_ips=int(os.environ["DEFAULT_LIMIT"] or 0),
        poll_interval_seconds=int(os.environ["POLL_SEC"] or 10),
        cooldown_seconds=int(os.environ["COOLDOWN_SEC"] or 20),
        ignored_ips=ignored,
        dry_run=os.environ["DRY_RUN"] == "true",
    ),
    telegram=TelegramConfig(enabled=False),
    state=StateConfig(db_path="/var/lib/pasarguard-max-user/state.db", log_level="INFO"),
    ui_patch=UIPatchConfig(
        enabled=os.environ["UI_PATCH_ENABLED"] == "true",
        container_name=os.environ["UI_CONTAINER"],
        auto_repatch=True,
    ),
)
save_config(cfg, os.environ["CFG_FILE"])
PY

  say "Testing API credentials..."
  if ! "$BIN_WRAPPER" test-auth; then
    warn "API test failed! Please review credentials in ${CONFIG_FILE} and run: pg-max-user test-auth"
  fi
}

fetch_source
install_wrapper_and_unit

if [[ -f "$CONFIG_FILE" ]]; then
  if prompt_yn "Existing config found at ${CONFIG_FILE}. Reconfigure it?" "n"; then
    run_wizard
  else
    say "Keeping existing ${CONFIG_FILE}"
  fi
else
  run_wizard
fi

systemctl daemon-reload
systemctl enable --now "$SERVICE_NAME"
if [[ -f "$CONFIG_FILE" ]]; then
  if python3 -c "import json; d=json.load(open('${CONFIG_FILE}')); raise SystemExit(0 if d.get('ui_patch',{}).get('enabled') else 1)" 2>/dev/null; then
    say "Applying UI patch to Official PasarGuard dashboard..."
    "$BIN_WRAPPER" patch-ui || warn "UI patch failed; you can retry with: pg-max-user patch-ui"
  fi
fi
say "Installed and started ${SERVICE_NAME}!"
systemctl --no-pager --lines=5 status "$SERVICE_NAME" || true
say "Manage anytime with: pg-max-user"
say "Update anytime with: pg-max-user update"

"""CLI and interactive menu for pasarguard-max-user."""

from __future__ import annotations

import argparse
import asyncio
import datetime as dt
import logging
import os
import signal
import subprocess
import sys
from pathlib import Path
from typing import Any

from . import __version__
from .api_client import PasarGuardClient
from .config import AppConfig, DEFAULT_CONFIG_PATH, load_config, save_config
from .enforcer import (
    MaxUserEnforcer,
    filter_active_ips,
    parse_ignored_networks,
    parse_note_max_ips,
    resolve_effective_limit,
)
from .state import StateStore
from .ui_patcher import is_container_patched, patch_container, unpatch_container

INSTALL_DIR = Path("/opt/pasarguard-max-user")
SERVICE_NAME = "pasarguard-max-user"


def _fmt_ts(ts: float | None) -> str:
    if not ts:
        return "-"
    try:
        return dt.datetime.fromtimestamp(float(ts)).strftime("%Y-%m-%d %H:%M:%S")
    except (OSError, ValueError, TypeError):
        return "-"


def _build_clients(cfg: AppConfig) -> tuple[PasarGuardClient, PasarGuardClient | None]:
    main_client = PasarGuardClient(cfg.panel)
    dorna_client = PasarGuardClient(cfg.dorna_sync.panel) if cfg.dorna_sync.enabled else None
    return main_client, dorna_client


def _setup_logging(level: str) -> None:
    logging.basicConfig(
        level=getattr(logging, level.upper(), logging.INFO),
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )


def _cmd_run(config_path: Path) -> int:
    cfg = load_config(config_path)
    _setup_logging(cfg.state.log_level)
    state = StateStore(cfg.state.db_path)
    main_client, dorna_client = _build_clients(cfg)
    enforcer = MaxUserEnforcer(cfg, state, main_client, dorna_client, config_path=config_path)

    async def _main() -> None:
        stop_event = asyncio.Event()
        loop = asyncio.get_running_loop()
        for sig in (signal.SIGINT, signal.SIGTERM):
            try:
                loop.add_signal_handler(sig, stop_event.set)
            except NotImplementedError:
                pass
        try:
            await enforcer.run_forever(stop_event)
        finally:
            state.close()

    try:
        asyncio.run(_main())
    except KeyboardInterrupt:
        pass
    return 0


def _cmd_status(config_path: Path) -> int:
    cfg = load_config(config_path)
    state = StateStore(cfg.state.db_path)
    try:
        st = state.get_status()
        cooldowns = state.get_all_cooldowns()
        rules = state.get_user_rules()
    finally:
        state.close()

    print(f"pasarguard-max-user v{__version__}")
    print(f"Config:            {config_path}")
    print(f"Main Panel:        {cfg.panel.url} ({cfg.panel.auth_type})")
    print(f"Dorna Sync:        {'ON' if cfg.dorna_sync.enabled else 'OFF'}"
          + (f" ({cfg.dorna_sync.panel.url}, combine={cfg.dorna_sync.combine_dorna_vpn_ips})" if cfg.dorna_sync.enabled else ""))
    print(f"Default Max IPs:   {cfg.enforcement.default_max_ips} (0 = unlimited)")
    print(f"Poll / Cooldown:   {cfg.enforcement.poll_interval_seconds}s / {cfg.enforcement.cooldown_seconds}s")
    print(f"Threshold / Win:   {cfg.enforcement.violation_threshold} strikes / {cfg.enforcement.ip_active_window_seconds}s")
    print(f"Dry Run:           {'ON' if cfg.enforcement.dry_run else 'OFF'}")
    print(f"Ignored IPs:       {', '.join(cfg.enforcement.ignored_ips) or '-'}")
    print(f"DB Rules:          {len(rules)} custom user rules")
    if cfg.ui_patch.enabled:
        try:
            patched = is_container_patched(
                cfg.ui_patch.container_name,
                version=__version__,
                dashboard_dir=cfg.ui_patch.dashboard_dir,
            )
            ui_state = "PATCHED" if patched else "PENDING"
        except Exception:
            ui_state = "UNKNOWN"
        print(f"UI Patch:          ON ({cfg.ui_patch.container_name}, {ui_state})")
    else:
        print("UI Patch:          OFF")
    if st:
        print(f"Last Cycle:        {_fmt_ts(st.get('last_cycle_at'))} ({st.get('cycle_ms', '-')} ms)")
        print(f"Active / Checked:  {st.get('active_users', 0)} active / {st.get('checked_users', 0)} checked")
        print(f"Dorna Linked:      {st.get('dorna_linked', 0)}")
    else:
        print("Last Cycle:        no data yet (is the service running?)")
    if cooldowns:
        print(f"Active Cooldowns ({len(cooldowns)}):")
        for c in cooldowns:
            print(f"  - {c['username']} ({c['ip_count']}/{c['limit_value']}) restore at {_fmt_ts(c['restore_at'])}")
    else:
        print("Active Cooldowns:  0")
    return 0


def _cmd_check(config_path: Path, username: str) -> int:
    cfg = load_config(config_path)
    state = StateStore(cfg.state.db_path)
    try:
        db_rules = state.get_user_rules()
    finally:
        state.close()

    main_client, dorna_client = _build_clients(cfg)
    user = main_client.get_user(username)
    if not user:
        print(f"User '{username}' not found on {cfg.panel.url}")
        return 1

    dorna_limits: dict[str, tuple[int, int]] = {}
    if dorna_client is not None:
        try:
            dorna_limits = dorna_client.list_dorna_linked_limits()
        except Exception as exc:
            print(f"Warning: Dorna sync failed: {exc}")

    limit = resolve_effective_limit(
        username,
        user.get("group_ids") if isinstance(user.get("group_ids"), list) else None,
        cfg,
        db_rules,
        dorna_limits,
        note=user.get("note"),
    )
    note_lim = parse_note_max_ips(user.get("note"))
    raw_ips = main_client.get_user_online_ips(int(user["id"]))
    if (
        cfg.dorna_sync.enabled
        and cfg.dorna_sync.combine_dorna_vpn_ips
        and dorna_client is not None
        and username in dorna_limits
    ):
        dorna_id = dorna_limits[username][0]
        try:
            for ip, ts in dorna_client.get_user_online_ips(dorna_id).items():
                if ip not in raw_ips or ts > raw_ips[ip]:
                    raw_ips[ip] = ts
        except Exception as exc:
            print(f"Warning: Dorna IP merge failed: {exc}")

    now_ts = dt.datetime.now(dt.timezone.utc).timestamp()
    active_ips = filter_active_ips(
        raw_ips,
        now_ts,
        cfg.enforcement.ip_active_window_seconds,
        parse_ignored_networks(cfg.enforcement.ignored_ips),
    )

    print(f"User:           {username} (id={user.get('id')}, status={user.get('status')})")
    print(f"Online At:      {user.get('online_at') or '-'}")
    print(f"Note Max IP:    {note_lim if note_lim is not None else '-'}")
    print(f"Effective Lim:  {limit} (0 = unlimited)")
    print(f"Raw IPs:        {len(raw_ips)}")
    print(f"Active IPs:     {len(active_ips)}")
    for ip, ts in sorted(active_ips.items()):
        print(f"  * {ip}  (last seen {_fmt_ts(ts)})")
    if not active_ips and raw_ips:
        print("All raw IPs were ignored or older than active window:")
        for ip, ts in sorted(raw_ips.items()):
            print(f"  - {ip}  (last seen {_fmt_ts(ts)})")
    return 0


def _cmd_set_limit(config_path: Path, username: str, value: str) -> int:
    cfg = load_config(config_path)
    state = StateStore(cfg.state.db_path)
    try:
        if value.lower() in ("clear", "reset", "none"):
            state.set_user_limit(username, None)
            print(f"Cleared custom limit for '{username}'.")
        else:
            n = max(0, int(value))
            state.set_user_limit(username, n)
            print(f"Set limit for '{username}' -> {n} (0 = unlimited).")
    finally:
        state.close()
    return 0


def _cmd_set_default(config_path: Path, value: int) -> int:
    cfg = load_config(config_path)
    cfg.enforcement.default_max_ips = max(0, int(value))
    save_config(cfg, config_path)
    print(f"Updated default_max_ips -> {cfg.enforcement.default_max_ips} (auto-reloaded by service).")
    return 0


def _cmd_exempt(config_path: Path, username: str, remove: bool) -> int:
    cfg = load_config(config_path)
    state = StateStore(cfg.state.db_path)
    try:
        state.set_user_exempt(username, not remove)
    finally:
        state.close()
    print(f"User '{username}' exempt status -> {'REMOVED' if remove else 'EXEMPT'}.")
    return 0


def _cmd_ignore_ip(config_path: Path, cidr: str, remove: bool) -> int:
    cfg = load_config(config_path)
    entry = cidr.strip()
    if not entry:
        print("IP/CIDR cannot be empty.")
        return 1
    if remove:
        cfg.enforcement.ignored_ips = [x for x in cfg.enforcement.ignored_ips if x != entry]
        print(f"Removed '{entry}' from ignored_ips.")
    else:
        if not parse_ignored_networks([entry]):
            print(f"Invalid IP/CIDR: {entry}")
            return 1
        if entry not in cfg.enforcement.ignored_ips:
            cfg.enforcement.ignored_ips.append(entry)
        print(f"Added '{entry}' to ignored_ips.")
    save_config(cfg, config_path)
    return 0


def _cmd_dry_run(config_path: Path, mode: str) -> int:
    cfg = load_config(config_path)
    cfg.enforcement.dry_run = mode.lower() in ("on", "true", "1", "yes")
    save_config(cfg, config_path)
    print(f"dry_run -> {'ON' if cfg.enforcement.dry_run else 'OFF'}")
    return 0


def _cmd_rules(config_path: Path) -> int:
    cfg = load_config(config_path)
    state = StateStore(cfg.state.db_path)
    try:
        rules = state.get_user_rules()
    finally:
        state.close()
    print(f"Default limit: {cfg.enforcement.default_max_ips}")
    print(f"Config exempt: {', '.join(cfg.enforcement.exempt_users) or '-'}")
    print(f"Config user_limits: {cfg.enforcement.user_limits or '{}'}")
    print(f"Config group_limits: {cfg.enforcement.group_limits or '{}'}")
    if rules:
        print("SQLite user rules:")
        for uname, r in sorted(rules.items()):
            print(f"  - {uname}: max_ips={r['max_ips']} exempt={r['exempt']}")
    else:
        print("SQLite user rules: (none)")
    return 0


def _cmd_logs(config_path: Path, limit: int) -> int:
    cfg = load_config(config_path)
    state = StateStore(cfg.state.db_path)
    try:
        events = state.list_events(limit=limit)
    finally:
        state.close()
    if not events:
        print("No violation events recorded yet.")
        return 0
    for ev in events:
        ips_str = ", ".join(ev["ips"]) if ev["ips"] else "-"
        tag = " [DRY]" if ev["dry_run"] else ""
        print(
            f"{_fmt_ts(ev['ts'])} | {ev['action']}{tag} | {ev['username']} "
            f"({ev['ip_count']}/{ev['limit_value']}) | {ips_str}"
        )
    return 0


def _cmd_test_auth(config_path: Path) -> int:
    cfg = load_config(config_path)
    main_client, dorna_client = _build_clients(cfg)
    ok = True
    try:
        res = main_client.test_connection()
        print(f"[OK] Main Panel ({cfg.panel.url}): nodes={res['nodes_count']}, users={res['total_users']}")
    except Exception as exc:
        print(f"[FAIL] Main Panel ({cfg.panel.url}): {exc}")
        ok = False
    if dorna_client is not None:
        try:
            res = dorna_client.test_connection()
            linked = dorna_client.list_dorna_linked_limits()
            print(
                f"[OK] Dorna Panel ({cfg.dorna_sync.panel.url}): "
                f"nodes={res['nodes_count']}, linked_limited={len(linked)}"
            )
        except Exception as exc:
            print(f"[FAIL] Dorna Panel ({cfg.dorna_sync.panel.url}): {exc}")
            ok = False
    return 0 if ok else 1


def _cmd_patch_ui(config_path: Path, container: str | None) -> int:
    cfg = load_config(config_path)
    target = (container or cfg.ui_patch.container_name).strip()
    res = patch_container(target, dashboard_dir=cfg.ui_patch.dashboard_dir, version=__version__)
    print(f"[OK] Patched {res['container']} (v{res['version']}): {', '.join(res['files'])}")
    return 0


def _cmd_unpatch_ui(config_path: Path, container: str | None) -> int:
    cfg = load_config(config_path)
    target = (container or cfg.ui_patch.container_name).strip()
    res = unpatch_container(target, dashboard_dir=cfg.ui_patch.dashboard_dir)
    print(f"[OK] Unpatched {res['container']}: {', '.join(res['restored']) or 'nothing to restore'}")
    return 0


def _run_script(name: str) -> int:
    script = INSTALL_DIR / name
    if not script.is_file():
        print(f"Script not found: {script}")
        return 1
    return subprocess.call(["bash", str(script)])


def _interactive_menu(config_path: Path) -> int:
    while True:
        print("\n=== pasarguard-max-user v{} ===".format(__version__))
        print("1) Status / وضعیت")
        print("2) Check user online IPs / بررسی IP آنلاین کاربر")
        print("3) Set user limit / تنظیم محدودیت کاربر")
        print("4) Set default limit / تنظیم محدودیت پیش‌فرض")
        print("5) Exempt / un-exempt user / معافیت کاربر")
        print("6) Add / remove ignored IP or CIDR / نادیده گرفتن IP")
        print("7) Toggle dry-run mode / حالت آزمایشی")
        print("8) View rules / لیست قوانین")
        print("9) View violation logs / لاگ تخلف‌ها")
        print("10) Test panel connection / تست اتصال پنل")
        print("11) Update / آپدیت")
        print("12) Restart service / ری‌استارت سرویس")
        print("13) Patch PasarGuard UI (add field) / افزودن فیلد به پنل اصلی")
        print("14) Unpatch PasarGuard UI (remove field) / حذف فیلد از پنل اصلی")
        print("0) Exit / خروج")
        try:
            choice = input("Select [0-14]: ").strip()
        except (EOFError, KeyboardInterrupt):
            print()
            return 0

        try:
            if choice == "1":
                _cmd_status(config_path)
            elif choice == "2":
                u = input("Username: ").strip()
                if u:
                    _cmd_check(config_path, u)
            elif choice == "3":
                u = input("Username: ").strip()
                v = input("Max IPs (0=unlimited, 'clear'=remove): ").strip()
                if u and v:
                    _cmd_set_limit(config_path, u, v)
            elif choice == "4":
                v = int(input("Default max IPs (0=unlimited): ").strip())
                _cmd_set_default(config_path, v)
            elif choice == "5":
                u = input("Username: ").strip()
                rem = input("Remove exemption? [y/N]: ").strip().lower() == "y"
                if u:
                    _cmd_exempt(config_path, u, rem)
            elif choice == "6":
                ip = input("IP or CIDR: ").strip()
                rem = input("Remove entry? [y/N]: ").strip().lower() == "y"
                if ip:
                    _cmd_ignore_ip(config_path, ip, rem)
            elif choice == "7":
                mode = input("dry-run [on/off]: ").strip().lower()
                if mode in ("on", "off"):
                    _cmd_dry_run(config_path, mode)
            elif choice == "8":
                _cmd_rules(config_path)
            elif choice == "9":
                _cmd_logs(config_path, 30)
            elif choice == "10":
                _cmd_test_auth(config_path)
            elif choice == "11":
                _run_script("update.sh")
            elif choice == "12":
                if os.name == "posix":
                    subprocess.call(["systemctl", "restart", SERVICE_NAME])
                    subprocess.call(["systemctl", "--no-pager", "status", SERVICE_NAME])
                else:
                    print("systemctl is only available on Linux.")
            elif choice == "13":
                _cmd_patch_ui(config_path, None)
            elif choice == "14":
                _cmd_unpatch_ui(config_path, None)
            elif choice == "0":
                return 0
            else:
                print("Invalid option.")
        except Exception as exc:
            print(f"Error: {exc}")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pg-max-user",
        description="Lightweight external concurrent-IP limiter for PasarGuard",
    )
    parser.add_argument(
        "--config",
        default=DEFAULT_CONFIG_PATH,
        help=f"Path to config.json (default: {DEFAULT_CONFIG_PATH})",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")

    sub = parser.add_subparsers(dest="command")
    sub.add_parser("run", help="Run the enforcement daemon")
    sub.add_parser("status", help="Show service status and metrics")

    p_check = sub.add_parser("check", help="Inspect active IPs and effective limit for a user")
    p_check.add_argument("username")

    p_set = sub.add_parser("set-limit", help="Set custom IP limit for a user (or 'clear')")
    p_set.add_argument("username")
    p_set.add_argument("value")

    p_def = sub.add_parser("set-default", help="Set global default max IPs (0 = unlimited)")
    p_def.add_argument("value", type=int)

    p_ex = sub.add_parser("exempt", help="Exempt a user from IP limiting")
    p_ex.add_argument("username")
    p_ex.add_argument("--remove", action="store_true")

    p_ig = sub.add_parser("ignore-ip", help="Ignore an IP or CIDR (e.g., tunnel relay server)")
    p_ig.add_argument("cidr")
    p_ig.add_argument("--remove", action="store_true")

    p_dry = sub.add_parser("dry-run", help="Enable or disable dry-run mode")
    p_dry.add_argument("mode", choices=("on", "off"))

    sub.add_parser("rules", help="List configured limits and exemptions")

    p_logs = sub.add_parser("logs", help="Show recent violation events")
    p_logs.add_argument("--limit", type=int, default=30)

    sub.add_parser("test-auth", help="Verify API connectivity and credentials")

    p_patch = sub.add_parser("patch-ui", help="Inject Max Connections (IP) field into Official PasarGuard UI")
    p_patch.add_argument("--container", default=None, help="Docker container name override")

    p_unpatch = sub.add_parser("unpatch-ui", help="Restore Official PasarGuard UI and remove injected field")
    p_unpatch.add_argument("--container", default=None, help="Docker container name override")

    sub.add_parser("update", help="Update installation from GitHub")
    sub.add_parser("uninstall", help="Uninstall pasarguard-max-user")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    cfg_path = Path(args.config)

    if args.command is None:
        return _interactive_menu(cfg_path)
    if args.command == "run":
        return _cmd_run(cfg_path)
    if args.command == "status":
        return _cmd_status(cfg_path)
    if args.command == "check":
        return _cmd_check(cfg_path, args.username)
    if args.command == "set-limit":
        return _cmd_set_limit(cfg_path, args.username, args.value)
    if args.command == "set-default":
        return _cmd_set_default(cfg_path, args.value)
    if args.command == "exempt":
        return _cmd_exempt(cfg_path, args.username, args.remove)
    if args.command == "ignore-ip":
        return _cmd_ignore_ip(cfg_path, args.cidr, args.remove)
    if args.command == "dry-run":
        return _cmd_dry_run(cfg_path, args.mode)
    if args.command == "rules":
        return _cmd_rules(cfg_path)
    if args.command == "logs":
        return _cmd_logs(cfg_path, args.limit)
    if args.command == "test-auth":
        return _cmd_test_auth(cfg_path)
    if args.command == "patch-ui":
        return _cmd_patch_ui(cfg_path, args.container)
    if args.command == "unpatch-ui":
        return _cmd_unpatch_ui(cfg_path, args.container)
    if args.command == "update":
        return _run_script("update.sh")
    if args.command == "uninstall":
        return _run_script("uninstall.sh")
    parser.print_help()
    return 1


if __name__ == "__main__":
    sys.exit(main())

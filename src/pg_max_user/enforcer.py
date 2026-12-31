"""Concurrent-IP enforcement engine for PasarGuard."""

from __future__ import annotations

import asyncio
import ipaddress
import logging
import os
import re
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .api_client import PanelAPIError, PasarGuardClient, send_telegram_alert
from .config import AppConfig, DEFAULT_CONFIG_PATH, load_config
from .state import StateStore
from .ui_patcher import ensure_ui_patched

logger = logging.getLogger("pg_max_user.enforcer")

IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network
_NOTE_TAG_RE = re.compile(r"(?:^|\s)\[max_ip:(\d+)\](?=\s|$)", re.IGNORECASE)
_NOTE_KV_RE = re.compile(r"(?:^|[\s\[])max(?:_ip)?=(\d+)(?=$|[\s\]])", re.IGNORECASE)


def parse_note_max_ips(note: str | None) -> int | None:
    """Extract optional per-user max IP limit from user note ([max_ip:N], max_ip=N, max=N)."""
    if not note:
        return None
    text = str(note)
    m = _NOTE_TAG_RE.search(text)
    if m:
        return max(0, int(m.group(1)))
    m2 = _NOTE_KV_RE.search(text)
    if m2:
        return max(0, int(m2.group(1)))
    return None


def parse_ignored_networks(entries: list[str]) -> list[IPNetwork]:
    nets: list[IPNetwork] = []
    for raw in entries:
        text = str(raw or "").strip()
        if not text:
            continue
        try:
            nets.append(ipaddress.ip_network(text, strict=False))
        except ValueError:
            logger.warning("Ignoring invalid ignored_ips entry: %r", text)
    return nets


def is_ip_ignored(ip_str: str, networks: list[IPNetwork]) -> bool:
    if not networks:
        return False
    try:
        addr = ipaddress.ip_address(ip_str.strip())
    except ValueError:
        return False
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    return any(addr in net for net in networks)


def filter_active_ips(
    ip_timestamps: dict[str, int],
    now_ts: float,
    active_window_sec: int,
    ignored_networks: list[IPNetwork],
) -> dict[str, int]:
    """Filter out ignored IPs and stale timestamps, tolerating small node clock skew."""
    if not ip_timestamps:
        return {}
    ref_ts = max(float(now_ts), float(max(ip_timestamps.values())))
    cutoff = ref_ts - max(1, int(active_window_sec))
    active: dict[str, int] = {}
    for ip, ts in ip_timestamps.items():
        if ts < cutoff:
            continue
        if is_ip_ignored(ip, ignored_networks):
            continue
        active[ip] = ts
    return active


def parse_iso_timestamp(val: str | None) -> float | None:
    if not val:
        return None
    text = str(val).strip()
    if not text:
        return None
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.timestamp()


def is_recently_online(online_at: str | None, now_ts: float, recency_sec: int) -> bool:
    ts = parse_iso_timestamp(online_at)
    if ts is None:
        return False
    return (float(now_ts) - ts) <= max(1, int(recency_sec))


def resolve_effective_limit(
    username: str,
    group_ids: list[Any] | None,
    config: AppConfig,
    db_rules: dict[str, dict[str, Any]],
    dorna_limits: dict[str, tuple[int, int]],
    note: str | None = None,
) -> int:
    """Resolve effective max concurrent IPs for a user.

    Precedence:
    1. Exempt in SQLite user_rules or config.enforcement.exempt_users -> 0 (unlimited)
    2. Explicit max_ips in SQLite user_rules (including 0 = unlimited)
    3. Explicit tag in user note ([max_ip:N], max_ip=N, max=N; including 0 = unlimited)
    4. Explicit config.enforcement.user_limits[username] (including 0 = unlimited)
    5. Dorna Panel linked max_connections (if > 0)
    6. Highest positive value in config.enforcement.group_limits for user's groups
    7. config.enforcement.default_max_ips
    """
    rule = db_rules.get(username)
    if rule and rule.get("exempt"):
        return 0
    if username in config.enforcement.exempt_users:
        return 0

    if rule is not None and rule.get("max_ips") is not None:
        return max(0, int(rule["max_ips"]))

    note_limit = parse_note_max_ips(note)
    if note_limit is not None:
        return note_limit

    if username in config.enforcement.user_limits:
        return max(0, int(config.enforcement.user_limits[username]))

    dorna_entry = dorna_limits.get(username)
    if dorna_entry is not None and dorna_entry[1] > 0:
        return int(dorna_entry[1])

    best_group = 0
    if group_ids:
        for gid in group_ids:
            val = config.enforcement.group_limits.get(str(gid))
            if val is not None and int(val) > best_group:
                best_group = int(val)
    if best_group > 0:
        return best_group

    return max(0, int(config.enforcement.default_max_ips))


class MaxUserEnforcer:
    def __init__(
        self,
        config: AppConfig,
        state: StateStore,
        main_client: PasarGuardClient,
        dorna_client: PasarGuardClient | None = None,
        config_path: str | Path = DEFAULT_CONFIG_PATH,
    ):
        self.config = config
        self.state = state
        self.main_client = main_client
        self.dorna_client = dorna_client
        self.config_path = Path(config_path)

        self._ignored_nets = parse_ignored_networks(config.enforcement.ignored_ips)
        self._strikes: dict[str, int] = {}
        self._cached_users: list[dict[str, Any]] = []
        self._last_user_sync: float = 0.0
        self._dorna_limits: dict[str, tuple[int, int]] = {}
        self._last_dorna_sync: float = 0.0
        self._last_ui_check: float = 0.0
        self._config_mtime: float = self._read_config_mtime()

    def _read_config_mtime(self) -> float:
        try:
            return os.path.getmtime(self.config_path)
        except OSError:
            return 0.0

    def maybe_reload_config(self) -> bool:
        mtime = self._read_config_mtime()
        if mtime <= 0 or mtime == self._config_mtime:
            return False
        try:
            new_cfg = load_config(self.config_path)
        except Exception as exc:
            logger.error("Failed to reload config %s: %s", self.config_path, exc)
            self._config_mtime = mtime
            return False

        self.config = new_cfg
        self.main_client.update_config(new_cfg.panel)
        if new_cfg.dorna_sync.enabled:
            if self.dorna_client is None:
                self.dorna_client = PasarGuardClient(new_cfg.dorna_sync.panel)
            else:
                self.dorna_client.update_config(new_cfg.dorna_sync.panel)
        else:
            self.dorna_client = None
            self._dorna_limits = {}
        self._ignored_nets = parse_ignored_networks(new_cfg.enforcement.ignored_ips)
        self._config_mtime = mtime
        logger.info("Reloaded configuration from %s", self.config_path)
        return True

    async def _restore_due_cooldowns(self, now_ts: float) -> int:
        due = self.state.get_due_cooldowns(now_ts)
        restored = 0
        for row in due:
            username = row["username"]
            try:
                remote = await asyncio.to_thread(self.main_client.get_user, username)
                if remote is None:
                    self.state.remove_cooldown(username)
                    logger.info("User %s no longer exists; cleared cooldown", username)
                    continue

                remote_status = str(remote.get("status") or "").lower()
                if remote_status == "disabled":
                    await asyncio.to_thread(self.main_client.set_user_status, username, "active")
                    self.state.record_event(
                        username=username,
                        user_id=row.get("user_id"),
                        limit_value=row.get("limit_value"),
                        ip_count=row.get("ip_count"),
                        ips=row.get("ips") or [],
                        action="restored",
                        dry_run=False,
                        ts=now_ts,
                    )
                    logger.info("Restored user %s to active after cooldown", username)
                    restored += 1
                else:
                    logger.info(
                        "Skipping restore for %s: remote status is %r (not 'disabled')",
                        username,
                        remote_status,
                    )
                    self.state.record_event(
                        username=username,
                        user_id=row.get("user_id"),
                        limit_value=row.get("limit_value"),
                        ip_count=row.get("ip_count"),
                        ips=row.get("ips") or [],
                        action=f"restore_skipped_{remote_status or 'unknown'}",
                        dry_run=False,
                        ts=now_ts,
                    )
                self.state.remove_cooldown(username)
            except Exception as exc:
                logger.error("Failed to restore user %s (will retry next cycle): %s", username, exc)
        return restored

    async def _refresh_caches(self, now_ts: float) -> None:
        enf = self.config.enforcement
        if not self._cached_users or (now_ts - self._last_user_sync) >= enf.user_sync_interval_seconds:
            try:
                self._cached_users = await asyncio.to_thread(self.main_client.list_active_users)
                self._last_user_sync = now_ts
            except Exception as exc:
                logger.error("Failed to refresh active users list: %s", exc)

        if self.config.dorna_sync.enabled and self.dorna_client is not None:
            if (now_ts - self._last_dorna_sync) >= self.config.dorna_sync.sync_interval_seconds:
                try:
                    self._dorna_limits = await asyncio.to_thread(self.dorna_client.list_dorna_linked_limits)
                    self._last_dorna_sync = now_ts
                except Exception as exc:
                    logger.warning("Failed to refresh Dorna limits: %s", exc)

    async def _fetch_ips_for_candidate(
        self,
        sem: asyncio.Semaphore,
        user_id: int,
        username: str,
    ) -> dict[str, int] | None:
        async with sem:
            try:
                ips = await asyncio.to_thread(self.main_client.get_user_online_ips, user_id)
            except PanelAPIError as exc:
                logger.debug("Online IP fetch failed for %s (%s): %s", username, user_id, exc)
                return None
            except Exception as exc:
                logger.warning("Unexpected IP fetch error for %s (%s): %s", username, user_id, exc)
                return None

            if (
                self.config.dorna_sync.enabled
                and self.config.dorna_sync.combine_dorna_vpn_ips
                and self.dorna_client is not None
                and username in self._dorna_limits
            ):
                dorna_id = self._dorna_limits[username][0]
                try:
                    dorna_ips = await asyncio.to_thread(self.dorna_client.get_user_online_ips, dorna_id)
                    for ip, ts in dorna_ips.items():
                        prev = ips.get(ip)
                        if prev is None or ts > prev:
                            ips[ip] = ts
                except Exception as exc:
                    logger.debug("Dorna VPN IP merge skipped for %s: %s", username, exc)
            return ips

    async def _handle_violation(
        self,
        *,
        user: dict[str, Any],
        limit_value: int,
        active_ips: dict[str, int],
        now_ts: float,
    ) -> bool:
        username = str(user["username"])
        user_id = int(user["id"])
        sorted_ips = sorted(active_ips.keys())
        ip_count = len(sorted_ips)
        enf = self.config.enforcement

        if enf.dry_run:
            logger.warning(
                "[DRY-RUN] User %s exceeded limit (%d/%d): %s",
                username,
                ip_count,
                limit_value,
                ", ".join(sorted_ips),
            )
            self.state.record_event(
                username=username,
                user_id=user_id,
                limit_value=limit_value,
                ip_count=ip_count,
                ips=sorted_ips,
                action="dry_run_violation",
                dry_run=True,
                ts=now_ts,
            )
            return False

        # Re-verify user is still active before disabling to avoid touching expired/limited accounts.
        try:
            current = await asyncio.to_thread(self.main_client.get_user, username)
        except Exception as exc:
            logger.error("Could not verify status for %s before kick: %s", username, exc)
            return False
        if not current or str(current.get("status") or "").lower() != "active":
            return False

        restore_at = now_ts + enf.cooldown_seconds
        self.state.add_cooldown(
            username=username,
            user_id=user_id,
            previous_status="active",
            kicked_at=now_ts,
            restore_at=restore_at,
            limit_value=limit_value,
            ip_count=ip_count,
            ips=sorted_ips,
        )
        try:
            await asyncio.to_thread(self.main_client.set_user_status, username, "disabled")
        except Exception as exc:
            self.state.remove_cooldown(username)
            logger.error("Failed to disable %s on violation: %s", username, exc)
            return False

        logger.warning(
            "Kicked user %s for %ds (%d/%d IPs): %s",
            username,
            enf.cooldown_seconds,
            ip_count,
            limit_value,
            ", ".join(sorted_ips),
        )
        self.state.record_event(
            username=username,
            user_id=user_id,
            limit_value=limit_value,
            ip_count=ip_count,
            ips=sorted_ips,
            action="kicked",
            dry_run=False,
            ts=now_ts,
        )
        if self.config.telegram.enabled:
            msg = (
                f"pasarguard-max-user: kicked {username}\n"
                f"IPs: {ip_count}/{limit_value}\n"
                f"Addresses: {', '.join(sorted_ips[:8])}\n"
                f"Cooldown: {enf.cooldown_seconds}s"
            )
            await asyncio.to_thread(send_telegram_alert, self.config.telegram, msg)
        return True

    async def run_once(self, now_ts: float | None = None) -> dict[str, Any]:
        started = time.monotonic()
        ts = time.time() if now_ts is None else float(now_ts)
        enf = self.config.enforcement

        restored = await self._restore_due_cooldowns(ts)
        await self._refresh_caches(ts)

        ui_cfg = self.config.ui_patch
        if ui_cfg.enabled and ui_cfg.auto_repatch:
            if (ts - self._last_ui_check) >= ui_cfg.check_interval_seconds:
                self._last_ui_check = ts
                await asyncio.to_thread(ensure_ui_patched, ui_cfg)

        db_rules = self.state.get_user_rules()
        active_cooldowns = {row["username"] for row in self.state.get_all_cooldowns()}

        candidates: list[tuple[dict[str, Any], int]] = []
        for u in self._cached_users:
            username = str(u.get("username") or "").strip()
            uid = u.get("id")
            if not username or uid is None or username in active_cooldowns:
                continue
            limit = resolve_effective_limit(
                username,
                u.get("group_ids") if isinstance(u.get("group_ids"), list) else None,
                self.config,
                db_rules,
                self._dorna_limits,
                note=u.get("note"),
            )
            if limit <= 0:
                self._strikes.pop(username, None)
                continue
            if not is_recently_online(u.get("online_at"), ts, enf.online_recency_seconds):
                self._strikes.pop(username, None)
                continue
            candidates.append((u, limit))

        sem = asyncio.Semaphore(enf.max_concurrency)
        kicked = 0
        if candidates:
            ip_results = await asyncio.gather(
                *(self._fetch_ips_for_candidate(sem, int(u["id"]), str(u["username"])) for u, _ in candidates)
            )
            for (u, limit), raw_ips in zip(candidates, ip_results):
                if raw_ips is None:
                    continue
                username = str(u["username"])
                active_ips = filter_active_ips(
                    raw_ips,
                    ts,
                    enf.ip_active_window_seconds,
                    self._ignored_nets,
                )
                if len(active_ips) > limit:
                    strikes = self._strikes.get(username, 0) + 1
                    self._strikes[username] = strikes
                    if strikes >= enf.violation_threshold:
                        self._strikes[username] = 0
                        if await self._handle_violation(
                            user=u,
                            limit_value=limit,
                            active_ips=active_ips,
                            now_ts=ts,
                        ):
                            kicked += 1
                else:
                    self._strikes.pop(username, None)

        cycle_ms = round((time.monotonic() - started) * 1000.0, 1)
        summary = {
            "last_cycle_at": ts,
            "cycle_ms": cycle_ms,
            "active_users": len(self._cached_users),
            "checked_users": len(candidates),
            "kicked_last_cycle": kicked,
            "restored_last_cycle": restored,
            "active_cooldowns": len(self.state.get_all_cooldowns()),
            "dorna_linked": len(self._dorna_limits),
            "dry_run": enf.dry_run,
        }
        self.state.set_status(summary)
        return summary

    async def run_forever(self, stop_event: asyncio.Event) -> None:
        logger.info(
            "Starting pasarguard-max-user loop (poll=%ss, cooldown=%ss, default_limit=%s, dry_run=%s)",
            self.config.enforcement.poll_interval_seconds,
            self.config.enforcement.cooldown_seconds,
            self.config.enforcement.default_max_ips,
            self.config.enforcement.dry_run,
        )
        while not stop_event.is_set():
            self.maybe_reload_config()
            try:
                await self.run_once()
            except Exception as exc:
                logger.exception("Unhandled error in enforcement cycle: %s", exc)
            try:
                await asyncio.wait_for(
                    stop_event.wait(),
                    timeout=float(self.config.enforcement.poll_interval_seconds),
                )
            except asyncio.TimeoutError:
                pass
        logger.info("pasarguard-max-user loop stopped cleanly")

"""Unit tests for pasarguard-max-user."""

from __future__ import annotations

import asyncio
import datetime as dt
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "src"))

from pg_max_user.api_client import PasarGuardClient
from pg_max_user.config import (
    AppConfig,
    DornaSyncConfig,
    EnforcementConfig,
    PanelConfig,
    StateConfig,
    load_config,
    save_config,
)
from pg_max_user.enforcer import (
    MaxUserEnforcer,
    filter_active_ips,
    is_ip_ignored,
    is_recently_online,
    parse_ignored_networks,
    parse_note_max_ips,
    resolve_effective_limit,
)
from pg_max_user.state import StateStore
from pg_max_user.ui_patcher import patch_html_content, patch_sw_content, unpatch_html_content


def _iso_ago(now_ts: float, seconds_ago: float) -> str:
    return dt.datetime.fromtimestamp(now_ts - seconds_ago, tz=dt.timezone.utc).isoformat()


class FakeClient:
    def __init__(self, users=None, ip_map=None, dorna_limits=None, fail_disable=False):
        self.users = {u["username"]: dict(u) for u in (users or [])}
        self.ip_map = dict(ip_map or {})
        self.dorna_limits = dict(dorna_limits or {})
        self.fail_disable = fail_disable
        self.status_calls: list[tuple[str, str]] = []
        self.ip_queries: list[int] = []

    def update_config(self, cfg):
        pass

    def list_active_users(self):
        return [dict(u) for u in self.users.values() if u.get("status") == "active"]

    def get_user(self, username):
        u = self.users.get(username)
        return dict(u) if u is not None else None

    def set_user_status(self, username, status):
        self.status_calls.append((username, status))
        if status == "disabled" and self.fail_disable:
            raise RuntimeError("simulated API failure")
        if username in self.users:
            self.users[username]["status"] = status
        return {"username": username, "status": status}

    def get_user_online_ips(self, user_id):
        self.ip_queries.append(user_id)
        return dict(self.ip_map.get(user_id, {}))

    def list_dorna_linked_limits(self):
        return dict(self.dorna_limits)


class ConfigAndFilterTests(unittest.TestCase):
    def test_config_roundtrip(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "config.json"
            cfg = AppConfig(
                panel=PanelConfig(url="https://127.0.0.1:8000/", username="admin", password="secret"),
                dorna_sync=DornaSyncConfig(enabled=True, combine_dorna_vpn_ips=True),
                enforcement=EnforcementConfig(default_max_ips=2, ignored_ips=["127.0.0.1", "10.0.0.0/8"]),
                state=StateConfig(db_path=str(Path(td) / "state.db")),
            )
            save_config(cfg, p)
            loaded = load_config(p)
            self.assertEqual(loaded.panel.url, "https://127.0.0.1:8000")
            self.assertTrue(loaded.dorna_sync.enabled)
            self.assertTrue(loaded.dorna_sync.combine_dorna_vpn_ips)
            self.assertEqual(loaded.enforcement.default_max_ips, 2)
            self.assertEqual(loaded.enforcement.ignored_ips, ["127.0.0.1", "10.0.0.0/8"])

    def test_filter_active_ips_clock_skew_and_ignores(self):
        nets = parse_ignored_networks(["127.0.0.1", "10.10.0.0/16", "45.134.38.46"])
        self.assertTrue(is_ip_ignored("::ffff:127.0.0.1", nets))
        self.assertTrue(is_ip_ignored("10.10.5.9", nets))
        self.assertFalse(is_ip_ignored("5.116.43.5", nets))

        now_ts = 1_700_000_000.0
        # Node timestamp slightly ahead of panel clock (+30s skew).
        raw = {
            "5.116.43.5": 1_700_000_030,
            "37.254.234.102": 1_700_000_015,
            "91.98.1.1": 1_699_999_990,  # stale (>25s behind ref_ts)
            "45.134.38.46": 1_700_000_029,  # ignored relay
            "127.0.0.1": 1_700_000_030,  # ignored loopback
        }
        active = filter_active_ips(raw, now_ts, 25, nets)
        self.assertEqual(set(active.keys()), {"5.116.43.5", "37.254.234.102"})

    def test_is_recently_online(self):
        now_ts = 1_700_000_000.0
        self.assertTrue(is_recently_online(_iso_ago(now_ts, 60), now_ts, 120))
        self.assertFalse(is_recently_online(_iso_ago(now_ts, 180), now_ts, 120))
        self.assertFalse(is_recently_online(None, now_ts, 120))
        self.assertFalse(is_recently_online("invalid", now_ts, 120))

    def test_limit_precedence(self):
        cfg = AppConfig(
            enforcement=EnforcementConfig(
                default_max_ips=3,
                exempt_users=["vip_cfg"],
                user_limits={"alice": 4, "zero_cfg": 0},
                group_limits={"10": 5, "20": 2},
            )
        )
        db_rules = {
            "vip_db": {"max_ips": 1, "exempt": True},
            "alice": {"max_ips": 2, "exempt": False},
            "bob": {"max_ips": 0, "exempt": False},
        }
        dorna = {"dorna_u": (99, 1), "alice": (100, 7)}
        self.assertEqual(resolve_effective_limit("vip_db", [10], cfg, db_rules, dorna), 0)
        self.assertEqual(resolve_effective_limit("vip_cfg", [10], cfg, db_rules, dorna), 0)
        self.assertEqual(resolve_effective_limit("alice", [10], cfg, db_rules, dorna), 2)
        self.assertEqual(resolve_effective_limit("bob", [10], cfg, db_rules, dorna), 0)
        self.assertEqual(resolve_effective_limit("zero_cfg", [10], cfg, db_rules, dorna), 0)
        self.assertEqual(resolve_effective_limit("dorna_u", [10], cfg, db_rules, dorna), 1)
        self.assertEqual(resolve_effective_limit("grp_u", [10, 20], cfg, db_rules, dorna), 5)
        self.assertEqual(resolve_effective_limit("plain_u", [99], cfg, db_rules, dorna), 3)
        self.assertEqual(resolve_effective_limit("plain_u", [99], cfg, db_rules, dorna, note="vip [max_ip:2]"), 2)
        self.assertEqual(resolve_effective_limit("plain_u", [99], cfg, db_rules, dorna, note="[max_ip:0]"), 0)
        # DB rule still overrides note; note overrides config.user_limits
        self.assertEqual(resolve_effective_limit("alice", [10], cfg, db_rules, dorna, note="[max_ip:9]"), 2)
        self.assertEqual(resolve_effective_limit("zero_cfg", [10], cfg, db_rules, dorna, note="max=4"), 4)

    def test_parse_note_max_ips(self):
        self.assertEqual(parse_note_max_ips("[max_ip:2]"), 2)
        self.assertEqual(parse_note_max_ips("customer note [max_ip:5]"), 5)
        self.assertEqual(parse_note_max_ips("MAX=3 vip"), 3)
        self.assertEqual(parse_note_max_ips("hello max_ip=1"), 1)
        self.assertEqual(parse_note_max_ips("[max_ip:0]"), 0)
        self.assertIsNone(parse_note_max_ips("imax=5"))
        self.assertIsNone(parse_note_max_ips("regular note without limit"))
        self.assertIsNone(parse_note_max_ips(""))
        self.assertIsNone(parse_note_max_ips(None))


class EnforcerFlowTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tmp.name) / "state.db"
        self.cfg_path = Path(self.tmp.name) / "config.json"
        self.state = StateStore(self.db_path)

    def tearDown(self):
        self.state.close()
        self.tmp.cleanup()

    def test_kick_after_threshold_and_safe_restore(self):
        now_ts = 1_700_000_000.0
        cfg = AppConfig(
            enforcement=EnforcementConfig(
                default_max_ips=2,
                violation_threshold=2,
                cooldown_seconds=20,
                ip_active_window_seconds=25,
                online_recency_seconds=120,
            ),
            state=StateConfig(db_path=str(self.db_path)),
        )
        save_config(cfg, self.cfg_path)
        users = [
            {"id": 1, "username": "alice", "status": "active", "online_at": _iso_ago(now_ts, 10), "group_ids": []},
            {"id": 2, "username": "stale", "status": "active", "online_at": _iso_ago(now_ts, 500), "group_ids": []},
        ]
        ips = {1: {"1.1.1.1": int(now_ts), "2.2.2.2": int(now_ts), "3.3.3.3": int(now_ts)}}
        client = FakeClient(users=users, ip_map=ips)
        enforcer = MaxUserEnforcer(cfg, self.state, client, config_path=self.cfg_path)

        # Cycle 1: strike 1/2 -> not kicked yet, stale user not queried
        res1 = asyncio.run(enforcer.run_once(now_ts=now_ts))
        self.assertEqual(res1["checked_users"], 1)
        self.assertEqual(res1["kicked_last_cycle"], 0)
        self.assertEqual(client.ip_queries, [1])
        self.assertEqual(client.status_calls, [])

        # Cycle 2: strike 2/2 -> kicked
        res2 = asyncio.run(enforcer.run_once(now_ts=now_ts + 10))
        self.assertEqual(res2["kicked_last_cycle"], 1)
        self.assertEqual(client.status_calls, [("alice", "disabled")])
        self.assertEqual(len(self.state.get_all_cooldowns()), 1)

        # Cycle 3: before cooldown expires -> remains disabled
        res3 = asyncio.run(enforcer.run_once(now_ts=now_ts + 25))
        self.assertEqual(res3["restored_last_cycle"], 0)
        self.assertEqual(client.users["alice"]["status"], "disabled")

        # Cycle 4: cooldown expires -> restored to active
        res4 = asyncio.run(enforcer.run_once(now_ts=now_ts + 31))
        self.assertEqual(res4["restored_last_cycle"], 1)
        self.assertEqual(client.users["alice"]["status"], "active")
        self.assertEqual(len(self.state.get_all_cooldowns()), 0)
        self.assertEqual(self.state.list_events(5)[0]["action"], "restored")

    def test_restore_skipped_when_user_expired_or_limited(self):
        now_ts = 1_700_000_000.0
        cfg = AppConfig(state=StateConfig(db_path=str(self.db_path)))
        save_config(cfg, self.cfg_path)
        self.state.add_cooldown(
            username="exp_user",
            user_id=10,
            previous_status="active",
            kicked_at=now_ts - 30,
            restore_at=now_ts - 5,
            limit_value=1,
            ip_count=2,
            ips=["1.1.1.1", "2.2.2.2"],
        )
        client = FakeClient(users=[{"id": 10, "username": "exp_user", "status": "limited"}])
        enforcer = MaxUserEnforcer(cfg, self.state, client, config_path=self.cfg_path)
        res = asyncio.run(enforcer.run_once(now_ts=now_ts))
        self.assertEqual(res["restored_last_cycle"], 0)
        self.assertEqual(client.status_calls, [])
        self.assertEqual(len(self.state.get_all_cooldowns()), 0)
        self.assertEqual(self.state.list_events(1)[0]["action"], "restore_skipped_limited")

    def test_failed_disable_rolls_back_cooldown(self):
        now_ts = 1_700_000_000.0
        cfg = AppConfig(
            enforcement=EnforcementConfig(default_max_ips=1, violation_threshold=1),
            state=StateConfig(db_path=str(self.db_path)),
        )
        save_config(cfg, self.cfg_path)
        users = [{"id": 5, "username": "bob", "status": "active", "online_at": _iso_ago(now_ts, 5), "group_ids": []}]
        ips = {5: {"1.1.1.1": int(now_ts), "2.2.2.2": int(now_ts)}}
        client = FakeClient(users=users, ip_map=ips, fail_disable=True)
        enforcer = MaxUserEnforcer(cfg, self.state, client, config_path=self.cfg_path)
        res = asyncio.run(enforcer.run_once(now_ts=now_ts))
        self.assertEqual(res["kicked_last_cycle"], 0)
        self.assertEqual(len(self.state.get_all_cooldowns()), 0)

    def test_dry_run_logs_without_disabling(self):
        now_ts = 1_700_000_000.0
        cfg = AppConfig(
            enforcement=EnforcementConfig(default_max_ips=1, violation_threshold=1, dry_run=True),
            state=StateConfig(db_path=str(self.db_path)),
        )
        save_config(cfg, self.cfg_path)
        users = [{"id": 7, "username": "charlie", "status": "active", "online_at": _iso_ago(now_ts, 5), "group_ids": []}]
        ips = {7: {"1.1.1.1": int(now_ts), "2.2.2.2": int(now_ts)}}
        client = FakeClient(users=users, ip_map=ips)
        enforcer = MaxUserEnforcer(cfg, self.state, client, config_path=self.cfg_path)
        res = asyncio.run(enforcer.run_once(now_ts=now_ts))
        self.assertEqual(res["kicked_last_cycle"], 0)
        self.assertEqual(client.status_calls, [])
        ev = self.state.list_events(1)[0]
        self.assertTrue(ev["dry_run"])
        self.assertEqual(ev["action"], "dry_run_violation")

    def test_dorna_sync_and_combined_vpn_ips(self):
        now_ts = 1_700_000_000.0
        cfg = AppConfig(
            dorna_sync=DornaSyncConfig(enabled=True, combine_dorna_vpn_ips=True),
            enforcement=EnforcementConfig(default_max_ips=0, violation_threshold=1, dry_run=True),
            state=StateConfig(db_path=str(self.db_path)),
        )
        save_config(cfg, self.cfg_path)
        main_users = [{"id": 11, "username": "u_xray", "status": "active", "online_at": _iso_ago(now_ts, 5), "group_ids": []}]
        main_client = FakeClient(users=main_users, ip_map={11: {"5.1.1.1": int(now_ts)}})
        dorna_client = FakeClient(
            ip_map={222: {"5.2.2.2": int(now_ts)}},
            dorna_limits={"u_xray": (222, 1)},
        )
        enforcer = MaxUserEnforcer(cfg, self.state, main_client, dorna_client=dorna_client, config_path=self.cfg_path)
        asyncio.run(enforcer.run_once(now_ts=now_ts))
        ev = self.state.list_events(1)[0]
        self.assertEqual(ev["ip_count"], 2)
        self.assertEqual(ev["limit_value"], 1)
        self.assertEqual(sorted(ev["ips"]), ["5.1.1.1", "5.2.2.2"])

    def test_enforcer_uses_note_limit(self):
        now_ts = 1_700_000_000.0
        cfg = AppConfig(
            enforcement=EnforcementConfig(default_max_ips=0, violation_threshold=1, cooldown_seconds=20),
            state=StateConfig(db_path=str(self.db_path)),
        )
        save_config(cfg, self.cfg_path)
        users = [
            {
                "id": 21,
                "username": "note_limited",
                "status": "active",
                "online_at": _iso_ago(now_ts, 5),
                "group_ids": [],
                "note": "VIP customer [max_ip:2]",
            },
            {
                "id": 22,
                "username": "note_zero",
                "status": "active",
                "online_at": _iso_ago(now_ts, 5),
                "group_ids": [],
                "note": "[max_ip:0]",
            },
        ]
        ips = {
            21: {"1.1.1.1": int(now_ts), "2.2.2.2": int(now_ts), "3.3.3.3": int(now_ts)},
            22: {"1.1.1.1": int(now_ts), "2.2.2.2": int(now_ts), "3.3.3.3": int(now_ts)},
        }
        client = FakeClient(users=users, ip_map=ips)
        enforcer = MaxUserEnforcer(cfg, self.state, client, config_path=self.cfg_path)
        res = asyncio.run(enforcer.run_once(now_ts=now_ts))
        self.assertEqual(res["checked_users"], 1)
        self.assertEqual(res["kicked_last_cycle"], 1)
        self.assertEqual(client.status_calls, [("note_limited", "disabled")])


class UIPatcherUnitTests(unittest.TestCase):
    def test_patch_unpatch_html_idempotent_and_sw_revision(self):
        import hashlib

        html = "<!doctype html><html><head><title>PasarGuard</title></head><body></body></html>"
        p1 = patch_html_content(html, version="1.0.0")
        self.assertIn('/statics/pg-max-user-ui.js?v=1.0.0', p1)
        self.assertEqual(p1.count("<!-- pg-max-user-ui -->"), 1)

        # Upgrading version replaces previous block idempotently
        p2 = patch_html_content(p1, version="1.1.0")
        self.assertIn('/statics/pg-max-user-ui.js?v=1.1.0', p2)
        self.assertNotIn("v=1.0.0", p2)
        self.assertEqual(p2.count("<!-- pg-max-user-ui -->"), 1)

        # Unpatch removes marker cleanly
        restored = unpatch_html_content(p2)
        self.assertNotIn("pg-max-user-ui", restored)
        self.assertIn("</head>", restored)

        # SW revision updated to exact MD5
        sw = 's.precacheAndRoute([{url:"index.html",revision:"0123456789abcdef0123456789abcdef"},{url:"a.js",revision:null}])'
        expected_md5 = hashlib.md5(p2.encode("utf-8")).hexdigest()
        sw_patched = patch_sw_content(sw, p2.encode("utf-8"))
        self.assertIn(f'{{url:"index.html",revision:"{expected_md5}"}}', sw_patched)
        self.assertIn('{url:"a.js",revision:null}', sw_patched)


class ApiClientUnitTests(unittest.TestCase):
    def test_flatten_online_ips_and_401_retry(self):
        client = PasarGuardClient(PanelConfig(url="https://127.0.0.1:8000", username="a", password="b"))
        responses = [
            (200, '{"access_token":"tok1"}'),
            (401, '{"detail":"expired"}'),
            (200, '{"access_token":"tok2"}'),
            (
                200,
                '{"nodes":{"97":{"ips":{"5.1.1.1":100,"[2001:db8::1%eth0]":200}},'
                '"105":{"ips":{"5.1.1.1":150,"9.9.9.9":120}},"107":null}}',
            ),
        ]
        with mock.patch.object(client, "_raw_request", side_effect=responses):
            merged = client.get_user_online_ips(42)
        self.assertEqual(merged, {"5.1.1.1": 150, "2001:db8::1": 200, "9.9.9.9": 120})


if __name__ == "__main__":
    unittest.main()

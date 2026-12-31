"""Pure stdlib HTTP client for PasarGuard Official & Dorna Fork APIs."""

from __future__ import annotations

import json
import logging
import ssl
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

from .config import PanelConfig, TelegramConfig

logger = logging.getLogger("pg_max_user.api")

_TOKEN_TTL_SECONDS = 20 * 60


class PanelAPIError(RuntimeError):
    def __init__(self, status_code: int, message: str):
        super().__init__(f"HTTP {status_code}: {message}")
        self.status_code = status_code
        self.message = message


def _strip_ipv6_zone(ip: str) -> str:
    clean = ip.strip()
    if clean.startswith("[") and clean.endswith("]"):
        clean = clean[1:-1]
    if "%" in clean:
        clean = clean.split("%", 1)[0]
    return clean


class PasarGuardClient:
    def __init__(self, cfg: PanelConfig):
        self.cfg = cfg
        self._lock = threading.Lock()
        self._cached_token: str | None = None
        self._token_expires_at: float = 0.0
        self._ssl_ctx = self._build_ssl_context(cfg.verify_ssl)

    @staticmethod
    def _build_ssl_context(verify_ssl: bool) -> ssl.SSLContext:
        if verify_ssl:
            return ssl.create_default_context()
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        return ctx

    def update_config(self, cfg: PanelConfig) -> None:
        with self._lock:
            changed = (
                cfg.url != self.cfg.url
                or cfg.auth_type != self.cfg.auth_type
                or cfg.username != self.cfg.username
                or cfg.password != self.cfg.password
                or cfg.api_key != self.cfg.api_key
            )
            self.cfg = cfg
            self._ssl_ctx = self._build_ssl_context(cfg.verify_ssl)
            if changed:
                self._cached_token = None
                self._token_expires_at = 0.0

    def _raw_request(
        self,
        method: str,
        path: str,
        *,
        json_body: dict[str, Any] | None = None,
        form_body: dict[str, str] | None = None,
        headers: dict[str, str] | None = None,
    ) -> tuple[int, str]:
        url = f"{self.cfg.url}{path}"
        req_headers = dict(headers or {})
        body_bytes: bytes | None = None
        if json_body is not None:
            body_bytes = json.dumps(json_body).encode("utf-8")
            req_headers.setdefault("Content-Type", "application/json")
        elif form_body is not None:
            body_bytes = urllib.parse.urlencode(form_body).encode("utf-8")
            req_headers.setdefault("Content-Type", "application/x-www-form-urlencoded")

        req = urllib.request.Request(url, data=body_bytes, headers=req_headers, method=method)
        try:
            with urllib.request.urlopen(req, context=self._ssl_ctx, timeout=self.cfg.timeout_seconds) as resp:
                return int(resp.status), resp.read().decode("utf-8", errors="replace")
        except urllib.error.HTTPError as exc:
            err_body = exc.read().decode("utf-8", errors="replace") if exc.fp else str(exc.reason)
            return int(exc.code), err_body

    def _get_token(self, *, force_refresh: bool = False) -> str:
        with self._lock:
            now = time.monotonic()
            if not force_refresh and self._cached_token and self._token_expires_at > now:
                return self._cached_token
            username = self.cfg.username
            password = self.cfg.password

        status, text = self._raw_request(
            "POST",
            "/api/admin/token",
            form_body={"username": username, "password": password},
        )
        if status >= 400:
            raise PanelAPIError(status, f"token request failed: {text[:240]}")
        data = json.loads(text)
        token = str(data.get("access_token") or "")
        if not token:
            raise PanelAPIError(500, "token response missing access_token")

        with self._lock:
            self._cached_token = token
            self._token_expires_at = time.monotonic() + _TOKEN_TTL_SECONDS
        return token

    def _auth_headers(self, *, force_refresh: bool = False) -> dict[str, str]:
        if self.cfg.auth_type == "api_key":
            return {"X-Api-Key": self.cfg.api_key}
        return {"Authorization": f"Bearer {self._get_token(force_refresh=force_refresh)}"}

    def request_json(
        self,
        method: str,
        path: str,
        *,
        json_body: dict[str, Any] | None = None,
        allow_404: bool = False,
    ) -> Any:
        headers = self._auth_headers()
        status, text = self._raw_request(method, path, json_body=json_body, headers=headers)
        if status == 401 and self.cfg.auth_type == "password":
            headers = self._auth_headers(force_refresh=True)
            status, text = self._raw_request(method, path, json_body=json_body, headers=headers)
        if allow_404 and status == 404:
            return None
        if status >= 400:
            raise PanelAPIError(status, text[:240])
        if not text.strip():
            return {}
        return json.loads(text)

    def test_connection(self) -> dict[str, Any]:
        nodes = self.request_json("GET", "/api/nodes")
        node_list = nodes.get("nodes", nodes) if isinstance(nodes, dict) else nodes
        users = self.request_json("GET", "/api/users?limit=1")
        total_users = users.get("total") if isinstance(users, dict) else None
        return {
            "ok": True,
            "nodes_count": len(node_list) if isinstance(node_list, list) else 0,
            "total_users": total_users,
        }

    def list_active_users(self, page_size: int = 500) -> list[dict[str, Any]]:
        results: list[dict[str, Any]] = []
        offset = 0
        lim = max(50, min(1000, int(page_size)))
        while True:
            path = f"/api/users?status=active&limit={lim}&offset={offset}"
            payload = self.request_json("GET", path)
            items = payload.get("users") if isinstance(payload, dict) else payload
            if not isinstance(items, list) or not items:
                break
            results.extend(item for item in items if isinstance(item, dict))
            total = payload.get("total") if isinstance(payload, dict) else None
            offset += len(items)
            if len(items) < lim:
                break
            if isinstance(total, int) and offset >= total:
                break
        return results

    def get_user(self, username: str) -> dict[str, Any] | None:
        encoded = urllib.parse.quote(username, safe="")
        data = self.request_json("GET", f"/api/user/{encoded}", allow_404=True)
        return data if isinstance(data, dict) else None

    def set_user_status(self, username: str, status: str) -> dict[str, Any]:
        encoded = urllib.parse.quote(username, safe="")
        data = self.request_json("PUT", f"/api/user/{encoded}", json_body={"status": status})
        return data if isinstance(data, dict) else {}

    def get_user_online_ips(self, user_id: int) -> dict[str, int]:
        """Return flattened {ip: latest_unix_ts} across all nodes for a user."""
        data = self.request_json("GET", f"/api/node/online_stats/{int(user_id)}/ip", allow_404=True)
        if not isinstance(data, dict):
            return {}
        nodes_map = data.get("nodes")
        if not isinstance(nodes_map, dict):
            return {}

        merged: dict[str, int] = {}
        for node_entry in nodes_map.values():
            if not isinstance(node_entry, dict):
                continue
            ips_map = node_entry.get("ips")
            if not isinstance(ips_map, dict):
                continue
            for raw_ip, raw_ts in ips_map.items():
                ip = _strip_ipv6_zone(str(raw_ip))
                if not ip:
                    continue
                try:
                    ts = int(raw_ts)
                except (TypeError, ValueError):
                    continue
                prev = merged.get(ip)
                if prev is None or ts > prev:
                    merged[ip] = ts
        return merged

    def list_dorna_linked_limits(self) -> dict[str, tuple[int, int]]:
        """Return {external_xray_username: (dorna_user_id, max_connections)} from Dorna Panel."""
        users = self.list_active_users()
        linked: dict[str, tuple[int, int]] = {}
        for u in users:
            ext_username = str(u.get("external_xray_username") or "").strip()
            if not ext_username:
                continue
            try:
                dorna_id = int(u["id"])
                max_conn = int(u.get("max_connections") or 0)
            except (KeyError, TypeError, ValueError):
                continue
            if dorna_id > 0 and max_conn > 0:
                linked[ext_username] = (dorna_id, max_conn)
        return linked


def send_telegram_alert(cfg: TelegramConfig, message: str) -> bool:
    if not cfg.enabled or not cfg.bot_token or not cfg.chat_id:
        return False
    url = f"https://api.telegram.org/bot{cfg.bot_token}/sendMessage"
    body = json.dumps({"chat_id": cfg.chat_id, "text": message}).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=body,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=8.0) as resp:
            return 200 <= int(resp.status) < 300
    except Exception as exc:
        logger.warning("Telegram alert failed: %s", exc)
        return False

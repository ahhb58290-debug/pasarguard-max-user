"""Configuration models and atomic JSON loader/saver."""

from __future__ import annotations

import json
import os
import tempfile
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

DEFAULT_CONFIG_PATH = "/etc/pasarguard-max-user/config.json"


@dataclass
class PanelConfig:
    url: str = "https://127.0.0.1:8000"
    auth_type: str = "password"  # "password" | "api_key"
    username: str = ""
    password: str = ""
    api_key: str = ""
    verify_ssl: bool = False
    timeout_seconds: float = 8.0

    def __post_init__(self) -> None:
        self.url = str(self.url or "").strip().rstrip("/")
        auth = str(self.auth_type or "password").strip().lower()
        self.auth_type = auth if auth in ("password", "api_key") else "password"
        self.username = str(self.username or "").strip()
        self.password = str(self.password or "")
        self.api_key = str(self.api_key or "").strip()
        self.verify_ssl = bool(self.verify_ssl)
        try:
            self.timeout_seconds = max(2.0, float(self.timeout_seconds))
        except (TypeError, ValueError):
            self.timeout_seconds = 8.0


@dataclass
class DornaSyncConfig:
    enabled: bool = False
    panel: PanelConfig = field(default_factory=lambda: PanelConfig(url="https://127.0.0.1:8443"))
    sync_interval_seconds: int = 30
    combine_dorna_vpn_ips: bool = False

    def __post_init__(self) -> None:
        self.enabled = bool(self.enabled)
        if not isinstance(self.panel, PanelConfig):
            self.panel = PanelConfig(url="https://127.0.0.1:8443")
        try:
            self.sync_interval_seconds = max(10, int(self.sync_interval_seconds))
        except (TypeError, ValueError):
            self.sync_interval_seconds = 30
        self.combine_dorna_vpn_ips = bool(self.combine_dorna_vpn_ips)


@dataclass
class EnforcementConfig:
    default_max_ips: int = 0
    poll_interval_seconds: int = 10
    user_sync_interval_seconds: int = 30
    online_recency_seconds: int = 120
    ip_active_window_seconds: int = 25
    violation_threshold: int = 2
    cooldown_seconds: int = 20
    max_concurrency: int = 4
    dry_run: bool = False
    ignored_ips: list[str] = field(default_factory=lambda: ["127.0.0.1", "::1"])
    exempt_users: list[str] = field(default_factory=list)
    user_limits: dict[str, int] = field(default_factory=dict)
    group_limits: dict[str, int] = field(default_factory=dict)

    def __post_init__(self) -> None:
        self.default_max_ips = max(0, _to_int(self.default_max_ips, 0))
        self.poll_interval_seconds = max(5, _to_int(self.poll_interval_seconds, 10))
        self.user_sync_interval_seconds = max(10, _to_int(self.user_sync_interval_seconds, 30))
        self.online_recency_seconds = max(15, _to_int(self.online_recency_seconds, 120))
        self.ip_active_window_seconds = max(5, _to_int(self.ip_active_window_seconds, 25))
        self.violation_threshold = max(1, _to_int(self.violation_threshold, 2))
        self.cooldown_seconds = max(5, _to_int(self.cooldown_seconds, 20))
        self.max_concurrency = max(1, min(32, _to_int(self.max_concurrency, 4)))
        self.dry_run = bool(self.dry_run)
        self.ignored_ips = _clean_str_list(self.ignored_ips, default=["127.0.0.1", "::1"])
        self.exempt_users = _clean_str_list(self.exempt_users, default=[])
        self.user_limits = _clean_int_map(self.user_limits)
        self.group_limits = _clean_int_map(self.group_limits)


@dataclass
class TelegramConfig:
    enabled: bool = False
    bot_token: str = ""
    chat_id: str = ""

    def __post_init__(self) -> None:
        self.enabled = bool(self.enabled)
        self.bot_token = str(self.bot_token or "").strip()
        self.chat_id = str(self.chat_id or "").strip()


@dataclass
class StateConfig:
    db_path: str = "/var/lib/pasarguard-max-user/state.db"
    log_level: str = "INFO"

    def __post_init__(self) -> None:
        self.db_path = str(self.db_path or "/var/lib/pasarguard-max-user/state.db").strip()
        lvl = str(self.log_level or "INFO").strip().upper()
        self.log_level = lvl if lvl in ("DEBUG", "INFO", "WARNING", "ERROR") else "INFO"


@dataclass
class UIPatchConfig:
    enabled: bool = False
    container_name: str = "pasarguard-main-pasarguard-1"
    dashboard_dir: str = "/code/dashboard/build"
    auto_repatch: bool = True
    check_interval_seconds: int = 60

    def __post_init__(self) -> None:
        self.enabled = bool(self.enabled)
        self.container_name = str(self.container_name or "pasarguard-main-pasarguard-1").strip()
        self.dashboard_dir = str(self.dashboard_dir or "/code/dashboard/build").strip().rstrip("/")
        self.auto_repatch = bool(self.auto_repatch)
        self.check_interval_seconds = max(15, _to_int(self.check_interval_seconds, 60))


@dataclass
class AppConfig:
    panel: PanelConfig = field(default_factory=PanelConfig)
    dorna_sync: DornaSyncConfig = field(default_factory=DornaSyncConfig)
    enforcement: EnforcementConfig = field(default_factory=EnforcementConfig)
    telegram: TelegramConfig = field(default_factory=TelegramConfig)
    state: StateConfig = field(default_factory=StateConfig)
    ui_patch: UIPatchConfig = field(default_factory=UIPatchConfig)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _to_int(value: Any, default: int) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _clean_str_list(raw: Any, *, default: list[str]) -> list[str]:
    if raw is None:
        return list(default)
    if not isinstance(raw, list):
        return list(default)
    out: list[str] = []
    seen: set[str] = set()
    for item in raw:
        s = str(item).strip()
        if s and s not in seen:
            seen.add(s)
            out.append(s)
    return out


def _clean_int_map(raw: Any) -> dict[str, int]:
    if not isinstance(raw, dict):
        return {}
    out: dict[str, int] = {}
    for k, v in raw.items():
        key = str(k).strip()
        if not key:
            continue
        try:
            out[key] = max(0, int(v))
        except (TypeError, ValueError):
            continue
    return out


def _dict_subset(data: dict[str, Any], allowed_keys: tuple[str, ...]) -> dict[str, Any]:
    return {k: data[k] for k in allowed_keys if k in data}


def config_from_dict(raw: dict[str, Any]) -> AppConfig:
    panel_raw = raw.get("panel") if isinstance(raw.get("panel"), dict) else {}
    panel = PanelConfig(
        **_dict_subset(
            panel_raw,
            ("url", "auth_type", "username", "password", "api_key", "verify_ssl", "timeout_seconds"),
        )
    )

    dorna_raw = raw.get("dorna_sync") if isinstance(raw.get("dorna_sync"), dict) else {}
    dorna_panel_raw = dorna_raw.get("panel") if isinstance(dorna_raw.get("panel"), dict) else {}
    dorna_panel = PanelConfig(
        **{
            "url": "https://127.0.0.1:8443",
            **_dict_subset(
                dorna_panel_raw,
                ("url", "auth_type", "username", "password", "api_key", "verify_ssl", "timeout_seconds"),
            ),
        }
    )
    dorna_sync = DornaSyncConfig(
        enabled=dorna_raw.get("enabled", False),
        panel=dorna_panel,
        sync_interval_seconds=dorna_raw.get("sync_interval_seconds", 30),
        combine_dorna_vpn_ips=dorna_raw.get("combine_dorna_vpn_ips", False),
    )

    enf_raw = raw.get("enforcement") if isinstance(raw.get("enforcement"), dict) else {}
    enforcement = EnforcementConfig(
        **_dict_subset(
            enf_raw,
            (
                "default_max_ips",
                "poll_interval_seconds",
                "user_sync_interval_seconds",
                "online_recency_seconds",
                "ip_active_window_seconds",
                "violation_threshold",
                "cooldown_seconds",
                "max_concurrency",
                "dry_run",
                "ignored_ips",
                "exempt_users",
                "user_limits",
                "group_limits",
            ),
        )
    )

    tg_raw = raw.get("telegram") if isinstance(raw.get("telegram"), dict) else {}
    telegram = TelegramConfig(**_dict_subset(tg_raw, ("enabled", "bot_token", "chat_id")))

    st_raw = raw.get("state") if isinstance(raw.get("state"), dict) else {}
    state = StateConfig(**_dict_subset(st_raw, ("db_path", "log_level")))

    ui_raw = raw.get("ui_patch") if isinstance(raw.get("ui_patch"), dict) else {}
    ui_patch = UIPatchConfig(
        **_dict_subset(
            ui_raw,
            ("enabled", "container_name", "dashboard_dir", "auto_repatch", "check_interval_seconds"),
        )
    )

    return AppConfig(
        panel=panel,
        dorna_sync=dorna_sync,
        enforcement=enforcement,
        telegram=telegram,
        state=state,
        ui_patch=ui_patch,
    )


def load_config(path: str | Path = DEFAULT_CONFIG_PATH) -> AppConfig:
    cfg_path = Path(path)
    data = json.loads(cfg_path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"Config file must contain a JSON object: {cfg_path}")
    return config_from_dict(data)


def save_config(cfg: AppConfig, path: str | Path = DEFAULT_CONFIG_PATH) -> None:
    cfg_path = Path(path)
    cfg_path.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(cfg.to_dict(), indent=2, ensure_ascii=False) + "\n"
    fd, tmp_name = tempfile.mkstemp(prefix=".cfg-", suffix=".tmp", dir=str(cfg_path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as f:
            f.write(payload)
            f.flush()
            os.fsync(f.fileno())
        if os.name == "posix":
            os.chmod(tmp_name, 0o600)
        os.replace(tmp_name, cfg_path)
        if os.name == "posix":
            os.chmod(cfg_path, 0o600)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise

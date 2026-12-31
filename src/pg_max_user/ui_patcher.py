"""Safe, reversible, auto-healing UI patcher for Official PasarGuard dashboard."""

from __future__ import annotations

import hashlib
import logging
import re
import subprocess
from pathlib import Path
from typing import Any

from . import __version__
from .config import UIPatchConfig

logger = logging.getLogger("pg_max_user.ui_patcher")

_MARKER_START = "<!-- pg-max-user-ui -->"
_MARKER_END = "<!-- /pg-max-user-ui -->"
_MARKER_RE = re.compile(
    r"\s*<!-- pg-max-user-ui -->.*?<!-- /pg-max-user-ui -->\s*",
    re.DOTALL,
)
_SW_INDEX_REV_RE = re.compile(
    r'(\{url:"index\.html",revision:")([0-9a-fA-F]{32}|null)(")'
)
_ASSET_JS = Path(__file__).resolve().parent / "assets" / "pg-max-user-ui.js"


def patch_html_content(html: str, version: str = __version__) -> str:
    """Idempotently inject or update the pg-max-user-ui script tag before </head>."""
    cleaned = _MARKER_RE.sub("\n", html)
    tag = (
        f'{_MARKER_START}'
        f'<script defer src="/statics/pg-max-user-ui.js?v={version}"></script>'
        f'{_MARKER_END}'
    )
    if "</head>" in cleaned:
        return cleaned.replace("</head>", f"  {tag}\n  </head>", 1)
    return cleaned + f"\n{tag}\n"


def unpatch_html_content(html: str) -> str:
    """Remove the injected pg-max-user-ui script tag block cleanly."""
    if _MARKER_START not in html:
        return html
    return _MARKER_RE.sub("\n", html)


def patch_sw_content(sw_js: str, index_html_bytes: bytes) -> str:
    """Update workbox precache revision for index.html to match its patched MD5."""
    digest = hashlib.md5(index_html_bytes).hexdigest()
    return _SW_INDEX_REV_RE.sub(rf"\g<1>{digest}\g<3>", sw_js, count=1)


def _docker_exec(container_name: str, cmd: list[str], *, input_bytes: bytes | None = None) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["docker", "exec", *(["-i"] if input_bytes is not None else []), container_name, *cmd],
        input=input_bytes,
        capture_output=True,
        timeout=20,
    )


def _is_container_running(container_name: str) -> bool:
    res = subprocess.run(
        ["docker", "inspect", "-f", "{{.State.Running}}", container_name],
        capture_output=True,
        text=True,
        timeout=10,
    )
    return res.returncode == 0 and res.stdout.strip().lower() == "true"


def is_container_patched(
    container_name: str,
    version: str = __version__,
    dashboard_dir: str = "/code/dashboard/build",
) -> bool:
    """Return True if index.html references the current version and JS asset exists."""
    d = dashboard_dir.rstrip("/")
    check_py = (
        f"import pathlib; "
        f"idx = pathlib.Path('{d}/index.html'); "
        f"js = pathlib.Path('{d}/statics/pg-max-user-ui.js'); "
        f"ok = idx.is_file() and js.is_file() and 'pg-max-user-ui.js?v={version}' in idx.read_text(encoding='utf-8', errors='ignore'); "
        f"print('OK' if ok else 'NO')"
    )
    res = _docker_exec(container_name, ["python3", "-c", check_py])
    return res.returncode == 0 and res.stdout.decode("utf-8", errors="ignore").strip() == "OK"


def patch_container(
    container_name: str,
    dashboard_dir: str = "/code/dashboard/build",
    version: str = __version__,
) -> dict[str, Any]:
    """Copy pg-max-user-ui.js and patch index.html, 404.html, and sw.js inside container."""
    if not _ASSET_JS.is_file():
        raise FileNotFoundError(f"UI asset missing: {_ASSET_JS}")
    if not _is_container_running(container_name):
        raise RuntimeError(f"Container is not running: {container_name}")

    d = dashboard_dir.rstrip("/")
    js_bytes = _ASSET_JS.read_bytes()

    # Copy JS asset into dashboard statics dir (takes effect immediately without restart).
    write_js = _docker_exec(
        container_name,
        ["sh", "-c", f"mkdir -p '{d}/statics' && cat > '{d}/statics/pg-max-user-ui.js' && chmod 644 '{d}/statics/pg-max-user-ui.js'"],
        input_bytes=js_bytes,
    )
    if write_js.returncode != 0:
        raise RuntimeError(f"Failed to copy JS asset: {write_js.stderr.decode(errors='replace')}")

    # Read index.html, 404.html, sw.js and back them up once if backup does not exist.
    read_script = f"""
import base64, json, pathlib, shutil
d = pathlib.Path({d!r})
out = {{}}
for name in ("index.html", "404.html", "sw.js"):
    p = d / name
    if p.is_file():
        bak = d / (name + ".pg-max-user.bak")
        if not bak.is_file():
            shutil.copy2(p, bak)
        out[name] = p.read_text(encoding="utf-8", errors="replace")
print(json.dumps(out))
"""
    res_read = _docker_exec(container_name, ["python3", "-c", read_script])
    if res_read.returncode != 0:
        raise RuntimeError(f"Failed to read dashboard files: {res_read.stderr.decode(errors='replace')}")

    import json
    files = json.loads(res_read.stdout.decode("utf-8"))
    if "index.html" not in files:
        raise RuntimeError(f"index.html not found inside {container_name}:{d}")

    patched_files: dict[str, str] = {}
    patched_index = patch_html_content(files["index.html"], version=version)
    patched_files["index.html"] = patched_index

    if "404.html" in files:
        patched_files["404.html"] = patch_html_content(files["404.html"], version=version)
    if "sw.js" in files:
        patched_files["sw.js"] = patch_sw_content(files["sw.js"], patched_index.encode("utf-8"))

    write_script = f"""
import json, pathlib, sys
d = pathlib.Path({d!r})
data = json.loads(sys.stdin.read())
for name, content in data.items():
    (d / name).write_text(content, encoding="utf-8")
print("PATCHED", ",".join(sorted(data.keys())))
"""
    res_write = _docker_exec(
        container_name,
        ["python3", "-c", write_script],
        input_bytes=json.dumps(patched_files).encode("utf-8"),
    )
    if res_write.returncode != 0:
        raise RuntimeError(f"Failed to write patched dashboard files: {res_write.stderr.decode(errors='replace')}")

    return {
        "ok": True,
        "container": container_name,
        "version": version,
        "files": sorted(patched_files.keys()) + ["statics/pg-max-user-ui.js"],
    }


def unpatch_container(
    container_name: str,
    dashboard_dir: str = "/code/dashboard/build",
) -> dict[str, Any]:
    """Restore original dashboard files from backup (or strip marker) and remove JS asset."""
    if not _is_container_running(container_name):
        raise RuntimeError(f"Container is not running: {container_name}")

    d = dashboard_dir.rstrip("/")
    restore_script = f"""
import pathlib, re, shutil
d = pathlib.Path({d!r})
marker_re = re.compile(r"\\s*<!-- pg-max-user-ui -->.*?<!-- /pg-max-user-ui -->\\s*", re.DOTALL)
restored = []
for name in ("index.html", "404.html", "sw.js"):
    p = d / name
    bak = d / (name + ".pg-max-user.bak")
    if bak.is_file():
        shutil.copy2(bak, p)
        bak.unlink()
        restored.append(name)
    elif p.is_file() and name.endswith(".html"):
        txt = p.read_text(encoding="utf-8", errors="replace")
        if "<!-- pg-max-user-ui -->" in txt:
            p.write_text(marker_re.sub("\\n", txt), encoding="utf-8")
            restored.append(name)
js = d / "statics" / "pg-max-user-ui.js"
if js.is_file():
    js.unlink()
    restored.append("statics/pg-max-user-ui.js")
print(",".join(restored))
"""
    res = _docker_exec(container_name, ["python3", "-c", restore_script])
    if res.returncode != 0:
        raise RuntimeError(f"Failed to unpatch container: {res.stderr.decode(errors='replace')}")
    items = [x for x in res.stdout.decode("utf-8", errors="ignore").strip().split(",") if x]
    return {"ok": True, "container": container_name, "restored": items}


def ensure_ui_patched(cfg: UIPatchConfig) -> bool:
    """Check if container dashboard is patched and re-apply if missing (e.g. after update)."""
    if not cfg.enabled or not cfg.auto_repatch:
        return False
    try:
        if is_container_patched(cfg.container_name, version=__version__, dashboard_dir=cfg.dashboard_dir):
            return False
        logger.info("UI patch missing on %s; applying v%s...", cfg.container_name, __version__)
        patch_container(cfg.container_name, dashboard_dir=cfg.dashboard_dir, version=__version__)
        logger.info("UI patch v%s applied to %s", __version__, cfg.container_name)
        return True
    except Exception as exc:
        logger.warning("UI auto-repatch skipped for %s: %s", cfg.container_name, exc)
        return False

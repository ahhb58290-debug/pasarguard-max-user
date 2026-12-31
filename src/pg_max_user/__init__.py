"""pasarguard-max-user: lightweight external concurrent-IP limiter for PasarGuard."""

from pathlib import Path

_VERSION_FILE = Path(__file__).resolve().parents[2] / "VERSION"


def _read_version() -> str:
    try:
        text = _VERSION_FILE.read_text(encoding="utf-8").strip()
        if text:
            return text
    except OSError:
        pass
    return "1.0.0"


__version__ = _read_version()

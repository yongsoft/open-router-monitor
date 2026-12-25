from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

BASE = Path(__file__).resolve().parent

DEFAULT_CONFIG: dict[str, Any] = {
    "host": "10.1.1.1",
    "ssh_port": 22,
    "ssh_user": "root",
    "ssh_key": "secrets/router_monitor_rsa",
    "http_host": "127.0.0.1",
    "http_port": 8788,
    "data_dir": "data",
    "transport": "udp",
    "udp_bind_host": "0.0.0.0",
    "udp_telemetry_port": 8789,
    "udp_capture_port": 8790,
}


def load_config() -> dict[str, Any]:
    config = dict(DEFAULT_CONFIG)
    path = BASE / "config.json"
    if path.exists():
        try:
            loaded = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                config.update(loaded)
        except Exception:
            pass
    env_map = {
        "ROUTERMONITOR_HOST": "host",
        "ROUTERMONITOR_SSH_PORT": "ssh_port",
        "ROUTERMONITOR_SSH_USER": "ssh_user",
        "ROUTERMONITOR_SSH_KEY": "ssh_key",
        "ROUTERMONITOR_HTTP_HOST": "http_host",
        "ROUTERMONITOR_HTTP_PORT": "http_port",
        "ROUTERMONITOR_DATA_DIR": "data_dir",
        "ROUTERMONITOR_TRANSPORT": "transport",
        "ROUTERMONITOR_UDP_BIND_HOST": "udp_bind_host",
        "ROUTERMONITOR_UDP_TELEMETRY_PORT": "udp_telemetry_port",
        "ROUTERMONITOR_UDP_CAPTURE_PORT": "udp_capture_port",
    }
    for env_key, cfg_key in env_map.items():
        value = os.environ.get(env_key)
        if value:
            config[cfg_key] = value
    for key in ("ssh_port", "http_port", "udp_telemetry_port", "udp_capture_port"):
        try:
            config[key] = int(config[key])
        except Exception:
            config[key] = DEFAULT_CONFIG[key]
    return config


def resolve_path(value: str | os.PathLike[str]) -> Path:
    path = Path(value).expanduser()
    return path if path.is_absolute() else BASE / path


CONFIG = load_config()

BASE_DIR = BASE
DATA_DIR = resolve_path(CONFIG["data_dir"])
DB_PATH = DATA_DIR / "monitor.db"
OUI_PATH = DATA_DIR / "oui.txt"
WEB_DIR = BASE / "web"
KEY_PATH = resolve_path(CONFIG["ssh_key"])
ROUTER_IP = str(CONFIG["host"])
ROUTER_PORT = int(CONFIG["ssh_port"])
ROUTER_USER = str(CONFIG["ssh_user"])
HTTP_HOST = str(CONFIG["http_host"])
HTTP_PORT = int(CONFIG["http_port"])
TRANSPORT = str(CONFIG.get("transport") or "udp").lower()
UDP_BIND_HOST = str(CONFIG.get("udp_bind_host") or "0.0.0.0")
UDP_TELEMETRY_PORT = int(CONFIG.get("udp_telemetry_port") or 8789)
UDP_CAPTURE_PORT = int(CONFIG.get("udp_capture_port") or 8790)

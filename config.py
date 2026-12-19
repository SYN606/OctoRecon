"""
Configuration for OctoRecon V2
Author : 0ct0pu3, SYN606
VERSION : 2.0.0
"""

import json
import os
from pathlib import Path
from typing import Any, Dict

# Project Information
APP_NAME = "OctoRecon"
VERSION = "2.0.0"
AUTHOR = ["0ct0pu3", "SYN606"]

# Directories
BASE_DIR = Path(__file__).resolve().parent

REPORT_DIR = BASE_DIR / "reports"
LOG_DIR = BASE_DIR / "logs"
DATABASE_DIR = BASE_DIR / "database"

REPORT_DIR.mkdir(exist_ok=True)
LOG_DIR.mkdir(exist_ok=True)
DATABASE_DIR.mkdir(exist_ok=True)

# Load config.json
CONFIG_FILE = BASE_DIR / "config.json"


def _load_config_json() -> Dict[str, Any]:
    if CONFIG_FILE.is_file():
        try:
            return json.loads(CONFIG_FILE.read_text(encoding="utf-8"))
        except Exception:
            return {}
    return {}


_CFG = _load_config_json()
_HTTP = _CFG.get("http", {})
_DB = _CFG.get("database", {})
_WEB = _CFG.get("web", {})
_KEYS = _CFG.get("api_keys", {})
_DEFAULTS = _CFG.get("defaults", {})


def _bool_val(env_name: str, cfg_val: Any, default: bool) -> bool:
    if env_name in os.environ:
        return os.environ[env_name].lower() == "true"
    if cfg_val is not None:
        return bool(cfg_val)
    return default


def _str_or_none(env_name: str, cfg_val: Any) -> str | None:
    val = os.environ.get(env_name)
    if val is None:
        val = cfg_val
    if isinstance(val, str):
        val = val.strip()
    return val or None


# --- HTTP Core Client Configuration ---
TIMEOUT = int(os.environ.get("OCTORECON_TIMEOUT", _HTTP.get("timeout", 15)))
MODULE_TIMEOUT = int(os.environ.get("OCTORECON_MODULE_TIMEOUT", _HTTP.get("module_timeout", 60)))
MAX_CONCURRENT = int(os.environ.get("OCTORECON_MAX_CONCURRENT", _HTTP.get("max_concurrent", 50)))
VERIFY_SSL = _bool_val("OCTORECON_VERIFY_SSL", _HTTP.get("verify_ssl"), True)
FOLLOW_REDIRECTS = _bool_val("OCTORECON_FOLLOW_REDIRECTS", _HTTP.get("follow_redirects"), True)
USER_AGENT = str(os.environ.get("OCTORECON_USER_AGENT", _HTTP.get("user_agent", "OctoRecon-Modern/2.0")))
RANDOM_USER_AGENT = _bool_val("OCTORECON_RANDOM_USER_AGENT", _HTTP.get("random_user_agent"), True)
ALLOW_PRIVATE_TARGETS = _bool_val("OCTORECON_ALLOW_PRIVATE_TARGETS", _HTTP.get("allow_private_targets"), False)

# --- Database Configuration ---
_raw_db_path = os.environ.get("OCTORECON_DB_PATH", _DB.get("path", str(DATABASE_DIR / "octorecon.db")))
_db_path_obj = Path(_raw_db_path)
DB_PATH = _db_path_obj if _db_path_obj.is_absolute() else (BASE_DIR / _db_path_obj)
IPINFO_DB_PATH = _str_or_none("OCTORECON_IPINFO_DB_PATH", _DB.get("ipinfo_path"))

# --- Web Server Configuration ---
WEB_HOST = str(os.environ.get("OCTORECON_HOST", _WEB.get("host", "127.0.0.1")))
WEB_PORT = int(os.environ.get("OCTORECON_PORT", _WEB.get("port", 8000)))

# --- OSINT & Reconnaissance API Keys ---
SHODAN_API_KEY = _str_or_none("SHODAN_API_KEY", _KEYS.get("shodan"))
IPINFO_TOKEN = _str_or_none("IPINFO_TOKEN", _KEYS.get("ipinfo"))
ALIENVAULT_API_KEY = _str_or_none("ALIENVAULT_API_KEY", _KEYS.get("alienvault"))
URLSCAN_API_KEY = _str_or_none("URLSCAN_API_KEY", _KEYS.get("urlscan"))

# --- Module Specific Defaults ---
BROKEN_LINK_TIMEOUT = int(_DEFAULTS.get("broken_link_timeout", 10))
MAX_REDIRECTS = int(_DEFAULTS.get("max_redirects", 10))
MAX_LINKS = int(_DEFAULTS.get("max_links", 500))

SECURITY_HEADERS = {
    "Content-Security-Policy": 15,
    "Strict-Transport-Security": 15,
    "X-Frame-Options": 10,
    "X-Content-Type-Options": 10,
    "Referrer-Policy": 10,
    "Permissions-Policy": 10,
    "Cross-Origin-Embedder-Policy": 10,
    "Cross-Origin-Opener-Policy": 10,
    "Cross-Origin-Resource-Policy": 10,
}

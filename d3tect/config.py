"""Configuration management for D3tect (.env loading, alias resolution, and safe updates)."""

import os
import threading
from pathlib import Path
from dotenv import dotenv_values, load_dotenv, set_key

ROOT_DIR = Path(__file__).resolve().parent.parent
ENV_PATH = ROOT_DIR / ".env"
DB_PATH = ROOT_DIR / "d3tect.db"

_config_lock = threading.Lock()

# Supported aliases in .env so existing keys work out-of-the-box
KEY_ALIASES = {
    "virustotal": ("VIRUSTOTAL_API_KEY",),
    "urlscan": ("URLSCAN_API_KEY", "SCAN_IO_API_KEY"),
    "abuseipdb": ("ABUSEIPDB_API_KEY", "abuseIPDB_API_KEY"),
}


def _read_merged_env() -> dict[str, str]:
    """Read .env values merged with current process environment."""
    load_dotenv(ENV_PATH, override=True)
    file_vals = dotenv_values(ENV_PATH) if ENV_PATH.exists() else {}
    merged: dict[str, str] = {}
    for k, v in os.environ.items():
        if v is not None:
            merged[k] = v
    for k, v in file_vals.items():
        if v is not None:
            merged[k] = v
    return merged


def _lookup_alias(env_map: dict[str, str], names: tuple[str, ...]) -> str:
    # Exact match first
    for name in names:
        val = env_map.get(name, "").strip()
        if val:
            return val
    # Case-insensitive fallback
    lower_map = {k.lower(): v.strip() for k, v in env_map.items() if v}
    for name in names:
        val = lower_map.get(name.lower(), "")
        if val:
            return val
    return ""


def get_api_keys() -> dict[str, str]:
    """Return active API keys for virustotal, urlscan, and abuseipdb."""
    with _config_lock:
        env_map = _read_merged_env()
        return {
            service: _lookup_alias(env_map, aliases)
            for service, aliases in KEY_ALIASES.items()
        }


def mask_secret(secret: str) -> str:
    """Return a safe masked preview of an API key without exposing the secret."""
    if not secret:
        return ""
    if len(secret) <= 8:
        return "•" * len(secret)
    return f"{'•' * 8}{secret[-4:]}"


def get_imap_defaults() -> dict:
    """Load default IMAP settings from .env if present."""
    with _config_lock:
        env_map = _read_merged_env()
        lower_map = {k.lower(): v for k, v in env_map.items() if v is not None}

        def _get(key: str, default: str = "") -> str:
            return env_map.get(key, lower_map.get(key.lower(), default)).strip()

        try:
            port = int(_get("IMAP_PORT", "993") or "993")
        except ValueError:
            port = 993

        try:
            poll_interval = max(10, int(_get("IMAP_POLL_INTERVAL", "30") or "30"))
        except ValueError:
            poll_interval = 30

        ssl_raw = _get("IMAP_SSL", "true").lower()
        use_ssl = ssl_raw not in ("0", "false", "no", "off")

        return {
            "host": _get("IMAP_HOST", "imap.gmail.com"),
            "port": port,
            "user": _get("IMAP_USER", ""),
            "password": _get("IMAP_PASSWORD", ""),
            "folder": _get("IMAP_FOLDER", "INBOX") or "INBOX",
            "poll_interval": poll_interval,
            "use_ssl": use_ssl,
            "initial_mode": _get("IMAP_INITIAL_MODE", "new_only") or "new_only",
        }


def save_api_keys(updates: dict[str, str]) -> dict[str, str]:
    """
    Save non-empty API key updates to .env while preserving any existing alias names
    (e.g. SCAN_IO_API_KEY or abuseIPDB_API_KEY). Pass '__CLEAR__' to clear a key.
    """
    with _config_lock:
        if not ENV_PATH.exists():
            ENV_PATH.write_text("", encoding="utf-8")

        existing = dotenv_values(ENV_PATH)
        existing_keys_lower = {k.lower(): k for k in existing.keys()}

        for service, aliases in KEY_ALIASES.items():
            if service not in updates:
                continue
            new_val = updates[service]
            if new_val is None or new_val == "":
                continue  # Leave untouched when blank

            # Choose existing key name in .env if present, otherwise primary canonical name
            target_key = aliases[0]
            for candidate in aliases:
                if candidate in existing:
                    target_key = candidate
                    break
                if candidate.lower() in existing_keys_lower:
                    target_key = existing_keys_lower[candidate.lower()]
                    break

            final_val = "" if new_val == "__CLEAR__" else new_val.strip()
            set_key(str(ENV_PATH), target_key, final_val, quote_mode="never")
            os.environ[target_key] = final_val

    return get_api_keys()


def save_imap_settings(settings: dict) -> None:
    """Persist IMAP connection preferences to .env when requested by the user."""
    with _config_lock:
        if not ENV_PATH.exists():
            ENV_PATH.write_text("", encoding="utf-8")

        mapping = {
            "IMAP_HOST": str(settings.get("host", "")).strip(),
            "IMAP_PORT": str(settings.get("port", 993)),
            "IMAP_USER": str(settings.get("user", "")).strip(),
            "IMAP_FOLDER": str(settings.get("folder", "INBOX")).strip() or "INBOX",
            "IMAP_POLL_INTERVAL": str(max(10, int(settings.get("poll_interval", 30)))),
            "IMAP_SSL": "true" if settings.get("use_ssl", True) else "false",
            "IMAP_INITIAL_MODE": str(settings.get("initial_mode", "new_only")).strip(),
        }
        if settings.get("password"):
            mapping["IMAP_PASSWORD"] = str(settings["password"])

        for k, v in mapping.items():
            set_key(str(ENV_PATH), k, v, quote_mode="never")
            os.environ[k] = v

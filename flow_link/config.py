"""Layered configuration loader for GLOW Flow Link v0.1.0 (`config.json` + `config.local.json`).

- `config.json` is a clean, secret-free template matching `flow_link/config.example.json`
  100% byte-for-byte.
- `config.local.json` (`0600` on POSIX, NEVER packaged) holds per-machine license keys,
  license server URL, CDP toggle/path, and DOM selectors.
"""

import os
import sys

from . import DEFAULT_PORT, VERSION
from .core_bridge import (
    FLOW_REQUIRED_SELECTORS,
    atomic_write_json,
    collect_secrets,
    deep_merge,
    load_layered_config,
    redact,
    resolve_path,
)

ALL_FLOW_SELECTOR_KEYS = tuple(
    sorted(
        set(FLOW_REQUIRED_SELECTORS)
        | {
            "aspect_ratio_16_9_radio",
            "captcha_indicator",
            "credit_cost_link",
            "dismiss_banner_button",
            "end_frame_button",
            "flow_agent_toggle",
            "generated_video_thumbnail",
            "quota_indicator",
        }
    )
)

DEFAULTS = {
    "host": "127.0.0.1",
    "port": DEFAULT_PORT,
    "data_dir": "data",
    "job_timeout_seconds": 900,
    "default_duration_sec": 8,
    "license": {
        "server_url": "",
        "key": "",
        "verify_timeout_seconds": 10,
    },
    "flow": {
        "profile": "flow",
        "login_url": "https://labs.google/fx/tools/flow",
        "cdp_auto_connect": False,
        "cdp_endpoint": "",
        "devtools_active_port_file": "",
        "default_duration_sec": 8,
        "max_credits_per_job": 10,
        "selectors": {k: "" for k in ALL_FLOW_SELECTOR_KEYS},
    },
}


def pack_root():
    """Return directory containing `config.json` (or `.exe` directory when frozen)."""
    if "frozen" in sys.__dict__ and sys.frozen:
        return os.path.dirname(os.path.abspath(sys.executable))
    return os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def resource_root():
    """Return directory containing bundled read-only assets (`web/index.html`, etc.)."""
    if "_MEIPASS" in sys.__dict__ and sys._MEIPASS:
        return os.path.abspath(sys._MEIPASS)
    return pack_root()


def load_config(config_path=None, local_config_path=None):
    """Load `config.json` + optional `config.local.json` merged over `DEFAULTS`."""
    return load_layered_config(
        defaults=DEFAULTS,
        root=pack_root(),
        config_path=config_path,
        local_config_path=local_config_path,
        config_env_var="GLOW_FLOW_LINK_CONFIG",
        local_env_var="GLOW_FLOW_LINK_CONFIG_LOCAL",
        missing_message=(
            "Chua co config.json cho GLOW Flow Link (v%s): copy tu "
            "flow_link/config.example.json sang config.json, va dat license key "
            "+ selector rieng vao config.local.json." % VERSION
        ),
    )


def save_local_config_0600(override_dict, local_config_path=None, root=None):
    """Atomically write `config.local.json` with `0600` permissions (`VF-003`)."""
    if not isinstance(override_dict, dict):
        raise ValueError("override_dict phai la JSON object (dict).")
    base_root = root or pack_root()
    target = local_config_path or os.path.join(base_root, "config.local.json")
    return atomic_write_json(target, override_dict, mode=0o600)


__all__ = [
    "ALL_FLOW_SELECTOR_KEYS",
    "DEFAULTS",
    "VERSION",
    "collect_secrets",
    "deep_merge",
    "load_config",
    "pack_root",
    "redact",
    "resolve_path",
    "resource_root",
    "save_local_config_0600",
]

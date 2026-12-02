"""Zero-fork single-source bridge to `glow_flow_core`.

Resolution order:
1. `GLOW_FLOW_CORE_PARENT` environment variable (explicit directory containing `glow_flow_core/`).
2. `sys._MEIPASS` when running inside a PyInstaller frozen `.exe`.
3. Sibling `/home/.../glow-auto-v1/app` directory (canonical zero-fork source on dev workstation).
4. Bundled `<pack_root>/glow_flow_core` inside an extracted Windows source bundle.
"""

import importlib
import importlib.util
import os
import sys


def _candidate_parent_dirs():
    candidates = []
    env_parent = os.environ.get("GLOW_FLOW_CORE_PARENT", "").strip()
    if env_parent:
        candidates.append(os.path.abspath(os.path.expanduser(env_parent)))

    if "_MEIPASS" in sys.__dict__ and sys._MEIPASS:
        candidates.append(os.path.abspath(sys._MEIPASS))

    pack_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    sibling_auto_app = os.path.abspath(
        os.path.join(pack_root, "..", "glow-auto-v1", "app")
    )
    candidates.append(sibling_auto_app)
    candidates.append(pack_root)
    return candidates


def _ensure_core_importable():
    if "glow_flow_core" in sys.modules:
        return sys.modules["glow_flow_core"]

    for parent in _candidate_parent_dirs():
        pkg_dir = os.path.join(parent, "glow_flow_core")
        pkg_init = os.path.join(pkg_dir, "__init__.py")
        if os.path.isfile(pkg_init):
            # Load `glow_flow_core` directly as a package WITHOUT adding `parent`
            # (e.g. `glow-auto-v1/app`) to `sys.path`, preventing sibling modules
            # such as `app/queue.py` from shadowing Python stdlib `queue`.
            spec = importlib.util.spec_from_file_location(
                "glow_flow_core",
                pkg_init,
                submodule_search_locations=[pkg_dir],
            )
            if spec is None or spec.loader is None:
                continue
            mod = importlib.util.module_from_spec(spec)
            sys.modules["glow_flow_core"] = mod
            spec.loader.exec_module(mod)
            return mod

    raise ImportError(
        "Khong tim thay single-source package 'glow_flow_core'. Kiem tra "
        "../glow-auto-v1/app/glow_flow_core hoac chay --prepare-source-bundle."
    )


_core = _ensure_core_importable()
_config_core = importlib.import_module("glow_flow_core.config_core")
_errors = importlib.import_module("glow_flow_core.errors")
_flow_runner = importlib.import_module("glow_flow_core.flow_runner")

CORE_SCHEMA_VERSION = _core.CORE_SCHEMA_VERSION
ToolError = _errors.ToolError

atomic_write_json = _config_core.atomic_write_json
collect_secrets = _config_core.collect_secrets
deep_merge = _config_core.deep_merge
load_layered_config = _config_core.load_layered_config
redact = _config_core.redact
resolve_path = _config_core.resolve_path

DEFAULT_DEVTOOLS_PORT_FILE = _flow_runner.DEFAULT_DEVTOOLS_PORT_FILE
FLOW_REQUIRED_SELECTORS = _flow_runner.FLOW_REQUIRED_SELECTORS
_parse_credits_from_text = _flow_runner._parse_credits_from_text
_resolve_cdp_url = _flow_runner._resolve_cdp_url
_resolve_target_url = _flow_runner._resolve_target_url
_run_flow_web_job = _flow_runner._run_flow_web_job
_save_download_atomic = _flow_runner._save_download_atomic
_uses_cdp = _flow_runner._uses_cdp
default_devtools_port_file = _flow_runner.default_devtools_port_file
execute_flow_cdp_job = _flow_runner.execute_flow_cdp_job
probe_cdp_status = _flow_runner.probe_cdp_status


def core_source_file():
    """Return absolute path of loaded `glow_flow_core/__init__.py`."""
    return os.path.abspath(_core.__file__)


def core_package_dir():
    """Return absolute directory of loaded `glow_flow_core/`."""
    return os.path.dirname(core_source_file())

"""Deterministic Windows Source Bundle & Native `.exe` Build Guard (`VF-003`).

Usage:
  1) On Ubuntu Linux (or Windows) — prepare clean portable Windows source bundle:
     SOURCE_DATE_EPOCH=1700000000 python3 -B -m build.build_windows --prepare-source-bundle

     Emits:
       - dist/glow-flow-link-v0.1.0-win-src.zip
       - dist/glow-flow-link-v0.1.0-win-src.sha256
       - dist/manifest.json

  2) On Windows 10/11 ONLY — build native PyInstaller onefile `.exe`:
     .venv\\Scripts\\python.exe -B -m build.build_windows --build-exe

     On Linux/macOS, `--build-exe` fails closed with `WINDOWS_ONLY_BUILD_REQUIRED`
     (exit code 2), never faking cross-compilation.
"""

import argparse
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import time
import zipfile

from flow_link import PRODUCT_NAME, VERSION
from flow_link.core_bridge import core_package_dir

DEFAULT_SOURCE_DATE_EPOCH = 1700000000

TOP_LEVEL_FILES = (
    "README.md",
    "requirements.txt",
    "config.json",
)

BUNDLE_SUBDIRS = (
    "flow_link",
    "web",
    "build",
)

CORE_MODULE_FILES = (
    "__init__.py",
    "config_core.py",
    "errors.py",
    "flow_runner.py",
)

REQUIRED_BUNDLE_ENTRIES = (
    "README.md",
    "requirements.txt",
    "config.json",
    "flow_link/__init__.py",
    "flow_link/config.py",
    "flow_link/config.example.json",
    "flow_link/core_bridge.py",
    "flow_link/license_client.py",
    "flow_link/server.py",
    "flow_link/store.py",
    "glow_flow_core/__init__.py",
    "glow_flow_core/config_core.py",
    "glow_flow_core/errors.py",
    "glow_flow_core/flow_runner.py",
    "web/index.html",
    "build/glow-flow-link.spec",
    "build/build_windows.py",
    "build/build_windows.bat",
    "build/requirements-build.txt",
)

FORBIDDEN_TOP_DIRS = {
    ".git",
    ".venv",
    "data",
    "dist",
    "license_server",
    "playwright-browsers",
    "reports",
    "tests",
}

FORBIDDEN_BASENAMES = {
    ".DS_Store",
    "DevToolsActivePort",
    "config.local.json",
    "license_cache.json",
    "licenses.db",
    "storage_state.json",
}

TEXT_LF_EXTS = {".css", ".html", ".js", ".json", ".md", ".py", ".sh", ".spec", ".txt"}
TEXT_CRLF_EXTS = {".bat", ".cmd"}


def project_root():
    return os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()


def _atomic_write_bytes(path, data):
    abs_path = os.path.abspath(path)
    parent = os.path.dirname(abs_path)
    os.makedirs(parent, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(prefix=".tmp_", suffix=".partial", dir=parent)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_path, abs_path)
    except Exception:
        if os.path.exists(tmp_path):
            try:
                os.unlink(tmp_path)
            except OSError:
                pass
        raise
    return abs_path


def _normalize_entry_bytes(rel_path, raw_bytes):
    _, ext = os.path.splitext(rel_path.lower())
    if ext in TEXT_LF_EXTS:
        txt = raw_bytes.decode("utf-8").replace("\r\n", "\n").replace("\r", "\n")
        return txt.encode("utf-8")
    if ext in TEXT_CRLF_EXTS:
        txt = raw_bytes.decode("utf-8").replace("\r\n", "\n").replace("\r", "\n")
        return txt.replace("\n", "\r\n").encode("utf-8")
    return raw_bytes


def _zip_date_tuple():
    raw = os.environ.get("SOURCE_DATE_EPOCH", str(DEFAULT_SOURCE_DATE_EPOCH))
    try:
        epoch = int(raw)
    except ValueError:
        epoch = DEFAULT_SOURCE_DATE_EPOCH
    if epoch < 315532800:
        epoch = DEFAULT_SOURCE_DATE_EPOCH
    tm = time.gmtime(epoch)
    return (tm.tm_year, tm.tm_mon, tm.tm_mday, tm.tm_hour, tm.tm_min, tm.tm_sec)


def validate_clean_flow_link_config(config_bytes, example_bytes):
    """Fail-closed hygiene check ensuring `config.json` is 100% clean & secret-free."""
    norm_cfg = config_bytes.replace(b"\r\n", b"\n")
    norm_ex = example_bytes.replace(b"\r\n", b"\n")
    if _sha256_bytes(norm_cfg) != _sha256_bytes(norm_ex):
        raise RuntimeError(
            "BUNDLE_DIRTY_CONFIG_BLOCKED: config.json khong khop flow_link/config.example.json!"
        )
    doc = json.loads(norm_cfg.decode("utf-8"))
    lic = doc.get("license") or {}
    if lic.get("key") or lic.get("server_url"):
        raise RuntimeError(
            "BUNDLE_SECRET_LEAK_BLOCKED: config.json chua license.key hoac server_url!"
        )
    flow = doc.get("flow") or {}
    if (
        flow.get("cdp_auto_connect")
        or flow.get("cdp_endpoint")
        or flow.get("devtools_active_port_file")
    ):
        raise RuntimeError(
            "BUNDLE_MACHINE_CONFIG_BLOCKED: config.json chua cau hinh CDP rieng!"
        )
    for sel_name, sel_val in (flow.get("selectors") or {}).items():
        if sel_val:
            raise RuntimeError(
                "BUNDLE_SELECTOR_LEAK_BLOCKED: selector '%s' khac rong trong config.json!"
                % sel_name
            )
    return True


def validate_bundle_namelist(namelist):
    """Verify archive entries contain zero secrets, bytecode, or server files."""
    if not isinstance(namelist, (list, tuple)) or not namelist:
        raise RuntimeError("BUNDLE_EMPTY_ARCHIVE: zip khong chua file nao.")
    seen = set()
    for raw in namelist:
        norm = raw.replace("\\", "/")
        if norm.startswith("/") or ".." in norm.split("/"):
            raise RuntimeError("BUNDLE_UNSAFE_PATH: %s" % raw)
        if norm in seen:
            raise RuntimeError("BUNDLE_DUPLICATE_ENTRY: %s" % norm)
        seen.add(norm)
        parts = [p for p in norm.split("/") if p]
        if not parts:
            continue
        if parts[0] in FORBIDDEN_TOP_DIRS:
            raise RuntimeError(
                "BUNDLE_FORBIDDEN_DIR_BLOCKED: thu muc cam '%s' lot vao zip (%s)!"
                % (parts[0], norm)
            )
        if "__pycache__" in parts or norm.endswith((".pyc", ".pyo", ".partial")):
            raise RuntimeError("BUNDLE_BYTECODE_OR_PARTIAL_BLOCKED: %s" % norm)
        if parts[-1] in FORBIDDEN_BASENAMES:
            raise RuntimeError("BUNDLE_SENSITIVE_FILE_BLOCKED: %s" % norm)

    for req in REQUIRED_BUNDLE_ENTRIES:
        if req not in seen:
            raise RuntimeError("BUNDLE_MISSING_REQUIRED_ENTRY: %s" % req)
    return True


def prepare_source_bundle(root=None, out_dir=None, core_dir=None):
    """Create deterministic `glow-flow-link-v0.1.0-win-src.zip` + `.sha256` + `manifest.json`."""
    base_root = os.path.abspath(root or project_root())
    target_out = os.path.abspath(out_dir or os.path.join(base_root, "dist"))
    live_core = os.path.abspath(core_dir or core_package_dir())

    cfg_raw = open(os.path.join(base_root, "config.json"), "rb").read()
    ex_raw = open(
        os.path.join(base_root, "flow_link", "config.example.json"), "rb"
    ).read()
    validate_clean_flow_link_config(cfg_raw, ex_raw)

    entries_map = {}
    for top_name in TOP_LEVEL_FILES:
        abs_p = os.path.join(base_root, top_name)
        if not os.path.isfile(abs_p):
            raise FileNotFoundError("Thieu file top-level: %s" % abs_p)
        entries_map[top_name] = abs_p

    for subdir in BUNDLE_SUBDIRS:
        sub_abs = os.path.join(base_root, subdir)
        if not os.path.isdir(sub_abs):
            raise FileNotFoundError("Thieu thu muc: %s" % sub_abs)
        for cur_root, dirnames, filenames in os.walk(sub_abs):
            dirnames[:] = sorted(
                d
                for d in dirnames
                if d not in ("__pycache__", "work") and not d.startswith(".")
            )
            for fname in sorted(filenames):
                if (
                    fname in FORBIDDEN_BASENAMES
                    or fname.startswith(".")
                    or fname.endswith((".pyc", ".pyo", ".partial"))
                ):
                    continue
                abs_p = os.path.join(cur_root, fname)
                rel_p = os.path.relpath(abs_p, base_root).replace("\\", "/")
                entries_map[rel_p] = abs_p

    for core_f in CORE_MODULE_FILES:
        core_abs = os.path.join(live_core, core_f)
        if not os.path.isfile(core_abs):
            raise FileNotFoundError("Thieu file glow_flow_core: %s" % core_abs)
        entries_map["glow_flow_core/" + core_f] = core_abs

    ordered_rels = sorted(entries_map.keys())
    validate_bundle_namelist(ordered_rels)

    os.makedirs(target_out, exist_ok=True)
    # Clean any interrupted stale partial zip in out_dir first.
    zip_name = "glow-flow-link-v%s-win-src.zip" % VERSION
    sha_name = "glow-flow-link-v%s-win-src.sha256" % VERSION
    zip_path = os.path.join(target_out, zip_name)
    sha_path = os.path.join(target_out, sha_name)
    manifest_path = os.path.join(target_out, "manifest.json")

    zip_partial = zip_path + ".partial"
    if os.path.exists(zip_partial):
        try:
            os.unlink(zip_partial)
        except OSError:
            pass

    date_tuple = _zip_date_tuple()
    manifest_files = []

    try:
        with zipfile.ZipFile(
            zip_partial,
            mode="w",
            compression=zipfile.ZIP_DEFLATED,
            compresslevel=9,
        ) as zf:
            for rel_p in ordered_rels:
                with open(entries_map[rel_p], "rb") as fh:
                    raw_bytes = fh.read()
                payload = _normalize_entry_bytes(rel_p, raw_bytes)
                zinfo = zipfile.ZipInfo(filename=rel_p, date_time=date_tuple)
                zinfo.compress_type = zipfile.ZIP_DEFLATED
                zinfo.create_system = 3
                zinfo.external_attr = (0o100644) << 16
                zf.writestr(zinfo, payload)
                manifest_files.append(
                    {
                        "bytes": len(payload),
                        "path": rel_p,
                        "sha256": _sha256_bytes(payload),
                    }
                )

        with zipfile.ZipFile(zip_partial, mode="r") as zf_verify:
            bad = zf_verify.testzip()
            if bad is not None:
                raise RuntimeError("CRC hong trong zip tai: %s" % bad)
            validate_bundle_namelist(zf_verify.namelist())
            validate_clean_flow_link_config(
                zf_verify.read("config.json"),
                zf_verify.read("flow_link/config.example.json"),
            )

        with open(zip_partial, "rb") as fh_zip:
            zip_bytes = fh_zip.read()
        zip_sha256 = _sha256_bytes(zip_bytes)
        os.replace(zip_partial, zip_path)
    except Exception:
        if os.path.exists(zip_partial):
            try:
                os.unlink(zip_partial)
            except OSError:
                pass
        raise

    _atomic_write_bytes(
        sha_path, ("%s  %s\n" % (zip_sha256, zip_name)).encode("utf-8")
    )

    manifest_doc = {
        "archive": zip_name,
        "archive_bytes": len(zip_bytes),
        "archive_sha256": zip_sha256,
        "core_source_dir": live_core,
        "file_count": len(manifest_files),
        "files": manifest_files,
        "product": PRODUCT_NAME,
        "source_date_epoch": int(
            os.environ.get("SOURCE_DATE_EPOCH", str(DEFAULT_SOURCE_DATE_EPOCH))
        ),
        "target_exe_name": "glow-flow-link-%s.exe" % VERSION,
        "version": VERSION,
        "windows_exe_build_state": "NOT_EXECUTED_ON_LINUX_HOST",
    }
    _atomic_write_bytes(
        manifest_path,
        (
            json.dumps(manifest_doc, indent=2, sort_keys=True, ensure_ascii=False)
            + "\n"
        ).encode("utf-8"),
    )

    return {
        "archive_bytes": len(zip_bytes),
        "archive_sha256": zip_sha256,
        "file_count": len(manifest_files),
        "manifest_path": manifest_path,
        "sha256_path": sha_path,
        "version": VERSION,
        "zip_path": zip_path,
    }


def build_windows_exe(root=None, out_dir=None, platform_override=None):
    """Build native PyInstaller onefile `.exe` ONLY on Windows (`nt`/`win32`)."""
    active_os = platform_override or os.name
    if active_os != "nt":
        raise RuntimeError(
            "WINDOWS_ONLY_BUILD_REQUIRED: PyInstaller khong ho tro cross-compile "
            "file .exe tren Linux/POSIX (%s). Hay dung --prepare-source-bundle "
            "de tao dist/glow-flow-link-v%s-win-src.zip, sau do boot sang Windows "
            "va chay build\\build_windows.bat." % (sys.platform, VERSION)
        )

    base_root = os.path.abspath(root or project_root())
    target_out = os.path.abspath(out_dir or os.path.join(base_root, "dist"))
    work_dir = os.path.join(base_root, "build", "work")
    spec_path = os.path.join(base_root, "build", "glow-flow-link.spec")

    cfg_raw = open(os.path.join(base_root, "config.json"), "rb").read()
    ex_raw = open(
        os.path.join(base_root, "flow_link", "config.example.json"), "rb"
    ).read()
    validate_clean_flow_link_config(cfg_raw, ex_raw)

    cmd = [
        sys.executable,
        "-m",
        "PyInstaller",
        "--noconfirm",
        "--clean",
        "--distpath",
        target_out,
        "--workpath",
        work_dir,
        spec_path,
    ]
    proc = subprocess.run(cmd, cwd=base_root, check=False)
    if proc.returncode != 0:
        raise RuntimeError(
            "PYINSTALLER_BUILD_FAILED: PyInstaller tra ma loi %d." % proc.returncode
        )

    exe_name = "glow-flow-link-%s.exe" % VERSION
    exe_path = os.path.join(target_out, exe_name)
    if not os.path.isfile(exe_path) or os.path.getsize(exe_path) <= 0:
        raise RuntimeError("Missing expected output executable: %s" % exe_path)

    with open(exe_path, "rb") as fh_exe:
        exe_sha = _sha256_bytes(fh_exe.read())
    exe_sha_path = exe_path + ".sha256"
    _atomic_write_bytes(
        exe_sha_path, ("%s  %s\n" % (exe_sha, exe_name)).encode("utf-8")
    )
    return {
        "exe_bytes": os.path.getsize(exe_path),
        "exe_path": exe_path,
        "exe_sha256": exe_sha,
        "sha256_path": exe_sha_path,
    }


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="python3 -m build.build_windows",
        description="GLOW Flow Link v%s Windows Source Bundle & EXE Builder" % VERSION,
    )
    parser.add_argument(
        "--prepare-source-bundle",
        action="store_true",
        help="Tao goi ma nguon sach dist/glow-flow-link-v%s-win-src.zip" % VERSION,
    )
    parser.add_argument(
        "--build-exe",
        action="store_true",
        help="Dong goi PyInstaller onefile .exe (CHI chay tren Windows 10/11)",
    )
    parser.add_argument("--out-dir", default=None, help="Thu muc xuat (mac dinh dist/)")
    args = parser.parse_args(argv)

    if args.prepare_source_bundle:
        res = prepare_source_bundle(out_dir=args.out_dir)
        print("== GLOW Flow Link Windows Source Bundle Ready ==")
        print("Version  : v%s" % res["version"])
        print(
            "Archive  : %s (%d bytes, %d files)"
            % (res["zip_path"], res["archive_bytes"], res["file_count"])
        )
        print("SHA-256  : %s" % res["archive_sha256"])
        print("Checksum : %s" % res["sha256_path"])
        print("Manifest : %s" % res["manifest_path"])
        return 0

    try:
        exe_res = build_windows_exe(out_dir=args.out_dir)
    except RuntimeError as exc:
        sys.stderr.write("[build_windows] %s\n" % exc)
        return 2

    print("== GLOW Flow Link Windows EXE Built ==")
    print("EXE      : %s (%d bytes)" % (exe_res["exe_path"], exe_res["exe_bytes"]))
    print("SHA-256  : %s" % exe_res["exe_sha256"])
    print("Checksum : %s" % exe_res["sha256_path"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

"""Four-Path (`NORMAL / FAILURE / ADVERSARIAL / RECOVERY`) verification suite
for WO1: GLOW Flow Link v0.1.0 (`flow_link/`, `web/`, `build/`, zero-fork `glow_flow_core`).

Zero bare `assert` statements (`python3 -O -B` safe). Zero AI credits spent.
"""

import ast
import hashlib
import io
import json
import os
import py_compile
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
import zipfile
from contextlib import redirect_stderr, redirect_stdout

PACK_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
AUTO_ROOT = os.path.abspath(os.path.join(PACK_ROOT, "..", "glow-auto-v1"))
if PACK_ROOT not in sys.path:
    sys.path.insert(0, PACK_ROOT)

from build.build_windows import (  # noqa: E402
    build_windows_exe,
    main as build_main,
    prepare_source_bundle,
    validate_bundle_namelist,
    validate_clean_flow_link_config,
)
from flow_link import PRODUCT_NAME, PROVIDER_ID, VERSION  # noqa: E402
from flow_link.config import load_config, save_local_config_0600  # noqa: E402
from flow_link.core_bridge import (  # noqa: E402
    FLOW_REQUIRED_SELECTORS,
    ToolError,
    _save_download_atomic,
    core_source_file,
)
from flow_link.license_client import (  # noqa: E402
    GRACE_HOURS,
    LicenseClient,
    compute_machine_id,
)
from flow_link.server import (  # noqa: E402
    FlowLinkRuntime,
    create_flow_link_server,
    main as server_main,
    validate_local_bind_host,
)
from flow_link.store import SEAM_SCHEMA_ID  # noqa: E402
from license_server.db import LicenseDB  # noqa: E402
from license_server.server import RateLimiter, create_license_server  # noqa: E402

RESULTS = []

SAMPLE_MP4_BYTES = (
    b"\x00\x00\x00\x18ftypisom\x00\x00\x02\x00isomiso2mp41"
    b"\x00\x00\x00\x08free"
    + (b"\x11\x22\x33\x44" * 256)
)


def require(cond, msg="Requirement failed"):
    if not cond:
        raise RuntimeError(str(msg))


def check(name, fn):
    try:
        detail = fn() or ""
        RESULTS.append((name, True, detail))
        print("PASS  %s%s" % (name, (" — " + str(detail)) if detail else ""))
    except Exception as exc:  # noqa: BLE001
        RESULTS.append((name, False, str(exc)))
        print("FAIL  %s — %s" % (name, exc))


def _http_request(url, method="GET", body_bytes=None, headers=None):
    hdrs = dict(headers or {})
    if body_bytes is not None and "Content-Type" not in hdrs:
        hdrs["Content-Type"] = "application/json; charset=utf-8"
    req = urllib.request.Request(url, data=body_bytes, headers=hdrs, method=method)
    try:
        with urllib.request.urlopen(req, timeout=8) as resp:
            return (int(resp.status), dict(resp.headers.items()), resp.read())
    except urllib.error.HTTPError as err:
        return (int(err.code), dict(err.headers.items()), err.read())


def _http_json(url, method="GET", payload=None, raw_bytes=None, headers=None):
    body = raw_bytes
    if payload is not None:
        body = json.dumps(payload).encode("utf-8")
    code, _hdrs, data = _http_request(url, method=method, body_bytes=body, headers=headers)
    return (code, json.loads(data.decode("utf-8")) if data else {})


class _FakePlaywrightDownload:
    def __init__(self, payload_bytes):
        self._payload = payload_bytes

    def save_as(self, dst_path):
        with open(dst_path, "wb") as fh:
            fh.write(self._payload)


def _setup_sandbox_config(tmp_dir, server_url, raw_key, cdp_port_file=None):
    cfg_path = os.path.join(tmp_dir, "config.json")
    shutil.copy2(
        os.path.join(PACK_ROOT, "flow_link", "config.example.json"),
        cfg_path,
    )
    local_override = {
        "data_dir": os.path.join(tmp_dir, "data"),
        "license": {
            "key": raw_key,
            "server_url": server_url,
            "verify_timeout_seconds": 5,
        },
        "flow": {
            "cdp_auto_connect": bool(cdp_port_file),
            "devtools_active_port_file": cdp_port_file or "",
            "max_credits_per_job": 10,
            "selectors": {k: "#sel-" + k for k in FLOW_REQUIRED_SELECTORS},
        },
    }
    local_path = save_local_config_0600(
        local_override,
        local_config_path=os.path.join(tmp_dir, "config.local.json"),
    )
    return (cfg_path, local_path)


# ------------------------------------------------------------------ NORMAL
def t_01_normal_zero_fork_core_startup_health_ui_and_sync_async_clip():
    # 1. Verify zero-fork single-source identity with glow-auto-v1!
    expected_core_init = os.path.join(
        AUTO_ROOT, "app", "glow_flow_core", "__init__.py"
    )
    require(
        core_source_file() == expected_core_init,
        "Zero-fork vi pham: core_source_file=%s != %s"
        % (core_source_file(), expected_core_init),
    )
    if AUTO_ROOT not in sys.path:
        sys.path.append(AUTO_ROOT)
    import app.glow_flow_core.errors as auto_errors
    import app.glow_flow_core.flow_runner as auto_flow_runner

    require(
        os.path.realpath(sys.modules["glow_flow_core.errors"].__file__)
        == os.path.realpath(auto_errors.__file__),
        "Zero-fork vi pham: errors.py khong cung 1 file vat ly tren dia!",
    )
    require(
        os.path.realpath(sys.modules["glow_flow_core.flow_runner"].__file__)
        == os.path.realpath(auto_flow_runner.__file__),
        "Zero-fork vi pham: flow_runner.py khong cung 1 file vat ly tren dia!",
    )
    require(
        "glow-auto-v1/app" not in "|".join(sys.path),
        "core_bridge khong duoc dua glow-auto-v1/app vao sys.path gay shadow stdlib queue!",
    )

    # 2. Verify zero bare `assert`, minimal requirements.txt, and clean config.json.
    for sub in ("flow_link", "build"):
        sub_dir = os.path.join(PACK_ROOT, sub)
        for fname in sorted(os.listdir(sub_dir)):
            if not fname.endswith(".py"):
                continue
            fpath = os.path.join(sub_dir, fname)
            tree = ast.parse(open(fpath, "r", encoding="utf-8").read(), filename=fpath)
            for node in ast.walk(tree):
                require(not isinstance(node, ast.Assert), "Bare assert in %s" % fpath)

    req_txt = open(os.path.join(PACK_ROOT, "requirements.txt"), "r", encoding="utf-8").read()
    req_lines = [
        ln.strip() for ln in req_txt.splitlines() if ln.strip() and not ln.strip().startswith("#")
    ]
    require(req_lines == ["playwright>=1.40"], "requirements.txt phai chi co playwright>=1.40: %s" % req_lines)
    require("rembg" not in req_txt and "faster-whisper" not in req_txt, req_txt)

    cfg_raw = open(os.path.join(PACK_ROOT, "config.json"), "rb").read()
    ex_raw = open(os.path.join(PACK_ROOT, "flow_link", "config.example.json"), "rb").read()
    validate_clean_flow_link_config(cfg_raw, ex_raw)

    # 3. End-to-end WO2 License Server + WO1 Flow Link HTTP + UI + sync & async jobs.
    tmp = tempfile.mkdtemp(prefix="glow-wo1-norm-")
    lic_srv = None
    fl_srv = None
    rt = None
    try:
        lic_db = LicenseDB(db_path=os.path.join(tmp, "lic_db", "licenses.db"))
        issued = lic_db.issue_key("boo-win11-test", expires_at="2030-12-31")
        lic_srv = create_license_server(
            host="127.0.0.1",
            port=0,
            db=lic_db,
            rate_limiter=RateLimiter(100, 60.0),
        )
        lic_url = "http://127.0.0.1:%d" % lic_srv.server_address[1]
        threading.Thread(target=lic_srv.serve_forever, daemon=True).start()

        cdp_file = os.path.join(tmp, "DevToolsActivePort")
        with open(cdp_file, "w", encoding="utf-8") as fh_cdp:
            fh_cdp.write("9222\n/devtools/browser/1234-5678\n")

        start_img = os.path.join(tmp, "shot01_start.png")
        end_img = os.path.join(tmp, "shot01_end.png")
        with open(start_img, "wb") as fh_s:
            fh_s.write(b"\x89PNG\r\n\x1a\nSTARTFRAME")
        with open(end_img, "wb") as fh_e:
            fh_e.write(b"\x89PNG\r\n\x1a\nENDFRAME")

        cfg_path, local_path = _setup_sandbox_config(
            tmp, lic_url, issued["key"], cdp_port_file=cdp_file
        )
        require(stat.S_IMODE(os.stat(local_path).st_mode) == 0o600, "config.local.json phai 0600")

        # Verify `--verify-only` CLI passes (exit 0) and writes 0600 license_cache.json with zero plaintext key.
        out_buf = io.StringIO()
        with redirect_stdout(out_buf):
            rc_ver = server_main(
                ["--config", cfg_path, "--local-config", local_path, "--verify-only"]
            )
        require(rc_ver == 0, rc_ver)
        ver_doc = json.loads(out_buf.getvalue())
        require(ver_doc["ok"] is True and ver_doc["owns_factory_flow"] is False, ver_doc)
        require(ver_doc["chrome_cdp"]["available"] is True, ver_doc)

        cache_file = os.path.join(tmp, "data", "license_cache.json")
        require(os.path.isfile(cache_file), "Phai tao license_cache.json")
        require(stat.S_IMODE(os.stat(cache_file).st_mode) == 0o600, "license_cache.json phai 0600")
        cache_bytes = open(cache_file, "rb").read()
        require(
            issued["key"].encode("utf-8") not in cache_bytes,
            "TUYET DOI KHONG luu plaintext key trong license_cache.json!",
        )

        # Start FlowLinkHTTPServer with deterministic zero-credit runner_fn.
        def _ok_runner(job, store, _cfg, _pconf):
            dst = store.clip_path(job["job_id"])
            _save_download_atomic(_FakePlaywrightDownload(SAMPLE_MP4_BYTES), dst)
            return {
                "clip_path": dst,
                "notes": ["flow_ui_credits=10 credits", "flow_generation_seconds=1.25"],
                "degraded_reasons": [],
            }

        cfg = load_config(cfg_path, local_path)
        rt = FlowLinkRuntime(cfg, runner_fn=_ok_runner)
        fl_srv = create_flow_link_server(cfg, host="127.0.0.1", port=0, runtime=rt)
        fl_url = "http://127.0.0.1:%d" % fl_srv.server_address[1]
        threading.Thread(target=fl_srv.serve_forever, daemon=True).start()

        # Check GET / UI HTML + SmartScreen notice + JS syntax!
        c_ui, _h_ui, ui_bytes = _http_request(fl_url + "/")
        ui_html = ui_bytes.decode("utf-8")
        require(c_ui == 200 and "#07182E" in ui_html and "#C9EFE2" in ui_html, "Palette UI")
        require("Windows SmartScreen" in ui_html and "More info" in ui_html and "Run anyway" in ui_html, "SmartScreen notice")
        node_bin = shutil.which("node")
        if node_bin:
            script_match = re.search(r"<script>(.*)</script>", ui_html, flags=re.DOTALL)
            require(script_match is not None, "Missing <script> in index.html")
            js_tmp = os.path.join(tmp, "ui_check.js")
            with open(js_tmp, "w", encoding="utf-8") as fh_js:
                fh_js.write(script_match.group(1))
            chk_js = subprocess.run([node_bin, "--check", js_tmp], capture_output=True, text=True)
            require(chk_js.returncode == 0, chk_js.stderr)

        # Check GET /health & /api/health ProviderProbeReceipt fields.
        c_h, h_doc = _http_json(fl_url + "/api/health")
        require(c_h == 200 and h_doc["ok"] is True, h_doc)
        require(h_doc["product"] == PRODUCT_NAME and h_doc["provider_id"] == PROVIDER_ID, h_doc)
        require(h_doc["owns_factory_flow"] is False and h_doc["grants_action_authority"] is False, h_doc)
        require(h_doc["seam_contract_refs"]["schema_id"] == SEAM_SCHEMA_ID, h_doc)

        # Submit sync job (`wait=true`) with start & end frames.
        c_sync, sync_doc = _http_json(
            fl_url + "/api/create_clip",
            method="POST",
            payload={
                "prompt": "Slow dolly-in across lantern-lit courtyard at dusk",
                "duration_sec": 8,
                "start_frame_path": start_img,
                "end_frame_path": end_img,
                "wait": True,
            },
        )
        require(c_sync == 200 and sync_doc["ok"] is True and sync_doc["status"] == "DONE", sync_doc)
        require(sync_doc["owns_factory_flow"] is False and sync_doc["is_synthetic_fallback"] is False, sync_doc)
        rec = sync_doc["receipt"]
        require(
            rec["publication_status"] == "STAGED_PENDING_TQC"
            and rec["execution_outcome"] == "SUCCESS"
            and rec["reconciliation_state"] == "COMMITTED_ONCE",
            rec,
        )

        # Download MP4 & verify SHA-256 header + bytes.
        c_mp4, h_mp4, mp4_data = _http_request(fl_url + sync_doc["clip_url"])
        expected_mp4_sha = hashlib.sha256(SAMPLE_MP4_BYTES).hexdigest()
        require(c_mp4 == 200 and mp4_data == SAMPLE_MP4_BYTES, "MP4 download mismatch")
        require(h_mp4.get("X-Clip-SHA256") == expected_mp4_sha, h_mp4)

        # Submit async job (`wait=false`) -> 202 QUEUED -> poll /api/status/<job_id> -> DONE.
        c_async, async_doc = _http_json(
            fl_url + "/create_clip",
            method="POST",
            payload={"prompt": "Gentle camera pan over misty pine ridge", "wait": False},
        )
        require(c_async == 202 and async_doc["ok"] is True, async_doc)
        jid2 = async_doc["job_id"]
        deadline = time.time() + 5.0
        final_st = None
        while time.time() < deadline:
            c_st, st_wrap = _http_json(fl_url + "/api/status/" + jid2)
            require(c_st == 200, st_wrap)
            if st_wrap["job"]["status"] == "DONE":
                final_st = st_wrap["job"]
                break
            time.sleep(0.05)
        require(final_st is not None and final_st["status"] == "DONE", final_st)

        return (
            "Zero-fork core_bridge + 0600 cache + UI/JS + sync/async Flow job + SHA-256 MP4 OK "
            "(machine_id=%s...)" % compute_machine_id()[:12]
        )
    finally:
        if fl_srv is not None:
            fl_srv.shutdown()
            fl_srv.server_close()
        if rt is not None:
            rt.shutdown()
        if lic_srv is not None:
            lic_srv.shutdown()
            lic_srv.server_close()
        shutil.rmtree(tmp, ignore_errors=True)


# ------------------------------------------------------------------ FAILURE
def t_02_failure_startup_exit2_grace_24h_timeout_and_cancel_cleanup():
    tmp = tempfile.mkdtemp(prefix="glow-wo1-fail-")
    lic_srv = None
    fl_srv = None
    rt = None
    try:
        # 1. Missing license key at startup -> exits with code 2 BEFORE binding port!
        empty_cfg_p, empty_loc_p = _setup_sandbox_config(tmp, "http://127.0.0.1:9", "")
        err_buf = io.StringIO()
        with redirect_stderr(err_buf):
            rc_missing = server_main(
                ["--config", empty_cfg_p, "--local-config", empty_loc_p, "--no-msgbox"]
            )
        require(rc_missing == 2, "Startup thieu key phai exit 2, nhan %d" % rc_missing)
        require("liên hệ Bòo" in err_buf.getvalue(), err_buf.getvalue())
        startup_err_file = os.path.join(tmp, "data", "last_startup_error.json")
        require(os.path.isfile(startup_err_file), "Phai ghi last_startup_error.json")

        # 2. 24h offline grace window: <24h -> UNREACHABLE_GRACE; >24h -> fail-closed DENY!
        lic_db = LicenseDB(db_path=os.path.join(tmp, "lic_db", "licenses.db"))
        issued = lic_db.issue_key("grace-tester", expires_at="2030-12-31")
        lic_srv = create_license_server(host="127.0.0.1", port=0, db=lic_db)
        lic_url = "http://127.0.0.1:%d" % lic_srv.server_address[1]
        threading.Thread(target=lic_srv.serve_forever, daemon=True).start()

        tmp_grace = os.path.join(tmp, "grace_box")
        os.makedirs(tmp_grace, exist_ok=True)
        g_cfg_p, g_loc_p = _setup_sandbox_config(tmp_grace, lic_url, issued["key"])
        g_cfg = load_config(g_cfg_p, g_loc_p)
        client = LicenseClient(g_cfg)

        t0 = 1760000000.0
        d_online = client.verify(context="startup", now_ts=t0)
        require(d_online.allow is True and d_online.status == "ALLOW", d_online.to_dict())

        # Shut down License Server to simulate network/Tailscale outage!
        lic_srv.shutdown()
        lic_srv.server_close()
        lic_srv = None

        d_2h = client.verify(context="pre_job", now_ts=t0 + 2 * 3600.0)
        require(
            d_2h.allow is True and d_2h.status == "UNREACHABLE_GRACE",
            "Offline 2h (<24h) phai duoc UNREACHABLE_GRACE: %s" % d_2h.to_dict(),
        )

        d_25h = client.verify(context="pre_job", now_ts=t0 + 25 * 3600.0)
        require(
            d_25h.allow is False
            and d_25h.status == "DENY"
            and d_25h.reason == "unreachable_grace_expired",
            "Offline 25h (>24h) phai fail-closed DENY: %s" % d_25h.to_dict(),
        )

        # 3. Interrupted `.partial.mp4` + TIMEOUT & active job cancellation -> clean rollback, NEVER READY!
        # Refresh cache at current wall clock so runtime pre_job passes under UNREACHABLE_GRACE.
        client_live = LicenseClient(g_cfg)
        lic_srv = create_license_server(host="127.0.0.1", port=0, db=lic_db)
        g_cfg["license"]["server_url"] = "http://127.0.0.1:%d" % lic_srv.server_address[1]
        threading.Thread(target=lic_srv.serve_forever, daemon=True).start()

        started_cancel_job = threading.Event()

        def _failing_or_cancel_runner(job, store, _cfg, _pconf):
            dst = store.clip_path(job["job_id"])
            partial = dst + ".partial.mp4"
            with open(partial, "wb") as fh_p:
                fh_p.write(b"INTERRUPTED_PARTIAL_STREAM")
            if "CANCEL_ME" in job["prompt"]:
                started_cancel_job.set()
                deadline = time.time() + 5.0
                while time.time() < deadline:
                    if store.is_cancel_requested(job["job_id"]):
                        raise ToolError("JOB_CANCELLED", "Cancelled during generation.")
                    time.sleep(0.03)
            raise ToolError("TIMEOUT", "Flow generation timed out after partial write.")

        rt = FlowLinkRuntime(g_cfg, license_client=client_live, runner_fn=_failing_or_cancel_runner)
        fl_srv = create_flow_link_server(g_cfg, host="127.0.0.1", port=0, runtime=rt)
        fl_url = "http://127.0.0.1:%d" % fl_srv.server_address[1]
        threading.Thread(target=fl_srv.serve_forever, daemon=True).start()

        # Case A: TIMEOUT after writing `.partial.mp4` -> partial deleted, FAILED, ROLLED_BACK_CLEANLY.
        c_to, to_doc = _http_json(
            fl_url + "/api/create_clip",
            method="POST",
            payload={"prompt": "Timeout test shot", "wait": True},
        )
        require(c_to == 200 and to_doc["ok"] is False and to_doc["status"] == "FAILED", to_doc)
        to_rec = to_doc["receipt"]
        require(
            to_rec["execution_outcome"] == "TIMEOUT"
            and to_rec["reconciliation_state"] == "ROLLED_BACK_CLEANLY"
            and to_rec["publication_status"] == "QUARANTINED",
            to_rec,
        )
        jdir_to = os.path.join(tmp_grace, "data", "jobs", to_doc["job_id"])
        require(
            not any(".partial" in f for f in os.listdir(jdir_to)),
            "Khong duoc de sot .partial sau TIMEOUT: %s" % os.listdir(jdir_to),
        )
        c_404_clip, _ = _http_json(fl_url + to_doc["clip_url"])
        require(c_404_clip == 404, "Job FAILED khong duoc phuc vu clip.mp4")

        # Case B: Active RUNNING job cancelled via POST /api/cancel/<job_id>.
        c_sub, sub_doc = _http_json(
            fl_url + "/api/create_clip",
            method="POST",
            payload={"prompt": "CANCEL_ME mid-flight", "wait": False},
        )
        require(c_sub == 202, sub_doc)
        cancel_id = sub_doc["job_id"]
        require(started_cancel_job.wait(timeout=3.0), "Runner did not start cancel job")
        c_can, can_doc = _http_json(fl_url + "/api/cancel/" + cancel_id, method="POST")
        require(c_can == 200 and can_doc["ok"] is True, can_doc)

        deadline = time.time() + 4.0
        final_cancel = None
        while time.time() < deadline:
            _, st_w = _http_json(fl_url + "/api/status/" + cancel_id)
            if st_w["job"]["status"] == "CANCELLED":
                final_cancel = st_w["job"]
                break
            time.sleep(0.05)
        require(final_cancel is not None and final_cancel["status"] == "CANCELLED", final_cancel)
        jdir_can = os.path.join(tmp_grace, "data", "jobs", cancel_id)
        require(not any(".partial" in f for f in os.listdir(jdir_can)), os.listdir(jdir_can))

        return "Startup exit 2 + 24h grace (<24h allow / >24h deny) + TIMEOUT/cancel rollback OK"
    finally:
        if fl_srv is not None:
            fl_srv.shutdown()
            fl_srv.server_close()
        if rt is not None:
            rt.shutdown()
        if lic_srv is not None:
            lic_srv.shutdown()
            lic_srv.server_close()
        shutil.rmtree(tmp, ignore_errors=True)


# ------------------------------------------------------------------ ADVERSARIAL
def t_03_adversarial_revocation_kills_grace_vf001_symlink_csrf_and_tamper():
    tmp = tempfile.mkdtemp(prefix="glow-wo1-adv-")
    lic_srv = None
    fl_srv = None
    rt = None
    try:
        lic_db = LicenseDB(db_path=os.path.join(tmp, "lic_db", "licenses.db"))
        issued = lic_db.issue_key("adv-client", expires_at="2030-12-31")
        lic_srv = create_license_server(
            host="127.0.0.1",
            port=0,
            db=lic_db,
            rate_limiter=RateLimiter(100, 60.0),
        )
        lic_url = "http://127.0.0.1:%d" % lic_srv.server_address[1]
        threading.Thread(target=lic_srv.serve_forever, daemon=True).start()

        cfg_p, loc_p = _setup_sandbox_config(tmp, lic_url, issued["key"])
        cfg = load_config(cfg_p, loc_p)

        def _adv_runner(job, store, _cfg, _pconf):
            dst = store.clip_path(job["job_id"])
            if "SYNTHETIC_FAKE" in job["prompt"]:
                _save_download_atomic(_FakePlaywrightDownload(SAMPLE_MP4_BYTES), dst)
                return {"clip_path": dst, "notes": ["ffmpeg filter=smptebars"], "degraded_reasons": []}
            _save_download_atomic(_FakePlaywrightDownload(SAMPLE_MP4_BYTES), dst)
            return {"clip_path": dst, "notes": ["real_cdp"], "degraded_reasons": []}

        rt = FlowLinkRuntime(cfg, runner_fn=_adv_runner)
        fl_srv = create_flow_link_server(cfg, host="127.0.0.1", port=0, runtime=rt)
        fl_url = "http://127.0.0.1:%d" % fl_srv.server_address[1]
        threading.Thread(target=fl_srv.serve_forever, daemon=True).start()

        # 1. Valid job first (populates license_cache.json & creates DONE clip for tamper test).
        c_ok, ok_doc = _http_json(
            fl_url + "/api/create_clip",
            method="POST",
            payload={"prompt": "Baseline valid clip", "wait": True},
        )
        require(c_ok == 200 and ok_doc["status"] == "DONE", ok_doc)
        cache_path = os.path.join(tmp, "data", "license_cache.json")
        require(os.path.isfile(cache_path), "Cache phai ton tai truoc khi thu hoi")

        # 2. Tamper with clip.mp4 bytes on disk -> GET /api/clips/<id>/clip.mp4 MUST block with 409!
        clip_disk = rt.store.clip_path(ok_doc["job_id"])
        with open(clip_disk, "ab") as fh_tamper:
            fh_tamper.write(b"CORRUPTED_TRAILING_BYTES")
        c_tamp, tamp_doc = _http_json(fl_url + ok_doc["clip_url"])
        require(
            c_tamp == 409 and tamp_doc["error"]["code"] == "CLIP_HASH_MISMATCH",
            "Tampered MP4 phai bi chan 409 CLIP_HASH_MISMATCH: %s %s" % (c_tamp, tamp_doc),
        )

        # 3. Synthetic fallback media (`smptebars`) -> Truth Guard MUST quarantine fail-closed!
        c_syn, syn_doc = _http_json(
            fl_url + "/api/create_clip",
            method="POST",
            payload={"prompt": "SYNTHETIC_FAKE test", "wait": True},
        )
        require(c_syn == 200 and syn_doc["status"] == "FAILED", syn_doc)
        require(
            syn_doc["receipt"]["publication_status"] == "QUARANTINED"
            and "TRUTH_GUARD_SYNTHETIC_BLOCKED" in syn_doc["receipt"]["error"]["message"],
            syn_doc,
        )

        # 4. VF-001 unsafe job_id, frame path `..` traversal, symlink escape, and cross-origin CSRF!
        outside_secret = os.path.join(tmp, "outside_secret.png")
        with open(outside_secret, "wb") as fh_sec:
            fh_sec.write(b"\x89PNG\r\n\x1a\nSECRET")
        symlink_frame = os.path.join(tmp, "evil_link.png")
        os.symlink(outside_secret, symlink_frame)

        for bad_job_payload in (
            {"prompt": "x", "job_id": "../escape"},
            {"prompt": "x", "job_id": "bad id spaces"},
            {"prompt": "x", "start_frame_path": os.path.join(tmp, "..", "etc", "passwd")},
            {"prompt": "x", "start_frame_path": symlink_frame},
        ):
            c_bad, b_bad = _http_json(
                fl_url + "/api/create_clip", method="POST", payload=bad_job_payload
            )
            require(c_bad == 400 and b_bad["ok"] is False, "Phai chan payload doc hai: %s -> %s" % (bad_job_payload, b_bad))

        c_csrf, b_csrf = _http_json(
            fl_url + "/api/create_clip",
            method="POST",
            payload={"prompt": "csrf attempt"},
            headers={"Origin": "https://evil.attacker.example"},
        )
        require(c_csrf == 403 and b_csrf["error"]["code"] == "FORBIDDEN_ORIGIN", b_csrf)

        non_loopback_blocked = False
        try:
            validate_local_bind_host("0.0.0.0")
        except ValueError as exc:
            non_loopback_blocked = "LOCAL_ONLY_BIND_REQUIRED" in str(exc)
        require(non_loopback_blocked, "Flow Link phai chan bind 0.0.0.0")

        # 5. Revoke key on WO2 -> pre-job returns 403 AND wipes license_cache.json so unplugging
        # network CANNOT bypass revocation via 24h offline grace!
        lic_db.revoke_key(label="adv-client")
        c_rev, rev_doc = _http_json(
            fl_url + "/api/create_clip",
            method="POST",
            payload={"prompt": "Should be blocked after revoke"},
        )
        require(
            c_rev == 403 and rev_doc["error"]["code"] == "LICENSE_DENIED",
            "Key da thu hoi phai bi chan 403 truoc khi tao job: %s %s" % (c_rev, rev_doc),
        )
        require(
            not os.path.exists(cache_path),
            "license_cache.json PHAI bi xoa ngay khi server tra ve revoked!",
        )

        # Now shut down WO2 server (attacker unplugs network hoping for 24h grace) -> STILL DENY!
        lic_srv.shutdown()
        lic_srv.server_close()
        lic_srv = None
        c_off, off_doc = _http_json(
            fl_url + "/api/create_clip",
            method="POST",
            payload={"prompt": "Offline grace bypass attempt after revoke"},
        )
        require(c_off == 403 and off_doc["error"]["code"] == "LICENSE_DENIED", off_doc)

        # 6. Linux `.exe` cross-compile guard & dirty bundle validators.
        err_exe = io.StringIO()
        with redirect_stderr(err_exe):
            rc_exe = build_main(["--build-exe", "--out-dir", os.path.join(tmp, "dist")])
        require(
            rc_exe == 2 and "WINDOWS_ONLY_BUILD_REQUIRED" in err_exe.getvalue(),
            "Linux --build-exe phai fail-closed WINDOWS_ONLY_BUILD_REQUIRED",
        )
        linux_blocked = False
        try:
            build_windows_exe(platform_override="posix")
        except RuntimeError as exc:
            linux_blocked = "WINDOWS_ONLY_BUILD_REQUIRED" in str(exc)
        require(linux_blocked, "build_windows_exe(posix) phai fail-closed")

        for leaked_entry in (
            "config.local.json",
            "license_server/db.py",
            "data/license_cache.json",
            "../escape.py",
        ):
            namelist_blocked = False
            try:
                validate_bundle_namelist(["README.md", leaked_entry])
            except RuntimeError:
                namelist_blocked = True
            require(namelist_blocked, "Bundle validator phai chan: %s" % leaked_entry)

        return (
            "Revoke wipes grace cache + 409 tamper + synthetic block + VF-001/symlink/CSRF "
            "+ Linux EXE guard OK"
        )
    finally:
        if fl_srv is not None:
            fl_srv.shutdown()
            fl_srv.server_close()
        if rt is not None:
            rt.shutdown()
        if lic_srv is not None:
            lic_srv.shutdown()
            lic_srv.server_close()
        shutil.rmtree(tmp, ignore_errors=True)


# ------------------------------------------------------------------ RECOVERY
def t_04_recovery_bundle_clean_extract_and_server_reconnect():
    tmp = tempfile.mkdtemp(prefix="glow-wo1-rec-")
    lic_srv = None
    try:
        dist_dir = os.path.join(tmp, "dist")
        os.makedirs(dist_dir, exist_ok=True)
        stale_partial = os.path.join(
            dist_dir, "glow-flow-link-v%s-win-src.zip.partial" % VERSION
        )
        with open(stale_partial, "wb") as fh_st:
            fh_st.write(b"STALE_INTERRUPTED_BUNDLE")

        old_epoch = os.environ.get("SOURCE_DATE_EPOCH")
        os.environ["SOURCE_DATE_EPOCH"] = "1700000000"
        try:
            b1 = prepare_source_bundle(root=PACK_ROOT, out_dir=dist_dir)
            b2 = prepare_source_bundle(root=PACK_ROOT, out_dir=dist_dir)
        finally:
            if old_epoch is None:
                os.environ.pop("SOURCE_DATE_EPOCH", None)
            else:
                os.environ["SOURCE_DATE_EPOCH"] = old_epoch

        require(not os.path.exists(stale_partial), "Phai don sach .zip.partial cu")
        require(
            b1["archive_sha256"] == b2["archive_sha256"],
            "Windows source bundle phai deterministic theo SOURCE_DATE_EPOCH!",
        )

        # Extract into isolated clean directory (NO sibling ../glow-auto-v1!) and verify standalone!
        isolated_win_box = os.path.join(tmp, "deep", "isolated", "win_extract")
        os.makedirs(isolated_win_box, exist_ok=True)
        with zipfile.ZipFile(b1["zip_path"], "r") as zf:
            names = zf.namelist()
            require("license_server/db.py" not in names and "config.local.json" not in names, names)
            zf.extractall(isolated_win_box)

        for cur_root, _dirs, files in os.walk(isolated_win_box):
            for fname in files:
                if fname.endswith(".py"):
                    py_compile.compile(os.path.join(cur_root, fname), doraise=True)

        # Verify build_windows.bat inside bundle is CRLF and free of Linux paths!
        bat_bytes = open(
            os.path.join(isolated_win_box, "build", "build_windows.bat"), "rb"
        ).read()
        require(b"\r\n" in bat_bytes, "build_windows.bat trong zip phai co CRLF")
        bat_txt = bat_bytes.decode("utf-8")
        for linux_leak in ("/home/", "/usr/bin", "/bin/bash", "~/.config", "sudo "):
            require(linux_leak not in bat_txt, "Linux leak trong build_windows.bat: %s" % linux_leak)

        # Mock-evaluate build/glow-flow-link.spec inside isolated_win_box!
        spec_p = os.path.join(isolated_win_box, "build", "glow-flow-link.spec")
        spec_src = open(spec_p, "r", encoding="utf-8").read()
        captured = {}

        def _mock_analysis(scripts, **kwargs):
            captured["scripts"] = scripts
            captured.update(kwargs)

            class _A:
                pure = []
                zipped_data = []
                binaries = []
                zipfiles = []
                datas = kwargs.get("datas", [])

            obj = _A()
            obj.scripts = scripts
            return obj

        exe_captured = {}

        def _mock_exe(*args, **kwargs):
            exe_captured["args"] = args
            exe_captured["kwargs"] = kwargs
            return ("EXE", args, kwargs)

        ns = {
            "SPEC": spec_p,
            "Analysis": _mock_analysis,
            "PYZ": lambda *a, **kw: ("PYZ", a, kw),
            "EXE": _mock_exe,
        }
        exec(compile(spec_src, spec_p, "exec"), ns)  # noqa: S102
        require(
            exe_captured["kwargs"].get("name") == "glow-flow-link-0.1.0",
            exe_captured,
        )
        require(
            "glow_flow_core.flow_runner" in captured["hiddenimports"],
            captured["hiddenimports"],
        )

        # Verify LicenseClient seamless recovery: ALLOW -> outage UNREACHABLE_GRACE -> server back -> ALLOW!
        lic_db = LicenseDB(db_path=os.path.join(tmp, "lic_db", "licenses.db"))
        issued = lic_db.issue_key("recovery-user", expires_at="2031-01-01")
        lic_srv = create_license_server(host="127.0.0.1", port=0, db=lic_db)
        port = lic_srv.server_address[1]
        threading.Thread(target=lic_srv.serve_forever, daemon=True).start()

        rec_box = os.path.join(tmp, "rec_client")
        os.makedirs(rec_box, exist_ok=True)
        c_p, l_p = _setup_sandbox_config(rec_box, "http://127.0.0.1:%d" % port, issued["key"])
        cfg = load_config(c_p, l_p)
        lc = LicenseClient(cfg)

        t_base = 1765000000.0
        v_initial = lc.verify("startup", now_ts=t_base)
        require(v_initial.status == "ALLOW", v_initial.to_dict())

        # Simulate temporary outage by pointing to closed port, then restoring live server URL.
        cfg["license"]["server_url"] = "http://127.0.0.1:9"
        v_grace = lc.verify("pre_job", now_ts=t_base + 1800.0)
        require(v_grace.status == "UNREACHABLE_GRACE" and v_grace.allow is True, v_grace.to_dict())

        cfg["license"]["server_url"] = "http://127.0.0.1:%d" % port
        v_recovered = lc.verify("pre_job", now_ts=t_base + 3600.0)
        require(v_recovered.status == "ALLOW" and v_recovered.allow is True, v_recovered.to_dict())

        return (
            "Deterministic win-src.zip (%d files) + isolated clean extract + spec onefile "
            "+ UNREACHABLE_GRACE->ALLOW recovery OK" % b1["file_count"]
        )
    finally:
        if lic_srv is not None:
            lic_srv.shutdown()
            lic_srv.server_close()
        shutil.rmtree(tmp, ignore_errors=True)


# ------------------------------------------------------------------ F-FL-01
def t_05_f_fl_01_kit_oracle_and_server_authoritative_grace():
    require(GRACE_HOURS == 24, "GRACE_HOURS phai la 24, nhan %r" % (GRACE_HOURS,))
    tmp = tempfile.mkdtemp(prefix="glow-wo1-ffl01-")
    srv_12h = None
    try:
        # 1. KIT ORACLE (§1.6):
        # User sets `grace_hours: 9999` in config.json + config.local.json,
        # `license_cache.json` has `last_allow_epoch` 25h ago, server unreachable -> MUST DENY!
        oracle_dir = os.path.join(tmp, "kit_oracle")
        os.makedirs(oracle_dir, exist_ok=True)
        cfg_p, loc_p = _setup_sandbox_config(
            oracle_dir, "http://127.0.0.1:9", "gfl_kit_oracle_test_key_001"
        )
        # Inject `grace_hours: 9999` into local config override to simulate user tampering!
        tampered_local = json.loads(open(loc_p, "r", encoding="utf-8").read())
        tampered_local["license"]["grace_hours"] = 9999
        save_local_config_0600(tampered_local, local_config_path=loc_p)

        cfg_oracle = load_config(cfg_p, loc_p)
        require(
            cfg_oracle["license"].get("grace_hours") == 9999,
            "Config merge sanity check: tampered grace_hours=9999 present in cfg dict",
        )
        oracle_client = LicenseClient(cfg_oracle)
        key_sha = hashlib.sha256(b"gfl_kit_oracle_test_key_001").hexdigest()
        t_now = 1770000000.0
        t_25h_ago = t_now - (25.0 * 3600.0)

        # Subcase 1a: cache WITHOUT `grace_hours` field (legacy cache) + 25h elapsed -> DENY!
        os.makedirs(os.path.dirname(oracle_client.cache_path), mode=0o700, exist_ok=True)
        with open(oracle_client.cache_path, "w", encoding="utf-8") as fh_c1:
            json.dump(
                {
                    "expires": None,
                    "key_sha256": key_sha,
                    "last_allow_epoch": t_25h_ago,
                    "last_allow_utc": "2026-02-02T00:00:00Z",
                    "server_url": "http://127.0.0.1:9",
                },
                fh_c1,
            )
        verdict_1a = oracle_client.verify(context="startup", now_ts=t_now)
        require(
            verdict_1a.allow is False
            and verdict_1a.status == "DENY"
            and verdict_1a.reason == "unreachable_grace_expired",
            "Kit Oracle 1a FAILED (expected DENY at 25h despite config grace_hours=9999): %s"
            % verdict_1a.to_dict(),
        )

        # Subcase 1b: cache WITH `grace_hours: 24` + 25h elapsed + config `9999` -> DENY!
        with open(oracle_client.cache_path, "w", encoding="utf-8") as fh_c2:
            json.dump(
                {
                    "expires": None,
                    "grace_hours": 24,
                    "key_sha256": key_sha,
                    "last_allow_epoch": t_25h_ago,
                    "last_allow_utc": "2026-02-02T00:00:00Z",
                    "server_url": "http://127.0.0.1:9",
                },
                fh_c2,
            )
        verdict_1b = oracle_client.verify(context="pre_job", now_ts=t_now)
        require(
            verdict_1b.allow is False
            and verdict_1b.status == "DENY"
            and verdict_1b.reason == "unreachable_grace_expired",
            "Kit Oracle 1b FAILED: %s" % verdict_1b.to_dict(),
        )

        # 2. SERVER-SENT `grace_hours` PRECEDENCE (`12h` from server overrides config `9999` AND default `24`):
        lic_db = LicenseDB(db_path=os.path.join(tmp, "lic_db", "licenses.db"))
        issued_12 = lic_db.issue_key("server-12h-policy")
        srv_12h = create_license_server(
            host="127.0.0.1",
            port=0,
            db=lic_db,
            grace_hours=12,
        )
        url_12 = "http://127.0.0.1:%d" % srv_12h.server_address[1]
        threading.Thread(target=srv_12h.serve_forever, daemon=True).start()

        dir_12 = os.path.join(tmp, "box_12h")
        os.makedirs(dir_12, exist_ok=True)
        c12_p, l12_p = _setup_sandbox_config(dir_12, url_12, issued_12["key"])
        cfg_12 = load_config(c12_p, l12_p)
        cfg_12["license"]["grace_hours"] = 9999
        client_12 = LicenseClient(cfg_12)

        v_12_online = client_12.verify("startup", now_ts=t_now)
        require(v_12_online.allow is True and v_12_online.status == "ALLOW", v_12_online.to_dict())
        cached_12 = json.loads(open(client_12.cache_path, "r", encoding="utf-8").read())
        require(cached_12.get("grace_hours") == 12.0, cached_12)

        srv_12h.shutdown()
        srv_12h.server_close()
        srv_12h = None

        v_at_11h = client_12.verify("pre_job", now_ts=t_now + 11.0 * 3600.0)
        require(
            v_at_11h.allow is True and v_at_11h.status == "UNREACHABLE_GRACE",
            "Expected UNREACHABLE_GRACE at 11h (<12h server grace): %s" % v_at_11h.to_dict(),
        )
        v_at_13h = client_12.verify("pre_job", now_ts=t_now + 13.0 * 3600.0)
        require(
            v_at_13h.allow is False
            and v_at_13h.status == "DENY"
            and v_at_13h.reason == "unreachable_grace_expired",
            "Expected DENY at 13h (>12h server grace, ignoring config 9999): %s"
            % v_at_13h.to_dict(),
        )

        # 3. FALLBACK `GRACE_HOURS = 24` when server response omits `grace_hours` (still ignoring config `9999`):
        class _OmittedGraceResp:
            status = 200

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def read(self, _n=-1):
                return b'{"allow": true, "reason": "ok", "expires": null}'

        online_mode = [True]

        def _mock_opener(_req, timeout=10):
            _ = timeout
            if online_mode[0]:
                return _OmittedGraceResp()
            raise urllib.error.URLError("simulated offline")

        dir_fb = os.path.join(tmp, "box_fb")
        os.makedirs(dir_fb, exist_ok=True)
        cfb_p, lfb_p = _setup_sandbox_config(
            dir_fb, "http://127.0.0.1:18092", "gfl_omitted_grace_key"
        )
        cfg_fb = load_config(cfb_p, lfb_p)
        cfg_fb["license"]["grace_hours"] = 9999
        client_fb = LicenseClient(cfg_fb, opener=_mock_opener)

        v_fb_on = client_fb.verify("startup", now_ts=t_now)
        require(v_fb_on.allow is True and v_fb_on.status == "ALLOW", v_fb_on.to_dict())
        cached_fb = json.loads(open(client_fb.cache_path, "r", encoding="utf-8").read())
        require(cached_fb.get("grace_hours") == 24.0, cached_fb)

        online_mode[0] = False
        v_fb_23h = client_fb.verify("pre_job", now_ts=t_now + 23.0 * 3600.0)
        require(v_fb_23h.allow is True and v_fb_23h.status == "UNREACHABLE_GRACE", v_fb_23h.to_dict())
        v_fb_25h = client_fb.verify("pre_job", now_ts=t_now + 25.0 * 3600.0)
        require(
            v_fb_25h.allow is False
            and v_fb_25h.status == "DENY"
            and v_fb_25h.reason == "unreachable_grace_expired",
            v_fb_25h.to_dict(),
        )

        return (
            "Kit Oracle (grace_hours=9999 + 25h cache -> DENY) + server 12h precedence "
            "+ 24h fallback OK"
        )
    finally:
        if srv_12h is not None:
            srv_12h.shutdown()
            srv_12h.server_close()
        shutil.rmtree(tmp, ignore_errors=True)


def main():
    print("WO1 — GLOW Flow Link v%s Four-Path Suite" % VERSION)
    print("-" * 72)
    check(
        "NORMAL: zero-fork core_bridge + 0600 cache + UI/JS + sync/async MP4 clip",
        t_01_normal_zero_fork_core_startup_health_ui_and_sync_async_clip,
    )
    check(
        "FAILURE: startup exit 2 + 24h grace (<24h allow / >24h deny) + TIMEOUT/cancel rollback",
        t_02_failure_startup_exit2_grace_24h_timeout_and_cancel_cleanup,
    )
    check(
        "ADVERSARIAL: revoke wipes grace + 409 tamper + synthetic block + VF-001/symlink/CSRF",
        t_03_adversarial_revocation_kills_grace_vf001_symlink_csrf_and_tamper,
    )
    check(
        "RECOVERY: deterministic win-src.zip + isolated extract + spec + grace->ALLOW recovery",
        t_04_recovery_bundle_clean_extract_and_server_reconnect,
    )
    check(
        "F-FL-01: Kit Oracle (config grace_hours=9999 ignored) + server grace precedence",
        t_05_f_fl_01_kit_oracle_and_server_authoritative_grace,
    )
    print("-" * 72)
    passed = sum(1 for _n, ok, _d in RESULTS if ok)
    total = len(RESULTS)
    print("Ket qua WO1: %d/%d PASS" % (passed, total))
    return 0 if passed == total else 1


if __name__ == "__main__":
    raise SystemExit(main())

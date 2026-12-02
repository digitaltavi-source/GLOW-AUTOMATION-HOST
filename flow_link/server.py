"""Local HTTP API + Sequential Flow CDP Worker + Fail-Closed Startup for GLOW Flow Link.

Default bind: `127.0.0.1:18091` (loopback only by default).
Startup gate: verifies license BEFORE binding HTTP port; exits with code `2` on deny.
Pre-job gate: re-verifies license on every `POST /api/create_clip`; returns `403` on deny.
"""

import argparse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import ipaddress
import json
import os
import queue
import sys
import threading
from urllib.parse import parse_qs, urlparse

from . import DEFAULT_PORT, PRODUCT_NAME, PROVIDER_ID, VERSION
from .config import load_config, resolve_path, resource_root
from .core_bridge import (
    ToolError,
    atomic_write_json,
    core_source_file,
    execute_flow_cdp_job,
    probe_cdp_status,
)
from .license_client import LicenseClient
from .store import (
    SEAM_CONTRACT_VERSION,
    SEAM_SCHEMA_ID,
    FlowLinkStore,
    validate_safe_job_id,
)

MAX_REQUEST_BYTES = 65536


def _reject_json_constant(token):
    raise ValueError("JSON constant not allowed: %s" % token)


def validate_local_bind_host(host, allow_lan=False):
    clean = str(host or "").strip()
    if not clean:
        raise ValueError("Bind host khong duoc rong.")
    if allow_lan:
        return clean
    if clean.lower() == "localhost":
        return "127.0.0.1"
    ip_obj = ipaddress.ip_address(clean)
    if not ip_obj.is_loopback:
        raise ValueError(
            "LOCAL_ONLY_BIND_REQUIRED: GLOW Flow Link chi bind loopback "
            "(127.0.0.1 / ::1) theo mac dinh, tu choi '%s'." % clean
        )
    return str(ip_obj)


class FlowLinkRuntime:
    """Sequential 1-job-at-a-time runtime coordinator for GLOW Flow Link."""

    def __init__(
        self,
        cfg,
        store=None,
        license_client=None,
        runner_fn=None,
        start_worker=True,
    ):
        self.cfg = cfg
        self.store = store if store is not None else FlowLinkStore(cfg)
        self.license_client = (
            license_client if license_client is not None else LicenseClient(cfg)
        )
        self.runner_fn = runner_fn or execute_flow_cdp_job
        self._queue = queue.Queue()
        self._stop_event = threading.Event()
        self._done_events = {}
        self._lock = threading.Lock()
        self.active_job_id = None
        self._worker_thread = None
        if start_worker:
            self.start()

    def start(self):
        if self._worker_thread is not None and self._worker_thread.is_alive():
            return
        self._stop_event.clear()
        self._worker_thread = threading.Thread(
            target=self._worker_loop,
            name="glow-flow-link-worker",
            daemon=True,
        )
        self._worker_thread.start()

    def shutdown(self, timeout=3.0):
        self._stop_event.set()
        self._queue.put(None)
        if self._worker_thread is not None:
            self._worker_thread.join(timeout=timeout)

    def _worker_loop(self):
        while not self._stop_event.is_set():
            try:
                item = self._queue.get(timeout=0.5)
            except queue.Empty:
                continue
            if item is None:
                self._queue.task_done()
                break
            job_id, lic_status = item
            try:
                self._execute_one(job_id, lic_status)
            finally:
                with self._lock:
                    self.active_job_id = None
                    ev = self._done_events.get(job_id)
                if ev is not None:
                    ev.set()
                self._queue.task_done()

    def _execute_one(self, job_id, lic_status):
        with self._lock:
            self.active_job_id = job_id

        if self.store.is_cancel_requested(job_id):
            self.store.finalize_failure(
                job_id, "JOB_CANCELLED", "Job bi huy truoc khi bat dau chay."
            )
            return

        job_spec = self.store.get_job_spec(job_id)
        if not isinstance(job_spec, dict):
            self.store.finalize_failure(
                job_id, "JOB_NOT_FOUND", "Khong doc duoc job.json tren dia."
            )
            return

        self.store.update_status(
            job_id,
            status="RUNNING",
            stage="starting",
            progress=0.05,
            message="Dang khoi chay Google Flow qua Chrome CDP...",
        )
        pconf = dict(self.cfg.get("flow") or {})
        try:
            res = self.runner_fn(job_spec, self.store, self.cfg, pconf)
            if not isinstance(res, dict) or not res.get("clip_path"):
                raise ToolError(
                    "CLIP_VERIFY_FAILED",
                    "Runner khong tra ve clip_path hop le.",
                )
            self.store.finalize_success(
                job_id=job_id,
                clip_path=res["clip_path"],
                notes=res.get("notes"),
                degraded_reasons=res.get("degraded_reasons"),
                license_status=lic_status,
            )
        except ToolError as err:
            self.store.finalize_failure(job_id, err.code, err.message)
        except Exception as exc:
            self.store.finalize_failure(job_id, "RUNNER_ERROR", str(exc))

    def health_snapshot(self, refresh_license=False):
        if refresh_license or self.license_client.last_decision is None:
            lic_decision = self.license_client.verify(context="health")
        else:
            lic_decision = self.license_client.last_decision

        cdp_info = probe_cdp_status(self.cfg.get("flow") or {})
        lic_dict = lic_decision.to_dict()
        available = bool(lic_decision.allow and cdp_info.get("available"))
        degraded = bool(
            lic_decision.status == "UNREACHABLE_GRACE" or not cdp_info.get("available")
        )
        return {
            "active_job_id": self.active_job_id,
            "available": available,
            "chrome_cdp": cdp_info,
            "core_source": core_source_file(),
            "degraded": degraded,
            "grants_action_authority": False,
            "license": lic_dict,
            "ok": bool(lic_decision.allow),
            "owns_factory_flow": False,
            "plane": "CAPABILITY_AND_PERIPHERAL_BRIDGE",
            "product": PRODUCT_NAME,
            "provider_id": PROVIDER_ID,
            "seam_contract_refs": {
                "contract_version": SEAM_CONTRACT_VERSION,
                "schema_id": SEAM_SCHEMA_ID,
            },
            "version": VERSION,
        }

    def submit_job(self, payload):
        """Run pre-job license check, validate inputs, enqueue job, and optionally wait."""
        lic_decision = self.license_client.verify(context="pre_job")
        if not lic_decision.allow:
            return (
                403,
                {
                    "error": {
                        "code": "LICENSE_DENIED",
                        "message": lic_decision.message,
                        "reason": lic_decision.reason,
                    },
                    "grants_action_authority": False,
                    "ok": False,
                    "owns_factory_flow": False,
                },
            )

        try:
            job_doc = self.store.create_job(
                prompt=payload.get("prompt"),
                duration_sec=payload.get("duration_sec"),
                start_frame_path=payload.get("start_frame_path"),
                end_frame_path=payload.get("end_frame_path"),
                reference_images=payload.get("reference_images"),
                target_url_or_mcp=payload.get("target_url_or_mcp", ""),
                negative_prompt=payload.get("negative_prompt", ""),
                job_id=payload.get("job_id"),
            )
        except ToolError as err:
            return (
                400,
                {
                    "error": {"code": err.code, "message": err.message},
                    "grants_action_authority": False,
                    "ok": False,
                    "owns_factory_flow": False,
                },
            )
        except ValueError as exc:
            return (
                400,
                {
                    "error": {"code": "INVALID_REQUEST", "message": str(exc)},
                    "grants_action_authority": False,
                    "ok": False,
                    "owns_factory_flow": False,
                },
            )

        job_id = job_doc["job_id"]
        done_ev = threading.Event()
        with self._lock:
            self._done_events[job_id] = done_ev
        self._queue.put((job_id, lic_decision.status))

        wait_flag = bool(payload.get("wait", False))
        if wait_flag:
            wait_sec = float(
                payload.get(
                    "wait_timeout_seconds",
                    self.cfg.get("job_timeout_seconds", 900),
                )
            )
            wait_sec = max(0.1, min(wait_sec, 1800.0))
            done_ev.wait(timeout=wait_sec)
            st = self.store.get_status(job_id) or {}
            is_terminal = st.get("status") in ("DONE", "FAILED", "CANCELLED")
            http_code = 200 if is_terminal else 202
            return (
                http_code,
                {
                    "clip_url": "/api/clips/%s/clip.mp4" % job_id,
                    "grants_action_authority": False,
                    "is_synthetic_fallback": False,
                    "job_id": job_id,
                    "ok": st.get("status") == "DONE" if is_terminal else True,
                    "owns_factory_flow": False,
                    "receipt": st.get("receipt"),
                    "receipt_url": "/api/clips/%s/receipt.json" % job_id,
                    "status": st.get("status", "RUNNING"),
                    "status_detail": st,
                    "status_url": "/api/status/%s" % job_id,
                    "task_id": job_id,
                },
            )

        return (
            202,
            {
                "clip_url": "/api/clips/%s/clip.mp4" % job_id,
                "grants_action_authority": False,
                "is_synthetic_fallback": False,
                "job_id": job_id,
                "license_status": lic_decision.status,
                "ok": True,
                "owns_factory_flow": False,
                "receipt_url": "/api/clips/%s/receipt.json" % job_id,
                "status": "QUEUED",
                "status_url": "/api/status/%s" % job_id,
                "task_id": job_id,
            },
        )

    def cancel_job(self, job_id):
        safe_id = validate_safe_job_id(job_id)
        cur = self.store.get_status(safe_id)
        if cur is None:
            return (
                404,
                {
                    "error": {
                        "code": "JOB_NOT_FOUND",
                        "message": "Khong tim thay job: %s" % safe_id,
                    },
                    "ok": False,
                    "owns_factory_flow": False,
                },
            )
        if cur.get("status") in ("DONE", "FAILED", "CANCELLED"):
            return (200, {"ok": True, "owns_factory_flow": False, "job": cur})

        self.store.request_cancel(safe_id)
        with self._lock:
            is_active = self.active_job_id == safe_id
        if not is_active and cur.get("status") == "QUEUED":
            self.store.finalize_failure(
                safe_id, "JOB_CANCELLED", "Job bi huy khi dang o hang doi."
            )
        else:
            self.store.clean_job_partials(safe_id)
            self.store.update_status(
                safe_id,
                message="Da nhan yeu cau huy job...",
            )
        updated = self.store.get_status(safe_id)
        return (200, {"ok": True, "owns_factory_flow": False, "job": updated})


def _check_local_origin(headers):
    origin = headers.get("Origin")
    if not origin:
        return True
    parsed = urlparse(origin)
    if parsed.scheme not in ("http", "https"):
        return False
    host = (parsed.hostname or "").lower()
    return host in ("127.0.0.1", "localhost", "::1")


def make_flow_link_handler(runtime):
    """Create HTTP handler class bound to `FlowLinkRuntime`."""

    class FlowLinkRequestHandler(BaseHTTPRequestHandler):
        server_version = "GLOWFlowLink/" + VERSION
        sys_version = ""

        def log_message(self, fmt, *args):
            return

        def _send_json(self, status_code, payload):
            raw = (
                json.dumps(payload, sort_keys=True, ensure_ascii=False) + "\n"
            ).encode("utf-8")
            self.send_response(int(status_code))
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(raw)

        def _send_bytes(self, status_code, content_type, data, extra_headers=None):
            self.send_response(int(status_code))
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            for h_key, h_val in (extra_headers or {}).items():
                self.send_header(h_key, h_val)
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            parsed = urlparse(self.path)
            path = parsed.path
            query = parse_qs(parsed.query)

            if path in ("/", "/index.html"):
                html_path = os.path.join(resource_root(), "web", "index.html")
                if not os.path.isfile(html_path):
                    self._send_json(
                        404, {"ok": False, "error": "ui_not_found"}
                    )
                    return
                with open(html_path, "rb") as fh:
                    html_bytes = fh.read()
                self._send_bytes(200, "text/html; charset=utf-8", html_bytes)
                return

            if path in ("/health", "/api/health"):
                refresh = query.get("refresh_license", ["0"])[0] in ("1", "true")
                snap = runtime.health_snapshot(refresh_license=refresh)
                self._send_json(200, snap)
                return

            if path in ("/status", "/api/status"):
                self._send_json(
                    200,
                    {
                        "active_job_id": runtime.active_job_id,
                        "grants_action_authority": False,
                        "jobs": runtime.store.list_jobs(30),
                        "ok": True,
                        "owns_factory_flow": False,
                    },
                )
                return

            for prefix in ("/api/status/", "/status/"):
                if path.startswith(prefix):
                    raw_id = path[len(prefix):]
                    try:
                        safe_id = validate_safe_job_id(raw_id)
                    except ValueError as exc:
                        self._send_json(
                            400,
                            {
                                "error": {
                                    "code": "VF001_UNSAFE_JOB_ID",
                                    "message": str(exc),
                                },
                                "ok": False,
                                "owns_factory_flow": False,
                            },
                        )
                        return
                    st = runtime.store.get_status(safe_id)
                    if st is None:
                        self._send_json(
                            404,
                            {
                                "error": {
                                    "code": "JOB_NOT_FOUND",
                                    "message": "Khong tim thay job: %s" % safe_id,
                                },
                                "ok": False,
                                "owns_factory_flow": False,
                            },
                        )
                        return
                    self._send_json(200, {"ok": True, "owns_factory_flow": False, "job": st})
                    return

            if path.startswith("/api/clips/"):
                rest = path[len("/api/clips/"):]
                parts = rest.split("/")
                if len(parts) == 2 and parts[1] in ("clip.mp4", "receipt.json"):
                    try:
                        safe_id = validate_safe_job_id(parts[0])
                    except ValueError as exc:
                        self._send_json(
                            400,
                            {
                                "error": {
                                    "code": "VF001_UNSAFE_JOB_ID",
                                    "message": str(exc),
                                },
                                "ok": False,
                                "owns_factory_flow": False,
                            },
                        )
                        return

                    if parts[1] == "receipt.json":
                        rec_p = runtime.store.receipt_path(safe_id)
                        if not os.path.isfile(rec_p):
                            self._send_json(
                                404,
                                {
                                    "error": {
                                        "code": "RECEIPT_NOT_FOUND",
                                        "message": "Chua co receipt.json cho %s" % safe_id,
                                    },
                                    "ok": False,
                                    "owns_factory_flow": False,
                                },
                            )
                            return
                        with open(rec_p, "rb") as fh_rec:
                            rec_bytes = fh_rec.read()
                        self._send_bytes(
                            200, "application/json; charset=utf-8", rec_bytes
                        )
                        return

                    clip_p, sha_or_err = runtime.store.verify_clip_for_serving(safe_id)
                    if clip_p is None:
                        code = 409 if sha_or_err == "CLIP_HASH_MISMATCH" else 404
                        self._send_json(
                            code,
                            {
                                "error": {
                                    "code": sha_or_err,
                                    "message": "Clip chua san sang hoac khong khop SHA-256 (%s)."
                                    % sha_or_err,
                                },
                                "ok": False,
                                "owns_factory_flow": False,
                            },
                        )
                        return
                    with open(clip_p, "rb") as fh_mp4:
                        mp4_bytes = fh_mp4.read()
                    self._send_bytes(
                        200,
                        "video/mp4",
                        mp4_bytes,
                        extra_headers={
                            "Content-Disposition": 'inline; filename="%s.mp4"' % safe_id,
                            "X-Clip-SHA256": sha_or_err,
                        },
                    )
                    return

            self._send_json(404, {"ok": False, "error": "not_found"})

        def do_POST(self):
            if not _check_local_origin(self.headers):
                self._send_json(
                    403,
                    {
                        "error": {
                            "code": "FORBIDDEN_ORIGIN",
                            "message": "Tu choi Origin khong phai localhost.",
                        },
                        "ok": False,
                        "owns_factory_flow": False,
                    },
                )
                return

            parsed = urlparse(self.path)
            path = parsed.path

            for cancel_prefix in ("/api/cancel/", "/cancel/"):
                if path.startswith(cancel_prefix):
                    raw_id = path[len(cancel_prefix):]
                    try:
                        safe_id = validate_safe_job_id(raw_id)
                    except ValueError as exc:
                        self._send_json(
                            400,
                            {
                                "error": {
                                    "code": "VF001_UNSAFE_JOB_ID",
                                    "message": str(exc),
                                },
                                "ok": False,
                                "owns_factory_flow": False,
                            },
                        )
                        return
                    status_code, body = runtime.cancel_job(safe_id)
                    self._send_json(status_code, body)
                    return

            if path not in ("/api/create_clip", "/create_clip"):
                self._send_json(404, {"ok": False, "error": "not_found"})
                return

            raw_len = self.headers.get("Content-Length")
            if raw_len is None:
                self._send_json(
                    400,
                    {
                        "error": {
                            "code": "INVALID_REQUEST",
                            "message": "Thieu Content-Length header.",
                        },
                        "ok": False,
                        "owns_factory_flow": False,
                    },
                )
                return
            try:
                content_length = int(raw_len)
            except ValueError:
                self._send_json(
                    400,
                    {
                        "error": {
                            "code": "INVALID_REQUEST",
                            "message": "Content-Length khong hop le.",
                        },
                        "ok": False,
                        "owns_factory_flow": False,
                    },
                )
                return

            if content_length <= 0 or content_length > MAX_REQUEST_BYTES:
                self._send_json(
                    400,
                    {
                        "error": {
                            "code": "INVALID_REQUEST",
                            "message": "Body JSON rong hoac vuot qua 64KB.",
                        },
                        "ok": False,
                        "owns_factory_flow": False,
                    },
                )
                return

            raw_body = self.rfile.read(min(content_length, MAX_REQUEST_BYTES + 1))
            if not raw_body or len(raw_body) > MAX_REQUEST_BYTES:
                self._send_json(
                    400,
                    {
                        "error": {
                            "code": "INVALID_REQUEST",
                            "message": "Kich thuoc body khong hop le.",
                        },
                        "ok": False,
                        "owns_factory_flow": False,
                    },
                )
                return

            try:
                payload = json.loads(
                    raw_body.decode("utf-8"),
                    parse_constant=_reject_json_constant,
                )
            except (UnicodeDecodeError, ValueError) as exc:
                self._send_json(
                    400,
                    {
                        "error": {
                            "code": "INVALID_REQUEST",
                            "message": "JSON khong hop le: %s" % exc,
                        },
                        "ok": False,
                        "owns_factory_flow": False,
                    },
                )
                return

            if not isinstance(payload, dict):
                self._send_json(
                    400,
                    {
                        "error": {
                            "code": "INVALID_REQUEST",
                            "message": "Payload phai la JSON object (dict).",
                        },
                        "ok": False,
                        "owns_factory_flow": False,
                    },
                )
                return

            status_code, resp_doc = runtime.submit_job(payload)
            self._send_json(status_code, resp_doc)

    return FlowLinkRequestHandler


class FlowLinkHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True


def create_flow_link_server(
    cfg,
    host=None,
    port=None,
    runtime=None,
    allow_lan=False,
):
    bind_host = validate_local_bind_host(
        host or cfg.get("host", "127.0.0.1"),
        allow_lan=allow_lan,
    )
    bind_port = int(port if port is not None else cfg.get("port", DEFAULT_PORT))
    rt = runtime if runtime is not None else FlowLinkRuntime(cfg)
    httpd = FlowLinkHTTPServer((bind_host, bind_port), make_flow_link_handler(rt))
    httpd.runtime = rt
    httpd.bound_host = bind_host
    return httpd


def _maybe_show_windows_error_box(title, message):
    if os.name == "nt" and ("frozen" in sys.__dict__ and sys.frozen):
        try:
            import ctypes  # pylint: disable=import-outside-toplevel

            ctypes.windll.user32.MessageBoxW(0, str(message), str(title), 0x10)
        except Exception:
            pass


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="glow-flow-link",
        description="%s v%s — Google Flow Chrome CDP Local Bridge"
        % (PRODUCT_NAME, VERSION),
    )
    parser.add_argument("--config", default=None, help="Duong dan config.json")
    parser.add_argument(
        "--local-config", default=None, help="Duong dan config.local.json"
    )
    parser.add_argument("--host", default=None, help="Loopback bind host (127.0.0.1)")
    parser.add_argument("--port", type=int, default=None, help="Cong HTTP (mac dinh 18091)")
    parser.add_argument(
        "--verify-only",
        action="store_true",
        help="Chi kiem tra license + cau hinh CDP roi thoat (0=hop le, 2=tu choi)",
    )
    parser.add_argument(
        "--no-msgbox",
        action="store_true",
        help="Khong hien hop thoai Windows MessageBox khi loi startup",
    )
    args = parser.parse_args(argv)

    try:
        cfg = load_config(
            config_path=args.config,
            local_config_path=args.local_config,
        )
    except (OSError, ValueError) as exc:
        sys.stderr.write("[glow-flow-link] Loi doc cau hinh: %s\n" % exc)
        return 2

    license_client = LicenseClient(cfg)
    decision = license_client.verify(context="startup")
    data_dir = resolve_path(cfg, cfg.get("data_dir", "data"))

    if not decision.allow:
        err_doc = {
            "checked_at_utc": decision.checked_at_utc,
            "message": "License không hợp lệ / đã bị thu hồi — liên hệ Bòo",
            "product": PRODUCT_NAME,
            "reason": decision.reason,
            "status": decision.status,
            "version": VERSION,
        }
        try:
            atomic_write_json(
                os.path.join(data_dir, "last_startup_error.json"),
                err_doc,
                mode=0o600,
            )
        except OSError:
            pass
        banner = "License không hợp lệ / đã bị thu hồi — liên hệ Bòo (%s)" % decision.reason
        sys.stderr.write(banner + "\n")
        if not args.no_msgbox:
            _maybe_show_windows_error_box(PRODUCT_NAME, banner)
        return 2

    if args.verify_only:
        cdp_info = probe_cdp_status(cfg.get("flow") or {})
        out = {
            "chrome_cdp": cdp_info,
            "core_source": core_source_file(),
            "license": decision.to_dict(),
            "ok": True,
            "owns_factory_flow": False,
            "product": PRODUCT_NAME,
            "version": VERSION,
        }
        print(json.dumps(out, indent=2, sort_keys=True, ensure_ascii=False))
        return 0

    runtime = FlowLinkRuntime(cfg, license_client=license_client)
    try:
        httpd = create_flow_link_server(
            cfg=cfg,
            host=args.host,
            port=args.port,
            runtime=runtime,
        )
    except (OSError, ValueError) as exc:
        runtime.shutdown()
        sys.stderr.write("[glow-flow-link] Khong mo duoc HTTP server: %s\n" % exc)
        return 2

    bound_host, bound_port = httpd.server_address[:2]
    print(
        "[%s v%s] Ready at http://%s:%d (license=%s, owns_factory_flow=false)"
        % (PRODUCT_NAME, VERSION, bound_host, bound_port, decision.status),
        flush=True,
    )
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()
        runtime.shutdown()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

"""100% Python stdlib HTTP License Verification Server (`:18092`).

Endpoints:
- `GET  /health` -> `200 {"ok": true, "service": "glow-flow-link-license-server", "version": "0.1.0"}`
- `POST /v1/license/verify` -> strict JSON `{key, machine_id, version?}` (<= 8 KB):
  - `200 {"allow": true|false, "reason": "ok|revoked|unknown|expired|missing_key", "expires": ..., "grace_hours": 24}`
  - `400 {"allow": false, "reason": "invalid_request", "expires": null, "grace_hours": 24}`
  - `429 {"allow": false, "reason": "rate_limited", "expires": null, "grace_hours": 24}`

Network Binding Guard:
- `validate_bind_host()` permits ONLY loopback (`127.0.0.0/8`, `::1`, `localhost`)
  or Tailscale CGNAT/ULA (`100.64.0.0/10`, `fd7a:115c:a1e0::/48`) by default.
- Binding `0.0.0.0`, `::`, LAN, or public IPs fails closed unless `allow_unsafe=True`.
"""

from collections import deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import ipaddress
import json
import os
import subprocess
import threading
import time

from . import DEFAULT_PORT, SERVICE_NAME, VERSION
from .db import LicenseDB

GRACE_HOURS = 24
MAX_BODY_BYTES = 8192
TAILSCALE_IPV4_NET = ipaddress.ip_network("100.64.0.0/10")
TAILSCALE_IPV6_NET = ipaddress.ip_network("fd7a:115c:a1e0::/48")


def validate_bind_host(host, allow_unsafe=False):
    """Fail-closed bind host validator: loopback or Tailscale CGNAT/ULA only."""
    clean = str(host or "").strip()
    if not clean:
        raise ValueError("UNSAFE_BIND_HOST_BLOCKED: bind host khong duoc rong.")
    if allow_unsafe:
        return clean
    if clean.lower() == "localhost":
        return "127.0.0.1"
    try:
        ip_obj = ipaddress.ip_address(clean)
    except ValueError as exc:
        raise ValueError(
            "UNSAFE_BIND_HOST_BLOCKED: '%s' khong phai IP loopback hoac Tailscale "
            "100.64.0.0/10 (truyen --allow-unsafe-bind neu chu dich)." % clean
        ) from exc

    if ip_obj.is_loopback:
        return str(ip_obj)
    if isinstance(ip_obj, ipaddress.IPv4Address) and ip_obj in TAILSCALE_IPV4_NET:
        return str(ip_obj)
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj in TAILSCALE_IPV6_NET:
        return str(ip_obj)

    raise ValueError(
        "UNSAFE_BIND_HOST_BLOCKED: tu choi bind '%s' — chi cho phep loopback "
        "(127.0.0.1 / ::1) hoac Tailscale CGNAT (100.64.0.0/10) theo mac dinh."
        % clean
    )


def detect_tailscale_ipv4():
    """Detect local Tailscale CGNAT IPv4 (`100.64.0.0/10`), returning None if unavailable."""
    env_ip = os.environ.get("GLOW_TAILSCALE_IP", "").strip()
    if env_ip:
        try:
            ip_obj = ipaddress.ip_address(env_ip)
            if isinstance(ip_obj, ipaddress.IPv4Address) and ip_obj in TAILSCALE_IPV4_NET:
                return str(ip_obj)
        except ValueError:
            pass

    fib_path = "/proc/net/fib_trie"
    if os.path.isfile(fib_path):
        try:
            with open(fib_path, "r", encoding="utf-8", errors="replace") as fh:
                lines = fh.read().splitlines()
            prev_ip = None
            for line in lines:
                stripped = line.strip()
                if stripped.startswith("|-- "):
                    prev_ip = stripped[4:].strip()
                elif "32 host LOCAL" in stripped and prev_ip:
                    try:
                        cand = ipaddress.ip_address(prev_ip)
                        if (
                            isinstance(cand, ipaddress.IPv4Address)
                            and cand in TAILSCALE_IPV4_NET
                        ):
                            return str(cand)
                    except ValueError:
                        pass
        except OSError:
            pass

    try:
        proc = subprocess.run(
            ["tailscale", "ip", "-4"],
            capture_output=True,
            text=True,
            timeout=3,
            check=False,
        )
        if proc.returncode == 0:
            for line in proc.stdout.splitlines():
                token = line.strip()
                if not token:
                    continue
                try:
                    cand = ipaddress.ip_address(token)
                    if (
                        isinstance(cand, ipaddress.IPv4Address)
                        and cand in TAILSCALE_IPV4_NET
                    ):
                        return str(cand)
                except ValueError:
                    continue
    except (OSError, subprocess.SubprocessError):
        pass
    return None


def resolve_serve_host(host=None, use_tailscale=False, allow_unsafe=False):
    """Resolve bind host for CLI/server startup with safe loopback fallback."""
    if host and str(host).strip():
        return validate_bind_host(host, allow_unsafe=allow_unsafe)
    if use_tailscale:
        ts_ip = detect_tailscale_ipv4()
        if ts_ip:
            return validate_bind_host(ts_ip, allow_unsafe=allow_unsafe)
        return "127.0.0.1"
    return "127.0.0.1"


class RateLimiter:
    """Thread-safe per-IP sliding-window rate limiter (`max_requests` per `window_seconds`)."""

    def __init__(self, max_requests=10, window_seconds=60.0, clock_fn=None):
        if int(max_requests) <= 0:
            raise ValueError("max_requests phai > 0")
        if float(window_seconds) <= 0.0:
            raise ValueError("window_seconds phai > 0")
        self.max_requests = int(max_requests)
        self.window_seconds = float(window_seconds)
        self._clock = clock_fn or time.monotonic
        self._buckets = {}
        self._lock = threading.Lock()

    def allow(self, ip):
        key = str(ip or "unknown")
        now = float(self._clock())
        cutoff = now - self.window_seconds
        with self._lock:
            dq = self._buckets.get(key)
            if dq is None:
                dq = deque()
                self._buckets[key] = dq
            while dq and dq[0] <= cutoff:
                dq.popleft()
            if len(dq) >= self.max_requests:
                return False
            dq.append(now)
            # Periodic opportunistically bounded cleanup when map grows large.
            if len(self._buckets) > 2048:
                stale_keys = [
                    k for k, vals in self._buckets.items()
                    if not vals or vals[-1] <= cutoff
                ]
                for stale_k in stale_keys:
                    self._buckets.pop(stale_k, None)
            return True


def _reject_json_constant(token):
    raise ValueError("JSON constant not permitted: %s" % token)


def make_license_handler(db, rate_limiter, now_epoch_fn=None, grace_hours=GRACE_HOURS):
    """Create a `BaseHTTPRequestHandler` class bound to `db` and `rate_limiter`."""
    effective_grace = int(grace_hours) if isinstance(grace_hours, int) else float(grace_hours)

    class LicenseRequestHandler(BaseHTTPRequestHandler):
        server_version = "GLOWLicenseServer/" + VERSION
        sys_version = ""

        def log_message(self, fmt, *args):
            # Intentionally silent by default; audit_log stores structured telemetry
            # without ever leaking raw license keys to stderr.
            return

        def _client_ip(self):
            if self.client_address and len(self.client_address) >= 1:
                return str(self.client_address[0])
            return "unknown"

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

        def _send_verify_error(self, status_code, reason):
            self._send_json(
                status_code,
                {
                    "allow": False,
                    "expires": None,
                    "grace_hours": effective_grace,
                    "reason": str(reason),
                },
            )

        def do_GET(self):
            path = self.path.split("?", 1)[0]
            if path == "/health":
                self._send_json(
                    200,
                    {
                        "ok": True,
                        "service": SERVICE_NAME,
                        "version": VERSION,
                    },
                )
                return
            self._send_json(404, {"ok": False, "error": "not_found"})

        def do_POST(self):
            path = self.path.split("?", 1)[0]
            client_ip = self._client_ip()
            now_epoch = now_epoch_fn() if now_epoch_fn is not None else None

            if path != "/v1/license/verify":
                self._send_json(404, {"ok": False, "error": "not_found"})
                return

            if not rate_limiter.allow(client_ip):
                db.record_audit(
                    ip=client_ip,
                    allow=False,
                    reason="rate_limited",
                    now_epoch=now_epoch,
                )
                self._send_verify_error(429, "rate_limited")
                return

            raw_len = self.headers.get("Content-Length")
            if raw_len is None:
                db.record_audit(
                    ip=client_ip,
                    allow=False,
                    reason="invalid_request",
                    now_epoch=now_epoch,
                )
                self._send_verify_error(400, "invalid_request")
                return
            try:
                content_length = int(raw_len)
            except ValueError:
                db.record_audit(
                    ip=client_ip,
                    allow=False,
                    reason="invalid_request",
                    now_epoch=now_epoch,
                )
                self._send_verify_error(400, "invalid_request")
                return

            if content_length <= 0 or content_length > MAX_BODY_BYTES:
                db.record_audit(
                    ip=client_ip,
                    allow=False,
                    reason="invalid_request",
                    now_epoch=now_epoch,
                )
                self._send_verify_error(400, "invalid_request")
                return

            body = self.rfile.read(min(content_length, MAX_BODY_BYTES + 1))
            if not body or len(body) > MAX_BODY_BYTES:
                db.record_audit(
                    ip=client_ip,
                    allow=False,
                    reason="invalid_request",
                    now_epoch=now_epoch,
                )
                self._send_verify_error(400, "invalid_request")
                return

            try:
                payload = json.loads(
                    body.decode("utf-8"),
                    parse_constant=_reject_json_constant,
                )
            except (UnicodeDecodeError, ValueError):
                db.record_audit(
                    ip=client_ip,
                    allow=False,
                    reason="invalid_request",
                    now_epoch=now_epoch,
                )
                self._send_verify_error(400, "invalid_request")
                return

            if not isinstance(payload, dict):
                db.record_audit(
                    ip=client_ip,
                    allow=False,
                    reason="invalid_request",
                    now_epoch=now_epoch,
                )
                self._send_verify_error(400, "invalid_request")
                return

            raw_key = payload.get("key", "")
            machine_id = payload.get("machine_id", "")
            version = payload.get("version", "")

            for val in (raw_key, machine_id, version):
                if val is not None and not isinstance(val, str):
                    db.record_audit(
                        ip=client_ip,
                        allow=False,
                        reason="invalid_request",
                        now_epoch=now_epoch,
                    )
                    self._send_verify_error(400, "invalid_request")
                    return

            verdict = db.verify_key(
                raw_key=raw_key or "",
                machine_id=machine_id or "",
                ip=client_ip,
                client_version=version or "",
                now_epoch=now_epoch,
            )
            self._send_json(
                200,
                {
                    "allow": bool(verdict["allow"]),
                    "expires": verdict["expires"],
                    "grace_hours": effective_grace,
                    "reason": str(verdict["reason"]),
                },
            )

    return LicenseRequestHandler


class LicenseHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True


def create_license_server(
    host="127.0.0.1",
    port=DEFAULT_PORT,
    db=None,
    db_path=None,
    rate_limiter=None,
    allow_unsafe_bind=False,
    now_epoch_fn=None,
    grace_hours=GRACE_HOURS,
):
    """Validate bind host and instantiate `LicenseHTTPServer`."""
    safe_host = validate_bind_host(host, allow_unsafe=allow_unsafe_bind)
    db_instance = db if db is not None else LicenseDB(db_path=db_path)
    limiter = rate_limiter if rate_limiter is not None else RateLimiter(10, 60.0)
    handler_cls = make_license_handler(
        db=db_instance,
        rate_limiter=limiter,
        now_epoch_fn=now_epoch_fn,
        grace_hours=grace_hours,
    )
    httpd = LicenseHTTPServer((safe_host, int(port)), handler_cls)
    httpd.license_db = db_instance
    httpd.rate_limiter = limiter
    httpd.bound_host = safe_host
    return httpd

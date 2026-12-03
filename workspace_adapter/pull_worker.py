"""Minimal zero-dependency Pull Queue worker bridging Ubuntu Workspace <-> Host.

Implements strictly the Chặng 3 Cloudflare Host Pull Queue contract (no new
protocols, no new auth schemes, no hardcoded secrets, zero binary uploads):
1. `GET  /v1/jobs/next?worker_id=<agent_id>`  (atomic 1-statement claim)
2. Bounded local 0-credit task writing LF-normalized atomic `VF-003` output
   strictly contained inside `--workspace-dir` (rejecting path/symlink escapes)
   + readback SHA-256 verification.
3. `POST /v1/jobs/<job_id>/receipt`           (metadata-only receipt <= 64 KB)
4. `GET  /v1/jobs/<job_id>`                   (reconciled `fetch_result` check)
"""

import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
import re
import socket
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

from . import VERSION

DEFAULT_USER_AGENT = "glow-workspace-adapter/%s" % VERSION
LICENSE_KEY_ENV = "GLOW_HOST_LICENSE_KEY"
MAX_HTTP_RESPONSE_BYTES = 65536
MAX_PAYLOAD_BYTES = 65536
SUPPORTED_KINDS = ("workspace_echo_manifest",)

# VF-001 safe identifiers
SAFE_AGENT_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$")
SAFE_JOB_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$")
SAFE_SEGMENT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")

FORBIDDEN_BINARY_KEYS = ("mp4_base64", "video_base64", "binary_blob")
FORBIDDEN_DATA_PREFIXES = (
    "data:video/",
    "data:audio/",
    "data:image/",
    "data:application/octet-stream",
)


class WorkspaceAdapterError(RuntimeError):
    """Structured fail-closed error for Workspace Pull Queue operations."""

    def __init__(self, code, message, details=None):
        super().__init__(message)
        self.code = str(code)
        self.message = str(message)
        self.details = dict(details) if isinstance(details, dict) else {}


def utc_now_iso():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def validate_agent_id(agent_id):
    if not isinstance(agent_id, str) or not SAFE_AGENT_ID_RE.match(agent_id):
        raise WorkspaceAdapterError(
            "INVALID_AGENT_ID",
            "agent_id must match ^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$",
        )
    return agent_id


def validate_job_id(job_id):
    if not isinstance(job_id, str) or not SAFE_JOB_ID_RE.match(job_id):
        raise WorkspaceAdapterError(
            "INVALID_JOB_ID",
            "job_id must match ^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$",
        )
    return job_id


def validate_host_url(host_url):
    clean = str(host_url or "").strip().rstrip("/")
    parsed = urllib.parse.urlparse(clean)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise WorkspaceAdapterError(
            "INVALID_HOST_URL",
            "host_url must be a valid http(s) URL.",
        )
    return clean


def contains_binary_payload(obj, depth=0):
    """Mirror Host metadata-only guard: reject embedded media/binary fields."""
    if depth > 8 or obj is None:
        return False
    if isinstance(obj, str):
        low = obj[:64].lower()
        return any(low.startswith(prefix) for prefix in FORBIDDEN_DATA_PREFIXES)
    if isinstance(obj, list):
        return any(contains_binary_payload(item, depth + 1) for item in obj)
    if isinstance(obj, dict):
        for k, v in obj.items():
            if str(k).lower() in FORBIDDEN_BINARY_KEYS:
                return True
            if contains_binary_payload(v, depth + 1):
                return True
    return False


def resolve_contained_output_path(workspace_dir, job_id, requested_rel_name=None):
    """Resolve output path strictly inside `workspace_dir`, blocking traversal & symlinks.

    Returns `(absolute_target_path, safe_relative_receipt_path)`.
    """
    clean_job_id = validate_job_id(job_id)
    ws_abs = os.path.abspath(str(workspace_dir))
    os.makedirs(ws_abs, mode=0o755, exist_ok=True)
    ws_real = os.path.realpath(ws_abs)

    if requested_rel_name is None or str(requested_rel_name).strip() == "":
        rel_parts = ["%s.manifest.json" % clean_job_id]
    else:
        raw_rel = str(requested_rel_name).strip()
        if "\x00" in raw_rel or "\\" in raw_rel or raw_rel.startswith("/") or ":" in raw_rel:
            raise WorkspaceAdapterError(
                "PATH_TRAVERSAL_BLOCKED",
                "output_name must be a clean relative path without drive/root/backslash/NUL.",
            )
        rel_parts = [p for p in raw_rel.split("/") if p != ""]
        if not rel_parts or len(rel_parts) > 4:
            raise WorkspaceAdapterError(
                "PATH_TRAVERSAL_BLOCKED",
                "output_name must have 1..4 safe path segments.",
            )
        for seg in rel_parts:
            if seg in (".", "..") or not SAFE_SEGMENT_RE.match(seg):
                raise WorkspaceAdapterError(
                    "PATH_TRAVERSAL_BLOCKED",
                    "Unsafe path segment rejected: %r" % (seg,),
                )

    # Walk parent components and refuse any symlink inside workspace_dir
    cur = ws_real
    for seg in rel_parts[:-1]:
        nxt = os.path.join(cur, seg)
        if os.path.islink(nxt):
            raise WorkspaceAdapterError(
                "SYMLINK_ESCAPE_BLOCKED",
                "Symlink directory inside workspace is forbidden.",
            )
        os.makedirs(nxt, mode=0o755, exist_ok=True)
        cur = nxt

    candidate = os.path.join(cur, rel_parts[-1])
    if os.path.islink(candidate):
        raise WorkspaceAdapterError(
            "SYMLINK_ESCAPE_BLOCKED",
            "Symlink output target inside workspace is forbidden.",
        )

    parent_real = os.path.realpath(os.path.dirname(candidate))
    target_real = os.path.join(parent_real, rel_parts[-1])
    try:
        common = os.path.commonpath([ws_real, target_real])
    except ValueError as exc:
        raise WorkspaceAdapterError("PATH_TRAVERSAL_BLOCKED", str(exc)) from exc
    if common != ws_real:
        raise WorkspaceAdapterError(
            "PATH_TRAVERSAL_BLOCKED",
            "Resolved output path escapes workspace_dir.",
        )

    ws_label = os.path.basename(ws_real) or "workspace"
    safe_receipt_path = "/".join([ws_label] + rel_parts)
    return target_real, safe_receipt_path


def atomic_write_lf_json(target_path, payload, mode=0o600):
    """VF-003 atomic LF-normalized write: mkstemp -> fchmod -> fsync -> os.replace.

    Returns `(sha256_hex, byte_length)` verified via post-replace disk readback.
    """
    parent = os.path.dirname(target_path)
    os.makedirs(parent, mode=0o755, exist_ok=True)
    serialized = json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False)
    serialized = serialized.replace("\r\n", "\n").replace("\r", "\n") + "\n"
    raw_bytes = serialized.encode("utf-8")
    expected_sha = hashlib.sha256(raw_bytes).hexdigest()

    fd = None
    tmp_path = None
    try:
        fd, tmp_path = tempfile.mkstemp(prefix=".partial_", suffix=".tmp", dir=parent)
        os.fchmod(fd, mode)
        written = 0
        view = memoryview(raw_bytes)
        while written < len(raw_bytes):
            n = os.write(fd, view[written:])
            if n <= 0:
                raise OSError("Short write while persisting atomic artifact.")
            written += n
        os.fsync(fd)
        os.close(fd)
        fd = None
        os.replace(tmp_path, target_path)
        tmp_path = None
    finally:
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass
        if tmp_path is not None and os.path.exists(tmp_path):
            try:
                os.unlink(tmp_path)
            except OSError:
                pass

    # Post-action disk readback verification
    with open(target_path, "rb") as fh:
        readback = fh.read()
    readback_sha = hashlib.sha256(readback).hexdigest()
    if readback_sha != expected_sha:
        raise WorkspaceAdapterError(
            "READBACK_SHA_MISMATCH",
            "Post-write readback SHA-256 did not match written bytes.",
        )
    return readback_sha, len(readback)


def sanitize_text_no_secrets(text, secret_values=()):
    out = str(text or "")
    for sec in secret_values:
        if sec:
            out = out.replace(str(sec), "<REDACTED>")
    return out


class WorkspacePullWorker:
    """Stateless-HTTP Pull Queue client for Ubuntu Workspace <-> GLOW Host."""

    def __init__(
        self,
        host_url,
        workspace_dir,
        agent_id,
        license_key,
        timeout_seconds=15.0,
        opener=None,
    ):
        self.host_url = validate_host_url(host_url)
        self.workspace_dir = os.path.abspath(str(workspace_dir))
        self.agent_id = validate_agent_id(agent_id)
        key_clean = str(license_key or "").strip()
        if not key_clean:
            raise WorkspaceAdapterError(
                "MISSING_LICENSE_KEY",
                "License key is required (set %s env var)." % LICENSE_KEY_ENV,
            )
        self._license_key = key_clean
        self.timeout_seconds = float(timeout_seconds)
        self._opener = opener or urllib.request.urlopen

    def _http_json(self, method, path, body=None, extra_headers=None):
        url = self.host_url + path
        headers = {
            "Accept": "application/json",
            "User-Agent": DEFAULT_USER_AGENT,
            "X-License-Key": self._license_key,
        }
        data = None
        if body is not None:
            encoded = json.dumps(body, ensure_ascii=False).encode("utf-8")
            if len(encoded) > MAX_PAYLOAD_BYTES:
                raise WorkspaceAdapterError(
                    "PAYLOAD_TOO_LARGE",
                    "Outgoing JSON exceeds %d byte metadata cap." % MAX_PAYLOAD_BYTES,
                )
            data = encoded
            headers["Content-Type"] = "application/json; charset=utf-8"
        if extra_headers:
            headers.update(extra_headers)

        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with self._opener(req, timeout=self.timeout_seconds) as resp:
                status_code = int(resp.status)
                raw = resp.read(MAX_HTTP_RESPONSE_BYTES + 1)
                if len(raw) > MAX_HTTP_RESPONSE_BYTES:
                    raise WorkspaceAdapterError(
                        "RESPONSE_TOO_LARGE",
                        "Host response exceeded %d byte limit." % MAX_HTTP_RESPONSE_BYTES,
                    )
                text = raw.decode("utf-8", errors="replace")
        except urllib.error.HTTPError as err:
            err_code = int(err.code)
            err_raw = ""
            try:
                err_raw = err.read(MAX_HTTP_RESPONSE_BYTES).decode("utf-8", errors="replace")
            except Exception:
                err_raw = ""
            try:
                parsed_err = json.loads(err_raw) if err_raw else {}
            except ValueError:
                parsed_err = {"raw": sanitize_text_no_secrets(err_raw, (self._license_key,))}
            return err_code, parsed_err
        except (urllib.error.URLError, TimeoutError, socket.timeout, OSError) as exc:
            raise WorkspaceAdapterError(
                "TRANSPORT_ERROR",
                sanitize_text_no_secrets(str(exc), (self._license_key,)),
            ) from exc

        try:
            parsed = json.loads(text) if text else {}
        except ValueError as exc:
            raise WorkspaceAdapterError(
                "INVALID_JSON_RESPONSE",
                "Host returned non-JSON response on %s %s." % (method, path),
            ) from exc
        if not isinstance(parsed, dict):
            raise WorkspaceAdapterError(
                "INVALID_JSON_OBJECT",
                "Host JSON response must be an object.",
            )
        return status_code, parsed

    def claim_next_job(self):
        q = urllib.parse.urlencode({"worker_id": self.agent_id})
        status_code, body = self._http_json("GET", "/v1/jobs/next?" + q)
        if status_code in (401, 403):
            raise WorkspaceAdapterError("AUTH_DENIED", str(body.get("error") or "unauthorized"), {"http_status": status_code})
        if status_code == 429:
            raise WorkspaceAdapterError("RATE_LIMITED", "Host rate limit reached.", {"http_status": 429})
        if status_code != 200 or body.get("ok") is not True:
            raise WorkspaceAdapterError(
                "CLAIM_FAILED",
                "Unexpected response claiming next job (HTTP %d)." % status_code,
                {"http_status": status_code, "body": body},
            )
        return body.get("job"), body.get("d1_meta")

    def execute_local_job(self, job):
        """Execute bounded 0-credit local task strictly inside `workspace_dir`."""
        if not isinstance(job, dict):
            raise WorkspaceAdapterError("INVALID_JOB_OBJECT", "Claimed job must be a JSON object.")
        job_id = validate_job_id(job.get("job_id"))
        payload = job.get("payload")
        if not isinstance(payload, dict):
            raise WorkspaceAdapterError("INVALID_JOB_PAYLOAD", "Job payload must be a JSON object.")
        if contains_binary_payload(payload):
            raise WorkspaceAdapterError(
                "BINARY_PAYLOAD_REJECTED",
                "Metadata-only policy forbids binary/media payloads.",
            )
        serialized_len = len(json.dumps(payload, ensure_ascii=False).encode("utf-8"))
        if serialized_len > MAX_PAYLOAD_BYTES:
            raise WorkspaceAdapterError(
                "PAYLOAD_TOO_LARGE",
                "Job payload exceeds %d bytes." % MAX_PAYLOAD_BYTES,
            )

        kind = str(payload.get("kind") or "").strip()
        if kind not in SUPPORTED_KINDS:
            raise WorkspaceAdapterError(
                "UNSUPPORTED_JOB_KIND",
                "Unsupported job kind %r; allowed=%r" % (kind, SUPPORTED_KINDS),
            )

        target_abs, safe_receipt_path = resolve_contained_output_path(
            self.workspace_dir,
            job_id,
            requested_rel_name=payload.get("output_name"),
        )

        manifest_doc = {
            "adapter_version": VERSION,
            "agent_id": self.agent_id,
            "completed_at_utc": utc_now_iso(),
            "credits_spent": 0,
            "idempotency_key": job.get("idempotency_key"),
            "job_id": job_id,
            "kind": kind,
            "local_path": safe_receipt_path,
            "payload": payload,
            "schema": "glow_workspace_manifest_v1",
        }
        file_sha256, nbytes = atomic_write_lf_json(target_abs, manifest_doc, mode=0o600)

        verify_obj = {
            "binary_bytes_sent": 0,
            "bytes": nbytes,
            "credits_spent": 0,
            "ok": True,
            "schema": "workspace_adapter_verify_v1",
            "sha256_readback_match": True,
        }
        receipt_body = {
            "status": "DONE",
            "receipt": {
                "local_path": safe_receipt_path,
                "sha256": file_sha256,
                "verify": verify_obj,
                "meta": {
                    "adapter_version": VERSION,
                    "agent_id": self.agent_id,
                    "kind": kind,
                },
            },
        }
        return {
            "abs_path": target_abs,
            "local_path": safe_receipt_path,
            "sha256": file_sha256,
            "bytes": nbytes,
            "receipt_body": receipt_body,
        }

    def post_receipt(self, job_id, receipt_body):
        clean_id = validate_job_id(job_id)
        status_code, body = self._http_json(
            "POST",
            "/v1/jobs/%s/receipt" % urllib.parse.quote(clean_id, safe=""),
            body=receipt_body,
        )
        if status_code != 200 or body.get("ok") is not True:
            raise WorkspaceAdapterError(
                "RECEIPT_POST_FAILED",
                "Failed to post receipt (HTTP %d)." % status_code,
                {"http_status": status_code, "body": body},
            )
        return body

    def fetch_result(self, job_id):
        clean_id = validate_job_id(job_id)
        status_code, body = self._http_json(
            "GET",
            "/v1/jobs/%s" % urllib.parse.quote(clean_id, safe=""),
        )
        if status_code != 200 or body.get("ok") is not True:
            raise WorkspaceAdapterError(
                "FETCH_RESULT_FAILED",
                "Failed to fetch job result (HTTP %d)." % status_code,
                {"http_status": status_code, "body": body},
            )
        return body

    def fetch_result_mcp(self, job_id):
        """Query Host stateless MCP `tools/call fetch_result` for parity verification."""
        clean_id = validate_job_id(job_id)
        rpc_req = {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "fetch_result",
                "arguments": {"job_id": clean_id},
            },
        }
        status_code, body = self._http_json("POST", "/mcp", body=rpc_req)
        if status_code != 200 or "error" in body:
            raise WorkspaceAdapterError(
                "MCP_FETCH_RESULT_FAILED",
                "MCP fetch_result failed (HTTP %d)." % status_code,
                {"http_status": status_code, "body": body},
            )
        result = body.get("result") or {}
        content = result.get("content") or []
        parsed_text = None
        if content and isinstance(content[0], dict) and isinstance(content[0].get("text"), str):
            parsed_text = json.loads(content[0]["text"])
        return {"raw_rpc": body, "parsed": parsed_text}

    def run_once(self, verify_mcp=False):
        """Poll once: claim -> execute locally -> post receipt -> reconcile `fetch_result`."""
        job, d1_meta = self.claim_next_job()
        if job is None:
            return {
                "ok": True,
                "outcome": "QUEUE_EMPTY",
                "agent_id": self.agent_id,
                "d1_meta": d1_meta,
            }

        job_id = validate_job_id(job.get("job_id"))
        try:
            exec_res = self.execute_local_job(job)
        except WorkspaceAdapterError as exc:
            fail_body = {
                "status": "FAILED",
                "receipt": {
                    "local_path": None,
                    "sha256": None,
                    "verify": {"ok": False, "error_code": exc.code, "credits_spent": 0},
                    "error": "%s: %s" % (exc.code, exc.message),
                    "meta": {"adapter_version": VERSION, "agent_id": self.agent_id},
                },
            }
            self.post_receipt(job_id, fail_body)
            fetched = self.fetch_result(job_id)
            return {
                "ok": False,
                "outcome": "JOB_FAILED_RECEIPT_POSTED",
                "job_id": job_id,
                "error_code": exc.code,
                "error_message": exc.message,
                "fetched_job": fetched.get("job"),
            }

        self.post_receipt(job_id, exec_res["receipt_body"])
        fetched = self.fetch_result(job_id)
        fetched_job = fetched.get("job") or {}
        fetched_rec = fetched_job.get("receipt") or {}
        reconciled = (
            fetched_job.get("status") == "DONE"
            and fetched_rec.get("local_path") == exec_res["local_path"]
            and fetched_rec.get("sha256") == exec_res["sha256"]
            and isinstance(fetched_rec.get("verify"), dict)
            and fetched_rec["verify"].get("ok") is True
        )
        if not reconciled:
            raise WorkspaceAdapterError(
                "RECEIPT_RECONCILIATION_MISMATCH",
                "GET /v1/jobs/%s did not match posted receipt." % job_id,
                {"fetched_job": fetched_job},
            )

        out = {
            "ok": True,
            "outcome": "CLAIMED_AND_DONE",
            "agent_id": self.agent_id,
            "job_id": job_id,
            "local_path": exec_res["local_path"],
            "abs_path": exec_res["abs_path"],
            "sha256": exec_res["sha256"],
            "bytes": exec_res["bytes"],
            "d1_meta": d1_meta,
            "fetched_job": fetched_job,
        }
        if verify_mcp:
            mcp_res = self.fetch_result_mcp(job_id)
            mcp_job = (mcp_res.get("parsed") or {}).get("job") or {}
            mcp_rec = mcp_job.get("receipt") or {}
            out["mcp_fetch_result_match"] = (
                mcp_job.get("job_id") == job_id
                and mcp_job.get("status") == "DONE"
                and mcp_rec.get("sha256") == exec_res["sha256"]
                and mcp_rec.get("local_path") == exec_res["local_path"]
            )
            out["mcp_fetch_result"] = mcp_res.get("parsed")
        return out


def build_cli_parser():
    parser = argparse.ArgumentParser(
        prog="python3 -B -m workspace_adapter.pull_worker",
        description="GLOW Ubuntu Workspace <-> Cloudflare Host Pull Queue Adapter",
    )
    parser.add_argument("--host-url", required=True, help="Host base URL (e.g. https://...workers.dev)")
    parser.add_argument("--workspace-dir", required=True, help="Local contained output directory")
    parser.add_argument("--agent-id", default="ubuntu-workspace-01", help="VF-001 safe worker ID")
    parser.add_argument("--once", action="store_true", help="Poll once and exit")
    parser.add_argument("--poll-interval", type=float, default=5.0, help="Seconds between polls when looping")
    parser.add_argument("--max-polls", type=int, default=1, help="Bounded poll cap when not using --once")
    parser.add_argument("--timeout", type=float, default=15.0, help="HTTP timeout seconds")
    parser.add_argument("--verify-mcp", action="store_true", help="Also verify MCP tools/call fetch_result")
    return parser


def main(argv=None):
    parser = build_cli_parser()
    args = parser.parse_args(argv)
    license_key = os.environ.get(LICENSE_KEY_ENV, "").strip()
    try:
        worker = WorkspacePullWorker(
            host_url=args.host_url,
            workspace_dir=args.workspace_dir,
            agent_id=args.agent_id,
            license_key=license_key,
            timeout_seconds=args.timeout,
        )
        if args.once:
            res = worker.run_once(verify_mcp=args.verify_mcp)
            print(json.dumps(res, indent=2, sort_keys=True, ensure_ascii=False))
            return 0 if res.get("ok") else 1

        polls = max(1, int(args.max_polls))
        results = []
        for idx in range(polls):
            res = worker.run_once(verify_mcp=args.verify_mcp)
            results.append(res)
            if idx + 1 < polls:
                time.sleep(max(0.1, float(args.poll_interval)))
        print(json.dumps({"ok": True, "polls": results}, indent=2, sort_keys=True, ensure_ascii=False))
        return 0
    except WorkspaceAdapterError as exc:
        err_doc = {"ok": False, "error_code": exc.code, "message": exc.message}
        sys.stderr.write(json.dumps(err_doc, ensure_ascii=False) + "\n")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())

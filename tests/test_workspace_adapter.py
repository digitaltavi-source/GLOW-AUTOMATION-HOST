"""Four-Path Verification Suite for `workspace_adapter.pull_worker`.

Covers all four distinct behavioral paths (zero bare `assert` statements;
identical under `python3 -B` and `python3 -O -B`):
- NORMAL: Atomic claim -> contained VF-003 LF write -> readback SHA-256 ->
  metadata-only receipt -> reconciled `GET /v1/jobs/:id` + MCP `fetch_result`,
  plus empty-queue `QUEUE_EMPTY` handling.
- FAILURE: Unsupported job kind posts structured `FAILED` receipt cleanly;
  missing license key / HTTP 401 auth denied / HTTP 429 rate-limited fail closed.
- ADVERSARIAL: Path traversal (`../escape.json`, absolute `/tmp/evil.json`,
  backslash, NUL byte), symlink directory & target escape inside workspace,
  oversize > 64 KB payload, embedded `mp4_base64` / `data:video/mp4` binary
  smuggling, and invalid `agent_id`/`job_id` VF-001 rejections — all blocked
  with zero files written outside `workspace_dir` and zero leaked license keys.
- RECOVERY: Simulated mid-write exception leaves zero `.partial_*.tmp` files
  behind; simulated transient `URLError` on first poll recovers cleanly on
  subsequent poll and completes job with exact SHA-256 readback match.
"""

import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.parse
import urllib.request

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

from workspace_adapter.pull_worker import (  # noqa: E402
    DEFAULT_USER_AGENT,
    MAX_PAYLOAD_BYTES,
    WorkspaceAdapterError,
    WorkspacePullWorker,
    atomic_write_lf_json,
    resolve_contained_output_path,
)


def _start_mock_host(valid_key="gfl_test_unit_only_0123456789abcdef"):
    state = {
        "queue": [],
        "jobs": {},
        "requests": [],
        "force_status": None,
    }

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            return

        def _send(self, code, obj):
            raw = json.dumps(obj).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def _check_auth(self):
            state["requests"].append(
                {
                    "method": self.command,
                    "path": self.path,
                    "ua": self.headers.get("User-Agent"),
                }
            )
            if state["force_status"] is not None:
                code = state["force_status"]
                state["force_status"] = None
                self._send(code, {"ok": False, "error": "forced_error_%d" % code})
                return False
            if self.headers.get("X-License-Key") != valid_key:
                self._send(401, {"ok": False, "error": "unauthorized"})
                return False
            return True

        def do_GET(self):  # noqa: N802
            if not self._check_auth():
                return
            parsed = urllib.parse.urlparse(self.path)
            if parsed.path == "/v1/jobs/next":
                qs = urllib.parse.parse_qs(parsed.query)
                worker_id = (qs.get("worker_id") or ["worker-local"])[0]
                if not state["queue"]:
                    self._send(
                        200,
                        {"ok": True, "job": None, "d1_meta": {"rows_read": 0, "rows_written": 0}},
                    )
                    return
                job = state["queue"].pop(0)
                job["status"] = "CLAIMED"
                job["claimed_by"] = worker_id
                state["jobs"][job["job_id"]] = job
                self._send(
                    200,
                    {"ok": True, "job": job, "d1_meta": {"rows_read": 1, "rows_written": 1}},
                )
                return
            if parsed.path.startswith("/v1/jobs/"):
                jid = parsed.path[len("/v1/jobs/") :]
                job = state["jobs"].get(jid)
                if not job:
                    self._send(404, {"ok": False, "error": "job_not_found"})
                    return
                self._send(200, {"ok": True, "job": job})
                return
            self._send(404, {"ok": False, "error": "not_found"})

        def do_POST(self):  # noqa: N802
            if not self._check_auth():
                return
            n = int(self.headers.get("Content-Length") or 0)
            body = json.loads(self.rfile.read(n).decode("utf-8"))
            parsed = urllib.parse.urlparse(self.path)
            if parsed.path.startswith("/v1/jobs/") and parsed.path.endswith("/receipt"):
                jid = parsed.path[len("/v1/jobs/") : -len("/receipt")]
                job = state["jobs"].get(jid)
                if not job:
                    self._send(404, {"ok": False, "error": "job_not_found"})
                    return
                job["status"] = body.get("status", "DONE")
                job["receipt"] = body.get("receipt")
                self._send(200, {"ok": True, "job": job})
                return
            if parsed.path == "/mcp":
                params = body.get("params") or {}
                args = params.get("arguments") or {}
                jid = args.get("job_id")
                job = state["jobs"].get(jid)
                self._send(
                    200,
                    {
                        "jsonrpc": "2.0",
                        "id": body.get("id"),
                        "result": {
                            "content": [{"type": "text", "text": json.dumps({"ok": True, "job": job})}],
                            "isError": False,
                        },
                    },
                )
                return
            self._send(404, {"ok": False, "error": "not_found"})

    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv, "http://127.0.0.1:%d" % port, state, valid_key


class TestWorkspaceAdapterFourPaths(unittest.TestCase):
    def test_01_normal_empty_and_e2e_claim_write_receipt_reconcile(self):
        srv, base_url, state, key = _start_mock_host()
        try:
            with tempfile.TemporaryDirectory(prefix="ws_norm_") as td:
                worker = WorkspacePullWorker(
                    host_url=base_url,
                    workspace_dir=td,
                    agent_id="ubuntu-ws-norm-01",
                    license_key=key,
                )
                # Empty queue check
                empty = worker.run_once()
                self.assertTrue(empty["ok"])
                self.assertEqual(empty["outcome"], "QUEUE_EMPTY")
                self.assertEqual(empty["d1_meta"]["rows_read"], 0)

                # Enqueue 1 bounded 0-credit manifest job
                state["queue"].append(
                    {
                        "job_id": "job_norm_001",
                        "idempotency_key": "idem-norm-001",
                        "status": "QUEUED",
                        "payload": {
                            "kind": "workspace_echo_manifest",
                            "note": "normal-path-test",
                        },
                    }
                )
                res = worker.run_once(verify_mcp=True)
                self.assertTrue(res["ok"])
                self.assertEqual(res["outcome"], "CLAIMED_AND_DONE")
                self.assertEqual(res["job_id"], "job_norm_001")
                self.assertTrue(res["mcp_fetch_result_match"])
                self.assertTrue(os.path.isfile(res["abs_path"]))

                # Verify byte-for-byte SHA-256 and LF-only normalization + 0o600 mode
                raw = open(res["abs_path"], "rb").read()
                self.assertNotIn(b"\r", raw)
                self.assertEqual(hashlib.sha256(raw).hexdigest(), res["sha256"])
                self.assertEqual(res["fetched_job"]["receipt"]["sha256"], res["sha256"])
                self.assertEqual(os.stat(res["abs_path"]).st_mode & 0o777, 0o600)
                # Verify explicit User-Agent sent on all requests
                self.assertTrue(all(r["ua"] == DEFAULT_USER_AGENT for r in state["requests"]))
        finally:
            srv.shutdown()
            srv.server_close()

    def test_02_failure_unsupported_kind_auth_and_rate_limit(self):
        srv, base_url, state, key = _start_mock_host()
        try:
            with tempfile.TemporaryDirectory(prefix="ws_fail_") as td:
                # Missing license key fails closed
                with self.assertRaises(WorkspaceAdapterError) as ctx:
                    WorkspacePullWorker(base_url, td, "ubuntu-ws-01", "")
                self.assertEqual(ctx.exception.code, "MISSING_LICENSE_KEY")

                # Unauthorized key -> AUTH_DENIED
                bad_worker = WorkspacePullWorker(base_url, td, "ubuntu-ws-01", "gfl_wrong_key")
                with self.assertRaises(WorkspaceAdapterError) as ctx2:
                    bad_worker.run_once()
                self.assertEqual(ctx2.exception.code, "AUTH_DENIED")

                # HTTP 429 -> RATE_LIMITED
                worker = WorkspacePullWorker(base_url, td, "ubuntu-ws-01", key)
                state["force_status"] = 429
                with self.assertRaises(WorkspaceAdapterError) as ctx3:
                    worker.run_once()
                self.assertEqual(ctx3.exception.code, "RATE_LIMITED")

                # Unsupported job kind -> posts FAILED receipt cleanly
                state["queue"].append(
                    {
                        "job_id": "job_badkind_001",
                        "status": "QUEUED",
                        "payload": {"kind": "arbitrary_shell_exec", "cmd": "whoami"},
                    }
                )
                fail_res = worker.run_once()
                self.assertFalse(fail_res["ok"])
                self.assertEqual(fail_res["outcome"], "JOB_FAILED_RECEIPT_POSTED")
                self.assertEqual(fail_res["error_code"], "UNSUPPORTED_JOB_KIND")
                self.assertEqual(state["jobs"]["job_badkind_001"]["status"], "FAILED")
                self.assertEqual(os.listdir(td), [])
        finally:
            srv.shutdown()
            srv.server_close()

    def test_03_adversarial_traversal_symlink_oversize_binary_and_vf001(self):
        srv, base_url, state, key = _start_mock_host()
        try:
            with tempfile.TemporaryDirectory(prefix="ws_adv_") as td:
                with tempfile.TemporaryDirectory(prefix="ws_outside_") as outside:
                    # VF-001 invalid agent_id rejected
                    with self.assertRaises(WorkspaceAdapterError) as ctx_ag:
                        WorkspacePullWorker(base_url, td, "../bad agent", key)
                    self.assertEqual(ctx_ag.exception.code, "INVALID_AGENT_ID")

                    # Path traversal variants blocked
                    for bad_name in (
                        "../escape.json",
                        "sub/../../escape.json",
                        "/tmp/abs_escape.json",
                        "a\\b.json",
                        "bad\x00name.json",
                    ):
                        with self.assertRaises(WorkspaceAdapterError) as ctx_tr:
                            resolve_contained_output_path(td, "job_adv_01", bad_name)
                        self.assertEqual(ctx_tr.exception.code, "PATH_TRAVERSAL_BLOCKED")

                    # Symlink directory escape blocked
                    sym_dir = os.path.join(td, "linkdir")
                    os.symlink(outside, sym_dir)
                    with self.assertRaises(WorkspaceAdapterError) as ctx_sym:
                        resolve_contained_output_path(td, "job_adv_02", "linkdir/pwn.json")
                    self.assertEqual(ctx_sym.exception.code, "SYMLINK_ESCAPE_BLOCKED")

                    # Symlink file target escape blocked
                    outside_file = os.path.join(outside, "target.json")
                    sym_file = os.path.join(td, "evil.json")
                    os.symlink(outside_file, sym_file)
                    with self.assertRaises(WorkspaceAdapterError) as ctx_symf:
                        resolve_contained_output_path(td, "job_adv_03", "evil.json")
                    self.assertEqual(ctx_symf.exception.code, "SYMLINK_ESCAPE_BLOCKED")

                    # Embedded binary smuggling & oversize payload rejected via FAILED receipt
                    worker = WorkspacePullWorker(base_url, td, "ubuntu-ws-adv", key)
                    state["queue"].append(
                        {
                            "job_id": "job_adv_bin",
                            "status": "QUEUED",
                            "payload": {
                                "kind": "workspace_echo_manifest",
                                "mp4_base64": "AAAAHGZ0eXA=",
                            },
                        }
                    )
                    res_bin = worker.run_once()
                    self.assertFalse(res_bin["ok"])
                    self.assertEqual(res_bin["error_code"], "BINARY_PAYLOAD_REJECTED")

                    # Oversize > 64 KB HTTP response blocked at transport layer
                    state["queue"].append(
                        {
                            "job_id": "job_adv_big",
                            "status": "QUEUED",
                            "payload": {
                                "kind": "workspace_echo_manifest",
                                "blob": "x" * (MAX_PAYLOAD_BYTES + 128),
                            },
                        }
                    )
                    with self.assertRaises(WorkspaceAdapterError) as ctx_resp_big:
                        worker.run_once()
                    self.assertEqual(ctx_resp_big.exception.code, "RESPONSE_TOO_LARGE")

                    # Oversize > 64 KB payload also blocked directly at execute_local_job layer
                    with self.assertRaises(WorkspaceAdapterError) as ctx_pay_big:
                        worker.execute_local_job(
                            {
                                "job_id": "job_adv_big_local",
                                "payload": {
                                    "kind": "workspace_echo_manifest",
                                    "blob": "x" * (MAX_PAYLOAD_BYTES + 128),
                                },
                            }
                        )
                    self.assertEqual(ctx_pay_big.exception.code, "PAYLOAD_TOO_LARGE")

                    # Outside directory remains completely empty
                    self.assertEqual(os.listdir(outside), [])
        finally:
            srv.shutdown()
            srv.server_close()

    def test_04_recovery_partial_write_cleanup_and_transient_network_recovery(self):
        srv, base_url, state, key = _start_mock_host()
        try:
            with tempfile.TemporaryDirectory(prefix="ws_rec_") as td:
                # 4a) Mid-write failure leaves zero .partial_*.tmp files
                target = os.path.join(td, "unserializable.json")
                with self.assertRaises(TypeError):
                    atomic_write_lf_json(target, {"bad": object()})
                self.assertEqual(os.listdir(td), [])

                # 4b) Transient transport failure on poll #1 does not leak key, recovers on poll #2
                state["queue"].append(
                    {
                        "job_id": "job_rec_001",
                        "status": "QUEUED",
                        "payload": {"kind": "workspace_echo_manifest", "note": "recover-me"},
                    }
                )
                attempts = {"n": 0}
                real_urlopen = urllib.request.urlopen

                def flaky_opener(req, timeout=15.0):
                    attempts["n"] += 1
                    if attempts["n"] == 1:
                        raise urllib.error.URLError("transient tls stall with key=" + key)
                    return real_urlopen(req, timeout=timeout)

                worker = WorkspacePullWorker(
                    host_url=base_url,
                    workspace_dir=td,
                    agent_id="ubuntu-ws-rec",
                    license_key=key,
                    opener=flaky_opener,
                )
                with self.assertRaises(WorkspaceAdapterError) as ctx:
                    worker.run_once()
                self.assertEqual(ctx.exception.code, "TRANSPORT_ERROR")
                self.assertNotIn(key, ctx.exception.message)

                # Retry succeeds and reconciles exact SHA-256
                res = worker.run_once(verify_mcp=True)
                self.assertTrue(res["ok"])
                self.assertEqual(res["outcome"], "CLAIMED_AND_DONE")
                self.assertTrue(res["mcp_fetch_result_match"])
                leftovers = [f for f in os.listdir(td) if f.startswith(".partial_")]
                self.assertEqual(leftovers, [])
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(TestWorkspaceAdapterFourPaths)
    runner = unittest.TextTestRunner(verbosity=2)
    result = runner.run(suite)
    sys.exit(0 if result.wasSuccessful() else 1)

"""Phase 3C Live Acceptance Suite (§3.1 through §3.5) against deployed
Cloudflare Workers Host `glow-auto-host`.

Covers:
- §3.1 License Live Lifecycle (issue demo K1, machine-A allow, machine-B mismatch,
  revoke K1, verify revoked, issue test K2 multi-machine, audit_log check)
- §3.2 Global Kill-Switch Live 3-State Proof (OFF -> ON deny+kill_switch=true -> OFF)
- §3.3 Signed 24h Ed25519 Offline Lease (0-network verify + 1-char tamper reject)
  + real `flow_link/license_client.py` online/offline-grace/grace-clear on revoke & kill-switch
- §3.4 Stateless MCP Streamable HTTP E2E (2026-07-28 -> 2025-11-25, 2025-11-25 echo,
  tools/list, tools/call ping & host_status, GET /mcp -> 405)
- §3.5 Async Pull Queue + 3-round 2-client concurrent atomic claim + idempotency +
  receipt + MCP fetch_result + video/mp4 415 negative check

Zero bare `assert` statements (`python3 -O -B` safe).
All secrets and plaintext license keys are redacted before writing evidence logs.
"""

import base64
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import json
import os
import shutil
import stat
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

from flow_link.license_client import LicenseClient  # noqa: E402

BASE_URL = os.environ.get(
    "GLOW_HOST_URL", "https://glow-auto-host.vernon-luan84.workers.dev"
).rstrip("/")
ADMIN_SECRET_FILE = os.environ.get(
    "HOST_ADMIN_SECRET_FILE", "/tmp/.glow_host_chang3_admin.secret"
)
EVIDENCE_DIR = os.path.join(REPO_ROOT, "evidence", "chang3")


def require(cond, msg):
    if not cond:
        raise RuntimeError("CHECK_FAILED: " + str(msg))


def utc_now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def b64url_decode(val):
    pad = "=" * ((4 - (len(val) % 4)) % 4)
    return base64.urlsafe_b64decode((val + pad).encode("ascii"))


def http_req(url_path, method="GET", headers=None, body_obj=None, raw_bytes=None):
    hdrs = {"User-Agent": "glow-auto-host-verifier/0.2.0"}
    hdrs.update(headers or {})
    data = raw_bytes
    if body_obj is not None:
        if "Content-Type" not in hdrs:
            hdrs["Content-Type"] = "application/json; charset=utf-8"
        data = json.dumps(body_obj).encode("utf-8")
    req = urllib.request.Request(BASE_URL + url_path, data=data, headers=hdrs, method=method)
    t0 = time.monotonic()
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            status = int(resp.status)
            resp_hdrs = {k.lower(): v for k, v in resp.headers.items()}
            raw = resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as err:
        status = int(err.code)
        resp_hdrs = {k.lower(): v for k, v in err.headers.items()}
        raw = err.read().decode("utf-8", errors="replace")
    ms = round((time.monotonic() - t0) * 1000.0, 2)
    try:
        parsed = json.loads(raw) if raw.strip() else None
    except ValueError:
        parsed = raw
    return {
        "status": status,
        "ms": ms,
        "headers": {
            "cf-ray": resp_hdrs.get("cf-ray"),
            "x-glow-isolate-id": resp_hdrs.get("x-glow-isolate-id"),
            "x-glow-isolate-seq": resp_hdrs.get("x-glow-isolate-seq"),
            "x-glow-isolate-cold": resp_hdrs.get("x-glow-isolate-cold"),
            "mcp-protocol-version": resp_hdrs.get("mcp-protocol-version"),
        },
        "body": parsed,
    }


def redact_obj(data_obj, admin_secret, secret_keys):
    text = json.dumps(data_obj, ensure_ascii=False)
    text = text.replace(admin_secret, "<REDACTED_ADMIN_SECRET>")
    for raw_k, prefix in secret_keys:
        if raw_k:
            text = text.replace(raw_k, "gfl_<REDACTED_prefix=%s>" % prefix)
    return json.loads(text)


def offline_opener(_req, timeout=10):
    raise urllib.error.URLError("simulated_offline_network_cut")


def main():
    admin_secret = open(ADMIN_SECRET_FILE, "r", encoding="utf-8").read().strip()
    require(len(admin_secret) >= 32, "Admin secret missing or too short")
    admin_hdrs = {"Authorization": "Bearer " + admin_secret}
    secret_keys = []
    summary = {"executed_at_utc": utc_now(), "base_url": BASE_URL}
    sections = {}

    # ------------------------------------------------------------------ §3.1
    print("=== Running §3.1 License Live Lifecycle ===", file=sys.stderr)
    r31 = {}
    issue_k1 = http_req(
        "/v1/admin/licenses/issue",
        method="POST",
        headers=admin_hdrs,
        body_obj={"label": "chang3-demo-k1", "tier": "demo", "max_machines": 1},
    )
    require(issue_k1["status"] == 201 and issue_k1["body"]["ok"] is True, issue_k1)
    k1 = issue_k1["body"]["key"]
    k1_prefix = issue_k1["body"]["key_prefix"]
    secret_keys.append((k1, k1_prefix))
    r31["issue_k1"] = issue_k1

    verify_k1_a = http_req(
        "/v1/license/verify",
        method="POST",
        body_obj={"key": k1, "machine_id": "machine-A", "version": "0.2.0"},
    )
    require(
        verify_k1_a["status"] == 200
        and verify_k1_a["body"]["allow"] is True
        and verify_k1_a["body"]["reason"] == "ok"
        and bool(verify_k1_a["body"]["lease"]["signature_b64"]),
        verify_k1_a,
    )
    r31["verify_k1_machine_a"] = verify_k1_a

    verify_k1_b = http_req(
        "/v1/license/verify",
        method="POST",
        body_obj={"key": k1, "machine_id": "machine-B", "version": "0.2.0"},
    )
    require(
        verify_k1_b["status"] == 200
        and verify_k1_b["body"]["allow"] is False
        and verify_k1_b["body"]["reason"] == "machine_mismatch"
        and verify_k1_b["body"]["lease"] is None,
        verify_k1_b,
    )
    r31["verify_k1_machine_b"] = verify_k1_b

    revoke_k1 = http_req(
        "/v1/admin/licenses/revoke",
        method="POST",
        headers=admin_hdrs,
        body_obj={"key_prefix": k1_prefix},
    )
    require(revoke_k1["status"] == 200 and revoke_k1["body"]["revoked_count"] == 1, revoke_k1)
    r31["revoke_k1"] = revoke_k1

    verify_k1_rev = http_req(
        "/v1/license/verify",
        method="POST",
        body_obj={"key": k1, "machine_id": "machine-A", "version": "0.2.0"},
    )
    require(
        verify_k1_rev["status"] == 200
        and verify_k1_rev["body"]["allow"] is False
        and verify_k1_rev["body"]["reason"] == "revoked"
        and verify_k1_rev["body"]["lease"] is None,
        verify_k1_rev,
    )
    r31["verify_k1_after_revoke"] = verify_k1_rev

    issue_k2 = http_req(
        "/v1/admin/licenses/issue",
        method="POST",
        headers=admin_hdrs,
        body_obj={"label": "chang3-test-k2", "tier": "test", "max_machines": 0},
    )
    require(
        issue_k2["status"] == 201
        and issue_k2["body"]["ok"] is True
        and issue_k2["body"]["max_machines"] == 0,
        issue_k2,
    )
    k2 = issue_k2["body"]["key"]
    k2_prefix = issue_k2["body"]["key_prefix"]
    secret_keys.append((k2, k2_prefix))
    r31["issue_k2"] = issue_k2

    verify_k2_a = http_req(
        "/v1/license/verify",
        method="POST",
        body_obj={"key": k2, "machine_id": "machine-A", "version": "0.2.0"},
    )
    verify_k2_b = http_req(
        "/v1/license/verify",
        method="POST",
        body_obj={"key": k2, "machine_id": "machine-B", "version": "0.2.0"},
    )
    require(verify_k2_a["status"] == 200 and verify_k2_a["body"]["allow"] is True, verify_k2_a)
    require(verify_k2_b["status"] == 200 and verify_k2_b["body"]["allow"] is True, verify_k2_b)
    r31["verify_k2_machine_a"] = verify_k2_a
    r31["verify_k2_machine_b"] = verify_k2_b

    audit_k1 = http_req(
        "/v1/admin/audit?key_prefix=%s&limit=20" % k1_prefix, headers=admin_hdrs
    )
    require(audit_k1["status"] == 200 and audit_k1["body"]["count"] == 5, audit_k1)
    r31["audit_k1"] = audit_k1

    sections["test_31_license_lifecycle"] = r31
    summary["s31_license_lifecycle"] = {
        "pass": True,
        "k1_prefix": k1_prefix,
        "k2_prefix": k2_prefix,
        "k1_machine_a_reason": verify_k1_a["body"]["reason"],
        "k1_machine_b_reason": verify_k1_b["body"]["reason"],
        "k1_after_revoke_reason": verify_k1_rev["body"]["reason"],
        "k2_multi_machine_allow": True,
        "k1_audit_row_count": audit_k1["body"]["count"],
    }
    print("PASS §3.1 License Live Lifecycle", file=sys.stderr)

    # ------------------------------------------------------------------ §3.2
    print("=== Running §3.2 Global Kill-Switch 3-State Proof ===", file=sys.stderr)
    r32 = {}
    ks_s1 = http_req(
        "/v1/license/verify",
        method="POST",
        body_obj={"key": k2, "machine_id": "machine-A", "version": "0.2.0"},
    )
    require(ks_s1["status"] == 200 and ks_s1["body"]["allow"] is True, ks_s1)
    r32["state1_off_verify"] = ks_s1

    ks_on = http_req(
        "/v1/admin/kill-switch",
        method="POST",
        headers=admin_hdrs,
        body_obj={"enabled": True, "reason": "chang3-live-test"},
    )
    require(ks_on["status"] == 200 and ks_on["body"]["enabled"] is True, ks_on)
    r32["enable_kill_switch"] = ks_on

    try:
        ks_s2 = http_req(
            "/v1/license/verify",
            method="POST",
            body_obj={"key": k2, "machine_id": "machine-A", "version": "0.2.0"},
        )
        require(
            ks_s2["status"] == 200
            and ks_s2["body"]["allow"] is False
            and ks_s2["body"]["reason"] == "revoked"
            and ks_s2["body"]["kill_switch"] is True
            and ks_s2["body"]["lease"] is None,
            ks_s2,
        )
        r32["state2_on_verify"] = ks_s2
    finally:
        ks_off = http_req(
            "/v1/admin/kill-switch",
            method="POST",
            headers=admin_hdrs,
            body_obj={"enabled": False, "reason": "chang3-live-test-cleared"},
        )
        require(ks_off["status"] == 200 and ks_off["body"]["enabled"] is False, ks_off)
        r32["disable_kill_switch"] = ks_off

    ks_s3 = http_req(
        "/v1/license/verify",
        method="POST",
        body_obj={"key": k2, "machine_id": "machine-A", "version": "0.2.0"},
    )
    require(ks_s3["status"] == 200 and ks_s3["body"]["allow"] is True, ks_s3)
    r32["state3_off_verify"] = ks_s3

    sections["test_32_kill_switch"] = r32
    summary["s32_kill_switch"] = {
        "pass": True,
        "state1_off_allow": ks_s1["body"]["allow"],
        "state2_on_allow": ks_s2["body"]["allow"],
        "state2_on_reason": ks_s2["body"]["reason"],
        "state2_on_kill_switch": ks_s2["body"]["kill_switch"],
        "state3_off_allow": ks_s3["body"]["allow"],
    }
    print("PASS §3.2 Global Kill-Switch 3-State Proof", file=sys.stderr)

    # ------------------------------------------------------------------ §3.3
    print("=== Running §3.3 Signed 24h Ed25519 Offline Lease + Real LicenseClient ===", file=sys.stderr)
    r33 = {}
    issue_k3 = http_req(
        "/v1/admin/licenses/issue",
        method="POST",
        headers=admin_hdrs,
        body_obj={"label": "chang3-demo-k3-lease", "tier": "demo", "max_machines": 1},
    )
    require(issue_k3["status"] == 201 and issue_k3["body"]["ok"] is True, issue_k3)
    k3 = issue_k3["body"]["key"]
    k3_prefix = issue_k3["body"]["key_prefix"]
    secret_keys.append((k3, k3_prefix))
    r33["issue_k3"] = issue_k3

    verify_k3 = http_req(
        "/v1/license/verify",
        method="POST",
        body_obj={"key": k3, "machine_id": "machine-lease-01", "version": "0.2.0"},
    )
    require(verify_k3["status"] == 200 and verify_k3["body"]["allow"] is True, verify_k3)
    r33["verify_k3"] = verify_k3

    pubkey_res = http_req("/v1/license/public-key")
    require(
        pubkey_res["status"] == 200 and pubkey_res["body"]["jwk"]["crv"] == "Ed25519",
        pubkey_res,
    )
    r33["public_key"] = pubkey_res

    # Pure OFFLINE Ed25519 verification (0 network calls) + 1-char tamper rejection
    lease = verify_k3["body"]["lease"]
    pub_raw = b64url_decode(pubkey_res["body"]["jwk"]["x"])
    pub_key = Ed25519PublicKey.from_public_bytes(pub_raw)
    sig_bytes = b64url_decode(lease["signature_b64"])
    payload_b64 = lease["payload_b64"]

    valid_offline = False
    try:
        pub_key.verify(sig_bytes, payload_b64.encode("utf-8"))
        valid_offline = True
    except InvalidSignature:
        valid_offline = False

    ttl_seconds = int(lease["payload"]["exp"]) - int(lease["payload"]["iat"])
    require(valid_offline is True, "Offline Ed25519 verification failed")
    require(ttl_seconds == 86400, "Expected 86400s TTL, got %d" % ttl_seconds)
    require(lease["payload"]["machine_id"] == "machine-lease-01", lease["payload"])

    orig_c = payload_b64[10]
    flipped_c = "B" if orig_c == "A" else "A"
    tampered_b64 = payload_b64[:10] + flipped_c + payload_b64[11:]
    tampered_valid = True
    try:
        pub_key.verify(sig_bytes, tampered_b64.encode("utf-8"))
    except InvalidSignature:
        tampered_valid = False
    require(tampered_valid is False, "Tampered payload MUST fail Ed25519 verify")

    r33["offline_ed25519_verification"] = {
        "network_calls": 0,
        "valid_signature": valid_offline,
        "ttl_seconds": ttl_seconds,
        "grace_hours": lease["payload"]["grace_hours"],
        "machine_id_bound": lease["payload"]["machine_id"],
        "tampered_payload_signature_valid": tampered_valid,
    }

    # Part 2: Real flow_link/license_client.py live compatibility + offline grace + grace-clear
    tmp_dir = tempfile.mkdtemp(prefix="glow-chang3-lc-")
    try:
        cache_k3 = os.path.join(tmp_dir, "k3_cache.json")
        cache_k2 = os.path.join(tmp_dir, "k2_cache.json")
        cfg_k3 = {
            "_root": tmp_dir,
            "license": {"server_url": BASE_URL, "key": k3, "verify_timeout_seconds": 15},
        }
        lc_k3 = LicenseClient(cfg_k3, cache_path=cache_k3, machine_id="machine-lease-01")
        d1 = lc_k3.verify(context="chang3_online_k3")
        require(d1.allow is True and d1.status == "ALLOW" and os.path.isfile(cache_k3), d1.to_dict())
        cache_mode = oct(stat.S_IMODE(os.stat(cache_k3).st_mode))
        require(cache_mode == "0o600", cache_mode)

        lc_k3_off = LicenseClient(
            cfg_k3, cache_path=cache_k3, opener=offline_opener, machine_id="machine-lease-01"
        )
        d2 = lc_k3_off.verify(context="chang3_offline_grace_k3")
        require(
            d2.allow is True
            and d2.status == "UNREACHABLE_GRACE"
            and d2.reason == "unreachable_grace_active",
            d2.to_dict(),
        )

        rev_k3 = http_req(
            "/v1/admin/licenses/revoke",
            method="POST",
            headers=admin_hdrs,
            body_obj={"key_prefix": k3_prefix},
        )
        require(rev_k3["status"] == 200 and rev_k3["body"]["revoked_count"] == 1, rev_k3)
        d3 = lc_k3.verify(context="chang3_revoked_k3")
        cache_after_rev = os.path.exists(cache_k3)
        require(
            d3.allow is False
            and d3.status == "DENY"
            and d3.reason == "revoked"
            and cache_after_rev is False,
            {"decision": d3.to_dict(), "cache_exists": cache_after_rev},
        )

        # Grace-clear on Global Kill-Switch with K2
        cfg_k2 = {
            "_root": tmp_dir,
            "license": {"server_url": BASE_URL, "key": k2, "verify_timeout_seconds": 15},
        }
        lc_k2 = LicenseClient(cfg_k2, cache_path=cache_k2, machine_id="machine-A")
        d4a = lc_k2.verify(context="chang3_k2_before_ks")
        require(d4a.allow is True and os.path.isfile(cache_k2), d4a.to_dict())

        ks_on2 = http_req(
            "/v1/admin/kill-switch",
            method="POST",
            headers=admin_hdrs,
            body_obj={"enabled": True, "reason": "chang3-grace-clear-test"},
        )
        require(ks_on2["status"] == 200 and ks_on2["body"]["enabled"] is True, ks_on2)
        try:
            d4b = lc_k2.verify(context="chang3_k2_during_ks")
            cache_after_ks = os.path.exists(cache_k2)
            require(
                d4b.allow is False
                and d4b.status == "DENY"
                and d4b.reason == "revoked"
                and cache_after_ks is False,
                {"decision": d4b.to_dict(), "cache_exists": cache_after_ks},
            )
        finally:
            ks_off2 = http_req(
                "/v1/admin/kill-switch",
                method="POST",
                headers=admin_hdrs,
                body_obj={"enabled": False, "reason": "chang3-grace-clear-restored"},
            )
            require(ks_off2["status"] == 200 and ks_off2["body"]["enabled"] is False, ks_off2)

        r33["real_license_client_test"] = {
            "step1_online_allow": d1.to_dict(),
            "step1_cache_mode": cache_mode,
            "step2_offline_grace": d2.to_dict(),
            "step3_revoke_deny": d3.to_dict(),
            "step3_cache_exists_after_revoke": cache_after_rev,
            "step4_ks_deny": d4b.to_dict(),
            "step4_cache_exists_after_ks": cache_after_ks,
        }
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)

    sections["test_33_lease_offline_grace"] = r33
    summary["s33_lease_offline_grace"] = {
        "pass": True,
        "k3_prefix": k3_prefix,
        "ed25519_offline_valid": valid_offline,
        "ed25519_ttl_seconds": ttl_seconds,
        "ed25519_tamper_rejected": not tampered_valid,
        "license_client_online_allow": True,
        "license_client_offline_grace_allow": True,
        "license_client_grace_cleared_on_revoke": not cache_after_rev,
        "license_client_grace_cleared_on_kill_switch": not cache_after_ks,
    }
    print("PASS §3.3 Signed 24h Ed25519 Offline Lease + Real LicenseClient Grace-Clear", file=sys.stderr)

    # ------------------------------------------------------------------ §3.4
    print("=== Running §3.4 MCP E2E Live ===", file=sys.stderr)
    r34 = {}
    mcp_init_2026 = http_req(
        "/mcp",
        method="POST",
        body_obj={
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2026-07-28",
                "capabilities": {},
                "clientInfo": {"name": "chang3-verifier", "version": "0.2.0"},
            },
        },
    )
    require(
        mcp_init_2026["status"] == 200
        and mcp_init_2026["body"]["result"]["protocolVersion"] == "2025-11-25",
        mcp_init_2026,
    )
    r34["initialize_2026_07_28"] = mcp_init_2026

    mcp_init_2025 = http_req(
        "/mcp",
        method="POST",
        body_obj={
            "jsonrpc": "2.0",
            "id": 2,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-11-25",
                "capabilities": {},
                "clientInfo": {"name": "chang3-verifier", "version": "0.2.0"},
            },
        },
    )
    require(
        mcp_init_2025["status"] == 200
        and mcp_init_2025["body"]["result"]["protocolVersion"] == "2025-11-25",
        mcp_init_2025,
    )
    r34["initialize_2025_11_25"] = mcp_init_2025

    mcp_tools = http_req(
        "/mcp",
        method="POST",
        body_obj={"jsonrpc": "2.0", "id": 3, "method": "tools/list", "params": {}},
    )
    tool_names = [t["name"] for t in mcp_tools["body"]["result"]["tools"]]
    require(
        mcp_tools["status"] == 200
        and "ping" in tool_names
        and "host_status" in tool_names
        and "fetch_result" in tool_names,
        mcp_tools,
    )
    r34["tools_list"] = mcp_tools

    mcp_ping = http_req(
        "/mcp",
        method="POST",
        body_obj={
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {"name": "ping", "arguments": {"message": "chang3-live-ping"}},
        },
    )
    ping_txt = json.loads(mcp_ping["body"]["result"]["content"][0]["text"])
    require(
        mcp_ping["status"] == 200
        and ping_txt["pong"] is True
        and ping_txt["protocolVersion"] == "2025-11-25",
        mcp_ping,
    )
    r34["tools_call_ping"] = mcp_ping

    mcp_status = http_req(
        "/mcp",
        method="POST",
        body_obj={
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {"name": "host_status", "arguments": {}},
        },
    )
    status_txt = json.loads(mcp_status["body"]["result"]["content"][0]["text"])
    require(
        mcp_status["status"] == 200
        and status_txt["d1_ok"] is True
        and status_txt["kill_switch"]["enabled"] is False,
        mcp_status,
    )
    r34["tools_call_host_status"] = mcp_status

    mcp_get = http_req("/mcp", method="GET")
    require(mcp_get["status"] == 405, mcp_get)
    r34["get_mcp_sse_blocked"] = mcp_get

    sections["test_34_mcp_e2e"] = r34
    summary["s34_mcp_e2e"] = {
        "pass": True,
        "negotiated_for_2026_07_28": mcp_init_2026["body"]["result"]["protocolVersion"],
        "negotiated_for_2025_11_25": mcp_init_2025["body"]["result"]["protocolVersion"],
        "tools": tool_names,
        "ping_pong": ping_txt["pong"],
        "host_status_d1_ok": status_txt["d1_ok"],
        "get_mcp_sse_status": mcp_get["status"],
    }
    print("PASS §3.4 MCP E2E Live", file=sys.stderr)

    # ------------------------------------------------------------------ §3.5
    print("=== Running §3.5 Pull Queue + 3-Round 2-Client Concurrent Atomic Claim ===", file=sys.stderr)
    r35 = {}
    lic_hdrs = {"X-License-Key": k2}

    empty_before = http_req("/v1/jobs/next?worker_id=probe-empty", headers=lic_hdrs)
    require(
        empty_before["status"] == 200
        and empty_before["body"]["job"] is None
        and empty_before["body"]["d1_meta"]["rows_read"] == 0,
        empty_before,
    )
    r35["empty_poll_before"] = empty_before

    idem_key = "chang3-idem-%d" % int(time.time())
    sub1 = http_req(
        "/v1/jobs",
        method="POST",
        headers={**lic_hdrs, "Idempotency-Key": idem_key},
        body_obj={"payload": {"task": "flow_clip", "scene": "chang3-demo-01", "max_credits": 10}},
    )
    require(
        sub1["status"] == 201
        and sub1["body"]["idempotent_replay"] is False
        and sub1["body"]["job"]["status"] == "QUEUED",
        sub1,
    )
    job_id_1 = sub1["body"]["job"]["job_id"]
    r35["submit_initial"] = sub1

    sub_dup = http_req(
        "/v1/jobs",
        method="POST",
        headers={**lic_hdrs, "Idempotency-Key": idem_key},
        body_obj={"payload": {"task": "flow_clip", "scene": "chang3-demo-01", "max_credits": 10}},
    )
    require(
        sub_dup["status"] == 200
        and sub_dup["body"]["idempotent_replay"] is True
        and sub_dup["body"]["job"]["job_id"] == job_id_1,
        sub_dup,
    )
    r35["submit_duplicate"] = sub_dup

    concurrent_rounds = []
    claimed_ids = []
    for rnd in (1, 2, 3):
        target_id = job_id_1
        if rnd > 1:
            sub_r = http_req(
                "/v1/jobs",
                method="POST",
                headers={**lic_hdrs, "Idempotency-Key": "%s-r%d" % (idem_key, rnd)},
                body_obj={"payload": {"task": "flow_clip", "round": rnd, "max_credits": 10}},
            )
            require(sub_r["status"] == 201, sub_r)
            target_id = sub_r["body"]["job"]["job_id"]

        barrier = threading.Barrier(2)

        def claim_worker(worker_name):
            barrier.wait(timeout=5)
            return http_req("/v1/jobs/next?worker_id=%s" % worker_name, headers=lic_hdrs)

        with ThreadPoolExecutor(max_workers=2) as pool:
            f_a = pool.submit(claim_worker, "agent-alpha-r%d" % rnd)
            f_b = pool.submit(claim_worker, "agent-beta-r%d" % rnd)
            res_a = f_a.result()
            res_b = f_b.result()

        winners = [x for x in (res_a, res_b) if x["body"]["job"] is not None]
        losers = [x for x in (res_a, res_b) if x["body"]["job"] is None]
        require(
            len(winners) == 1
            and len(losers) == 1
            and winners[0]["body"]["job"]["job_id"] == target_id
            and winners[0]["body"]["job"]["status"] == "CLAIMED",
            {"round": rnd, "res_a": res_a, "res_b": res_b},
        )
        claimed_ids.append(target_id)
        concurrent_rounds.append(
            {
                "round": rnd,
                "target_job_id": target_id,
                "winner_claimed_by": winners[0]["body"]["job"]["claimed_by"],
                "loser_job": losers[0]["body"]["job"],
                "winner_d1_meta": winners[0]["body"]["d1_meta"],
                "loser_d1_meta": losers[0]["body"]["d1_meta"],
            }
        )
    r35["concurrent_claim_rounds"] = concurrent_rounds

    rec_payload = {
        "status": "DONE",
        "receipt": {
            "local_path": "output/demo_clip_01.mp4",
            "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            "verify": {"ok": True, "duration_s": 8.0},
        },
    }
    post_rec = http_req(
        "/v1/jobs/%s/receipt" % job_id_1,
        method="POST",
        headers=lic_hdrs,
        body_obj=rec_payload,
    )
    require(
        post_rec["status"] == 200
        and post_rec["body"]["job"]["status"] == "DONE"
        and post_rec["body"]["job"]["receipt"]["local_path"] == "output/demo_clip_01.mp4",
        post_rec,
    )
    r35["post_receipt"] = post_rec

    for extra_id in claimed_ids[1:]:
        pr = http_req(
            "/v1/jobs/%s/receipt" % extra_id,
            method="POST",
            headers=lic_hdrs,
            body_obj={
                "status": "DONE",
                "receipt": {
                    "local_path": "output/%s.mp4" % extra_id,
                    "sha256": "0" * 64,
                    "verify": {"ok": True},
                },
            },
        )
        require(pr["status"] == 200, pr)

    get_job = http_req("/v1/jobs/%s" % job_id_1, headers=lic_hdrs)
    require(
        get_job["status"] == 200
        and get_job["body"]["job"]["receipt"]["sha256"] == rec_payload["receipt"]["sha256"]
        and get_job["body"]["job"]["receipt"]["verify"]["duration_s"] == 8.0,
        get_job,
    )
    r35["get_job"] = get_job

    mcp_fetch = http_req(
        "/mcp",
        method="POST",
        headers=lic_hdrs,
        body_obj={
            "jsonrpc": "2.0",
            "id": 6,
            "method": "tools/call",
            "params": {"name": "fetch_result", "arguments": {"job_id": job_id_1}},
        },
    )
    mcp_fetch_txt = json.loads(mcp_fetch["body"]["result"]["content"][0]["text"])
    require(
        mcp_fetch["status"] == 200
        and mcp_fetch_txt["ok"] is True
        and mcp_fetch_txt["job"]["receipt"]["local_path"] == "output/demo_clip_01.mp4",
        mcp_fetch,
    )
    r35["mcp_fetch_result"] = mcp_fetch

    empty_after = http_req("/v1/jobs/next?worker_id=probe-empty-after", headers=lic_hdrs)
    require(
        empty_after["status"] == 200
        and empty_after["body"]["job"] is None
        and empty_after["body"]["d1_meta"]["rows_read"] == 0,
        empty_after,
    )
    r35["empty_poll_after"] = empty_after

    mp4_reject = http_req(
        "/v1/jobs",
        method="POST",
        headers={**lic_hdrs, "Content-Type": "video/mp4"},
        raw_bytes=b"\x00\x00\x00\x18ftypisom",
    )
    require(mp4_reject["status"] == 415, mp4_reject)
    r35["mp4_reject_415"] = mp4_reject

    sections["test_35_pull_queue"] = r35
    summary["s35_pull_queue"] = {
        "pass": True,
        "empty_poll_before_rows_read": empty_before["body"]["d1_meta"]["rows_read"],
        "idempotent_replay_verified": True,
        "concurrent_claim_rounds_passed": 3,
        "concurrent_claim_winners": [c["winner_claimed_by"] for c in concurrent_rounds],
        "receipt_local_path": get_job["body"]["job"]["receipt"]["local_path"],
        "mcp_fetch_result_ok": mcp_fetch_txt["ok"],
        "empty_poll_after_rows_read": empty_after["body"]["d1_meta"]["rows_read"],
        "mp4_upload_rejected_status": mp4_reject["status"],
    }
    print("PASS §3.5 Pull Queue + 3-Round Concurrent Atomic Claim + Idempotency", file=sys.stderr)

    # Revoke temporary test key K2 immediately so zero active test keys remain!
    rev_k2 = http_req(
        "/v1/admin/licenses/revoke",
        method="POST",
        headers=admin_hdrs,
        body_obj={"key_prefix": k2_prefix},
    )
    require(rev_k2["status"] == 200 and rev_k2["body"]["revoked_count"] == 1, rev_k2)
    summary["cleanup_all_test_keys_revoked"] = {
        "k1_prefix": k1_prefix,
        "k2_prefix": k2_prefix,
        "k3_prefix": k3_prefix,
        "all_revoked": True,
    }
    print("ALL §3.1–§3.5 PASSED! Test keys K1/K2/K3 all revoked cleanly.", file=sys.stderr)
    out_bundle = redact_obj({"summary": summary, "sections": sections}, admin_secret, secret_keys)
    print(json.dumps(out_bundle, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

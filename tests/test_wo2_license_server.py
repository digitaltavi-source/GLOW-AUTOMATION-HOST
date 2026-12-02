"""Four-Path (`NORMAL / FAILURE / ADVERSARIAL / RECOVERY`) verification suite
for WO2: GLOW Flow Link License Server (`license_server/`, 100% Python stdlib).

Zero bare `assert` statements (`python3 -O -B` safe).
"""

import ast
import hashlib
import io
import json
import os
import sqlite3
import stat
import subprocess
import sys
import tempfile
import threading
import urllib.error
import urllib.request
from contextlib import redirect_stdout

PACK_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if PACK_ROOT not in sys.path:
    sys.path.insert(0, PACK_ROOT)

from license_server import SERVICE_NAME, VERSION  # noqa: E402
from license_server.cli import main as cli_main  # noqa: E402
from license_server.db import LicenseDB, hash_license_key  # noqa: E402
from license_server.server import (  # noqa: E402
    GRACE_HOURS,
    RateLimiter,
    create_license_server,
    detect_tailscale_ipv4,
    validate_bind_host,
)

STDLIB_ALLOWED_IMPORTS = {
    "argparse",
    "collections",
    "contextlib",
    "datetime",
    "hashlib",
    "http",
    "http.server",
    "ipaddress",
    "json",
    "os",
    "re",
    "secrets",
    "sqlite3",
    "subprocess",
    "sys",
    "threading",
    "time",
}

RESULTS = []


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


def _http_json(url, method="GET", raw_body=None, headers=None):
    hdrs = dict(headers or {})
    if raw_body is not None and "Content-Type" not in hdrs:
        hdrs["Content-Type"] = "application/json; charset=utf-8"
    req = urllib.request.Request(url, data=raw_body, headers=hdrs, method=method)
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return (int(resp.status), json.loads(resp.read().decode("utf-8")))
    except urllib.error.HTTPError as err:
        body_txt = err.read().decode("utf-8", errors="replace")
        return (int(err.code), json.loads(body_txt) if body_txt.strip() else {})


def _run_cli_json(argv):
    buf = io.StringIO()
    with redirect_stdout(buf):
        rc = cli_main(argv)
    out = buf.getvalue().strip()
    return (rc, json.loads(out) if out else None)


# ------------------------------------------------------------------ NORMAL
def t_01_normal_lifecycle_cli_http_and_tailscale_bind():
    # 1. Verify 100% Python stdlib imports and zero bare `assert` across license_server/*.py.
    ls_dir = os.path.join(PACK_ROOT, "license_server")
    py_files = sorted(f for f in os.listdir(ls_dir) if f.endswith(".py"))
    require(len(py_files) == 5, "Expected 5 .py files in license_server: %s" % py_files)
    for fname in py_files:
        fpath = os.path.join(ls_dir, fname)
        src = open(fpath, "r", encoding="utf-8").read()
        tree = ast.parse(src, filename=fpath)
        for node in ast.walk(tree):
            require(
                not isinstance(node, ast.Assert),
                "Phat hien bare assert trong %s" % fpath,
            )
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".")[0]
                    require(
                        top in STDLIB_ALLOWED_IMPORTS,
                        "Non-stdlib import '%s' trong %s" % (alias.name, fpath),
                    )
            elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                top = node.module.split(".")[0]
                require(
                    top in STDLIB_ALLOWED_IMPORTS,
                    "Non-stdlib import '%s' trong %s" % (node.module, fpath),
                )

    # 2. Verify start_license_server.sh syntax, +x mode, and zero rm -rf.
    sh_path = os.path.join(ls_dir, "start_license_server.sh")
    require(os.path.isfile(sh_path) and os.access(sh_path, os.X_OK), sh_path)
    syn = subprocess.run(["bash", "-n", sh_path], capture_output=True, text=True)
    require(syn.returncode == 0, syn.stderr)
    sh_txt = open(sh_path, "r", encoding="utf-8").read()
    require("rm -rf" not in sh_txt, "start_license_server.sh khong duoc dung rm -rf")

    tmp = tempfile.mkdtemp(prefix="glow-wo2-norm-")
    srv = None
    ts_srv = None
    try:
        db_dir = os.path.join(tmp, "sec_data")
        db_path = os.path.join(db_dir, "licenses.db")

        rc_issue, issued = _run_cli_json(
            ["issue", "--label", "tester-01", "--expires", "2030-12-31", "--db", db_path, "--json"]
        )
        require(rc_issue == 0, rc_issue)
        raw_key = issued["key"]
        require(raw_key.startswith("gfl_") and len(raw_key) >= 32, raw_key)
        expected_sha, expected_prefix = hash_license_key(raw_key)
        require(issued["key_sha256"] == expected_sha, issued)
        require(issued["key_prefix"] == expected_prefix, issued)
        require(
            not issued["key_prefix"].startswith("gfl_"),
            "key_prefix phai la 8 ky tu dau cua SHA-256, KHONG phai plaintext!",
        )

        # Verify POSIX modes (0700 parent dir, 0600 db file) and zero plaintext key on disk.
        require(stat.S_IMODE(os.stat(db_dir).st_mode) == 0o700, "Dir phai 0700")
        require(stat.S_IMODE(os.stat(db_path).st_mode) == 0o600, "DB phai 0600")
        raw_db_bytes = open(db_path, "rb").read()
        require(
            raw_key.encode("utf-8") not in raw_db_bytes,
            "TUYET DOI KHONG duoc luu plaintext key trong SQLite!",
        )

        # Start HTTP server on 127.0.0.1:0.
        db = LicenseDB(db_path=db_path)
        srv = create_license_server(host="127.0.0.1", port=0, db=db)
        port = srv.server_address[1]
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()
        base_url = "http://127.0.0.1:%d" % port

        code_h, health = _http_json(base_url + "/health")
        require(
            code_h == 200
            and health == {"ok": True, "service": SERVICE_NAME, "version": VERSION},
            health,
        )

        # Verify valid key across two different machine_ids (observe-only in v0.1.0).
        code_v1, v1 = _http_json(
            base_url + "/v1/license/verify",
            method="POST",
            raw_body=json.dumps(
                {"key": raw_key, "machine_id": "mid_alpha", "version": "0.1.0"}
            ).encode("utf-8"),
        )
        require(
            code_v1 == 200
            and v1
            == {
                "allow": True,
                "reason": "ok",
                "expires": "2030-12-31T23:59:59Z",
                "grace_hours": 24,
            },
            v1,
        )

        code_v2, v2 = _http_json(
            base_url + "/v1/license/verify",
            method="POST",
            raw_body=json.dumps(
                {"key": raw_key, "machine_id": "mid_beta", "version": "0.1.0"}
            ).encode("utf-8"),
        )
        require(code_v2 == 200 and v2["allow"] is True and v2["reason"] == "ok", v2)

        rc_list, listed = _run_cli_json(["list", "--db", db_path, "--json"])
        require(rc_list == 0 and len(listed) == 1, listed)
        require("key" not in listed[0], "list_keys khong duoc tra key goc")
        require(listed[0]["first_machine_id"] == "mid_alpha", listed[0])
        require(listed[0]["last_machine_id"] == "mid_beta", listed[0])

        rc_aud, audits = _run_cli_json(["audit", "--db", db_path, "--json"])
        require(rc_aud == 0 and len(audits) == 2, audits)
        require(all(a["allow"] is True and a["reason"] == "ok" for a in audits), audits)

        # Verify Tailscale CGNAT validator (and live bind if tailscale0 IP is active).
        require(validate_bind_host("100.64.0.1") == "100.64.0.1", "Tailscale CGNAT")
        ts_ip = detect_tailscale_ipv4()
        if ts_ip:
            ts_srv = create_license_server(host=ts_ip, port=0, db=db)
            ts_port = ts_srv.server_address[1]
            ts_th = threading.Thread(target=ts_srv.serve_forever, daemon=True)
            ts_th.start()
            c_ts, h_ts = _http_json("http://%s:%d/health" % (ts_ip, ts_port))
            require(c_ts == 200 and h_ts["ok"] is True, h_ts)

        return "100%% stdlib + 0700/0600 SQLite + 0 plaintext + CLI/HTTP + Tailscale (%s) OK" % (
            ts_ip or "validator-verified"
        )
    finally:
        if ts_srv is not None:
            ts_srv.shutdown()
            ts_srv.server_close()
        if srv is not None:
            srv.shutdown()
            srv.server_close()
        import shutil

        shutil.rmtree(tmp, ignore_errors=True)


# ------------------------------------------------------------------ FAILURE
def t_02_failure_unknown_missing_expired_and_revoked():
    tmp = tempfile.mkdtemp(prefix="glow-wo2-fail-")
    srv = None
    try:
        db_path = os.path.join(tmp, "data", "licenses.db")
        db = LicenseDB(db_path=db_path)
        active_k = db.issue_key("active-user", expires_at="2031-01-01T00:00:00Z")
        expired_k = db.issue_key("expired-user", expires_at="2020-01-01T00:00:00Z")

        srv = create_license_server(
            host="127.0.0.1",
            port=0,
            db=db,
            rate_limiter=RateLimiter(max_requests=50, window_seconds=60.0),
        )
        base_url = "http://127.0.0.1:%d" % srv.server_address[1]
        threading.Thread(target=srv.serve_forever, daemon=True).start()

        # 1. Missing key -> allow=False, reason="missing_key"
        c1, r1 = _http_json(
            base_url + "/v1/license/verify",
            method="POST",
            raw_body=json.dumps({"key": "", "machine_id": "m1"}).encode("utf-8"),
        )
        require(
            c1 == 200
            and r1 == {"allow": False, "reason": "missing_key", "expires": None, "grace_hours": 24},
            r1,
        )

        # 2. Unknown key -> allow=False, reason="unknown", plaintext absent from audit_log
        fake_raw = "gfl_unknown_secret_value_do_not_log_999"
        c2, r2 = _http_json(
            base_url + "/v1/license/verify",
            method="POST",
            raw_body=json.dumps({"key": fake_raw, "machine_id": "m1"}).encode("utf-8"),
        )
        require(
            c2 == 200
            and r2 == {"allow": False, "reason": "unknown", "expires": None, "grace_hours": 24},
            r2,
        )

        # 3. Expired key -> allow=False, reason="expired"
        c3, r3 = _http_json(
            base_url + "/v1/license/verify",
            method="POST",
            raw_body=json.dumps({"key": expired_k["key"], "machine_id": "m1"}).encode("utf-8"),
        )
        require(c3 == 200 and r3["allow"] is False and r3["reason"] == "expired", r3)

        # 4. Active key works before revoke, then IMMEDIATELY fails after CLI revoke!
        c4, r4 = _http_json(
            base_url + "/v1/license/verify",
            method="POST",
            raw_body=json.dumps({"key": active_k["key"], "machine_id": "m1"}).encode("utf-8"),
        )
        require(c4 == 200 and r4["allow"] is True and r4["reason"] == "ok", r4)

        rc_rev, rev_doc = _run_cli_json(
            ["revoke", "--label", "active-user", "--db", db_path, "--json"]
        )
        require(rc_rev == 0 and rev_doc["matched"] == 1, rev_doc)

        c5, r5 = _http_json(
            base_url + "/v1/license/verify",
            method="POST",
            raw_body=json.dumps({"key": active_k["key"], "machine_id": "m1"}).encode("utf-8"),
        )
        require(c5 == 200 and r5["allow"] is False and r5["reason"] == "revoked", r5)

        audits = db.list_audit(limit=20)
        reasons = [a["reason"] for a in audits]
        for expected_reason in ("missing_key", "unknown", "expired", "ok", "revoked"):
            require(expected_reason in reasons, "Thieu audit reason %s: %s" % (expected_reason, reasons))
        raw_db_bytes = open(db_path, "rb").read()
        require(fake_raw.encode("utf-8") not in raw_db_bytes, "Leaked unknown plaintext key!")

        return "missing_key + unknown + expired + immediate CLI revoke + full audit_log OK"
    finally:
        if srv is not None:
            srv.shutdown()
            srv.server_close()
        import shutil

        shutil.rmtree(tmp, ignore_errors=True)


# ------------------------------------------------------------------ ADVERSARIAL
def t_03_adversarial_bind_guard_payload_abuse_and_rate_limit():
    # 1. Fail-closed bind host guard against 0.0.0.0 / :: / LAN / public IPs.
    for unsafe_host in ("0.0.0.0", "::", "8.8.8.8", "192.168.1.10", "example.com"):
        blocked = False
        try:
            validate_bind_host(unsafe_host, allow_unsafe=False)
        except ValueError as exc:
            blocked = "UNSAFE_BIND_HOST_BLOCKED" in str(exc)
        require(blocked, "Phai chan unsafe bind host: %s" % unsafe_host)

    tmp = tempfile.mkdtemp(prefix="glow-wo2-adv-")
    srv = None
    try:
        db_path = os.path.join(tmp, "data", "licenses.db")
        # CLI `serve --host 0.0.0.0` must exit 2 fail-closed without binding!
        err_buf = io.StringIO()
        orig_stderr = sys.stderr
        try:
            sys.stderr = err_buf
            rc_bad_serve = cli_main(["serve", "--host", "0.0.0.0", "--db", db_path])
        finally:
            sys.stderr = orig_stderr
        require(rc_bad_serve == 2 and "UNSAFE_BIND_HOST_BLOCKED" in err_buf.getvalue(), rc_bad_serve)

        db = LicenseDB(db_path=db_path)
        valid_k = db.issue_key("adv-target")

        # 2. Malformed JSON, non-dict JSON, NaN, type confusion, SQLi, and >8KB body.
        srv_inputs = create_license_server(
            host="127.0.0.1",
            port=0,
            db=db,
            rate_limiter=RateLimiter(max_requests=50, window_seconds=60.0),
        )
        url_in = "http://127.0.0.1:%d/v1/license/verify" % srv_inputs.server_address[1]
        threading.Thread(target=srv_inputs.serve_forever, daemon=True).start()
        try:
            for bad_payload in (
                b"{broken_json",
                b'["array_injection"]',
                b'{"key": NaN}',
                b'{"key": 123456}',
                b'{"key": "' + (b"A" * 9000) + b'"}',
            ):
                code_b, body_b = _http_json(url_in, method="POST", raw_body=bad_payload)
                require(
                    code_b == 400
                    and body_b
                    == {
                        "allow": False,
                        "reason": "invalid_request",
                        "expires": None,
                        "grace_hours": 24,
                    },
                    "Expected 400 invalid_request, got %s %s" % (code_b, body_b),
                )

            # SQL injection attempt in key and machine_id -> harmlessly parameterized!
            c_sqli, b_sqli = _http_json(
                url_in,
                method="POST",
                raw_body=json.dumps(
                    {
                        "key": "' OR 1=1; DROP TABLE licenses; --",
                        "machine_id": "m1'); DROP TABLE audit_log; --",
                    }
                ).encode("utf-8"),
            )
            require(c_sqli == 200 and b_sqli["allow"] is False and b_sqli["reason"] == "unknown", b_sqli)
            require(len(db.list_keys()) == 1, "Bang licenses phai nguyen ven sau SQLi")
        finally:
            srv_inputs.shutdown()
            srv_inputs.server_close()

        # 3. Sliding-window RateLimiter: 10 allowed, 11th blocked with HTTP 429 + audit_log!
        clock = [1000.0]
        limiter = RateLimiter(max_requests=10, window_seconds=60.0, clock_fn=lambda: clock[0])
        srv = create_license_server(host="127.0.0.1", port=0, db=db, rate_limiter=limiter)
        url_rl = "http://127.0.0.1:%d/v1/license/verify" % srv.server_address[1]
        threading.Thread(target=srv.serve_forever, daemon=True).start()

        for i in range(10):
            c_ok, b_ok = _http_json(
                url_rl,
                method="POST",
                raw_body=json.dumps({"key": valid_k["key"], "machine_id": "m_rl"}).encode("utf-8"),
            )
            require(c_ok == 200 and b_ok["allow"] is True, "Req %d failed: %s" % (i + 1, b_ok))

        c_429, b_429 = _http_json(
            url_rl,
            method="POST",
            raw_body=json.dumps({"key": valid_k["key"], "machine_id": "m_rl"}).encode("utf-8"),
        )
        require(
            c_429 == 429
            and b_429
            == {
                "allow": False,
                "reason": "rate_limited",
                "expires": None,
                "grace_hours": 24,
            },
            "Req 11 phai bi 429 rate_limited, nhan %s %s" % (c_429, b_429),
        )
        latest_audit = db.list_audit(limit=1)[0]
        require(latest_audit["reason"] == "rate_limited" and latest_audit["allow"] is False, latest_audit)

        return "0.0.0.0 bind blocked + 400 malformed/NaN/>8KB + SQLi safe + 429 rate limit OK"
    finally:
        if srv is not None:
            srv.shutdown()
            srv.server_close()
        import shutil

        shutil.rmtree(tmp, ignore_errors=True)


# ------------------------------------------------------------------ RECOVERY
def t_04_recovery_rate_limit_window_advance_and_key_reissue():
    tmp = tempfile.mkdtemp(prefix="glow-wo2-rec-")
    srv = None
    srv2 = None
    try:
        db_path = os.path.join(tmp, "data", "licenses.db")
        db = LicenseDB(db_path=db_path)
        old_k = db.issue_key("boo-laptop")

        clock = [5000.0]
        limiter = RateLimiter(max_requests=2, window_seconds=60.0, clock_fn=lambda: clock[0])
        srv = create_license_server(host="127.0.0.1", port=0, db=db, rate_limiter=limiter)
        url1 = "http://127.0.0.1:%d/v1/license/verify" % srv.server_address[1]
        threading.Thread(target=srv.serve_forever, daemon=True).start()

        # Exhaust 2-req window -> 429, then advance clock +61s -> recovers to 200 OK!
        for _ in range(2):
            c, _ = _http_json(
                url1,
                method="POST",
                raw_body=json.dumps({"key": old_k["key"], "machine_id": "m_rec"}).encode("utf-8"),
            )
            require(c == 200, c)
        c_lim, _ = _http_json(
            url1,
            method="POST",
            raw_body=json.dumps({"key": old_k["key"], "machine_id": "m_rec"}).encode("utf-8"),
        )
        require(c_lim == 429, c_lim)

        clock[0] += 61.0
        c_rec, b_rec = _http_json(
            url1,
            method="POST",
            raw_body=json.dumps({"key": old_k["key"], "machine_id": "m_rec"}).encode("utf-8"),
        )
        require(c_rec == 200 and b_rec["allow"] is True, b_rec)

        # Revoke compromised key, restart server cleanly on persistent SQLite DB, reissue new key!
        db.revoke_key(key_id=old_k["id"])
        srv.shutdown()
        srv.server_close()
        srv = None

        db_reopened = LicenseDB(db_path=db_path)
        new_k = db_reopened.issue_key("boo-laptop-reissued", expires_at="2032-06-01")
        srv2 = create_license_server(host="127.0.0.1", port=0, db=db_reopened)
        url2 = "http://127.0.0.1:%d/v1/license/verify" % srv2.server_address[1]
        threading.Thread(target=srv2.serve_forever, daemon=True).start()

        c_old, b_old = _http_json(
            url2,
            method="POST",
            raw_body=json.dumps({"key": old_k["key"], "machine_id": "m_rec"}).encode("utf-8"),
        )
        require(c_old == 200 and b_old["allow"] is False and b_old["reason"] == "revoked", b_old)

        c_new, b_new = _http_json(
            url2,
            method="POST",
            raw_body=json.dumps({"key": new_k["key"], "machine_id": "m_rec"}).encode("utf-8"),
        )
        require(c_new == 200 and b_new["allow"] is True and b_new["reason"] == "ok", b_new)
        require(stat.S_IMODE(os.stat(db_path).st_mode) == 0o600, "DB mode 0600 preserved")

        try:
            conn = sqlite3.connect(db_path)
            integrity = conn.execute("PRAGMA integrity_check").fetchone()[0]
            conn.close()
        except sqlite3.Error as exc:
            raise RuntimeError("SQLite integrity error: %s" % exc) from exc
        require(integrity == "ok", integrity)

        return "Rate-limit window recovery + SQLite restart persistence + key reissue OK"
    finally:
        for s in (srv, srv2):
            if s is not None:
                s.shutdown()
                s.server_close()
        import shutil

        shutil.rmtree(tmp, ignore_errors=True)


def t_05_f_fl_01_server_grace_hours_and_default_no_expiry_issue():
    require(GRACE_HOURS == 24, "GRACE_HOURS phai la 24, nhan %r" % (GRACE_HOURS,))
    tmp = tempfile.mkdtemp(prefix="glow-wo2-ffl01-")
    srv = None
    try:
        db_path = os.path.join(tmp, "data", "licenses.db")

        # 1. CLI `issue` without --expires MUST default to expires_at=None (NEVER) with zero warnings!
        rc_j, issued_no_exp = _run_cli_json(
            ["issue", "--label", "boo-no-expiry-json", "--db", db_path, "--json"]
        )
        require(rc_j == 0 and issued_no_exp["expires_at"] is None, issued_no_exp)

        human_buf = io.StringIO()
        with redirect_stdout(human_buf):
            rc_h = cli_main(["issue", "--label", "boo-no-expiry-human", "--db", db_path])
        human_txt = human_buf.getvalue()
        require(rc_h == 0 and "Expires At  : NEVER" in human_txt, human_txt)
        require("warning" not in human_txt.lower(), human_txt)

        db = LicenseDB(db_path=db_path)
        exp_key = db.issue_key("boo-expired-ffl01", expires_at="2020-01-01T00:00:00Z")
        rev_key = db.issue_key("boo-revoked-ffl01")
        db.revoke_key(key_id=rev_key["id"])

        srv = create_license_server(
            host="127.0.0.1",
            port=0,
            db=db,
            rate_limiter=RateLimiter(50, 60.0),
        )
        url = "http://127.0.0.1:%d/v1/license/verify" % srv.server_address[1]
        threading.Thread(target=srv.serve_forever, daemon=True).start()

        # 2. Verify `grace_hours: 24` on allow=True AND all allow=False outcomes!
        cases = [
            (issued_no_exp["key"], True, "ok", None),
            ("", False, "missing_key", None),
            ("gfl_unknown_ffl01_probe_key", False, "unknown", None),
            (exp_key["key"], False, "expired", "2020-01-01T00:00:00Z"),
            (rev_key["key"], False, "revoked", None),
        ]
        for raw_k, exp_allow, exp_reason, exp_expires in cases:
            code, resp = _http_json(
                url,
                method="POST",
                raw_body=json.dumps({"key": raw_k, "machine_id": "mid_ffl01"}).encode("utf-8"),
            )
            require(code == 200, "Expected 200 for %s, got %d" % (exp_reason, code))
            require(resp.get("allow") is exp_allow, resp)
            require(resp.get("reason") == exp_reason, resp)
            require(resp.get("expires") == exp_expires, resp)
            require(resp.get("grace_hours") == 24, "Thieu grace_hours=24: %s" % resp)

        return "GRACE_HOURS=24 on allow & all deny responses + default no-expiry issue OK"
    finally:
        if srv is not None:
            srv.shutdown()
            srv.server_close()
        import shutil

        shutil.rmtree(tmp, ignore_errors=True)


def main():
    print("WO2 — GLOW Flow Link License Server v%s Four-Path Suite" % VERSION)
    print("-" * 72)
    check(
        "NORMAL: 100% stdlib + 0700/0600 SQLite + CLI/HTTP verify + Tailscale bind",
        t_01_normal_lifecycle_cli_http_and_tailscale_bind,
    )
    check(
        "FAILURE: missing/unknown/expired keys + immediate CLI revocation + audit_log",
        t_02_failure_unknown_missing_expired_and_revoked,
    )
    check(
        "ADVERSARIAL: 0.0.0.0 bind blocked + 400 malformed/>8KB + SQLi + 429 rate limit",
        t_03_adversarial_bind_guard_payload_abuse_and_rate_limit,
    )
    check(
        "RECOVERY: rate-limit window recovery + restart persistence + key reissue",
        t_04_recovery_rate_limit_window_advance_and_key_reissue,
    )
    check(
        "F-FL-01: server grace_hours=24 on allow/deny + CLI issue default no-expiry",
        t_05_f_fl_01_server_grace_hours_and_default_no_expiry_issue,
    )
    print("-" * 72)
    passed = sum(1 for _n, ok, _d in RESULTS if ok)
    total = len(RESULTS)
    print("Ket qua WO2: %d/%d PASS" % (passed, total))
    return 0 if passed == total else 1


if __name__ == "__main__":
    raise SystemExit(main())

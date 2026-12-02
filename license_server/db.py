"""SQLite storage & cryptographic SHA-256 license verification engine (100% stdlib).

Security & Privacy Invariants:
- Plaintext license keys (`gfl_<token>`) are NEVER persisted to SQLite or logs.
- Only `key_sha256` (full 64-hex SHA-256) and `key_prefix` (first 8 hex chars of
  `key_sha256`, NEVER plaintext prefix) are stored.
- Database directory permissions are locked to `0700` and SQLite database files
  to `0600` on POSIX hosts.
- Every verification attempt (allow or deny) writes an immutable row to `audit_log`.
- `first_machine_id` and `last_machine_id` are observe-only telemetry in v0.1.0
  (changing `machine_id` does not lock out a valid key).
"""

from datetime import datetime, timezone
import hashlib
import os
import re
import secrets
import sqlite3
import threading
import time

SAFE_LABEL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:@ -]{0,127}$")


def utcnow_iso(epoch_seconds=None):
    if epoch_seconds is None:
        dt = datetime.now(timezone.utc)
    else:
        dt = datetime.fromtimestamp(float(epoch_seconds), tz=timezone.utc)
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_iso8601_utc(value):
    """Parse ISO-8601 UTC string (or YYYY-MM-DD) -> (epoch_float, canonical_iso_z)."""
    if value is None:
        return (None, None)
    raw = str(value).strip()
    if not raw:
        return (None, None)
    if re.match(r"^\d{4}-\d{2}-\d{2}$", raw):
        raw = raw + "T23:59:59Z"
    norm = raw[:-1] + "+00:00" if raw.endswith(("Z", "z")) else raw
    dt = datetime.fromisoformat(norm)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    else:
        dt = dt.astimezone(timezone.utc)
    epoch = dt.timestamp()
    canonical = dt.strftime("%Y-%m-%dT%H:%M:%SZ")
    return (epoch, canonical)


def hash_license_key(raw_key):
    """Return (key_sha256, sha256_prefix8) for a raw key string."""
    digest = hashlib.sha256(str(raw_key).encode("utf-8")).hexdigest()
    return (digest, digest[:8])


def _enforce_posix_mode(path, mode):
    if os.name != "nt" and os.path.exists(path):
        try:
            os.chmod(path, mode)
        except OSError:
            pass


def default_db_path():
    env_override = os.environ.get("GLOW_LICENSE_DB", "").strip()
    if env_override:
        return os.path.abspath(os.path.expanduser(env_override))
    pkg_dir = os.path.dirname(os.path.abspath(__file__))
    return os.path.join(pkg_dir, "data", "licenses.db")


class LicenseDB:
    """Thread-safe SQLite store for SHA-256 hashed license keys and audit trail."""

    SCHEMA_SQL = """
    CREATE TABLE IF NOT EXISTS licenses (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        key_sha256 TEXT UNIQUE NOT NULL,
        key_prefix TEXT NOT NULL,
        label TEXT NOT NULL,
        issued_at TEXT NOT NULL,
        expires_at TEXT,
        revoked INTEGER NOT NULL DEFAULT 0,
        revoked_at TEXT,
        first_machine_id TEXT,
        last_machine_id TEXT,
        last_seen_at TEXT
    );
    CREATE INDEX IF NOT EXISTS idx_licenses_label ON licenses(label);
    CREATE INDEX IF NOT EXISTS idx_licenses_prefix ON licenses(key_prefix);

    CREATE TABLE IF NOT EXISTS audit_log (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        ts TEXT NOT NULL,
        ip TEXT NOT NULL,
        allow INTEGER NOT NULL,
        reason TEXT NOT NULL,
        label TEXT,
        key_sha256_prefix TEXT,
        machine_id TEXT,
        client_version TEXT
    );
    CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit_log(ts);
    CREATE INDEX IF NOT EXISTS idx_audit_label ON audit_log(label);
    """

    def __init__(self, db_path=None):
        self.db_path = os.path.abspath(db_path or default_db_path())
        self._lock = threading.RLock()
        self._init_storage()

    def _init_storage(self):
        parent = os.path.dirname(self.db_path)
        os.makedirs(parent, mode=0o700, exist_ok=True)
        _enforce_posix_mode(parent, 0o700)
        if not os.path.exists(self.db_path):
            fd = os.open(
                self.db_path,
                os.O_CREAT | os.O_RDWR,
                0o600,
            )
            os.close(fd)
        _enforce_posix_mode(self.db_path, 0o600)
        with self._connect() as conn:
            conn.executescript(self.SCHEMA_SQL)
        self._harden_db_files()

    def _harden_db_files(self):
        for suffix in ("", "-wal", "-shm", "-journal"):
            candidate = self.db_path + suffix
            if os.path.exists(candidate):
                _enforce_posix_mode(candidate, 0o600)

    def _connect(self):
        conn = sqlite3.connect(self.db_path, timeout=10.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout = 5000")
        conn.execute("PRAGMA foreign_keys = ON")
        return conn

    def issue_key(self, label, expires_at=None):
        """Generate `gfl_<token_urlsafe(24)>`, store ONLY SHA-256, return plaintext ONCE."""
        clean_label = str(label or "").strip()
        if not clean_label or not SAFE_LABEL_RE.match(clean_label):
            raise ValueError(
                "Label khong hop le (chi cho phep chu, so, khoang trang, ._:@-, 1..128 ky tu)."
            )
        _exp_epoch, canonical_expires = parse_iso8601_utc(expires_at)
        raw_key = "gfl_" + secrets.token_urlsafe(24)
        key_sha256, key_prefix = hash_license_key(raw_key)
        issued_at = utcnow_iso()

        with self._lock:
            with self._connect() as conn:
                cur = conn.execute(
                    """
                    INSERT INTO licenses (
                        key_sha256, key_prefix, label, issued_at, expires_at, revoked
                    ) VALUES (?, ?, ?, ?, ?, 0)
                    """,
                    (key_sha256, key_prefix, clean_label, issued_at, canonical_expires),
                )
                row_id = int(cur.lastrowid)
            self._harden_db_files()

        return {
            "id": row_id,
            "key": raw_key,
            "key_sha256": key_sha256,
            "key_prefix": key_prefix,
            "label": clean_label,
            "issued_at": issued_at,
            "expires_at": canonical_expires,
        }

    def revoke_key(self, label=None, key_id=None, key_hash_prefix=None):
        """Revoke matching license row(s) by label, numeric id, or SHA-256 prefix."""
        clauses = []
        params = []
        if key_id is not None:
            clauses.append("id = ?")
            params.append(int(key_id))
        if label is not None and str(label).strip():
            clauses.append("label = ?")
            params.append(str(label).strip())
        if key_hash_prefix is not None and str(key_hash_prefix).strip():
            prefix = str(key_hash_prefix).strip().lower()
            if not re.match(r"^[0-9a-f]{6,64}$", prefix):
                raise ValueError(
                    "key_hash_prefix phai la 6..64 ky tu hex SHA-256 (khong dung plaintext key)."
                )
            clauses.append("key_sha256 LIKE ?")
            params.append(prefix + "%")
        if not clauses:
            raise ValueError(
                "Phai chi dinh it nhat 1 tieu chi thu hoi: label, key_id, hoac key_hash_prefix."
            )

        where_sql = " AND ".join(clauses)
        revoked_ts = utcnow_iso()
        with self._lock:
            with self._connect() as conn:
                rows = conn.execute(
                    "SELECT id, key_prefix, label, revoked, revoked_at FROM licenses WHERE "
                    + where_sql,
                    tuple(params),
                ).fetchall()
                if not rows:
                    return {"matched": 0, "revoked_ids": [], "revoked_at": revoked_ts}
                conn.execute(
                    "UPDATE licenses SET revoked = 1, "
                    "revoked_at = COALESCE(revoked_at, ?) WHERE " + where_sql,
                    tuple([revoked_ts] + params),
                )
            self._harden_db_files()
        return {
            "matched": len(rows),
            "revoked_ids": [int(r["id"]) for r in rows],
            "labels": sorted({str(r["label"]) for r in rows}),
            "revoked_at": revoked_ts,
        }

    def list_keys(self):
        with self._lock:
            with self._connect() as conn:
                rows = conn.execute(
                    """
                    SELECT id, key_sha256, key_prefix, label, issued_at, expires_at,
                           revoked, revoked_at, first_machine_id, last_machine_id, last_seen_at
                    FROM licenses
                    ORDER BY id ASC
                    """
                ).fetchall()
        out = []
        for row in rows:
            item = dict(row)
            item["revoked"] = bool(item["revoked"])
            out.append(item)
        return out

    def record_audit(
        self,
        ip,
        allow,
        reason,
        label=None,
        key_sha256_prefix=None,
        machine_id=None,
        client_version="",
        now_epoch=None,
    ):
        ts = utcnow_iso(now_epoch)
        clean_ip = str(ip or "unknown")[:128]
        clean_reason = str(reason or "unknown")[:64]
        clean_label = str(label)[:128] if label else None
        clean_prefix = str(key_sha256_prefix)[:16] if key_sha256_prefix else None
        clean_mid = str(machine_id)[:128] if machine_id else None
        clean_ver = str(client_version or "")[:64]

        with self._lock:
            with self._connect() as conn:
                conn.execute(
                    """
                    INSERT INTO audit_log (
                        ts, ip, allow, reason, label,
                        key_sha256_prefix, machine_id, client_version
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        ts,
                        clean_ip,
                        1 if allow else 0,
                        clean_reason,
                        clean_label,
                        clean_prefix,
                        clean_mid,
                        clean_ver,
                    ),
                )
            self._harden_db_files()

    def list_audit(self, limit=50, label=None):
        lim = max(1, min(int(limit or 50), 1000))
        with self._lock:
            with self._connect() as conn:
                if label is not None and str(label).strip():
                    rows = conn.execute(
                        """
                        SELECT id, ts, ip, allow, reason, label,
                               key_sha256_prefix, machine_id, client_version
                        FROM audit_log
                        WHERE label = ?
                        ORDER BY id DESC
                        LIMIT ?
                        """,
                        (str(label).strip(), lim),
                    ).fetchall()
                else:
                    rows = conn.execute(
                        """
                        SELECT id, ts, ip, allow, reason, label,
                               key_sha256_prefix, machine_id, client_version
                        FROM audit_log
                        ORDER BY id DESC
                        LIMIT ?
                        """,
                        (lim,),
                    ).fetchall()
        out = []
        for row in rows:
            item = dict(row)
            item["allow"] = bool(item["allow"])
            out.append(item)
        return out

    def verify_key(
        self,
        raw_key,
        machine_id="",
        ip="127.0.0.1",
        client_version="",
        now_epoch=None,
    ):
        """Verify raw key against SHA-256 DB, update observe-only machine telemetry,
        and ALWAYS record an `audit_log` row."""
        now_ts = float(time.time() if now_epoch is None else now_epoch)
        seen_iso = utcnow_iso(now_ts)
        clean_mid = str(machine_id or "").strip()[:128]
        clean_ver = str(client_version or "").strip()[:64]
        clean_ip = str(ip or "unknown").strip()[:128]

        if not isinstance(raw_key, str) or not raw_key.strip():
            self.record_audit(
                ip=clean_ip,
                allow=False,
                reason="missing_key",
                label=None,
                key_sha256_prefix=None,
                machine_id=clean_mid or None,
                client_version=clean_ver,
                now_epoch=now_ts,
            )
            return {"allow": False, "reason": "missing_key", "expires": None}

        key_sha256, key_prefix = hash_license_key(raw_key.strip())

        with self._lock:
            with self._connect() as conn:
                row = conn.execute(
                    """
                    SELECT id, key_sha256, key_prefix, label, expires_at,
                           revoked, first_machine_id
                    FROM licenses
                    WHERE key_sha256 = ?
                    """,
                    (key_sha256,),
                ).fetchone()

                if row is None:
                    conn.execute(
                        """
                        INSERT INTO audit_log (
                            ts, ip, allow, reason, label,
                            key_sha256_prefix, machine_id, client_version
                        ) VALUES (?, ?, 0, 'unknown', NULL, ?, ?, ?)
                        """,
                        (seen_iso, clean_ip, key_prefix, clean_mid or None, clean_ver),
                    )
                    return {"allow": False, "reason": "unknown", "expires": None}

                # Observe-only machine telemetry (never locks out on machine change in v0.1.0).
                if clean_mid:
                    conn.execute(
                        """
                        UPDATE licenses
                        SET first_machine_id = COALESCE(first_machine_id, ?),
                            last_machine_id = ?,
                            last_seen_at = ?
                        WHERE id = ?
                        """,
                        (clean_mid, clean_mid, seen_iso, int(row["id"])),
                    )
                else:
                    conn.execute(
                        "UPDATE licenses SET last_seen_at = ? WHERE id = ?",
                        (seen_iso, int(row["id"])),
                    )

                label = str(row["label"])
                expires_at = row["expires_at"]
                is_revoked = bool(row["revoked"])

                if is_revoked:
                    allow = False
                    reason = "revoked"
                elif expires_at:
                    exp_epoch, _ = parse_iso8601_utc(expires_at)
                    if exp_epoch is not None and exp_epoch <= now_ts:
                        allow = False
                        reason = "expired"
                    else:
                        allow = True
                        reason = "ok"
                else:
                    allow = True
                    reason = "ok"

                conn.execute(
                    """
                    INSERT INTO audit_log (
                        ts, ip, allow, reason, label,
                        key_sha256_prefix, machine_id, client_version
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        seen_iso,
                        clean_ip,
                        1 if allow else 0,
                        reason,
                        label,
                        key_prefix,
                        clean_mid or None,
                        clean_ver,
                    ),
                )
            self._harden_db_files()

        return {
            "allow": allow,
            "reason": reason,
            "expires": expires_at,
        }

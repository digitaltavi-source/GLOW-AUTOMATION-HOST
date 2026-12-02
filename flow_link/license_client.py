"""Fail-closed License Client with server-authoritative 24h SHA-256 offline grace cache.

Invariants (`F-FL-01` Server-Authoritative Grace):
- Offline grace (`GRACE_HOURS = 24`) is strictly server-authoritative or hardcoded fallback:
  client NEVER reads `grace_hours` from `config.json` or `config.local.json`!
- Missing `license.key` or `license.server_url` -> fail-closed `DENY`.
- Server returns `allow=True` -> atomically persists `data/license_cache.json` (`0600`)
  storing ONLY `key_sha256` (NEVER plaintext key), `last_allow_epoch`, `last_allow_utc`,
  `expires`, `grace_hours` (from server `200` response or `GRACE_HOURS = 24`), and
  `server_url` -> `status="ALLOW"`.
- Server explicitly returns `allow=False` (`revoked`, `unknown`, `expired`,
  `rate_limited`, `invalid_request`, HTTP `4xx`) -> IMMEDIATELY deletes
  `data/license_cache.json` so revoked/expired keys can NEVER abuse the 24h
  offline grace window -> `status="DENY"`.
- Server unreachable / network timeout -> allows ONLY when `data/license_cache.json`
  exists, `cached["key_sha256"] == sha256(key)`, `-60 <= (now - last_allow_epoch) <= grace_hours*3600`
  (using `cached["grace_hours"]` from server or hardcoded `GRACE_HOURS = 24`),
  and cached `expires` (if present) is still in the future -> `status="UNREACHABLE_GRACE"`;
  otherwise fail-closed `status="DENY", reason="unreachable_grace_expired"`.
"""

from datetime import datetime, timezone
import hashlib
import json
import math
import os
import platform
import socket
import time
import urllib.error
import urllib.request
import uuid

from . import VERSION
from .config import resolve_path
from .core_bridge import atomic_write_json

GRACE_HOURS = 24


def _utcnow_iso(epoch_seconds=None):
    if epoch_seconds is None:
        dt = datetime.now(timezone.utc)
    else:
        dt = datetime.fromtimestamp(float(epoch_seconds), tz=timezone.utc)
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_iso_epoch(value):
    if value is None:
        return None
    raw = str(value).strip()
    if not raw:
        return None
    norm = raw[:-1] + "+00:00" if raw.endswith(("Z", "z")) else raw
    dt = datetime.fromisoformat(norm)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    else:
        dt = dt.astimezone(timezone.utc)
    return dt.timestamp()


def _parse_server_grace_hours(value):
    """Parse positive finite numeric `grace_hours` from server response/cache, else None."""
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        fval = float(value)
        if math.isfinite(fval) and fval > 0.0:
            return fval
    return None


def _sha256_hex(text):
    return hashlib.sha256(str(text).encode("utf-8")).hexdigest()


def compute_machine_id():
    """Compute deterministic non-PII SHA-256 machine fingerprint."""
    override = os.environ.get("GLOW_FLOW_LINK_MACHINE_ID", "").strip()
    if override:
        return _sha256_hex("gfl-mid-override-v1|" + override)

    seed_parts = [platform.system(), platform.machine()]
    os_mid = ""
    if os.name == "nt":
        try:
            import winreg  # pylint: disable=import-outside-toplevel

            with winreg.OpenKey(
                winreg.HKEY_LOCAL_MACHINE,
                r"SOFTWARE\Microsoft\Cryptography",
            ) as reg_key:
                val, _ = winreg.QueryValueEx(reg_key, "MachineGuid")
                if val:
                    os_mid = str(val).strip()
        except Exception:
            os_mid = ""
    else:
        for mid_path in ("/etc/machine-id", "/var/lib/dbus/machine-id"):
            if os.path.isfile(mid_path):
                try:
                    with open(mid_path, "r", encoding="utf-8") as fh:
                        txt = fh.read().strip()
                    if txt:
                        os_mid = txt
                        break
                except OSError:
                    pass

    if os_mid:
        seed_parts.append(os_mid)
    else:
        seed_parts.append(str(uuid.getnode()))
    return _sha256_hex("gfl-mid-v1|" + "|".join(seed_parts))


class LicenseDecision:
    """Structured immutable-style license verification verdict."""

    def __init__(
        self,
        allow,
        status,
        reason,
        message,
        expires=None,
        context="startup",
        checked_at_utc=None,
        grace_remaining_seconds=None,
    ):
        self.allow = bool(allow)
        self.status = str(status)
        self.reason = str(reason)
        self.message = str(message)
        self.expires = expires
        self.context = str(context)
        self.checked_at_utc = checked_at_utc or _utcnow_iso()
        self.grace_remaining_seconds = grace_remaining_seconds

    def to_dict(self):
        return {
            "allow": self.allow,
            "status": self.status,
            "reason": self.reason,
            "message": self.message,
            "expires": self.expires,
            "context": self.context,
            "checked_at_utc": self.checked_at_utc,
            "grace_remaining_seconds": self.grace_remaining_seconds,
        }

    def __getitem__(self, item):
        return self.to_dict()[item]

    def get(self, item, default=None):
        return self.to_dict().get(item, default)


class LicenseClient:
    """HTTP + server-authoritative 24h SHA-256 offline-grace license verifier."""

    def __init__(self, cfg, cache_path=None, opener=None, machine_id=None):
        self.cfg = cfg
        data_dir = resolve_path(cfg, cfg.get("data_dir", "data"))
        self.cache_path = os.path.abspath(
            cache_path or os.path.join(data_dir, "license_cache.json")
        )
        self._opener = opener or urllib.request.urlopen
        self.machine_id = machine_id or compute_machine_id()
        self.last_decision = None

    def clear_cache(self):
        """Delete `license_cache.json` immediately on explicit server deny."""
        if os.path.exists(self.cache_path):
            try:
                os.unlink(self.cache_path)
            except OSError:
                pass

    def _write_allow_cache(self, key_sha256, server_url, expires, grace_hours, now_ts):
        parent = os.path.dirname(self.cache_path)
        os.makedirs(parent, mode=0o700, exist_ok=True)
        if os.name != "nt":
            try:
                os.chmod(parent, 0o700)
            except OSError:
                pass
        payload = {
            "expires": expires,
            "grace_hours": float(grace_hours),
            "key_sha256": key_sha256,
            "last_allow_epoch": float(now_ts),
            "last_allow_utc": _utcnow_iso(now_ts),
            "server_url": server_url,
        }
        atomic_write_json(self.cache_path, payload, mode=0o600)

    def _evaluate_offline_grace(self, key_sha256, now_ts, context):
        checked_iso = _utcnow_iso(now_ts)
        if not os.path.isfile(self.cache_path):
            return LicenseDecision(
                allow=False,
                status="DENY",
                reason="unreachable_grace_expired",
                message=(
                    "Không kết nối được License Server và chưa có cache xác thực hợp lệ "
                    "— cần kết nối mạng ít nhất 1 lần hoặc liên hệ Bòo."
                ),
                context=context,
                checked_at_utc=checked_iso,
            )
        try:
            with open(self.cache_path, "r", encoding="utf-8") as fh:
                cached = json.load(fh)
        except (OSError, ValueError):
            return LicenseDecision(
                allow=False,
                status="DENY",
                reason="unreachable_grace_expired",
                message="Cache license bị hỏng khi mất kết nối server — liên hệ Bòo.",
                context=context,
                checked_at_utc=checked_iso,
            )

        if not isinstance(cached, dict) or cached.get("key_sha256") != key_sha256:
            return LicenseDecision(
                allow=False,
                status="DENY",
                reason="unreachable_grace_expired",
                message=(
                    "License key đã đổi nhưng không kết nối được License Server "
                    "— liên hệ Bòo."
                ),
                context=context,
                checked_at_utc=checked_iso,
            )

        try:
            last_allow_epoch = float(cached["last_allow_epoch"])
        except (KeyError, TypeError, ValueError):
            return LicenseDecision(
                allow=False,
                status="DENY",
                reason="unreachable_grace_expired",
                message="Cache license thiếu mốc thời gian hợp lệ — liên hệ Bòo.",
                context=context,
                checked_at_utc=checked_iso,
            )

        cached_expires = cached.get("expires")
        if cached_expires:
            try:
                exp_epoch = _parse_iso_epoch(cached_expires)
            except ValueError:
                exp_epoch = 0.0
            if exp_epoch is not None and exp_epoch <= now_ts:
                self.clear_cache()
                return LicenseDecision(
                    allow=False,
                    status="DENY",
                    reason="expired",
                    message="License đã hết hạn — liên hệ Bòo.",
                    expires=cached_expires,
                    context=context,
                    checked_at_utc=checked_iso,
                )

        # F-FL-01: Strictly server-cached grace_hours or hardcoded GRACE_HOURS (24).
        # Any `grace_hours` inside user config.json / config.local.json is ignored.
        cached_grace = _parse_server_grace_hours(cached.get("grace_hours"))
        effective_grace = cached_grace if cached_grace is not None else float(GRACE_HOURS)
        grace_sec = effective_grace * 3600.0
        elapsed = now_ts - last_allow_epoch
        if elapsed < -60.0 or elapsed > grace_sec:
            display_grace = (
                int(effective_grace)
                if effective_grace.is_integer()
                else effective_grace
            )
            return LicenseDecision(
                allow=False,
                status="DENY",
                reason="unreachable_grace_expired",
                message=(
                    "Không kết nối được License Server quá %s giờ offline grace "
                    "— hãy kiểm tra mạng/Tailscale hoặc liên hệ Bòo."
                    % display_grace
                ),
                expires=cached_expires,
                context=context,
                checked_at_utc=checked_iso,
                grace_remaining_seconds=0,
            )

        remaining = max(0, int(round(grace_sec - max(0.0, elapsed))))
        return LicenseDecision(
            allow=True,
            status="UNREACHABLE_GRACE",
            reason="unreachable_grace_active",
            message=(
                "License Server tạm thời không phản hồi — đang dùng chế độ offline "
                "grace (còn %d giây)." % remaining
            ),
            expires=cached_expires,
            context=context,
            checked_at_utc=checked_iso,
            grace_remaining_seconds=remaining,
        )

    def verify(self, context="startup", now_ts=None):
        """Verify license against server or bounded server-authoritative grace cache."""
        now = float(time.time() if now_ts is None else now_ts)
        checked_iso = _utcnow_iso(now)
        lic_cfg = (self.cfg.get("license") or {}) if isinstance(self.cfg, dict) else {}

        raw_key = str(lic_cfg.get("key") or "").strip()
        if not raw_key:
            decision = LicenseDecision(
                allow=False,
                status="DENY",
                reason="missing_key",
                message="License không hợp lệ / chưa cấu hình license key — liên hệ Bòo.",
                context=context,
                checked_at_utc=checked_iso,
            )
            self.last_decision = decision
            return decision

        server_url = str(lic_cfg.get("server_url") or "").strip().rstrip("/")
        if not (server_url.startswith("http://") or server_url.startswith("https://")):
            decision = LicenseDecision(
                allow=False,
                status="DENY",
                reason="missing_server_url",
                message="Chưa cấu hình license.server_url hợp lệ — liên hệ Bòo.",
                context=context,
                checked_at_utc=checked_iso,
            )
            self.last_decision = decision
            return decision

        key_sha256 = _sha256_hex(raw_key)
        timeout_sec = float(lic_cfg.get("verify_timeout_seconds", 10) or 10)
        verify_url = server_url + "/v1/license/verify"
        req_body = json.dumps(
            {
                "key": raw_key,
                "machine_id": self.machine_id,
                "version": VERSION,
            }
        ).encode("utf-8")
        req = urllib.request.Request(
            verify_url,
            data=req_body,
            headers={
                "Content-Type": "application/json; charset=utf-8",
                "Accept": "application/json",
                "User-Agent": "glow-flow-link/%s" % VERSION,
            },
            method="POST",
        )

        try:
            with self._opener(req, timeout=timeout_sec) as resp:
                status_code = int(resp.status)
                raw_resp = resp.read(16384).decode("utf-8", errors="replace")
        except urllib.error.HTTPError as http_err:
            err_code = int(http_err.code)
            err_body = ""
            try:
                err_body = http_err.read(16384).decode("utf-8", errors="replace")
            except Exception:
                err_body = ""
            if 400 <= err_code < 500:
                reason = "rate_limited" if err_code == 429 else "invalid_request"
                try:
                    parsed_err = json.loads(err_body)
                    if isinstance(parsed_err, dict) and parsed_err.get("reason"):
                        reason = str(parsed_err["reason"])
                except ValueError:
                    pass
                self.clear_cache()
                decision = LicenseDecision(
                    allow=False,
                    status="DENY",
                    reason=reason,
                    message="License không hợp lệ / đã bị thu hồi — liên hệ Bòo (%s)." % reason,
                    context=context,
                    checked_at_utc=checked_iso,
                )
                self.last_decision = decision
                return decision
            decision = self._evaluate_offline_grace(
                key_sha256=key_sha256,
                now_ts=now,
                context=context,
            )
            self.last_decision = decision
            return decision
        except (urllib.error.URLError, TimeoutError, socket.timeout, OSError):
            decision = self._evaluate_offline_grace(
                key_sha256=key_sha256,
                now_ts=now,
                context=context,
            )
            self.last_decision = decision
            return decision

        try:
            payload = json.loads(raw_resp)
        except ValueError:
            payload = None

        if status_code != 200 or not isinstance(payload, dict):
            decision = self._evaluate_offline_grace(
                key_sha256=key_sha256,
                now_ts=now,
                context=context,
            )
            self.last_decision = decision
            return decision

        if payload.get("allow") is True:
            expires = payload.get("expires")
            server_grace = _parse_server_grace_hours(payload.get("grace_hours"))
            effective_grace = (
                server_grace if server_grace is not None else float(GRACE_HOURS)
            )
            self._write_allow_cache(
                key_sha256=key_sha256,
                server_url=server_url,
                expires=expires,
                grace_hours=effective_grace,
                now_ts=now,
            )
            decision = LicenseDecision(
                allow=True,
                status="ALLOW",
                reason=str(payload.get("reason") or "ok"),
                message="License hợp lệ.",
                expires=expires,
                context=context,
                checked_at_utc=checked_iso,
            )
            self.last_decision = decision
            return decision

        # Explicit server denial (revoked | unknown | expired | missing_key):
        # wipe offline cache immediately so grace window CANNOT be abused.
        reason = str(payload.get("reason") or "denied")
        self.clear_cache()
        decision = LicenseDecision(
            allow=False,
            status="DENY",
            reason=reason,
            message="License không hợp lệ / đã bị thu hồi — liên hệ Bòo (%s)." % reason,
            expires=payload.get("expires"),
            context=context,
            checked_at_utc=checked_iso,
        )
        self.last_decision = decision
        return decision

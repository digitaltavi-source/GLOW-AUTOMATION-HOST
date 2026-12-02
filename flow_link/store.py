"""Thin VF-001 / VF-003 Job Store & Receipt Engine for GLOW Flow Link v0.1.0.

Seam & Truth Guard Alignment (`GLOW_OS_FACTORY_DISPATCH_SOVEREIGN_VAULT_SEAM_V1`):
- `owns_factory_flow = False`, `grants_action_authority = False`.
- `job_id` strictly validated against `VF-001` (`^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$`).
- Frame inputs (`start_frame_path`, `end_frame_path`, `reference_images`) reject
  path traversal (`..`), null bytes, symlinks, directories, and empty/missing files.
- `is_synthetic_fallback = False` (synthetic fallback clips `smptebars` / `testsrc2` /
  `aevalsrc` are rejected fail-closed).
- Failed/cancelled/interrupted jobs NEVER receive `"DONE"` or `"READY"`, and clean
  all `.partial*` artifacts inside `<data_dir>/jobs/<job_id>/` (`ROLLED_BACK_CLEANLY`
  or `CONFIRMED_NO_EFFECT`).
"""

from datetime import datetime, timezone
import hashlib
import json
import os
import re
import secrets
import threading

from . import PROVIDER_ID, VERSION
from .config import collect_secrets, redact, resolve_path
from .core_bridge import ToolError, atomic_write_json

VF001_SAFE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$")
SEAM_SCHEMA_ID = "GLOW_OS_FACTORY_DISPATCH_SOVEREIGN_VAULT_SEAM_V1"
SEAM_CONTRACT_VERSION = "0.3.0-round0b"
SYNTHETIC_MARKERS = ("smptebars", "testsrc2", "aevalsrc")


def utcnow_iso():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def validate_safe_job_id(job_id):
    """Enforce `VF-001` safe identifier pattern."""
    text = str(job_id or "")
    if not VF001_SAFE_ID_RE.match(text):
        raise ValueError(
            "VF001_UNSAFE_JOB_ID: job_id khong hop le (%r) — chi cho phep "
            "^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$." % (job_id,)
        )
    return text


def generate_job_id():
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    return "gfl_%s_%s" % (stamp, secrets.token_hex(4))


def sha256_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _check_no_symlink_chain(abs_target):
    """Reject symlinks at target or any ancestor component."""
    cur = abs_target
    visited = set()
    while cur and cur not in visited:
        visited.add(cur)
        if os.path.lexists(cur) and os.path.islink(cur):
            raise ToolError(
                "UNSUPPORTED_FIELD",
                "UNSAFE_FRAME_SYMLINK_BLOCKED: khong cho phep symlink cho anh frame (%s)."
                % abs_target,
            )
        parent = os.path.dirname(cur)
        if parent == cur:
            break
        cur = parent


def validate_frame_file_path(raw_path, field_name="frame_path"):
    """Validate optional start/end/reference frame image path fail-closed."""
    if not isinstance(raw_path, str) or not raw_path.strip():
        raise ToolError(
            "UNSUPPORTED_FIELD",
            "Truong '%s' khong hop le (phai la duong dan file khac rong)." % field_name,
        )
    if "\x00" in raw_path:
        raise ToolError(
            "UNSUPPORTED_FIELD",
            "UNSAFE_FRAME_PATH_NULL_BYTE: '%s' chua ky tu null." % field_name,
        )
    normalized_slashes = raw_path.replace("\\", "/")
    if ".." in [seg for seg in normalized_slashes.split("/") if seg]:
        raise ToolError(
            "UNSUPPORTED_FIELD",
            "UNSAFE_FRAME_PATH_TRAVERSAL: tu choi '..' trong '%s'." % field_name,
        )
    expanded = os.path.expanduser(raw_path.strip())
    abs_path = os.path.abspath(expanded)
    _check_no_symlink_chain(abs_path)
    if not os.path.isfile(abs_path):
        raise ToolError(
            "UNSUPPORTED_FIELD",
            "FRAME_FILE_NOT_FOUND: file '%s' khong ton tai (%s)." % (field_name, abs_path),
        )
    if os.path.getsize(abs_path) <= 0:
        raise ToolError(
            "UNSUPPORTED_FIELD",
            "FRAME_FILE_EMPTY: file '%s' rong (%s)." % (field_name, abs_path),
        )
    return abs_path


class FlowLinkStore:
    """Thread-safe local job store compatible with `glow_flow_core.flow_runner`."""

    def __init__(self, cfg):
        self.cfg = cfg
        self.data_dir = resolve_path(cfg, cfg.get("data_dir", "data"))
        self.jobs_dir = os.path.join(self.data_dir, "jobs")
        os.makedirs(self.jobs_dir, mode=0o700, exist_ok=True)
        if os.name != "nt":
            try:
                os.chmod(self.data_dir, 0o700)
            except OSError:
                pass
        self._lock = threading.RLock()
        self._cancel_flags = set()

    def _job_dir(self, job_id):
        safe_id = validate_safe_job_id(job_id)
        jdir = os.path.abspath(os.path.join(self.jobs_dir, safe_id))
        if os.path.commonpath([os.path.abspath(self.jobs_dir), jdir]) != os.path.abspath(
            self.jobs_dir
        ):
            raise ValueError("VF001_UNSAFE_JOB_ID: path escape blocked.")
        return jdir

    def job_exists(self, job_id):
        jdir = self._job_dir(job_id)
        return os.path.isfile(os.path.join(jdir, "status.json"))

    def clip_path(self, job_id):
        return os.path.join(self._job_dir(job_id), "clip.mp4")

    def receipt_path(self, job_id):
        return os.path.join(self._job_dir(job_id), "receipt.json")

    def status_path(self, job_id):
        return os.path.join(self._job_dir(job_id), "status.json")

    def job_spec_path(self, job_id):
        return os.path.join(self._job_dir(job_id), "job.json")

    def log_path(self, job_id):
        return os.path.join(self._job_dir(job_id), "log.txt")

    def append_log(self, job_id, message):
        jdir = self._job_dir(job_id)
        os.makedirs(jdir, exist_ok=True)
        safe_msg = redact(message, collect_secrets(self.cfg)).replace("\r\n", "\n")
        line = "[%s] %s\n" % (utcnow_iso(), safe_msg)
        with self._lock:
            with open(self.log_path(job_id), "a", encoding="utf-8") as fh:
                fh.write(line)

    def request_cancel(self, job_id):
        safe_id = validate_safe_job_id(job_id)
        with self._lock:
            self._cancel_flags.add(safe_id)

    def is_cancel_requested(self, job_id):
        safe_id = validate_safe_job_id(job_id)
        with self._lock:
            return safe_id in self._cancel_flags

    def clean_job_partials(self, job_id):
        """Remove any `.partial*` artifacts scoped strictly inside `jobs/<job_id>/`."""
        jdir = self._job_dir(job_id)
        removed = []
        if not os.path.isdir(jdir):
            return removed
        for fname in sorted(os.listdir(jdir)):
            if ".partial" in fname or fname.startswith(".tmp_"):
                full_p = os.path.join(jdir, fname)
                if os.path.isfile(full_p) or os.path.islink(full_p):
                    try:
                        os.unlink(full_p)
                        removed.append(fname)
                    except OSError:
                        pass
        return removed

    def create_job(
        self,
        prompt,
        duration_sec=None,
        start_frame_path=None,
        end_frame_path=None,
        reference_images=None,
        target_url_or_mcp="",
        negative_prompt="",
        job_id=None,
    ):
        clean_prompt = str(prompt or "").strip()
        if not clean_prompt:
            raise ValueError("PROMPT_REQUIRED: prompt khong duoc de trong.")
        if len(clean_prompt) > 8000:
            raise ValueError("PROMPT_TOO_LONG: prompt vuot qua 8000 ky tu.")

        if duration_sec is None:
            duration_sec = int(self.cfg.get("default_duration_sec", 8) or 8)
        else:
            duration_sec = int(duration_sec)
        if duration_sec < 1 or duration_sec > 60:
            raise ValueError("INVALID_DURATION: duration_sec phai nam trong 1..60.")

        validated_refs = []
        if start_frame_path is not None and str(start_frame_path).strip():
            validated_refs.append(
                validate_frame_file_path(start_frame_path, "start_frame_path")
            )
        if end_frame_path is not None and str(end_frame_path).strip():
            if not validated_refs:
                raise ToolError(
                    "UNSUPPORTED_FIELD",
                    "Can start_frame_path truoc khi truyen end_frame_path.",
                )
            validated_refs.append(
                validate_frame_file_path(end_frame_path, "end_frame_path")
            )
        if reference_images:
            if not isinstance(reference_images, list):
                raise ValueError("reference_images phai la danh sach (list).")
            for idx, ref_item in enumerate(reference_images):
                checked = validate_frame_file_path(
                    ref_item, "reference_images[%d]" % idx
                )
                if checked not in validated_refs:
                    validated_refs.append(checked)

        safe_id = validate_safe_job_id(job_id) if job_id else generate_job_id()
        jdir = self._job_dir(safe_id)
        if os.path.exists(jdir):
            raise ValueError("DUPLICATE_JOB_ID: job_id da ton tai (%s)." % safe_id)
        os.makedirs(jdir, exist_ok=True)

        created_at = utcnow_iso()
        job_doc = {
            "created_at": created_at,
            "duration_sec": duration_sec,
            "job_id": safe_id,
            "negative_prompt": str(negative_prompt or ""),
            "owns_factory_flow": False,
            "platform": "flow",
            "prompt": clean_prompt,
            "reference_images": validated_refs,
            "target_url_or_mcp": str(target_url_or_mcp or "").strip(),
        }
        status_doc = {
            "clip_url": "/api/clips/%s/clip.mp4" % safe_id,
            "created_at": created_at,
            "error": None,
            "execution_outcome": None,
            "grants_action_authority": False,
            "is_synthetic_fallback": False,
            "job_id": safe_id,
            "message": "Da xep hang doi (QUEUED).",
            "owns_factory_flow": False,
            "progress": 0.0,
            "receipt_url": "/api/clips/%s/receipt.json" % safe_id,
            "reconciliation_state": "NOT_REQUIRED",
            "stage": "queued",
            "status": "QUEUED",
            "task_id": safe_id,
            "updated_at": created_at,
        }
        with self._lock:
            atomic_write_json(self.job_spec_path(safe_id), job_doc)
            atomic_write_json(self.status_path(safe_id), status_doc)
        self.append_log(safe_id, "Created Flow Link job (duration_sec=%d, refs=%d)." % (
            duration_sec, len(validated_refs)
        ))
        return job_doc

    def get_job_spec(self, job_id):
        path = self.job_spec_path(job_id)
        if not os.path.isfile(path):
            return None
        with open(path, "r", encoding="utf-8") as fh:
            return json.load(fh)

    def get_status(self, job_id):
        path = self.status_path(job_id)
        if not os.path.isfile(path):
            return None
        with self._lock:
            with open(path, "r", encoding="utf-8") as fh:
                doc = json.load(fh)
            rec_p = self.receipt_path(job_id)
            if os.path.isfile(rec_p):
                with open(rec_p, "r", encoding="utf-8") as fh_rec:
                    doc["receipt"] = json.load(fh_rec)
            else:
                doc["receipt"] = None
        return doc

    def list_jobs(self, limit=30):
        lim = max(1, min(int(limit or 30), 200))
        if not os.path.isdir(self.jobs_dir):
            return []
        items = []
        for entry in os.listdir(self.jobs_dir):
            if not VF001_SAFE_ID_RE.match(entry):
                continue
            st = self.get_status(entry)
            if isinstance(st, dict):
                items.append(st)
        items.sort(key=lambda d: str(d.get("created_at") or ""), reverse=True)
        return items[:lim]

    def update_status(
        self,
        job_id,
        status=None,
        stage=None,
        progress=None,
        message=None,
        **extra,
    ):
        safe_id = validate_safe_job_id(job_id)
        with self._lock:
            cur = self.get_status(safe_id)
            if cur is None:
                raise KeyError("Job khong ton tai: %s" % safe_id)
            cur.pop("receipt", None)
            if status is not None:
                cur["status"] = str(status)
            if stage is not None:
                cur["stage"] = str(stage)
            if progress is not None:
                cur["progress"] = round(float(progress), 3)
            if message is not None:
                cur["message"] = redact(str(message), collect_secrets(self.cfg))
            for k, v in extra.items():
                cur[k] = v
            cur["owns_factory_flow"] = False
            cur["grants_action_authority"] = False
            cur["is_synthetic_fallback"] = False
            cur["updated_at"] = utcnow_iso()
            atomic_write_json(self.status_path(safe_id), cur)
            return cur

    def finalize_success(
        self,
        job_id,
        clip_path,
        notes=None,
        degraded_reasons=None,
        license_status="ALLOW",
    ):
        """Verify MP4 artifact + zero synthetic markers, write receipt + DONE status."""
        safe_id = validate_safe_job_id(job_id)
        removed_partials = self.clean_job_partials(safe_id)
        abs_clip = os.path.abspath(clip_path)

        if os.path.islink(abs_clip) or not os.path.isfile(abs_clip):
            raise ToolError(
                "CLIP_VERIFY_FAILED",
                "Clip tai ve khong ton tai hoac la symlink: %s" % abs_clip,
            )
        size_bytes = os.path.getsize(abs_clip)
        if size_bytes <= 0:
            raise ToolError(
                "CLIP_VERIFY_FAILED",
                "Clip tai ve co kich thuoc 0 byte: %s" % abs_clip,
            )

        notes_list = [str(n) for n in (notes or [])]
        joined_notes = " ".join(notes_list).lower()
        for marker in SYNTHETIC_MARKERS:
            if marker in joined_notes:
                try:
                    os.unlink(abs_clip)
                except OSError:
                    pass
                raise ToolError(
                    "CLIP_VERIFY_FAILED",
                    "TRUTH_GUARD_SYNTHETIC_BLOCKED: tu choi clip fallback gia (%s)."
                    % marker,
                )

        with open(abs_clip, "rb") as fh_head:
            head = fh_head.read(64)
        if b"ftyp" not in head:
            try:
                os.unlink(abs_clip)
            except OSError:
                pass
            raise ToolError(
                "CLIP_VERIFY_FAILED",
                "File tai ve khong co MP4 'ftyp' header hop le.",
            )

        clip_sha256 = sha256_file(abs_clip)
        finished_at = utcnow_iso()
        receipt_doc = {
            "clip_bytes": size_bytes,
            "clip_sha256": clip_sha256,
            "clip_url": "/api/clips/%s/clip.mp4" % safe_id,
            "contract_version": SEAM_CONTRACT_VERSION,
            "degraded_reasons": list(degraded_reasons or []),
            "disposition": "STAGED_FOR_PROCESS_GATE",
            "execution_outcome": "SUCCESS",
            "finished_at": finished_at,
            "grants_action_authority": False,
            "job_id": safe_id,
            "license_status": str(license_status),
            "media_provenance": {
                "capture_transport": "chrome_cdp_playwright",
                "generator": "google_flow_veo_3_1_lite",
                "is_synthetic_fallback": False,
            },
            "notes": notes_list,
            "owns_factory_flow": False,
            "plane": "CAPABILITY_AND_PERIPHERAL_BRIDGE",
            "provider_id": PROVIDER_ID,
            "provider_version": VERSION,
            "publication_status": "STAGED_PENDING_TQC",
            "reconciliation_state": "COMMITTED_ONCE",
            "removed_partials": removed_partials,
            "schema_id": SEAM_SCHEMA_ID,
            "status": "DONE",
        }
        with self._lock:
            atomic_write_json(self.receipt_path(safe_id), receipt_doc)
            self.update_status(
                safe_id,
                status="DONE",
                stage="done",
                progress=1.0,
                message="Clip da tai ve va xac minh SHA-256 thanh cong.",
                error=None,
                execution_outcome="SUCCESS",
                reconciliation_state="COMMITTED_ONCE",
            )
        return receipt_doc

    def finalize_failure(self, job_id, code, message):
        """Clean `.partial*` artifacts, prevent false READY/DONE, and write failure receipt."""
        safe_id = validate_safe_job_id(job_id)
        removed_partials = self.clean_job_partials(safe_id)
        cpath = self.clip_path(safe_id)
        removed_unverified_clip = False
        if os.path.exists(cpath):
            try:
                os.unlink(cpath)
                removed_unverified_clip = True
            except OSError:
                pass

        had_side_effect = bool(removed_partials or removed_unverified_clip)
        clean_code = str(code or "RUNNER_ERROR")
        safe_msg = redact(str(message or ""), collect_secrets(self.cfg))

        if clean_code == "TIMEOUT":
            execution_outcome = "TIMEOUT"
        elif clean_code in ("CLIP_VERIFY_FAILED", "JOB_CANCELLED") or had_side_effect:
            execution_outcome = "PARTIAL_WRITE"
        else:
            execution_outcome = "DEPENDENCY_UNAVAILABLE"

        reconciliation_state = (
            "ROLLED_BACK_CLEANLY" if had_side_effect else "CONFIRMED_NO_EFFECT"
        )
        terminal_status = "CANCELLED" if clean_code == "JOB_CANCELLED" else "FAILED"
        finished_at = utcnow_iso()

        receipt_doc = {
            "clip_bytes": 0,
            "clip_sha256": None,
            "clip_url": None,
            "contract_version": SEAM_CONTRACT_VERSION,
            "disposition": "QUARANTINED",
            "error": {"code": clean_code, "message": safe_msg},
            "execution_outcome": execution_outcome,
            "finished_at": finished_at,
            "grants_action_authority": False,
            "job_id": safe_id,
            "media_provenance": {
                "capture_transport": "chrome_cdp_playwright",
                "generator": "google_flow_veo_3_1_lite",
                "is_synthetic_fallback": False,
            },
            "owns_factory_flow": False,
            "plane": "CAPABILITY_AND_PERIPHERAL_BRIDGE",
            "provider_id": PROVIDER_ID,
            "provider_version": VERSION,
            "publication_status": "QUARANTINED",
            "reconciliation_state": reconciliation_state,
            "removed_partials": removed_partials,
            "schema_id": SEAM_SCHEMA_ID,
            "status": terminal_status,
        }
        with self._lock:
            atomic_write_json(self.receipt_path(safe_id), receipt_doc)
            self.update_status(
                safe_id,
                status=terminal_status,
                stage="cancelled" if terminal_status == "CANCELLED" else "failed",
                message="%s: %s" % (clean_code, safe_msg),
                error={"code": clean_code, "message": safe_msg},
                execution_outcome=execution_outcome,
                reconciliation_state=reconciliation_state,
            )
        self.append_log(
            safe_id,
            "Job %s (%s, reconciliation=%s)."
            % (terminal_status, clean_code, reconciliation_state),
        )
        return receipt_doc

    def verify_clip_for_serving(self, job_id):
        """Return `(abs_clip_path, clip_sha256)` ONLY when job is DONE and hash matches."""
        safe_id = validate_safe_job_id(job_id)
        st = self.get_status(safe_id)
        if st is None or st.get("status") != "DONE":
            return (None, "NOT_READY")
        receipt = st.get("receipt")
        if not isinstance(receipt, dict) or not receipt.get("clip_sha256"):
            return (None, "MISSING_RECEIPT")
        cpath = self.clip_path(safe_id)
        if not os.path.isfile(cpath) or os.path.islink(cpath):
            return (None, "MISSING_CLIP")
        actual_sha = sha256_file(cpath)
        if actual_sha != receipt["clip_sha256"]:
            return (None, "CLIP_HASH_MISMATCH")
        return (cpath, actual_sha)

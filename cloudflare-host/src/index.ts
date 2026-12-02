/**
 * GLOW Automation Host — Zero-Dependency Cloudflare Workers + D1 Control Plane
 *
 * Surfaces:
 * - GET  /health
 * - GET  /v1/license/public-key
 * - POST /v1/license/verify              (backward-compatible with flow_link/license_client.py + Ed25519 24h lease)
 * - POST /v1/admin/licenses/issue        (Bearer ADMIN_API_SECRET)
 * - POST /v1/admin/licenses/revoke       (Bearer ADMIN_API_SECRET)
 * - GET  /v1/admin/licenses              (Bearer ADMIN_API_SECRET)
 * - POST /v1/admin/kill-switch           (Bearer ADMIN_API_SECRET)
 * - GET  /v1/admin/kill-switch           (Bearer ADMIN_API_SECRET)
 * - GET  /v1/admin/audit                 (Bearer ADMIN_API_SECRET)
 * - POST /v1/jobs                        (X-License-Key or Admin Bearer; metadata <= 64 KB; Idempotency-Key)
 * - GET  /v1/jobs/next                   (1-statement atomic UPDATE ... RETURNING claim)
 * - POST /v1/jobs/:id/receipt            (metadata-only receipt <= 64 KB)
 * - GET  /v1/jobs/:id                    (metadata-only status & receipt)
 * - POST /mcp                            (stateless Streamable HTTP JSON-RPC 2.0; zero SSE)
 */

export interface Env {
  DB: D1Database;
  VERIFY_LIMITER?: RateLimit;
  MCP_LIMITER?: RateLimit;
  ADMIN_LIMITER?: RateLimit;
  JOBS_LIMITER?: RateLimit;
  SERVICE_NAME?: string;
  SERVICE_VERSION?: string;
  LEASE_KID?: string;
  LEASE_ED25519_PUBLIC_JWK: string;
  LEASE_ED25519_PRIVATE_JWK: string;
  ADMIN_API_SECRET: string;
}

const GRACE_HOURS = 24;
const LEASE_TTL_SECONDS = GRACE_HOURS * 3600;
const MAX_VERIFY_BODY_BYTES = 8 * 1024;
const MAX_JSON_BODY_BYTES = 64 * 1024;
const SUPPORTED_MCP_VERSIONS = [
  "2025-11-25",
  "2025-06-18",
  "2025-03-26",
  "2024-11-05",
] as const;
const DEFAULT_MCP_VERSION = "2025-11-25";

const SAFE_ID_RE = /^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$/;
const HEX_PREFIX_RE = /^[a-f0-9]{8,64}$/;
const ISO_DATE_ONLY_RE = /^\d{4}-\d{2}-\d{2}$/;

const FORBIDDEN_BINARY_CONTENT_TYPES = [
  "video/",
  "audio/",
  "image/",
  "application/octet-stream",
  "multipart/form-data",
];

interface KillSwitchRow {
  enabled: number;
  reason: string;
  updated_at: string;
}

interface LicenseRow {
  key_sha256: string;
  key_prefix: string;
  label: string;
  tier: string;
  machine_id: string | null;
  max_machines: number;
  status: string;
  created_at: string;
  expires_at: string | null;
  revoked_at: string | null;
  last_seen_at: string | null;
}

interface JobRow {
  job_id: string;
  idempotency_key: string | null;
  key_prefix: string;
  status: string;
  payload_json: string;
  claimed_by: string | null;
  receipt_json: string | null;
  created_at: string;
  updated_at: string;
}

interface AuditRow {
  id: number;
  ts_utc: string;
  event_type: string;
  key_prefix: string | null;
  machine_id: string | null;
  allow: number;
  reason: string;
  client_version: string | null;
}

// Isolate-level cache for Ed25519 private signing key (0-2 ms CPU per verify)
let cachedEd25519SignKey: { raw: string; key: CryptoKey } | null = null;
// Isolate cold/warm diagnostic counter (non-secret metadata only; lazily seeded inside fetch())
let ISOLATE_ID = "";
let ISOLATE_REQ_SEQ = 0;

function nowIso(): string {
  return new Date().toISOString().replace(/\.\d{3}Z$/, "Z");
}

function baseHeaders(extra?: Record<string, string>): Headers {
  const h = new Headers({
    "Content-Type": "application/json; charset=utf-8",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Cache-Control": "no-store",
    "Referrer-Policy": "no-referrer",
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
    "Access-Control-Allow-Headers":
      "Content-Type, Authorization, X-License-Key, Idempotency-Key, Mcp-Session-Id, MCP-Protocol-Version",
    "Access-Control-Max-Age": "86400",
  });
  if (extra) {
    for (const [k, v] of Object.entries(extra)) {
      h.set(k, v);
    }
  }
  return h;
}

function jsonResp(
  body: unknown,
  status = 200,
  extraHeaders?: Record<string, string>
): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: baseHeaders(extraHeaders),
  });
}

function toHex(bytes: Uint8Array): string {
  let out = "";
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, "0");
  }
  return out;
}

function toBase64Url(bytes: Uint8Array): string {
  let binary = "";
  const chunkSize = 0x8000;
  for (let i = 0; i < bytes.length; i += chunkSize) {
    const chunk = bytes.subarray(i, i + chunkSize);
    binary += String.fromCharCode(...chunk);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function randomHex(byteCount: number): string {
  const buf = new Uint8Array(byteCount);
  crypto.getRandomValues(buf);
  return toHex(buf);
}

async function sha256Bytes(text: string): Promise<Uint8Array> {
  const data = new TextEncoder().encode(text);
  const digest = await crypto.subtle.digest("SHA-256", data);
  return new Uint8Array(digest);
}

async function sha256Hex(text: string): Promise<string> {
  return toHex(await sha256Bytes(text));
}

async function constantTimeEqualSecret(provided: string, expected: string): Promise<boolean> {
  if (!expected || !provided) return false;
  // Hash both to fixed 32-byte digests so length never leaks via timing.
  const [a, b] = await Promise.all([sha256Bytes(provided), sha256Bytes(expected)]);
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a[i] ^ b[i];
  }
  return diff === 0;
}

function getClientIp(request: Request): string {
  return request.headers.get("CF-Connecting-IP") || "unknown";
}

async function getClientIpHash(request: Request): Promise<string> {
  const ip = getClientIp(request);
  return (await sha256Hex(ip + "|glow-host-ip-v1")).slice(0, 16);
}

async function checkRateLimit(
  limiter: RateLimit | undefined,
  scope: string,
  request: Request
): Promise<boolean> {
  if (!limiter) return true;
  const key = `${scope}:${getClientIp(request)}`;
  const outcome = await limiter.limit({ key });
  return outcome.success;
}

function isForbiddenBinaryContentType(contentType: string): boolean {
  const ct = contentType.toLowerCase();
  return FORBIDDEN_BINARY_CONTENT_TYPES.some((prefix) => ct.includes(prefix));
}

type ParseBodyResult =
  | { ok: true; data: Record<string, unknown>; byteLength: number }
  | { ok: false; status: number; code: string; message: string };

async function readJsonObject(
  request: Request,
  maxBytes: number
): Promise<ParseBodyResult> {
  const ct = (request.headers.get("Content-Type") || "").toLowerCase();
  if (ct && isForbiddenBinaryContentType(ct)) {
    return {
      ok: false,
      status: 415,
      code: "unsupported_media_type",
      message: "Metadata JSON only; media/binary uploads are rejected at edge.",
    };
  }
  if (ct && !ct.includes("application/json") && !ct.includes("+json")) {
    return {
      ok: false,
      status: 415,
      code: "unsupported_media_type",
      message: "Content-Type must be application/json.",
    };
  }

  const clHeader = request.headers.get("Content-Length");
  if (clHeader !== null) {
    const cl = Number(clHeader);
    if (Number.isFinite(cl) && cl > maxBytes) {
      return {
        ok: false,
        status: 413,
        code: "payload_too_large",
        message: `Payload exceeds ${maxBytes} byte limit.`,
      };
    }
  }

  let buf: ArrayBuffer;
  try {
    buf = await request.arrayBuffer();
  } catch {
    return {
      ok: false,
      status: 400,
      code: "invalid_request",
      message: "Unable to read request body.",
    };
  }

  if (buf.byteLength > maxBytes) {
    return {
      ok: false,
      status: 413,
      code: "payload_too_large",
      message: `Payload exceeds ${maxBytes} byte limit.`,
    };
  }

  const text = new TextDecoder("utf-8").decode(buf);
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    return {
      ok: false,
      status: 400,
      code: "invalid_request",
      message: "Malformed JSON body.",
    };
  }

  if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
    return {
      ok: false,
      status: 400,
      code: "invalid_request",
      message: "JSON body must be an object.",
    };
  }

  return {
    ok: true,
    data: parsed as Record<string, unknown>,
    byteLength: buf.byteLength,
  };
}

function containsBinaryDataPayload(obj: unknown, depth = 0): boolean {
  if (depth > 8 || obj === null || obj === undefined) return false;
  if (typeof obj === "string") {
    const low = obj.slice(0, 64).toLowerCase();
    if (
      low.startsWith("data:video/") ||
      low.startsWith("data:audio/") ||
      low.startsWith("data:image/") ||
      low.startsWith("data:application/octet-stream")
    ) {
      return true;
    }
    return false;
  }
  if (Array.isArray(obj)) {
    return obj.some((item) => containsBinaryDataPayload(item, depth + 1));
  }
  if (typeof obj === "object") {
    for (const [k, v] of Object.entries(obj as Record<string, unknown>)) {
      const kl = k.toLowerCase();
      if (kl === "mp4_base64" || kl === "video_base64" || kl === "binary_blob") {
        return true;
      }
      if (containsBinaryDataPayload(v, depth + 1)) return true;
    }
  }
  return false;
}

async function getEd25519SigningKey(env: Env): Promise<CryptoKey> {
  const raw = env.LEASE_ED25519_PRIVATE_JWK;
  if (!raw) {
    throw new Error("LEASE_ED25519_PRIVATE_JWK is not configured");
  }
  if (cachedEd25519SignKey && cachedEd25519SignKey.raw === raw) {
    return cachedEd25519SignKey.key;
  }
  const jwk = JSON.parse(raw) as JsonWebKey;
  const key = await crypto.subtle.importKey(
    "jwk",
    jwk,
    { name: "Ed25519" },
    false,
    ["sign"]
  );
  cachedEd25519SignKey = { raw, key };
  return key;
}

interface SignedLease {
  alg: "Ed25519";
  kid: string;
  payload: {
    v: 1;
    alg: "Ed25519";
    kid: string;
    iat: number;
    exp: number;
    grace_hours: number;
    key_sha256: string;
    key_prefix: string;
    machine_id: string;
    tier: string;
    expires_at: string | null;
  };
  payload_b64: string;
  signature_b64: string;
  token: string;
}

async function signOfflineLease(
  env: Env,
  params: {
    keySha256: string;
    keyPrefix: string;
    machineId: string;
    tier: string;
    expiresAt: string | null;
  }
): Promise<SignedLease> {
  const kid = env.LEASE_KID || "glow-host-ed25519-v1";
  const iat = Math.floor(Date.now() / 1000);
  const payload = {
    v: 1 as const,
    alg: "Ed25519" as const,
    kid,
    iat,
    exp: iat + LEASE_TTL_SECONDS,
    grace_hours: GRACE_HOURS,
    key_sha256: params.keySha256,
    key_prefix: params.keyPrefix,
    machine_id: params.machineId,
    tier: params.tier,
    expires_at: params.expiresAt,
  };
  const payloadJson = JSON.stringify(payload);
  const payloadB64 = toBase64Url(new TextEncoder().encode(payloadJson));
  const signingKey = await getEd25519SigningKey(env);
  const sigBuf = await crypto.subtle.sign(
    { name: "Ed25519" },
    signingKey,
    new TextEncoder().encode(payloadB64)
  );
  const sigB64 = toBase64Url(new Uint8Array(sigBuf));
  return {
    alg: "Ed25519",
    kid,
    payload,
    payload_b64: payloadB64,
    signature_b64: sigB64,
    token: `${payloadB64}.${sigB64}`,
  };
}

async function isAdminAuthorized(request: Request, env: Env): Promise<boolean> {
  const auth = request.headers.get("Authorization") || "";
  if (!auth.startsWith("Bearer ")) return false;
  const token = auth.slice("Bearer ".length).trim();
  return constantTimeEqualSecret(token, env.ADMIN_API_SECRET || "");
}

type CallerAuthResult =
  | { ok: true; role: "admin" | "license"; keyPrefix: string }
  | { ok: false; status: number; reason: string };

async function authenticateJobOrMcpCaller(
  request: Request,
  env: Env
): Promise<CallerAuthResult> {
  if (await isAdminAuthorized(request, env)) {
    return { ok: true, role: "admin", keyPrefix: "admin" };
  }
  const rawKey = (request.headers.get("X-License-Key") || "").trim();
  if (!rawKey) {
    return { ok: false, status: 401, reason: "missing_credentials" };
  }
  const keySha256 = await sha256Hex(rawKey);
  const [ksRes, licRes] = await env.DB.batch([
    env.DB.prepare(
      "SELECT enabled, reason, updated_at FROM global_kill_switch WHERE id = 1"
    ),
    env.DB.prepare(
      "SELECT key_sha256, key_prefix, label, tier, machine_id, max_machines, status, created_at, expires_at, revoked_at, last_seen_at FROM licenses WHERE key_sha256 = ?"
    ).bind(keySha256),
  ]);

  const ks = (ksRes.results[0] as KillSwitchRow | undefined) || {
    enabled: 0,
    reason: "",
    updated_at: "",
  };
  if (ks.enabled === 1) {
    return { ok: false, status: 403, reason: "kill_switch_active" };
  }
  const lic = licRes.results[0] as LicenseRow | undefined;
  if (!lic) {
    return { ok: false, status: 401, reason: "unknown_license" };
  }
  if (lic.status !== "active") {
    return { ok: false, status: 403, reason: "revoked" };
  }
  if (lic.expires_at) {
    const expMs = Date.parse(lic.expires_at);
    if (Number.isFinite(expMs) && expMs <= Date.now()) {
      return { ok: false, status: 403, reason: "expired" };
    }
  }
  return { ok: true, role: "license", keyPrefix: lic.key_prefix };
}

function formatJob(row: JobRow) {
  let payload: unknown = null;
  let receipt: unknown = null;
  try {
    payload = JSON.parse(row.payload_json);
  } catch {
    payload = null;
  }
  if (row.receipt_json) {
    try {
      receipt = JSON.parse(row.receipt_json);
    } catch {
      receipt = null;
    }
  }
  return {
    job_id: row.job_id,
    idempotency_key: row.idempotency_key,
    key_prefix: row.key_prefix,
    status: row.status,
    payload,
    claimed_by: row.claimed_by,
    receipt,
    created_at: row.created_at,
    updated_at: row.updated_at,
  };
}

function normalizeExpiresAt(raw: unknown): { ok: true; value: string | null } | { ok: false } {
  if (raw === null || raw === undefined || raw === "") {
    return { ok: true, value: null };
  }
  if (typeof raw !== "string") return { ok: false };
  const s = raw.trim();
  if (!s) return { ok: true, value: null };
  const normalized = ISO_DATE_ONLY_RE.test(s) ? `${s}T23:59:59Z` : s;
  const parsed = Date.parse(normalized);
  if (!Number.isFinite(parsed)) return { ok: false };
  return { ok: true, value: new Date(parsed).toISOString().replace(/\.\d{3}Z$/, "Z") };
}

// ------------------------------------------------------------------ Handlers

async function handleHealth(env: Env): Promise<Response> {
  const row = await env.DB.prepare(
    "SELECT enabled, reason, updated_at FROM global_kill_switch WHERE id = 1"
  ).first<KillSwitchRow>();

  return jsonResp({
    ok: true,
    service: env.SERVICE_NAME || "glow-auto-host",
    version: env.SERVICE_VERSION || "0.2.0",
    runtime: "cloudflare-workers",
    mcp_protocol_versions: SUPPORTED_MCP_VERSIONS,
    grace_hours: GRACE_HOURS,
    kid: env.LEASE_KID || "glow-host-ed25519-v1",
    d1_ok: true,
    kill_switch: {
      enabled: row ? row.enabled === 1 : false,
      reason: row?.reason || "",
      updated_at: row?.updated_at || null,
    },
    ts_utc: nowIso(),
  });
}

function handlePublicKey(env: Env): Response {
  const raw = env.LEASE_ED25519_PUBLIC_JWK;
  if (!raw) {
    return jsonResp({ ok: false, error: "public_key_not_configured" }, 500);
  }
  const jwk = JSON.parse(raw) as Record<string, unknown>;
  return jsonResp({
    ok: true,
    alg: "Ed25519",
    kid: env.LEASE_KID || "glow-host-ed25519-v1",
    jwk,
  });
}

async function handleLicenseVerify(request: Request, env: Env): Promise<Response> {
  const allowed = await checkRateLimit(env.VERIFY_LIMITER, "verify", request);
  if (!allowed) {
    return jsonResp(
      {
        allow: false,
        reason: "rate_limited",
        expires: null,
        grace_hours: GRACE_HOURS,
        lease: null,
      },
      429,
      { "Retry-After": "60" }
    );
  }

  const parsed = await readJsonObject(request, MAX_VERIFY_BODY_BYTES);
  if (!parsed.ok) {
    return jsonResp(
      {
        allow: false,
        reason: parsed.status === 413 ? "payload_too_large" : "invalid_request",
        expires: null,
        grace_hours: GRACE_HOURS,
        lease: null,
      },
      parsed.status === 413 ? 413 : 400
    );
  }

  const body = parsed.data;
  if (typeof body.key !== "string") {
    return jsonResp(
      {
        allow: false,
        reason: "invalid_request",
        expires: null,
        grace_hours: GRACE_HOURS,
        lease: null,
      },
      400
    );
  }
  const rawKey = body.key.trim();
  const machineId =
    typeof body.machine_id === "string" ? body.machine_id.trim().slice(0, 128) : "";
  const clientVersion =
    typeof body.version === "string" ? body.version.trim().slice(0, 64) : null;
  const ts = nowIso();
  const ipHash = await getClientIpHash(request);

  if (!rawKey) {
    await env.DB.prepare(
      "INSERT INTO audit_log (ts_utc, event_type, key_prefix, machine_id, allow, reason, client_version, client_ip_hash) VALUES (?, 'verify', NULL, ?, 0, 'missing_key', ?, ?)"
    )
      .bind(ts, machineId || null, clientVersion, ipHash)
      .run();
    return jsonResp({
      allow: false,
      reason: "missing_key",
      expires: null,
      grace_hours: GRACE_HOURS,
      lease: null,
    });
  }

  const keySha256 = await sha256Hex(rawKey);
  const keyPrefix = keySha256.slice(0, 8);

  // Roundtrip 1: kill-switch + license lookup in 1 batch
  const [ksRes, licRes] = await env.DB.batch([
    env.DB.prepare(
      "SELECT enabled, reason, updated_at FROM global_kill_switch WHERE id = 1"
    ),
    env.DB.prepare(
      "SELECT key_sha256, key_prefix, label, tier, machine_id, max_machines, status, created_at, expires_at, revoked_at, last_seen_at FROM licenses WHERE key_sha256 = ?"
    ).bind(keySha256),
  ]);

  const ks = (ksRes.results[0] as KillSwitchRow | undefined) || {
    enabled: 0,
    reason: "",
    updated_at: "",
  };
  const lic = licRes.results[0] as LicenseRow | undefined;

  if (ks.enabled === 1) {
    await env.DB.prepare(
      "INSERT INTO audit_log (ts_utc, event_type, key_prefix, machine_id, allow, reason, client_version, client_ip_hash) VALUES (?, 'verify', ?, ?, 0, 'kill_switch', ?, ?)"
    )
      .bind(ts, keyPrefix, machineId || null, clientVersion, ipHash)
      .run();
    return jsonResp({
      allow: false,
      reason: "revoked",
      kill_switch: true,
      expires: null,
      grace_hours: GRACE_HOURS,
      lease: null,
    });
  }

  if (!lic) {
    await env.DB.prepare(
      "INSERT INTO audit_log (ts_utc, event_type, key_prefix, machine_id, allow, reason, client_version, client_ip_hash) VALUES (?, 'verify', ?, ?, 0, 'unknown', ?, ?)"
    )
      .bind(ts, keyPrefix, machineId || null, clientVersion, ipHash)
      .run();
    return jsonResp({
      allow: false,
      reason: "unknown",
      expires: null,
      grace_hours: GRACE_HOURS,
      lease: null,
    });
  }

  if (lic.status !== "active") {
    await env.DB.prepare(
      "INSERT INTO audit_log (ts_utc, event_type, key_prefix, machine_id, allow, reason, client_version, client_ip_hash) VALUES (?, 'verify', ?, ?, 0, 'revoked', ?, ?)"
    )
      .bind(ts, lic.key_prefix, machineId || null, clientVersion, ipHash)
      .run();
    return jsonResp({
      allow: false,
      reason: "revoked",
      expires: lic.expires_at ?? null,
      grace_hours: GRACE_HOURS,
      lease: null,
    });
  }

  if (lic.expires_at) {
    const expMs = Date.parse(lic.expires_at);
    if (Number.isFinite(expMs) && expMs <= Date.now()) {
      await env.DB.prepare(
        "INSERT INTO audit_log (ts_utc, event_type, key_prefix, machine_id, allow, reason, client_version, client_ip_hash) VALUES (?, 'verify', ?, ?, 0, 'expired', ?, ?)"
      )
        .bind(ts, lic.key_prefix, machineId || null, clientVersion, ipHash)
        .run();
      return jsonResp({
        allow: false,
        reason: "expired",
        expires: lic.expires_at,
        grace_hours: GRACE_HOURS,
        lease: null,
      });
    }
  }

  // Machine binding enforcement for bounded tiers (e.g., demo with max_machines=1)
  if (lic.max_machines > 0) {
    if (!machineId) {
      await env.DB.prepare(
        "INSERT INTO audit_log (ts_utc, event_type, key_prefix, machine_id, allow, reason, client_version, client_ip_hash) VALUES (?, 'verify', ?, NULL, 0, 'missing_machine_id', ?, ?)"
      )
        .bind(ts, lic.key_prefix, clientVersion, ipHash)
        .run();
      return jsonResp({
        allow: false,
        reason: "missing_machine_id",
        expires: lic.expires_at ?? null,
        grace_hours: GRACE_HOURS,
        lease: null,
      });
    }
    if (lic.machine_id && lic.machine_id !== machineId) {
      await env.DB.prepare(
        "INSERT INTO audit_log (ts_utc, event_type, key_prefix, machine_id, allow, reason, client_version, client_ip_hash) VALUES (?, 'verify', ?, ?, 0, 'machine_mismatch', ?, ?)"
      )
        .bind(ts, lic.key_prefix, machineId, clientVersion, ipHash)
        .run();
      return jsonResp({
        allow: false,
        reason: "machine_mismatch",
        expires: lic.expires_at ?? null,
        grace_hours: GRACE_HOURS,
        lease: null,
      });
    }
  }

  // Roundtrip 2: bind first machine_id (if bounded and unbound) + update last_seen_at + audit_log
  const updateStmt =
    lic.max_machines > 0 && !lic.machine_id
      ? env.DB.prepare(
          "UPDATE licenses SET machine_id = ?, last_seen_at = ? WHERE key_sha256 = ?"
        ).bind(machineId, ts, keySha256)
      : env.DB.prepare(
          "UPDATE licenses SET last_seen_at = ? WHERE key_sha256 = ?"
        ).bind(ts, keySha256);

  const auditStmt = env.DB.prepare(
    "INSERT INTO audit_log (ts_utc, event_type, key_prefix, machine_id, allow, reason, client_version, client_ip_hash) VALUES (?, 'verify', ?, ?, 1, 'ok', ?, ?)"
  ).bind(ts, lic.key_prefix, machineId || null, clientVersion, ipHash);

  const [, lease] = await Promise.all([
    env.DB.batch([updateStmt, auditStmt]),
    signOfflineLease(env, {
      keySha256,
      keyPrefix: lic.key_prefix,
      machineId: machineId || lic.machine_id || "",
      tier: lic.tier,
      expiresAt: lic.expires_at ?? null,
    }),
  ]);

  return jsonResp({
    allow: true,
    reason: "ok",
    expires: lic.expires_at ?? null,
    grace_hours: GRACE_HOURS,
    tier: lic.tier,
    key_prefix: lic.key_prefix,
    kill_switch: false,
    lease,
  });
}

// ------------------------------------------------------------------ Admin API

async function requireAdmin(request: Request, env: Env): Promise<Response | null> {
  const allowed = await checkRateLimit(env.ADMIN_LIMITER, "admin", request);
  if (!allowed) {
    return jsonResp({ ok: false, error: "rate_limited" }, 429, {
      "Retry-After": "60",
    });
  }
  if (!(await isAdminAuthorized(request, env))) {
    return jsonResp({ ok: false, error: "unauthorized" }, 401);
  }
  return null;
}

async function handleAdminIssue(request: Request, env: Env): Promise<Response> {
  const parsed = await readJsonObject(request, MAX_JSON_BODY_BYTES);
  if (!parsed.ok) {
    return jsonResp({ ok: false, error: parsed.code, message: parsed.message }, parsed.status);
  }
  const body = parsed.data;
  const label = typeof body.label === "string" ? body.label.trim().slice(0, 128) : "";
  if (!label) {
    return jsonResp({ ok: false, error: "invalid_label" }, 400);
  }

  const tierRaw = typeof body.tier === "string" ? body.tier.trim().toLowerCase() : "demo";
  if (!["demo", "test", "unlimited"].includes(tierRaw)) {
    return jsonResp({ ok: false, error: "invalid_tier" }, 400);
  }
  let maxMachines = tierRaw === "demo" ? 1 : 0;
  if (typeof body.max_machines === "number" && Number.isInteger(body.max_machines) && body.max_machines >= 0) {
    maxMachines = body.max_machines;
  }

  const expNorm = normalizeExpiresAt(body.expires_at);
  if (!expNorm.ok) {
    return jsonResp({ ok: false, error: "invalid_expires_at" }, 400);
  }

  const rawKey = "gfl_" + randomHex(24);
  const keySha256 = await sha256Hex(rawKey);
  const keyPrefix = keySha256.slice(0, 8);
  const ts = nowIso();
  const ipHash = await getClientIpHash(request);

  await env.DB.batch([
    env.DB.prepare(
      "INSERT INTO licenses (key_sha256, key_prefix, label, tier, machine_id, max_machines, status, created_at, expires_at, revoked_at, last_seen_at) VALUES (?, ?, ?, ?, NULL, ?, 'active', ?, ?, NULL, NULL)"
    ).bind(keySha256, keyPrefix, label, tierRaw, maxMachines, ts, expNorm.value),
    env.DB.prepare(
      "INSERT INTO audit_log (ts_utc, event_type, key_prefix, machine_id, allow, reason, client_version, client_ip_hash) VALUES (?, 'admin_issue', ?, NULL, 1, ?, NULL, ?)"
    ).bind(ts, keyPrefix, `issued:${tierRaw}`, ipHash),
  ]);

  return jsonResp(
    {
      ok: true,
      key: rawKey,
      key_sha256: keySha256,
      key_prefix: keyPrefix,
      label,
      tier: tierRaw,
      max_machines: maxMachines,
      status: "active",
      created_at: ts,
      expires_at: expNorm.value,
    },
    201
  );
}

async function handleAdminRevoke(request: Request, env: Env): Promise<Response> {
  const parsed = await readJsonObject(request, MAX_JSON_BODY_BYTES);
  if (!parsed.ok) {
    return jsonResp({ ok: false, error: parsed.code, message: parsed.message }, parsed.status);
  }
  const keyPrefix =
    typeof parsed.data.key_prefix === "string"
      ? parsed.data.key_prefix.trim().toLowerCase()
      : "";
  const keySha256 =
    typeof parsed.data.key_sha256 === "string"
      ? parsed.data.key_sha256.trim().toLowerCase()
      : "";

  if (!keyPrefix && !keySha256) {
    return jsonResp({ ok: false, error: "missing_key_prefix_or_sha256" }, 400);
  }
  if (keyPrefix && !HEX_PREFIX_RE.test(keyPrefix)) {
    return jsonResp({ ok: false, error: "invalid_key_prefix" }, 400);
  }
  if (keySha256 && !HEX_PREFIX_RE.test(keySha256)) {
    return jsonResp({ ok: false, error: "invalid_key_sha256" }, 400);
  }

  const ts = nowIso();
  const ipHash = await getClientIpHash(request);
  const targetPrefix = keyPrefix || keySha256.slice(0, 8);

  const revokeStmt = keySha256
    ? env.DB.prepare(
        "UPDATE licenses SET status = 'revoked', revoked_at = ? WHERE key_sha256 = ?"
      ).bind(ts, keySha256)
    : env.DB.prepare(
        "UPDATE licenses SET status = 'revoked', revoked_at = ? WHERE key_prefix = ?"
      ).bind(ts, keyPrefix);

  const [updRes] = await env.DB.batch([
    revokeStmt,
    env.DB.prepare(
      "INSERT INTO audit_log (ts_utc, event_type, key_prefix, machine_id, allow, reason, client_version, client_ip_hash) VALUES (?, 'admin_revoke', ?, NULL, 0, 'revoked_by_admin', NULL, ?)"
    ).bind(ts, targetPrefix, ipHash),
  ]);

  return jsonResp({
    ok: true,
    revoked_count: updRes.meta.changes ?? 0,
    key_prefix: targetPrefix,
    revoked_at: ts,
  });
}

async function handleAdminListLicenses(url: URL, env: Env): Promise<Response> {
  const keyPrefix = (url.searchParams.get("key_prefix") || "").trim().toLowerCase();
  const limitRaw = Number(url.searchParams.get("limit") || "50");
  const limit = Number.isFinite(limitRaw) ? Math.min(Math.max(Math.trunc(limitRaw), 1), 100) : 50;

  let res: D1Result<Omit<LicenseRow, "key_sha256">>;
  if (keyPrefix) {
    if (!HEX_PREFIX_RE.test(keyPrefix)) {
      return jsonResp({ ok: false, error: "invalid_key_prefix" }, 400);
    }
    res = await env.DB.prepare(
      "SELECT key_prefix, label, tier, machine_id, max_machines, status, created_at, expires_at, revoked_at, last_seen_at FROM licenses WHERE key_prefix = ?"
    )
      .bind(keyPrefix)
      .all<Omit<LicenseRow, "key_sha256">>();
  } else {
    res = await env.DB.prepare(
      "SELECT key_prefix, label, tier, machine_id, max_machines, status, created_at, expires_at, revoked_at, last_seen_at FROM licenses WHERE created_at > '' ORDER BY created_at DESC LIMIT ?"
    )
      .bind(limit)
      .all<Omit<LicenseRow, "key_sha256">>();
  }

  return jsonResp({
    ok: true,
    count: res.results.length,
    licenses: res.results,
  });
}

async function handleAdminGetKillSwitch(env: Env): Promise<Response> {
  const row = await env.DB.prepare(
    "SELECT enabled, reason, updated_at FROM global_kill_switch WHERE id = 1"
  ).first<KillSwitchRow>();
  return jsonResp({
    ok: true,
    enabled: row ? row.enabled === 1 : false,
    reason: row?.reason || "",
    updated_at: row?.updated_at || null,
  });
}

async function handleAdminSetKillSwitch(request: Request, env: Env): Promise<Response> {
  const parsed = await readJsonObject(request, MAX_JSON_BODY_BYTES);
  if (!parsed.ok) {
    return jsonResp({ ok: false, error: parsed.code, message: parsed.message }, parsed.status);
  }
  if (typeof parsed.data.enabled !== "boolean") {
    return jsonResp({ ok: false, error: "invalid_enabled_boolean" }, 400);
  }
  const enabledInt = parsed.data.enabled ? 1 : 0;
  const reason =
    typeof parsed.data.reason === "string"
      ? parsed.data.reason.trim().slice(0, 256)
      : parsed.data.enabled
      ? "emergency_kill_switch"
      : "restored";
  const ts = nowIso();
  const ipHash = await getClientIpHash(request);

  await env.DB.batch([
    env.DB.prepare(
      "UPDATE global_kill_switch SET enabled = ?, reason = ?, updated_at = ? WHERE id = 1"
    ).bind(enabledInt, reason, ts),
    env.DB.prepare(
      "INSERT INTO audit_log (ts_utc, event_type, key_prefix, machine_id, allow, reason, client_version, client_ip_hash) VALUES (?, 'admin_kill_switch', NULL, NULL, ?, ?, NULL, ?)"
    ).bind(ts, enabledInt === 0 ? 1 : 0, reason, ipHash),
  ]);

  return jsonResp({
    ok: true,
    enabled: parsed.data.enabled,
    reason,
    updated_at: ts,
  });
}

async function handleAdminAudit(url: URL, env: Env): Promise<Response> {
  const keyPrefix = (url.searchParams.get("key_prefix") || "").trim().toLowerCase();
  const limitRaw = Number(url.searchParams.get("limit") || "20");
  const limit = Number.isFinite(limitRaw) ? Math.min(Math.max(Math.trunc(limitRaw), 1), 100) : 20;

  let res: D1Result<AuditRow>;
  if (keyPrefix) {
    if (!HEX_PREFIX_RE.test(keyPrefix)) {
      return jsonResp({ ok: false, error: "invalid_key_prefix" }, 400);
    }
    res = await env.DB.prepare(
      "SELECT id, ts_utc, event_type, key_prefix, machine_id, allow, reason, client_version FROM audit_log WHERE key_prefix = ? ORDER BY ts_utc DESC LIMIT ?"
    )
      .bind(keyPrefix, limit)
      .all<AuditRow>();
  } else {
    res = await env.DB.prepare(
      "SELECT id, ts_utc, event_type, key_prefix, machine_id, allow, reason, client_version FROM audit_log WHERE ts_utc > '' ORDER BY ts_utc DESC LIMIT ?"
    )
      .bind(limit)
      .all<AuditRow>();
  }

  return jsonResp({
    ok: true,
    count: res.results.length,
    entries: res.results.map((r) => ({
      ...r,
      allow: r.allow === 1,
    })),
  });
}

// ------------------------------------------------------------------ Async Pull Queue

async function handleJobCreate(
  request: Request,
  env: Env,
  caller: { keyPrefix: string }
): Promise<Response> {
  const parsed = await readJsonObject(request, MAX_JSON_BODY_BYTES);
  if (!parsed.ok) {
    return jsonResp({ ok: false, error: parsed.code, message: parsed.message }, parsed.status);
  }
  if (containsBinaryDataPayload(parsed.data)) {
    return jsonResp(
      {
        ok: false,
        error: "metadata_only_policy",
        message: "Media/binary payloads are forbidden on Control Plane; pass metadata/paths only.",
      },
      400
    );
  }

  const idemHeader = (request.headers.get("Idempotency-Key") || "").trim();
  const idemBody =
    typeof parsed.data.idempotency_key === "string"
      ? parsed.data.idempotency_key.trim()
      : "";
  const idempotencyKey = idemHeader || idemBody || null;
  if (idempotencyKey && !SAFE_ID_RE.test(idempotencyKey)) {
    return jsonResp({ ok: false, error: "invalid_idempotency_key" }, 400);
  }

  if (idempotencyKey) {
    const existing = await env.DB.prepare(
      "SELECT job_id, idempotency_key, key_prefix, status, payload_json, claimed_by, receipt_json, created_at, updated_at FROM jobs WHERE idempotency_key = ?"
    )
      .bind(idempotencyKey)
      .first<JobRow>();
    if (existing) {
      return jsonResp({
        ok: true,
        idempotent_replay: true,
        job: formatJob(existing),
      });
    }
  }

  const jobId = "job_" + randomHex(12);
  const ts = nowIso();
  const payloadObj =
    parsed.data.payload !== undefined ? parsed.data.payload : parsed.data;
  const payloadJson = JSON.stringify(payloadObj);

  try {
    await env.DB.prepare(
      "INSERT INTO jobs (job_id, idempotency_key, key_prefix, status, payload_json, claimed_by, receipt_json, created_at, updated_at) VALUES (?, ?, ?, 'QUEUED', ?, NULL, NULL, ?, ?)"
    )
      .bind(jobId, idempotencyKey, caller.keyPrefix, payloadJson, ts, ts)
      .run();
  } catch (err) {
    // Race-safe idempotency replay if concurrent insert collided on UNIQUE(idempotency_key)
    if (idempotencyKey && String(err).toLowerCase().includes("unique")) {
      const existing = await env.DB.prepare(
        "SELECT job_id, idempotency_key, key_prefix, status, payload_json, claimed_by, receipt_json, created_at, updated_at FROM jobs WHERE idempotency_key = ?"
      )
        .bind(idempotencyKey)
        .first<JobRow>();
      if (existing) {
        return jsonResp({
          ok: true,
          idempotent_replay: true,
          job: formatJob(existing),
        });
      }
    }
    throw err;
  }

  const created: JobRow = {
    job_id: jobId,
    idempotency_key: idempotencyKey,
    key_prefix: caller.keyPrefix,
    status: "QUEUED",
    payload_json: payloadJson,
    claimed_by: null,
    receipt_json: null,
    created_at: ts,
    updated_at: ts,
  };
  return jsonResp(
    {
      ok: true,
      idempotent_replay: false,
      job: formatJob(created),
    },
    201
  );
}

async function handleJobClaimNext(url: URL, env: Env): Promise<Response> {
  const workerIdRaw = (url.searchParams.get("worker_id") || "worker-local").trim();
  const claimedBy = SAFE_ID_RE.test(workerIdRaw) ? workerIdRaw : "worker-local";
  const ts = nowIso();

  // Fast indexed empty-queue peek: 0 rows read when queue is empty!
  const peek = await env.DB.prepare(
    "SELECT job_id FROM jobs WHERE status = 'QUEUED' ORDER BY created_at ASC LIMIT 1"
  ).all<{ job_id: string }>();

  if (peek.results.length === 0) {
    return jsonResp({
      ok: true,
      job: null,
      d1_meta: {
        rows_read: peek.meta.rows_read ?? 0,
        rows_written: peek.meta.rows_written ?? 0,
        duration_ms: peek.meta.duration ?? 0,
      },
    });
  }

  // TRUE 1-statement atomic claim (no SELECT-then-UPDATE double-claim race)
  const res = await env.DB.prepare(
    "UPDATE jobs SET status = 'CLAIMED', claimed_by = ?, updated_at = ? WHERE job_id = (SELECT job_id FROM jobs WHERE status = 'QUEUED' ORDER BY created_at ASC LIMIT 1) AND status = 'QUEUED' RETURNING job_id, idempotency_key, key_prefix, status, payload_json, claimed_by, receipt_json, created_at, updated_at"
  )
    .bind(claimedBy, ts)
    .all<JobRow>();

  const row = res.results[0] || null;
  return jsonResp({
    ok: true,
    job: row ? formatJob(row) : null,
    d1_meta: {
      rows_read: (peek.meta.rows_read ?? 0) + (res.meta.rows_read ?? 0),
      rows_written: res.meta.rows_written ?? 0,
      duration_ms: (peek.meta.duration ?? 0) + (res.meta.duration ?? 0),
    },
  });
}

async function handleJobReceipt(
  request: Request,
  env: Env,
  jobId: string
): Promise<Response> {
  if (!SAFE_ID_RE.test(jobId)) {
    return jsonResp({ ok: false, error: "invalid_job_id" }, 400);
  }
  const parsed = await readJsonObject(request, MAX_JSON_BODY_BYTES);
  if (!parsed.ok) {
    return jsonResp({ ok: false, error: parsed.code, message: parsed.message }, parsed.status);
  }
  if (containsBinaryDataPayload(parsed.data)) {
    return jsonResp(
      {
        ok: false,
        error: "metadata_only_policy",
        message: "Receipt must contain metadata only (local_path, sha256, verify), never media bytes.",
      },
      400
    );
  }

  const statusRaw =
    typeof parsed.data.status === "string"
      ? parsed.data.status.trim().toUpperCase()
      : "DONE";
  if (statusRaw !== "DONE" && statusRaw !== "FAILED") {
    return jsonResp({ ok: false, error: "invalid_receipt_status" }, 400);
  }

  const rsrc =
    parsed.data.receipt &&
    typeof parsed.data.receipt === "object" &&
    !Array.isArray(parsed.data.receipt)
      ? (parsed.data.receipt as Record<string, unknown>)
      : parsed.data;

  const receiptObj = {
    local_path:
      typeof rsrc.local_path === "string" ? rsrc.local_path : null,
    sha256: typeof rsrc.sha256 === "string" ? rsrc.sha256 : null,
    verify: rsrc.verify ?? null,
    error: typeof rsrc.error === "string" ? rsrc.error : null,
    meta: rsrc.meta ?? null,
  };
  const ts = nowIso();

  const updated = await env.DB.prepare(
    "UPDATE jobs SET status = ?, receipt_json = ?, updated_at = ? WHERE job_id = ? RETURNING job_id, idempotency_key, key_prefix, status, payload_json, claimed_by, receipt_json, created_at, updated_at"
  )
    .bind(statusRaw, JSON.stringify(receiptObj), ts, jobId)
    .first<JobRow>();

  if (!updated) {
    return jsonResp({ ok: false, error: "job_not_found" }, 404);
  }
  return jsonResp({
    ok: true,
    job: formatJob(updated),
  });
}

async function handleJobGet(env: Env, jobId: string): Promise<Response> {
  if (!SAFE_ID_RE.test(jobId)) {
    return jsonResp({ ok: false, error: "invalid_job_id" }, 400);
  }
  const row = await env.DB.prepare(
    "SELECT job_id, idempotency_key, key_prefix, status, payload_json, claimed_by, receipt_json, created_at, updated_at FROM jobs WHERE job_id = ?"
  )
    .bind(jobId)
    .first<JobRow>();
  if (!row) {
    return jsonResp({ ok: false, error: "job_not_found" }, 404);
  }
  return jsonResp({
    ok: true,
    job: formatJob(row),
  });
}

// ------------------------------------------------------------------ Stateless MCP Streamable HTTP (JSON-RPC 2.0)

function negotiateMcpVersion(requested: unknown): string {
  if (typeof requested === "string") {
    for (const v of SUPPORTED_MCP_VERSIONS) {
      if (v === requested) return v;
    }
  }
  return DEFAULT_MCP_VERSION;
}

const MCP_TOOLS = [
  {
    name: "ping",
    description: "Stateless connectivity and latency echo check for GLOW Automation Host.",
    inputSchema: {
      type: "object",
      properties: {
        message: { type: "string", description: "Optional short echo string." },
      },
      additionalProperties: false,
    },
  },
  {
    name: "host_status",
    description: "Return live GLOW Automation Host health, D1 APAC reachability, kill-switch status, and supported MCP protocol versions.",
    inputSchema: {
      type: "object",
      properties: {},
      additionalProperties: false,
    },
  },
  {
    name: "fetch_result",
    description: "Fetch metadata-only job status and receipt (local_path, sha256, verify) from D1 by job_id. Requires X-License-Key or Admin Bearer header.",
    inputSchema: {
      type: "object",
      properties: {
        job_id: { type: "string", description: "Safe job identifier (e.g. job_...)" },
      },
      required: ["job_id"],
      additionalProperties: false,
    },
  },
];

async function handleMcp(request: Request, env: Env): Promise<Response> {
  if (request.method === "GET") {
    return jsonResp(
      {
        error: "sse_disabled_stateless_json_only",
        message:
          "GLOW Automation Host MCP endpoint is strictly stateless JSON-RPC 2.0 over HTTP POST (zero unbounded SSE streams).",
      },
      405,
      { Allow: "POST, OPTIONS" }
    );
  }

  if (request.method !== "POST") {
    return jsonResp({ error: "method_not_allowed" }, 405, { Allow: "POST, OPTIONS" });
  }

  const allowed = await checkRateLimit(env.MCP_LIMITER, "mcp", request);
  if (!allowed) {
    return jsonResp(
      {
        jsonrpc: "2.0",
        id: null,
        error: { code: -32029, message: "rate_limited" },
      },
      429,
      { "Retry-After": "60" }
    );
  }

  const parsed = await readJsonObject(request, MAX_JSON_BODY_BYTES);
  if (!parsed.ok) {
    return jsonResp(
      {
        jsonrpc: "2.0",
        id: null,
        error: { code: -32700, message: parsed.message },
      },
      parsed.status === 413 ? 413 : parsed.status === 415 ? 415 : 400
    );
  }

  const msg = parsed.data;
  const id = msg.id !== undefined ? msg.id : undefined;
  const method = typeof msg.method === "string" ? msg.method : "";
  const params =
    msg.params && typeof msg.params === "object" && !Array.isArray(msg.params)
      ? (msg.params as Record<string, unknown>)
      : {};

  if (msg.jsonrpc !== "2.0" || !method) {
    return jsonResp(
      {
        jsonrpc: "2.0",
        id: id ?? null,
        error: { code: -32600, message: "Invalid JSON-RPC 2.0 request" },
      },
      400
    );
  }

  // Notifications return 202 Accepted immediately (zero body, zero SSE)
  if (method === "notifications/initialized" || (id === undefined && method.startsWith("notifications/"))) {
    return new Response(null, { status: 202, headers: baseHeaders() });
  }

  if (method === "initialize") {
    const negotiated = negotiateMcpVersion(params.protocolVersion);
    return jsonResp(
      {
        jsonrpc: "2.0",
        id: id ?? null,
        result: {
          protocolVersion: negotiated,
          capabilities: {
            tools: { listChanged: false },
          },
          serverInfo: {
            name: env.SERVICE_NAME || "glow-auto-host",
            version: env.SERVICE_VERSION || "0.2.0",
          },
        },
      },
      200,
      { "MCP-Protocol-Version": negotiated }
    );
  }

  if (method === "ping") {
    return jsonResp({
      jsonrpc: "2.0",
      id: id ?? null,
      result: {},
    });
  }

  if (method === "tools/list") {
    return jsonResp({
      jsonrpc: "2.0",
      id: id ?? null,
      result: {
        tools: MCP_TOOLS,
      },
    });
  }

  if (method === "tools/call") {
    const toolName = typeof params.name === "string" ? params.name : "";
    const args =
      params.arguments &&
      typeof params.arguments === "object" &&
      !Array.isArray(params.arguments)
        ? (params.arguments as Record<string, unknown>)
        : {};

    if (toolName === "ping") {
      const echo = typeof args.message === "string" ? args.message.slice(0, 256) : null;
      return jsonResp(
        {
          jsonrpc: "2.0",
          id: id ?? null,
          result: {
            content: [
              {
                type: "text",
                text: JSON.stringify({
                  ok: true,
                  pong: true,
                  protocolVersion: DEFAULT_MCP_VERSION,
                  service: env.SERVICE_NAME || "glow-auto-host",
                  version: env.SERVICE_VERSION || "0.2.0",
                  echo,
                  ts_utc: nowIso(),
                }),
              },
            ],
            isError: false,
          },
        },
        200,
        { "MCP-Protocol-Version": DEFAULT_MCP_VERSION }
      );
    }

    if (toolName === "host_status") {
      const row = await env.DB.prepare(
        "SELECT enabled, reason, updated_at FROM global_kill_switch WHERE id = 1"
      ).first<KillSwitchRow>();
      return jsonResp({
        jsonrpc: "2.0",
        id: id ?? null,
        result: {
          content: [
            {
              type: "text",
              text: JSON.stringify({
                ok: true,
                service: env.SERVICE_NAME || "glow-auto-host",
                version: env.SERVICE_VERSION || "0.2.0",
                runtime: "cloudflare-workers",
                mcp_protocol_versions: SUPPORTED_MCP_VERSIONS,
                grace_hours: GRACE_HOURS,
                d1_ok: true,
                kill_switch: {
                  enabled: row ? row.enabled === 1 : false,
                  reason: row?.reason || "",
                  updated_at: row?.updated_at || null,
                },
                ts_utc: nowIso(),
              }),
            },
          ],
          isError: false,
        },
      });
    }

    if (toolName === "fetch_result") {
      const auth = await authenticateJobOrMcpCaller(request, env);
      if (!auth.ok) {
        return jsonResp({
          jsonrpc: "2.0",
          id: id ?? null,
          error: {
            code: -32001,
            message: `auth_required_for_fetch_result:${auth.reason}`,
          },
        });
      }
      const jobId = typeof args.job_id === "string" ? args.job_id.trim() : "";
      if (!SAFE_ID_RE.test(jobId)) {
        return jsonResp({
          jsonrpc: "2.0",
          id: id ?? null,
          result: {
            content: [{ type: "text", text: JSON.stringify({ ok: false, error: "invalid_job_id" }) }],
            isError: true,
          },
        });
      }
      const row = await env.DB.prepare(
        "SELECT job_id, idempotency_key, key_prefix, status, payload_json, claimed_by, receipt_json, created_at, updated_at FROM jobs WHERE job_id = ?"
      )
        .bind(jobId)
        .first<JobRow>();
      if (!row) {
        return jsonResp({
          jsonrpc: "2.0",
          id: id ?? null,
          result: {
            content: [{ type: "text", text: JSON.stringify({ ok: false, error: "job_not_found", job_id: jobId }) }],
            isError: true,
          },
        });
      }
      return jsonResp({
        jsonrpc: "2.0",
        id: id ?? null,
        result: {
          content: [{ type: "text", text: JSON.stringify({ ok: true, job: formatJob(row) }) }],
          isError: false,
        },
      });
    }

    return jsonResp({
      jsonrpc: "2.0",
      id: id ?? null,
      error: { code: -32602, message: `Unknown tool: ${toolName}` },
    });
  }

  return jsonResp({
    jsonrpc: "2.0",
    id: id ?? null,
    error: { code: -32601, message: `Method not found: ${method}` },
  });
}

// ------------------------------------------------------------------ Router

function attachIsolateHeaders(resp: Response, seq: number): Response {
  const out = new Response(resp.body, resp);
  out.headers.set("X-Glow-Isolate-Id", ISOLATE_ID);
  out.headers.set("X-Glow-Isolate-Seq", String(seq));
  out.headers.set("X-Glow-Isolate-Cold", seq === 1 ? "true" : "false");
  return out;
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    if (!ISOLATE_ID) {
      ISOLATE_ID = crypto.randomUUID().slice(0, 8);
    }
    ISOLATE_REQ_SEQ += 1;
    const reqSeq = ISOLATE_REQ_SEQ;
    const isCold = reqSeq === 1;

    if (request.method === "OPTIONS") {
      return attachIsolateHeaders(
        new Response(null, { status: 204, headers: baseHeaders() }),
        reqSeq
      );
    }

    const url = new URL(request.url);
    const path = url.pathname;

    try {
      let resp: Response;
      // Health & Public Key
      if (path === "/health" && request.method === "GET") {
        resp = await handleHealth(env);
      } else if (path === "/v1/license/public-key" && request.method === "GET") {
        resp = handlePublicKey(env);
      } else if (path === "/v1/license/verify" && request.method === "POST") {
        // License Verification
        resp = await handleLicenseVerify(request, env);
      } else if (path === "/mcp") {
        // Stateless MCP JSON-RPC 2.0
        console.log(
          JSON.stringify({
            tag: "mcp_diag",
            isolate_id: ISOLATE_ID,
            seq: reqSeq,
            cold: isCold,
          })
        );
        resp = await handleMcp(request, env);
      } else if (path.startsWith("/v1/admin/")) {
        // Admin API
        const deny = await requireAdmin(request, env);
        if (deny) {
          resp = deny;
        } else if (path === "/v1/admin/licenses/issue" && request.method === "POST") {
          resp = await handleAdminIssue(request, env);
        } else if (path === "/v1/admin/licenses/revoke" && request.method === "POST") {
          resp = await handleAdminRevoke(request, env);
        } else if (path === "/v1/admin/licenses" && request.method === "GET") {
          resp = await handleAdminListLicenses(url, env);
        } else if (path === "/v1/admin/kill-switch" && request.method === "GET") {
          resp = await handleAdminGetKillSwitch(env);
        } else if (path === "/v1/admin/kill-switch" && request.method === "POST") {
          resp = await handleAdminSetKillSwitch(request, env);
        } else if (path === "/v1/admin/audit" && request.method === "GET") {
          resp = await handleAdminAudit(url, env);
        } else {
          resp = jsonResp({ ok: false, error: "not_found" }, 404);
        }
      } else if (path === "/v1/jobs" || path.startsWith("/v1/jobs/")) {
        // Async Pull Queue (/v1/jobs*)
        const allowed = await checkRateLimit(env.JOBS_LIMITER, "jobs", request);
        if (!allowed) {
          resp = jsonResp({ ok: false, error: "rate_limited" }, 429, {
            "Retry-After": "60",
          });
        } else {
          const auth = await authenticateJobOrMcpCaller(request, env);
          if (!auth.ok) {
            resp = jsonResp({ ok: false, error: auth.reason }, auth.status);
          } else if (path === "/v1/jobs" && request.method === "POST") {
            resp = await handleJobCreate(request, env, auth);
          } else if (path === "/v1/jobs/next" && request.method === "GET") {
            resp = await handleJobClaimNext(url, env);
          } else {
            const receiptMatch = path.match(/^\/v1\/jobs\/([^/]+)\/receipt$/);
            const getMatch = path.match(/^\/v1\/jobs\/([^/]+)$/);
            if (receiptMatch && request.method === "POST") {
              resp = await handleJobReceipt(request, env, decodeURIComponent(receiptMatch[1]));
            } else if (getMatch && request.method === "GET") {
              resp = await handleJobGet(env, decodeURIComponent(getMatch[1]));
            } else {
              resp = jsonResp({ ok: false, error: "not_found" }, 404);
            }
          }
        }
      } else {
        resp = jsonResp(
          {
            ok: false,
            error: "not_found",
            service: env.SERVICE_NAME || "glow-auto-host",
          },
          404
        );
      }
      return attachIsolateHeaders(resp, reqSeq);
    } catch (err) {
      return attachIsolateHeaders(
        jsonResp(
          {
            ok: false,
            error: "internal_error",
            message: err instanceof Error ? err.message : "unexpected_error",
          },
          500
        ),
        reqSeq
      );
    }
  },
};

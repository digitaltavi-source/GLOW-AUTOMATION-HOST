(() => {
  "use strict";

  const $ = (id) => document.getElementById(id);

  function baseUrl() {
    return ($("hostUrl").value || "").trim().replace(/\/+$/, "");
  }

  function show(elId, status, data) {
    const prefix = status !== null ? `[HTTP ${status}]\n` : "";
    $(elId).textContent = prefix + (typeof data === "string" ? data : JSON.stringify(data, null, 2));
  }

  async function apiFetch(path, opts = {}) {
    const res = await fetch(baseUrl() + path, opts);
    const text = await res.text();
    let body = text;
    try {
      body = text ? JSON.parse(text) : null;
    } catch {
      body = text;
    }
    return { status: res.status, ok: res.ok, body };
  }

  function adminHeaders() {
    const sec = ($("adminSecret").value || "").trim();
    const h = { "Content-Type": "application/json" };
    if (sec) h["Authorization"] = `Bearer ${sec}`;
    return h;
  }

  function jobHeaders(extra = {}) {
    const key = ($("jobKey").value || "").trim();
    const sec = ($("adminSecret").value || "").trim();
    const h = { "Content-Type": "application/json", ...extra };
    if (key) {
      h["X-License-Key"] = key;
    } else if (sec) {
      h["Authorization"] = `Bearer ${sec}`;
    }
    return h;
  }

  function base64UrlToBytes(b64url) {
    const pad = "=".repeat((4 - (b64url.length % 4)) % 4);
    const b64 = (b64url + pad).replace(/-/g, "+").replace(/_/g, "/");
    const bin = atob(b64);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }

  async function verifyLeaseEd25519(lease) {
    if (!lease || !lease.payload_b64 || !lease.signature_b64) {
      return { verified: false, detail: "no_lease_present" };
    }
    const pkRes = await apiFetch("/v1/license/public-key");
    if (!pkRes.ok || !pkRes.body || !pkRes.body.jwk) {
      return { verified: false, detail: "public_key_fetch_failed" };
    }
    if (!window.crypto || !window.crypto.subtle) {
      return { verified: false, detail: "webcrypto_unavailable_in_context" };
    }
    try {
      const pubKey = await crypto.subtle.importKey(
        "jwk",
        pkRes.body.jwk,
        { name: "Ed25519" },
        false,
        ["verify"]
      );
      const valid = await crypto.subtle.verify(
        { name: "Ed25519" },
        pubKey,
        base64UrlToBytes(lease.signature_b64),
        new TextEncoder().encode(lease.payload_b64)
      );
      return { verified: valid, kid: pkRes.body.kid };
    } catch (err) {
      return { verified: false, detail: String(err) };
    }
  }

  async function runHealth() {
    const dot = $("healthDot");
    const badge = $("badgeKillSwitch");
    try {
      const r = await apiFetch("/health");
      show("outHealth", r.status, r.body);
      if (r.ok && r.body && r.body.ok) {
        dot.className = "dot ok";
        const ks = r.body.kill_switch && r.body.kill_switch.enabled;
        badge.textContent = ks ? "KILL-SWITCH ON" : "ONLINE / ARMED";
        badge.className = ks ? "badge badge-danger" : "badge badge-mint";
      } else {
        dot.className = "dot err";
        badge.textContent = "ERROR";
        badge.className = "badge badge-danger";
      }
    } catch (err) {
      dot.className = "dot err";
      badge.textContent = "UNREACHABLE";
      badge.className = "badge badge-danger";
      show("outHealth", null, String(err));
    }
  }

  $("btnRefreshHealth").addEventListener("click", runHealth);
  $("btnHealth").addEventListener("click", runHealth);

  $("btnPubKey").addEventListener("click", async () => {
    try {
      const r = await apiFetch("/v1/license/public-key");
      show("outHealth", r.status, r.body);
    } catch (err) {
      show("outHealth", null, String(err));
    }
  });

  async function callMcp(payload) {
    try {
      const r = await apiFetch("/mcp", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
      show("outMcp", r.status, r.body);
    } catch (err) {
      show("outMcp", null, String(err));
    }
  }

  $("btnMcpInit").addEventListener("click", () =>
    callMcp({
      jsonrpc: "2.0",
      id: 1,
      method: "initialize",
      params: {
        protocolVersion: "2025-11-25",
        capabilities: {},
        clientInfo: { name: "glow-host-ui", version: "0.2.0" },
      },
    })
  );
  $("btnMcpList").addEventListener("click", () =>
    callMcp({ jsonrpc: "2.0", id: 2, method: "tools/list", params: {} })
  );
  $("btnMcpPing").addEventListener("click", () =>
    callMcp({
      jsonrpc: "2.0",
      id: 3,
      method: "tools/call",
      params: { name: "ping", arguments: { message: "hello-from-host-ui" } },
    })
  );
  $("btnMcpStatus").addEventListener("click", () =>
    callMcp({
      jsonrpc: "2.0",
      id: 4,
      method: "tools/call",
      params: { name: "host_status", arguments: {} },
    })
  );

  $("btnVerifyLicense").addEventListener("click", async () => {
    const badge = $("badgeLeaseVerify");
    try {
      const r = await apiFetch("/v1/license/verify", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          key: $("verifyKey").value,
          machine_id: $("verifyMachine").value,
          version: "host-ui-0.2.0",
        }),
      });
      let sigCheck = null;
      if (r.ok && r.body && r.body.allow && r.body.lease) {
        sigCheck = await verifyLeaseEd25519(r.body.lease);
        badge.textContent = sigCheck.verified ? "ED25519 VALID" : "SIG CHECK FAILED";
        badge.className = sigCheck.verified ? "badge badge-mint" : "badge badge-danger";
      } else {
        badge.textContent = (r.body && r.body.reason) ? String(r.body.reason).toUpperCase() : "DENIED";
        badge.className = "badge badge-warn";
      }
      show("outVerify", r.status, { verify_response: r.body, ed25519_client_check: sigCheck });
    } catch (err) {
      badge.textContent = "ERROR";
      badge.className = "badge badge-danger";
      show("outVerify", null, String(err));
    }
  });

  $("btnAdminIssue").addEventListener("click", async () => {
    try {
      const expires = ($("issueExpires").value || "").trim();
      const r = await apiFetch("/v1/admin/licenses/issue", {
        method: "POST",
        headers: adminHeaders(),
        body: JSON.stringify({
          label: ($("issueLabel").value || "").trim() || "ui-issued-key",
          tier: $("issueTier").value,
          expires_at: expires || null,
        }),
      });
      show("outAdmin", r.status, r.body);
    } catch (err) {
      show("outAdmin", null, String(err));
    }
  });

  $("btnAdminRevoke").addEventListener("click", async () => {
    try {
      const r = await apiFetch("/v1/admin/licenses/revoke", {
        method: "POST",
        headers: adminHeaders(),
        body: JSON.stringify({ key_prefix: ($("revokePrefix").value || "").trim() }),
      });
      show("outAdmin", r.status, r.body);
    } catch (err) {
      show("outAdmin", null, String(err));
    }
  });

  $("btnAdminList").addEventListener("click", async () => {
    try {
      const prefix = ($("revokePrefix").value || "").trim();
      const q = prefix ? `?key_prefix=${encodeURIComponent(prefix)}` : "";
      const r = await apiFetch(`/v1/admin/licenses${q}`, { headers: adminHeaders() });
      show("outAdmin", r.status, r.body);
    } catch (err) {
      show("outAdmin", null, String(err));
    }
  });

  $("btnAdminAudit").addEventListener("click", async () => {
    try {
      const prefix = ($("revokePrefix").value || "").trim();
      const q = prefix ? `?key_prefix=${encodeURIComponent(prefix)}&limit=20` : "?limit=20";
      const r = await apiFetch(`/v1/admin/audit${q}`, { headers: adminHeaders() });
      show("outAdmin", r.status, r.body);
    } catch (err) {
      show("outAdmin", null, String(err));
    }
  });

  async function setKillSwitch(enabled) {
    try {
      const r = await apiFetch("/v1/admin/kill-switch", {
        method: "POST",
        headers: adminHeaders(),
        body: JSON.stringify({
          enabled,
          reason: ($("killReason").value || "").trim() || (enabled ? "operator-halt" : "operator-restore"),
        }),
      });
      show("outAdmin", r.status, r.body);
      await runHealth();
    } catch (err) {
      show("outAdmin", null, String(err));
    }
  }

  $("btnKillOn").addEventListener("click", () => setKillSwitch(true));
  $("btnKillOff").addEventListener("click", () => setKillSwitch(false));

  $("btnJobSubmit").addEventListener("click", async () => {
    try {
      const payload = JSON.parse($("jobPayload").value || "{}");
      const idem = ($("jobIdem").value || "").trim();
      const extra = idem ? { "Idempotency-Key": idem } : {};
      const r = await apiFetch("/v1/jobs", {
        method: "POST",
        headers: jobHeaders(extra),
        body: JSON.stringify({ payload }),
      });
      if (r.ok && r.body && r.body.job && r.body.job.job_id) {
        $("jobFetchId").value = r.body.job.job_id;
      }
      show("outJobs", r.status, r.body);
    } catch (err) {
      show("outJobs", null, String(err));
    }
  });

  $("btnJobNext").addEventListener("click", async () => {
    try {
      const r = await apiFetch("/v1/jobs/next?worker_id=host-ui-probe", {
        headers: jobHeaders(),
      });
      if (r.ok && r.body && r.body.job && r.body.job.job_id) {
        $("jobFetchId").value = r.body.job.job_id;
      }
      show("outJobs", r.status, r.body);
    } catch (err) {
      show("outJobs", null, String(err));
    }
  });

  $("btnJobFetch").addEventListener("click", async () => {
    try {
      const id = ($("jobFetchId").value || "").trim();
      if (!id) {
        show("outJobs", null, "Enter a job_id first.");
        return;
      }
      const r = await apiFetch(`/v1/jobs/${encodeURIComponent(id)}`, {
        headers: jobHeaders(),
      });
      show("outJobs", r.status, r.body);
    } catch (err) {
      show("outJobs", null, String(err));
    }
  });

  // Initial health probe on load
  runHealth();
})();

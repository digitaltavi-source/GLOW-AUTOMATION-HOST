# Hostinger hPanel Upload Guide — GLOW Automation Host Static UI (`v0.2.0`)

This bundle is 100% static HTML/CSS/JS with zero server-side dependencies and zero hardcoded secrets. It communicates directly with the Cloudflare Workers Control Plane at `https://glow-auto-host.vernon-luan84.workers.dev` over HTTPS.

## 3-Step Manual Upload (hPanel)

1. **Verify SHA-256 checksum locally** before uploading:
   ```bash
   sha256sum -c host-ui/dist/glow-auto-host-ui-v0.2.0.zip.sha256
   ```
2. **Upload & extract in Hostinger hPanel File Manager:**
   - Log in to **Hostinger hPanel** &rarr; **Files** &rarr; **File Manager** &rarr; open your target web root (e.g., `public_html/` or a dedicated subdomain directory such as `public_html/host/`).
   - Click **Upload** and select `glow-auto-host-ui-v0.2.0.zip`.
   - Right-click `glow-auto-host-ui-v0.2.0.zip` &rarr; **Extract** directly into that folder so `index.html`, `styles.css`, and `app.js` sit at the folder root (then remove the uploaded `.zip` file from the public web root).
3. **Smoke-test in browser:**
   - Open your hosted HTTPS URL (e.g., `https://<your-domain>/` or `https://<your-domain>/host/`).
   - Confirm the top-left status dot turns mint green (`ONLINE / ARMED`) and `GET /health` shows `"d1_ok": true`.
   - **Security note:** Never store `ADMIN_API_SECRET` in static files or `localStorage`; enter it only in the session-memory Admin input when issuing/revoking keys or toggling the Global Kill-Switch.

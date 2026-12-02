# GLOW Flow Link (`v0.1.0`) & License Server (`WO1` + `WO2`)

Cầu nối cục bộ mỏng (**Thin Windows/Local Chrome CDP Bridge**) dành riêng cho **Google Flow (`Veo 3.1 - Lite`, 8 giây)** dùng chung lõi single-source `glow_flow_core` với `GLOW Auto v1.0.4` (**Zero-Fork**), đi kèm **License Server `100%` Python Stdlib + SQLite (`:18092`)**.

---

## 1. Kiến trúc & Ranh giới An toàn (`owns_factory_flow = false`)

- **`flow_link/` (`WO1` · `127.0.0.1:18091`):**
  - Chỉ phụ thuộc duy nhất `playwright>=1.40` (không kéo `rembg`, `faster-whisper`, hay thư viện nặng).
  - Gắn vào phiên Chrome thật đang mở sẵn qua `connect_over_cdp` (`DevToolsActivePort` hoặc `cdp_endpoint`) trên **tài khoản Google phụ dành riêng cho Flow**.
  - **Không bao giờ** trích xuất cookie/mật khẩu, không lưu `storage_state.json`, không tự mở trình duyệt thứ hai trên profile chính, và không đóng trình duyệt Chrome của người dùng (chỉ đóng đúng 1 tab tạm khi xong job).
  - Chốt trần chi phí fail-closed **`max_credits_per_job: 10`** trước khi bấm Generate.
  - Ghi clip MP4 nguyên tử (`VF-003`: `.partial.mp4` -> `fsync` -> `os.replace`) và kiểm tra SHA-256 + MP4 `ftyp` header trước khi phục vụ; **tuyệt đối không sinh clip giả (`is_synthetic_fallback: false`)**.
- **`license_server/` (`WO2` · `:18092`):**
  - `100%` Python stdlib (`http.server` + `sqlite3` + `hashlib` + `secrets`).
  - **Không bao giờ lưu plaintext key**: chỉ lưu `key_sha256` và `key_prefix` (8 ký tự hex đầu của SHA-256) trong `license_server/data/licenses.db` (thư mục `0700`, file DB `0600`).
  - Giới hạn tốc độ `10 req / 60s / IP` (`HTTP 429 rate_limited`) và chỉ cho phép bind `127.0.0.1` / `::1` hoặc mạng riêng Tailscale `100.64.0.0/10` (mặc định từ chối `0.0.0.0`).
  - Offline grace **24 giờ** do License Server quyết định (`GRACE_HOURS = 24`, lưu kèm `key_sha256` trong `data/license_cache.json` quyền `0600`; client bỏ qua hoàn toàn mọi giá trị `grace_hours` người dùng tự thêm vào `config.json` / `config.local.json`). Khi server trả về `revoked` / `expired` / `unknown` / `4xx`, cache bị xoá ngay lập tức để ngăn lạm dụng offline grace.
  - **Quy tắc vận hành chuẩn:** Bòo cấp key vô thời hạn; khi muốn ngưng, Bòo thu hồi key (revoke) — client còn nối mạng thì dừng ngay, client chặn mạng thì dừng tối đa 24h sau lần verify cuối (grace).

---

## 2. Vận hành License Server trên Ubuntu (`WO2` · `:18092`)

```bash
# 1. Phát hành 1 license key mới (mặc định vô thời hạn; lưu lại key gfl_... vì chỉ hiện đúng 1 lần! Tuỳ chọn thêm --expires YYYY-MM-DD nếu cần)
python3 -B -m license_server issue --label "boo-win-test-01"

# 2. Liệt kê các key (chỉ hiện SHA-256 prefix & telemetry máy)
python3 -B -m license_server list

# 3. Thu hồi tức thì theo label hoặc ID
python3 -B -m license_server revoke --label "boo-win-test-01"

# 4. Xem nhật ký kiểm tra (audit_log)
python3 -B -m license_server audit --limit 50

# 5. Khởi chạy server trên IP Tailscale (<tailscale-ip>:18092, tự fallback 127.0.0.1 nếu tắt Tailscale)
./license_server/start_license_server.sh
```

---

## 3. Đóng gói `glow-flow-link-0.1.0.exe` trên Windows 10/11 (`WO1`)

PyInstaller không hỗ trợ biên dịch chéo `.exe` trên Linux (`WINDOWS_ONLY_BUILD_REQUIRED`). Quy trình chuẩn:

1. **Trên Ubuntu**, xuất gói mã nguồn sạch (tự nhúng `glow_flow_core/` và kiểm tra 0% rò rỉ secret):
   ```bash
   SOURCE_DATE_EPOCH=1700000000 python3 -B -m build.build_windows --prepare-source-bundle
   ```
   Kết quả tại `dist/glow-flow-link-v0.1.0-win-src.zip` + `.sha256` + `manifest.json`.
2. **Trên Windows 10/11** (cài sẵn Python 3.11+):
   - Kiểm tra mã băm SHA-256 của `glow-flow-link-v0.1.0-win-src.zip`, giải nén ra thư mục (ví dụ `C:\GLOW\glow-flow-link`).
   - Mở `cmd.exe` tại thư mục đó và chạy:
     ```bat
     build\build_windows.bat
     ```
   - Kết quả: `dist\glow-flow-link-0.1.0.exe` + `dist\glow-flow-link-0.1.0.exe.sha256` + `dist\config.json`.

---

## 4. Cấu hình `config.local.json` & Test Clip 10 Credits đầu tiên trên Windows

1. Đặt `dist\config.local.json` cạnh `glow-flow-link-0.1.0.exe` (không sửa `config.json` mẫu sạch):
   ```json
   {
     "license": {
       "server_url": "http://<tailscale-ip>:18092",
       "key": "gfl_<KEY_DO_BOO_CAP>"
     },
     "flow": {
       "cdp_auto_connect": true,
       "max_credits_per_job": 10,
       "selectors": {
         "login_indicator": "...",
         "new_project_button": "...",
         "settings_trigger": "...",
         "video_mode_radio": "...",
         "frames_mode_radio": "...",
         "model_family_button": "...",
         "model_option_veo31_lite": "...",
         "output_count_x1_radio": "...",
         "start_frame_button": "...",
         "upload_media_button": "...",
         "add_to_prompt_button": "...",
         "prompt_input": "...",
         "submit_button": "...",
         "download_button": "..."
       }
     }
   }
   ```
2. Mở Chrome trên **tài khoản Google phụ cho Flow**, đăng nhập `https://labs.google/fx/tools/flow`, mở tab `chrome://inspect/#remote-debugging` và bật Remote Debugging để tạo `DevToolsActivePort`.
3. Chạy `glow-flow-link-0.1.0.exe`:
   - **Lưu ý Windows SmartScreen:** Vì bản nội bộ `v0.1.0` chưa ký chứng chỉ EV Code-Signing, Windows có thể hiển thị *"Windows protected your PC"*. Kiểm tra khớp mã `.sha256` rồi bấm **More info** &rarr; **Run anyway**.
   - Nếu license không hợp lệ hoặc đã bị thu hồi, ứng dụng hiển thị *"License không hợp lệ / đã bị thu hồi — liên hệ Bòo"* và thoát ngay với mã `2`.
   - Khi hợp lệ, mở `http://127.0.0.1:18091` để xem trạng thái License + Chrome CDP và gửi job tạo clip 8s đầu tiên.

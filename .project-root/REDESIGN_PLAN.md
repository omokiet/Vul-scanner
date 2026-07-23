# ĐẠI KẾ HOẠCH TRÙNG TU VUL-SCANNER

## Kế hoạch 1: Trùng tu CI/CD (DevOps Standard)
**Mục tiêu:** Xây dựng luồng tự động hóa nghiêm ngặt, chặn lỗi ngay từ lúc commit, đảm bảo code lên production luôn sạch và an toàn (DevSecOps).

### Giai đoạn 1: Pre-commit & Kiểm tra chất lượng code (Continuous Integration - CI)
1. **Linting & Formatting:**
   - Backend (Python): Tích hợp `flake8` (bắt lỗi syntax) và `black` (format code).
   - Frontend (React): Tích hợp `eslint` và `prettier`.
   - Action: Nếu code sai format, CI đánh Fail ngay lập tức.
2. **Bảo mật tĩnh (SAST - DevSecOps):**
   - Tích hợp `bandit` để quét sơ bộ mã độc/lỗi bảo mật trong code Python.
   - Tích hợp `npm audit` chặn các thư viện JS dính lỗ hổng đã biết.
3. **Unit Testing:**
   - Viết test cơ bản với `pytest` cho backend (mock các request HTTP).
   - Chạy test tự động mỗi khi có Pull Request.

### Giai đoạn 2: Build & Caching (Tối ưu tốc độ)
1. **Docker Layer Caching:**
   - Cấu hình GitHub Actions cache lại Docker layers (`actions/cache`). Tránh việc `npm install` và `pip install` lại từ đầu nếu file `package.json`/`requirements.txt` không đổi.
2. **Semantic Versioning & Tagging:**
   - Gắn tag tự động cho Docker image (vd: `v1.0.1`, `latest`, `commit-sha`) thay vì chỉ dùng `latest`.

### Giai đoạn 3: Continuous Deployment (CD)
1. **Webhook Auto-Deploy:**
   - Cấu hình tự động gọi Webhook của Render (hoặc SSH vào VPS) để báo server pull image mới về chạy ngay khi quá trình Push GHCR thành công.

---

## Kế hoạch 2: Trùng tu Hệ thống (Core Architecture)
**Branch:** `feature/new-backend`

### Hiện trạng (10 module scanner + 1 file main.py)
| Module | Vấn đề chính |
|---|---|
| `main.py` | Monolith: Toàn bộ route, validation, error handling nhồi chung 1 file. Vi phạm local import (dòng 58-59). |
| `web_scanner.py` | Dùng `requests` đồng bộ + `ThreadPoolExecutor`. Wordlist hardcode trong code. |
| `subdomain_scanner.py` | Phụ thuộc 100% vào `crt.sh` (thường xuyên 502). Không có nguồn dự phòng. |
| `port_scanner.py` | Dùng raw `socket` + `ThreadPoolExecutor`. Chấp nhận được nhưng chậm. |
| `banner_scanner.py` | OK nhưng thiếu xử lý encoding edge case. |
| `ssl_scanner.py` | Dùng `datetime.utcnow()` (deprecated Python 3.12+). |
| `cors_scanner.py` | Thiếu test Null Origin attack. |
| `http_methods_scanner.py` | Thiếu kiểm tra PATCH, CONNECT. |
| `dns_scanner.py` | Chỉ check SPF/DMARC. Thiếu DKIM, Zone Transfer. |
| `tech_fingerprint.py` | Hardcode pattern nhận diện. Thiếu nhiều framework mới. |
| `upload_scanner.py` | Mới thêm. Cần kiểm tra thêm edge case. |
| `requirements.txt` | Chứa `streamlit`, `pandas` (rác từ bản cũ). |

### Edge Cases cần xử lý
| Edge Case | Ảnh hưởng | Giải pháp |
|---|---|---|
| Target có redirect chain (301→302→200) | Scan sai URL đích | Cấu hình `follow_redirects=True` + ghi nhận redirect chain vào report |
| Target dùng Cloudflare/WAF | Bị block 403/captcha, báo sai "safe" | Detect WAF qua response header, cảnh báo user "kết quả có thể không chính xác" |
| IPv6 target | `socket.AF_INET` crash | Thêm logic detect IPv6 → dùng `AF_INET6` |
| Target có Basic Auth / Login wall | Mọi request trả 401 | Cho phép user truyền header `Authorization` tùy chọn qua API |
| Rate limiting từ target | IP bị ban, scan dở dang | Thêm delay giữa các request (throttle). Mặc định 100ms/request |
| Unicode domain (IDN) | `gethostbyname` crash | Encode domain qua `idna` trước khi resolve |
| `upload_scanner` gửi POST vào production | Tạo file rác, vi phạm pháp lý | **Mặc định TẮT.** Chỉ bật khi user tick xác nhận "Tôi có quyền quét target này" |
| Timeout không nhất quán | Kết quả thiếu đồng bộ | Chuẩn hóa timeout toàn bộ: connect=3s, read=5s, tổng=15s |
| Soft 404 trả HTML khác nhau | Directory fuzzer báo sai | So sánh similarity (difflib) thay vì chỉ so bytes |

### Giai đoạn 1: Tái cấu trúc kiến trúc (Refactor)
1. **Tách `main.py` thành module rõ ràng:**
   - `app/main.py` — Chỉ chứa khởi tạo FastAPI app + middleware.
   - `app/routers/scan_router.py` — Chứa toàn bộ API route (`/api/scan/*`).
   - `app/schemas.py` — Chứa Pydantic models (`ScanRequest`, `ScanResponse`).
   - `app/dependencies.py` — Chứa `validate_target()` dùng chung.
2. **Xóa local import vi phạm** tại `main.py:58` (`from scanner.banner_scanner import analyze_banners`).
3. **Dọn dẹp `requirements.txt`:** Xóa `streamlit`, `pandas`. Thêm `aiohttp`, `httpx`.

### Giai đoạn 2: Chuyển đổi sang Async
1. **Thay `requests` bằng `httpx` (async):**
   - `web_scanner.py`: Dùng `httpx.AsyncClient` + `asyncio.gather()` thay `ThreadPoolExecutor`.
   - `subdomain_scanner.py`: Tương tự.
   - `cors_scanner.py`, `http_methods_scanner.py`, `tech_fingerprint.py`: Tương tự.
2. **Port scanner giữ nguyên `socket`** (TCP connect không cần async HTTP).
3. **Tất cả route trong FastAPI chuyển sang `async def`.**

### Giai đoạn 3: Tăng cường độ chính xác Scanner
1. **Subdomain Scanner (Chống 502):**
   - Thêm nguồn OSINT dự phòng: HackerTarget API, AlienVault OTX.
   - Thêm DNS brute-force nội bộ (wordlist top 1000 subdomain phổ biến).
   - Gọi song song cả 3 nguồn bằng `asyncio.gather()`, merge kết quả.
2. **Directory Fuzzer:**
   - Tách wordlist ra file `data/wordlists/directories.txt` (dễ mở rộng).
   - Hỗ trợ user tự upload wordlist custom qua API.
3. **DNS Scanner:** Thêm kiểm tra DKIM, thử Zone Transfer (AXFR).
4. **CORS Scanner:** Thêm test Null Origin (`Origin: null`).
5. **HTTP Methods:** Thêm kiểm tra CONNECT, PATCH.
6. **SSL Scanner:** Sửa `datetime.utcnow()` sang `datetime.now(timezone.utc)`.
7. **Tech Fingerprint:** Tách pattern ra file `data/fingerprints.json`.

### Giai đoạn 4: Chuẩn hóa Response & Error
1. **Response format thống nhất:** Mọi API trả về `{"status": "ok/error", "data": {...}, "timestamp": "..."}`.
2. **Centralized error handler:** Dùng FastAPI exception handler thay vì try/catch rải rác.
3. **Thêm endpoint `/api/health`** cho Render health check.
4. **WAF Detection:** Nếu phát hiện Cloudflare/Akamai/AWS WAF qua response header → gắn cờ cảnh báo vào kết quả.

### Giai đoạn 5: Chức năng mới
1. **Full Scan (`/api/scan/full`):**
   - 1 API duy nhất chạy song song tất cả module (port, ssl, header, dir, subdomain, cors, methods, dns, fingerprint, upload).
   - Trả về 1 report gộp hoàn chỉnh.
2. **Scan Consent (Xác nhận quyền quét):**
   - Thêm field `consent: bool` vào `ScanRequest`.
   - Các module xâm nhập (upload_scanner, directory fuzzer) chỉ chạy khi `consent=true`.
3. **Rate Limiter nội bộ:**
   - Giới hạn tối đa 100ms/request khi fuzzing.
   - Cấu hình qua biến môi trường `SCAN_THROTTLE_MS`.
4. **Custom Headers:**
   - Cho phép user truyền `Authorization`, `Cookie` tùy chỉnh để quét target có authentication.
5. **Scan Timeout & Cancel:**
   - Mỗi scan có timeout tổng (mặc định 60s).
   - Endpoint `/api/scan/cancel/{scan_id}` để hủy scan giữa chừng.
6. **Cấu trúc thư mục data:**
   ```
   backend/data/
   ├── wordlists/
   │   ├── directories.txt      # Wordlist dò thư mục
   │   └── subdomains.txt       # Wordlist brute-force subdomain
   └── fingerprints.json        # Pattern nhận diện công nghệ
   ```

### Thứ tự thực hiện
> GĐ1 (Refactor) → GĐ4 (Response + Error) → GĐ2 (Async) → GĐ5 (Chức năng mới) → GĐ3 (Scanner nâng cao)

---

## Kế hoạch 3: Trùng tu Giao diện (UI/UX)
*(Placeholder - Sẽ thực hiện sau)*
- Nâng cấp trải nghiệm người dùng, hiển thị Real-time log (WebSockets).
- Thiết kế lại Dashboard, báo cáo lỗ hổng dạng biểu đồ, xuất file PDF report.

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
*(Placeholder - Sẽ thực hiện sau)*
- Chuyển đổi sang kiến trúc Asynchronous (`aiohttp`, `asyncio`).
- Xử lý triệt để lỗi 502 của `crt.sh` (Thêm API dự phòng, DNS brute-force).
- Tách rời config wordlist/payload ra file YAML/JSON.

---

## Kế hoạch 3: Trùng tu Giao diện (UI/UX)
*(Placeholder - Sẽ thực hiện sau)*
- Nâng cấp trải nghiệm người dùng, hiển thị Real-time log (WebSockets).
- Thiết kế lại Dashboard, báo cáo lỗ hổng dạng biểu đồ, xuất file PDF report.

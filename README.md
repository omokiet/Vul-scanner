# Vulscan

Công cụ tự quét lỗ hổng cho web app của mình — gồm giao diện web cục bộ và dòng lệnh trong một file `vulscan.exe` duy nhất: tìm lỗi và CVE, giải thích cách bị khai thác bằng tiếng Việt dễ hiểu, và đưa hướng sửa cụ thể.

Viết bằng [Blood](https://github.com/anomalyco/blood) 0.0.26, chạy trên Windows 10/11 (cần `curl`, có sẵn từ Windows 10).

> Bản cũ (FastAPI + React) vẫn tạm giữ trong `backend/` và `frontend/` trên nhánh này để đối chiếu và sẽ được xóa trước khi phát hành.

## Cách dùng

### Giao diện web cục bộ

Chạy `vulscan.exe` không kèm đối số để mở giao diện tại `http://127.0.0.1:8765` (chạy hoàn toàn offline, chỉ nghe trên máy này). Đặt `VULSCAN_NO_BROWSER=1` nếu không muốn tự mở trình duyệt.

1. Nhập địa chỉ app và/hoặc kéo thả `package-lock.json` hoặc `requirements.txt`.
2. Bấm **Quét**.
3. Dùng **Chép cho AI** để dán thẳng vào chat AI, hoặc **Tải báo cáo** để lưu `vulscan-report.md`.

Hỗ trợ tham số URL:
- `http://127.0.0.1:8765/?target=https://myapp.com` — tự chạy quét ngay (thêm `&ports=1` để quét thêm cổng database).
- `http://127.0.0.1:8765/?demo=1` — hiển thị kết quả mẫu để xem thử giao diện.

### Dòng lệnh (CLI)

```text
vulscan https://myapp.com                      quét app đã deploy
vulscan localhost:3000                         quét app đang chạy trên máy
vulscan package-lock.json                      tra CVE của thư viện
vulscan https://myapp.com package-lock.json    làm cả hai
vulscan --ports https://myapp.com              xem thêm cổng database có mở không
```

Ví dụ kết quả:

```text
[NGHIÊM TRỌNG] next 14.1.0 có 37 lỗ hổng đã biết
  Bằng chứng: package-lock.json ghi next 14.1.0
  Khai thác: CVE-2025-29927, khả năng bị khai thác 99% (đáng lo nhất trong 37 lỗ hổng): vượt kiểm tra quyền, vào được chỗ cần đăng nhập
  Cách sửa: npm install next@15.5.29. Đổi bản chính 14 sang 15 nên cần test lại app
```

| Mã thoát | Nghĩa |
|---|---|
| 0 | Không thấy lỗi |
| 1 | Có lỗi |
| 2 | Không thấy lỗi, nhưng có mục chưa kết luận được |
| 3 | Dùng sai lệnh hoặc máy thiếu `curl` |

## Dùng cùng AI

Thêm vào `CLAUDE.md` hoặc `AGENTS.md` của dự án cần quét:

```text
Trước khi rà bảo mật, chạy: vulscan http://localhost:3000 package-lock.json
Chỉ đọc phần mã liên quan tới các lỗi nó báo. Không tự rà lại CVE, header, CORS hay TLS.
```

## Kiểm tra những gì

- **File lộ:** `.env`, `.git`, bản sao lưu database, `phpinfo.php`. Chỉ báo khi nội dung đúng là file đó (không báo nhầm trên SPA trả 200 mọi đường dẫn).
- **Key lộ trong JS phía trình duyệt:** AWS, OpenAI, Anthropic, Google, Stripe, GitHub, Slack, Supabase, private key. Giá trị key luôn bị che trong báo cáo.
- **Header bảo mật, CORS và TLS:** thiếu header bảo mật, CORS phản chiếu origin kèm cookie, chứng chỉ HTTPS hết hạn/tự ký, máy chủ còn nhận TLS 1.0/1.1.
- **CVE thư viện:** đọc `package-lock.json` (v2/v3, npm 7+) và `requirements.txt` (ghim `==`), tra [OSV](https://osv.dev) và [EPSS](https://www.first.org/epss/) để gợi ý phiên bản nâng cấp sạch.
- **Cổng database (`--ports`):** MySQL (3306), PostgreSQL (5432), Redis (6379), MongoDB (27017), Elasticsearch (9200), Docker API (2375).

Mọi trường hợp lỗi mạng, timeout, chặn 403 hoặc chuyển hướng sang trang khác đều báo **Chưa kết luận được** kèm lý do — không bao giờ gọi là an toàn.

**Giới hạn hiện tại:**
- Không tìm lỗi logic (ví dụ user A xem dữ liệu user B) — vẫn cần người hoặc AI đọc mã.
- Với app chia nhỏ mã (lazy load), chỉ đọc các file JS mà trang gọi trực tiếp.
- Chưa đọc trực tiếp `yarn.lock` và `pnpm-lock.yaml` (công cụ sẽ báo lệnh tạo `package-lock.json` tạm để quét).

## An toàn và riêng tư

- Chỉ gửi yêu cầu `GET` và mở kết nối TCP/TLS để kiểm tra; không sửa dữ liệu trên app.
- Chỉ gửi tên + phiên bản thư viện tới `osv.dev` và mã CVE tới `first.org`. Không gửi địa chỉ hay nội dung app ra ngoài.
- Server web chỉ nghe ở `127.0.0.1:8765` và chặn yêu cầu từ origin/host lạ.
- **Chỉ quét app của bạn hoặc app bạn được phép quét.** Quét hệ thống người khác khi chưa được phép có thể vi phạm pháp luật.

## Phát triển

Yêu cầu: Blood 0.0.26 (khóa đúng bản 0.0.26), LLVM/Clang, Visual Studio Build Tools (kèm Windows SDK), Python 3 (cho e2e).

```text
blood check                               kiểm tra toàn bộ mã
blood test                                chạy unit test, không cần mạng
blood build -o vulscan.exe                biên dịch
python tests/e2e.py vulscan.exe           chạy e2e với các app giả trên máy
python tests/e2e.py --demo                bật app đầy lỗi ở http://localhost:3000 để thử tay
```

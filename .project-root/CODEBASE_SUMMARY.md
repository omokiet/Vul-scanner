# CODEBASE SUMMARY: VULNERABILITY SCANNER

## 1. Tổng quan kiến trúc
- **Framework**: Streamlit (Frontend/UI) + Python thuần (Backend logic).
- **Entry point**: `main.py` (chạy qua lệnh `streamlit run main.py`).
- **Xử lý cốt lõi**: Thư mục `scanner/` chứa các script quét độc lập.

## 2. Chi tiết Module (`scanner/`)
- `port_scanner.py`: Dùng `socket` quét port TCP (Multi-threading).
- `banner_scanner.py`: Lấy banner dịch vụ, tạo URL tra cứu mã CVE trên NVD.
- `ssl_scanner.py`: Dùng `ssl` và `socket` kiểm tra chứng chỉ (ngày hết hạn, tổ chức, cảnh báo giao thức cũ).
- `web_scanner.py`: 
  - Phân tích HTTP Security Headers.
  - Directory Fuzzing (dùng `requests`, chặn trùng lặp, xử lý Soft 404/Catch-All).
- `subdomain_scanner.py`: Lấy danh sách subdomain qua API `crt.sh`.

## 3. Luồng dữ liệu (Data Flow)
1. User nhập Target tại `main.py`.
2. `main.py` gọi các hàm trong `scanner/` (truyền target IP/Domain).
3. Các module trả về `dict` chứa kết quả (VD: `{"open_ports": [80, 443]}`, hoặc `{"error": "..."}`).
4. `main.py` xử lý hiển thị bằng Streamlit (Tabs, DataFrame) và nối log vào `export_logs` để xuất CSV.

## 4. Hướng dẫn bổ sung tính năng mới
- Tạo file `[new_feature].py` trong `scanner/`.
- Viết hàm xử lý nhận input (domain/IP), trả về kết quả dạng `dict` (chứa key `"error"` nếu thất bại).
- Import hàm vào `main.py`, thêm Checkbox ở Sidebar và tạo Tab tương ứng để hiển thị kết quả.

"""Chạy file vulscan đã build với các app giả trên máy này.

python tests/e2e.py vulscan.exe     kiểm tra toàn bộ
python tests/e2e.py --demo          bật app đầy lỗi ở http://localhost:3000 để trình bày
"""
import os
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import warnings
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

# Key bịa, ghép từ hai phần để công cụ quét key trên GitHub không báo nhầm.
FAKE_KEY = "sk-ant-" + "api03-" + "Demo0123456789" * 4
FAKE_PASSWORD = "mat-khau-demo-khong-duoc-in-ra"
GOOD_HEADERS = {
    "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
    "X-Content-Type-Options": "nosniff",
    "Strict-Transport-Security": "max-age=31536000",
}
PAGE = "<!doctype html><title>Demo</title><div id=root></div><script type=module src=/assets/app.js></script>"
seen = []
paths = []
held = []


def bad(path, origin):
    cors = {"Access-Control-Allow-Origin": origin, "Access-Control-Allow-Credentials": "true"} if origin else {}
    files = {
        "/": PAGE,
        "/assets/app.js": f'const client = new AI({{ apiKey: "{FAKE_KEY}" }})',
        "/.env": f"DATABASE_URL=postgres://admin:{FAKE_PASSWORD}@db/app\nJWT_SECRET={FAKE_PASSWORD}\n",
        "/.git/HEAD": "ref: refs/heads/main\n",
        "/backup.sql": "CREATE TABLE users (id int, password text);\n",
    }
    return (200, cors, files[path]) if path in files else (404, cors, "không có")


def good(path, origin):
    files = {"/": PAGE, "/assets/app.js": "console.log('xin chào')"}
    return (200, GOOD_HEADERS, files[path]) if path in files else (404, GOOD_HEADERS, "không có")


def cookie_cors(path, origin):
    return 200, {**GOOD_HEADERS, "Access-Control-Allow-Origin": origin or "*", "Access-Control-Allow-Credentials": "true"}, "{}"


def exact_path(path, origin):
    return (200, GOOD_HEADERS, "ok") if path == "/api/users?page=2" else (404, {**GOOD_HEADERS, "X-Wrong": path}, "sai đường dẫn")


def spa(path, origin):
    return 200, GOOD_HEADERS, "console.log(1)" if path.endswith(".js") else PAGE


def serve(reply, port=0, tls=None):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def answer(self):
            seen.append(self.command)
            # Giống FastAPI: chỉ trả lại Origin khi yêu cầu có cookie.
            origin = self.headers.get("Origin")
            if reply is cookie_cors and not self.headers.get("Cookie"):
                origin = None
            paths.append(self.path)
            code, headers, body = reply(self.path, origin)
            data = body.encode()
            self.send_response(code)
            for name, value in headers.items():
                self.send_header(name, value)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        do_GET = do_POST = do_PUT = do_DELETE = do_PATCH = do_OPTIONS = answer

    server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    if tls:
        server.socket = tls.wrap_socket(server.socket, server_side=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server.server_port


def silent():
    """App nhận kết nối nhưng không bao giờ trả lời."""
    listener = socket.create_server(("127.0.0.1", 0), backlog=100)
    held.append(listener)
    return listener.getsockname()[1]


def tls_context(folder, oldest):
    openssl = shutil.which("openssl") or r"C:\Program Files\Git\usr\bin\openssl.exe"
    cert, key = os.path.join(folder, "cert.pem"), os.path.join(folder, "key.pem")
    subprocess.run([openssl, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "30", "-subj", "/CN=localhost", "-keyout", key, "-out", cert], check=True, capture_output=True)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)
    if oldest == ssl.TLSVersion.TLSv1:
        context.set_ciphers("ALL:@SECLEVEL=0")
    context.minimum_version = oldest
    return context


def scan(exe, *args):
    done = subprocess.run([exe, *args], capture_output=True, timeout=120)
    return done.returncode, done.stdout.decode("utf-8"), done.stderr.decode("utf-8")


def expect(name, result, code, has=(), lacks=()):
    problems = [] if result[0] == code else [f"mã thoát {result[0]}, cần {code}"]
    problems += [f"thiếu: {t}" for t in has if t not in result[1]]
    problems += [f"không được có: {t}" for t in lacks if t in result[1]]
    print("đạt " if not problems else "HỎNG", name, *problems)
    if problems:
        print(result[1] + result[2])
    return not problems


def main(exe):
    warnings.simplefilter("ignore", DeprecationWarning)
    url = "http://127.0.0.1:{}".format
    with tempfile.TemporaryDirectory() as folder:
        new = serve(good, tls=tls_context(folder, ssl.TLSVersion.TLSv1_2))
        old = serve(good, tls=tls_context(folder, ssl.TLSVersion.TLSv1))
    clean = ("Không thấy lỗi nào",)
    unclear = ("Chưa kết luận được",)
    ok = [
        expect("app đầy lỗi", scan(exe, url(serve(bad))), 1,
               ["File .env bị lộ", "DATABASE_URL, JWT_SECRET", "Thư mục .git bị lộ", "backup.sql", "Key Anthropic lộ", "CORS cho trang web lạ", "Thiếu header"],
               [FAKE_KEY, FAKE_PASSWORD]),
        expect("app sạch", scan(exe, url(serve(good))), 0, clean),
        expect("app trả 200 cho mọi đường dẫn", scan(exe, url(serve(spa))), 0, clean),
        expect("CORS chỉ lộ khi có cookie", scan(exe, url(serve(cookie_cors))), 1, ["CORS cho trang web lạ"]),
        expect("giữ đúng đường dẫn và tham số", scan(exe, url(serve(exact_path)) + "/api/users?page=2"), 0, clean) and "/api/users?page=2" in paths,
        expect("app im lặng", scan(exe, url(silent())), 2, unclear + ("không trả lời kịp",)),
        expect("app chặn 403", scan(exe, url(serve(lambda p, o: (403, {}, "cấm")))), 2, unclear + ("mã 403",)),
        expect("app không chạy", scan(exe, url(1)), 2, unclear),
        expect("chuyển hướng sang nơi khác", scan(exe, url(serve(lambda p, o: (302, {"Location": f"http://localhost:{good_port}/"}, "")))), 2, unclear + ("chuyển hướng sang localhost",)),
        expect("chứng chỉ tự ký", scan(exe, f"https://127.0.0.1:{new}"), 1, ["Chứng chỉ HTTPS không hợp lệ"], ["TLS 1.0"]),
        expect("máy chủ nhận TLS cũ", scan(exe, f"https://127.0.0.1:{old}"), 1, ["Máy chủ còn nhận TLS 1.0 hoặc 1.1"]),
        expect("dùng sai lệnh", scan(exe, "a.com", "b.com"), 3),
    ]
    only_get = set(seen) == {"GET"}
    print("đạt " if only_get else "HỎNG", "chỉ gửi GET:", sorted(set(seen)))
    return 0 if all(ok) and only_get else 1


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    if sys.argv[1:] == ["--demo"]:
        print(f"App đầy lỗi đang chạy ở http://localhost:{serve(bad, 3000)}. Bấm Ctrl+C để tắt.")
        threading.Event().wait()
    good_port = serve(good)
    sys.exit(main(os.path.abspath(sys.argv[1])))

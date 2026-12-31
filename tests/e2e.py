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
import time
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


def raw_http(raw, timeout=10):
    with socket.create_connection(("127.0.0.1", 8765), timeout=timeout) as sock:
        sock.settimeout(timeout)
        sock.sendall(raw.encode("utf-8"))
        chunks = []
        while True:
            part = sock.recv(65536)
            if not part:
                break
            chunks.append(part)
    text = b"".join(chunks).decode("utf-8", errors="replace")
    head, _, body = text.partition("\r\n\r\n")
    status = int(head.splitlines()[0].split()[1]) if head else 0
    return status, body


def post_scan(body, headers=None, host="127.0.0.1:8765"):
    hdrs = {"Content-Type": "application/json"}
    if headers:
        hdrs.update(headers)
    data = body.encode("utf-8")
    lines = ["POST /api/scan HTTP/1.1"]
    if host is not None:
        lines.append(f"Host: {host}")
    for k, v in hdrs.items():
        lines.append(f"{k}: {v}")
    lines.append(f"Content-Length: {len(data)}")
    lines.append("Connection: close")
    return raw_http("\r\n".join(lines) + "\r\n\r\n" + body)


def check_server(exe, target_url):
    env = {**os.environ, "VULSCAN_NO_BROWSER": "1"}
    proc = subprocess.Popen([exe], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=env)
    try:
        for _ in range(50):
            try:
                with socket.create_connection(("127.0.0.1", 8765), timeout=0.2):
                    break
            except OSError:
                time.sleep(0.1)
        else:
            print("HỎNG server không mở cổng 8765")
            return False

        cases = []

        def check_http(name, got, want_code, has=(), lacks=()):
            ok = got[0] == want_code and all(t in got[1] for t in has) and all(t not in got[1] for t in lacks)
            print("đạt " if ok else "HỎNG", name, "" if ok else f"mã {got[0]} (cần {want_code}) body={got[1][:180]!r}")
            cases.append(ok)

        # Lỗi 5, 6, 7, 8 trên trang HTML.
        check_http("trang web offline, có tải báo cáo, demo đúng", raw_http("GET / HTTP/1.1\r\nHost: 127.0.0.1:8765\r\nConnection: close\r\n\r\n"), 200,
                   ("Tải báo cáo", 'severity:"CAO"'), ("fonts.googleapis.com", "fonts.gstatic.com", "dò thư mục subdomain"))

        # Lỗi 1: request hỏng hoặc rỗng phải trả 400.
        for label, body in [("rỗng", ""), ("JSON hỏng", "{bad"), ("mảng JSON", "[]"), ("object rỗng", "{}"), ("sai kiểu", '{"url":123}')]:
            check_http(f"API từ chối body {label}", post_scan(body), 400, ("error",), ("Không thấy lỗi nào",))

        # Body cụt: đóng socket trước Content-Length.
        with socket.create_connection(("127.0.0.1", 8765), timeout=5) as sock:
            sock.sendall(b"POST /api/scan HTTP/1.1\r\nHost: 127.0.0.1:8765\r\nContent-Type: application/json\r\nContent-Length: 50\r\n\r\n{\"url")
            sock.shutdown(socket.SHUT_WR)
            resp = sock.recv(4096)
        ok_trunc = b"200 OK" not in resp and "Không thấy lỗi nào".encode() not in resp
        print("đạt " if ok_trunc else "HỎNG", "API không chấp nhận body cụt")
        cases.append(ok_trunc)

        # Lỗi 3: chặn cross-origin / sai Content-Type / sai hoặc thiếu Host.
        check_http("API chặn Origin lạ", post_scan('{"url":"http://127.0.0.1:1"}', {"Origin": "https://evil.example"}), 403)
        check_http("API chặn Origin null", post_scan('{"url":"http://127.0.0.1:1"}', {"Origin": "null"}), 403)
        check_http("API chặn Sec-Fetch-Site cross-site", post_scan('{"url":"http://127.0.0.1:1"}', {"Sec-Fetch-Site": "cross-site"}), 403)
        check_http("API chặn Content-Type text/plain", post_scan('{"url":"http://127.0.0.1:1"}', {"Content-Type": "text/plain"}), 403)
        check_http("API chặn Host lạ", post_scan('{"url":"http://127.0.0.1:1"}', host="evil.example"), 403)
        check_http("API chặn thiếu Host", post_scan('{"url":"http://127.0.0.1:1"}', host=None), 403)
        check_http("API nhận JSON cùng origin", post_scan(f'{{"url":"{target_url}"}}', {"Origin": "http://127.0.0.1:8765"}), 200, ('"ok":true',))

        # Lỗi 2 & 4: kết nối im lặng không làm treo hoặc tắt server.
        with socket.create_connection(("127.0.0.1", 8765), timeout=5):
            got = raw_http("GET / HTTP/1.1\r\nHost: 127.0.0.1:8765\r\nConnection: close\r\n\r\n", timeout=8)
            check_http("server sống và không treo bởi kết nối im lặng", got, 200, ("Vulscan",))

        return all(cases)
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()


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
        check_server(exe, url(good_port)),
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

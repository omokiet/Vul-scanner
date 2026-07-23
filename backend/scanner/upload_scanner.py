import requests
import logging
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

logger = logging.getLogger("UploadScanner")

def get_session():
    session = requests.Session()
    retry = Retry(total=2, connect=2, read=2, backoff_factor=0.5)
    adapter = HTTPAdapter(max_retries=retry)
    session.mount('http://', adapter)
    session.mount('https://', adapter)
    return session

def scan_upload_vulnerability(target_url):
    """
    Quét lỗ hổng Unrestricted File Upload bằng cách thử upload các file độc hại/không mong muốn.
    """
    if not target_url.startswith('http'):
        target_url = 'http://' + target_url
    
    target_url = target_url.rstrip('/')
    session = get_session()
    
    upload_endpoints = [
        '/upload', '/api/upload', '/uploads', '/api/uploads/file', 
        '/upload.php', '/file_upload'
    ]
    
    vulnerabilities = []
    
    # Payload thử nghiệm (File vô hại nhưng extension nhạy cảm)
    payloads = [
        {"name": "test_script.php", "type": "application/x-httpd-php", "content": b"<?php echo 'vul_scan_test'; ?>"},
        {"name": "spam_ad.pdf", "type": "application/pdf", "content": b"%PDF-1.4\n%Fake PDF ad content"}
    ]
    
    for endpoint in upload_endpoints:
        url = f"{target_url}{endpoint}"
        
        for payload in payloads:
            try:
                files = {'file': (payload["name"], payload["content"], payload["type"])}
                # Test với POST request
                response = session.post(url, files=files, timeout=(3, 5), verify=False)
                
                # Nếu server phản hồi OK (200, 201) và không có chữ "error", "invalid", "fail" trong response
                if response.status_code in [200, 201]:
                    resp_text = response.text.lower()
                    if not any(err in resp_text for err in ['error', 'invalid', 'fail', 'not allowed', 'forbidden']):
                        
                        vul_report = {
                            "vulnerability": "Unrestricted File Upload",
                            "severity": "Critical" if ".php" in payload["name"] else "High",
                            "endpoint": url,
                            "payload_tested": payload["name"],
                            "description": f"Endpoint cho phép upload file với định dạng {payload['name']} mà không kiểm tra chặt chẽ. Tin tặc có thể lợi dụng để tải lên mã độc (Web Shell) hoặc tệp rác (PDF quảng cáo cờ bạc).",
                            "remediation": "1. Kiểm tra phần mở rộng (whitelist). 2. Kiểm tra MIME type và Magic Bytes (chữ ký file). 3. Lưu file ở thư mục không có quyền thực thi script. 4. Đổi tên file ngẫu nhiên khi lưu trữ."
                        }
                        
                        vulnerabilities.append(vul_report)
                        logger.warning(f"[!] Phát hiện lỗi upload tại: {url} với payload {payload['name']}")
                        # Báo cáo 1 lỗi cho 1 endpoint là đủ, bỏ qua payload khác cho endpoint này
                        break 
                        
            except requests.exceptions.RequestException:
                continue
                
    if not vulnerabilities:
        return {"status": "Safe", "message": "Không phát hiện lỗ hổng File Upload cơ bản."}
        
    return {"status": "Vulnerable", "vulnerabilities": vulnerabilities}

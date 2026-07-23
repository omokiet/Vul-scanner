import httpx

async def scan_upload_vulnerability(target_url: str):
    if not target_url.startswith('http'):
        target_url = 'http://' + target_url

    target_url = target_url.rstrip('/')

    upload_endpoints = [
        '/upload', '/api/upload', '/uploads', '/api/uploads/file', 
        '/upload.php', '/file_upload'
    ]

    vulnerabilities = []

    payloads = [
        {"name": "test_script.php", "type": "application/x-httpd-php", "content": b"<?php echo 'vul_scan_test'; ?>"},
        {"name": "spam_ad.pdf", "type": "application/pdf", "content": b"%PDF-1.4\n%Fake PDF ad content"}
    ]

    async with httpx.AsyncClient(verify=False, timeout=5.0) as client:
        for endpoint in upload_endpoints:
            url = f"{target_url}{endpoint}"

            for payload in payloads:
                try:
                    files = {'file': (payload["name"], payload["content"], payload["type"])}
                    response = await client.post(url, files=files)

                    if response.status_code in [200, 201]:
                        resp_text = response.text.lower()
                        if not any(err in resp_text for err in ['error', 'invalid', 'fail', 'not allowed', 'forbidden']):
                            vul_report = {
                                "vulnerability": "Unrestricted File Upload",
                                "severity": "Critical" if ".php" in payload["name"] else "High",
                                "endpoint": url,
                                "payload_tested": payload["name"],
                                "description": f"Endpoint cho phép upload file với định dạng {payload['name']} mà không kiểm tra chặt chẽ.",
                                "remediation": "1. Whitelist extension. 2. Check Magic Bytes. 3. Thư mục không có quyền execute."
                            }
                            vulnerabilities.append(vul_report)
                            break
                except Exception:
                    continue

    if not vulnerabilities:
        return {"status": "Safe", "message": "Không phát hiện lỗ hổng File Upload cơ bản."}

    return {"status": "Vulnerable", "vulnerabilities": vulnerabilities}

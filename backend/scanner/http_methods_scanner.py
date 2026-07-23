import httpx

async def check_methods(target_url: str):
    if not target_url.startswith('http'):
        target_url = 'http://' + target_url

    dangerous_methods = ["PUT", "DELETE", "CONNECT", "TRACE", "PATCH"]
    detected_dangerous = []

    try:
        async with httpx.AsyncClient(verify=False, follow_redirects=True, timeout=5.0) as client:
            options_resp = await client.request("OPTIONS", target_url)
            allow_header = options_resp.headers.get("Allow", "")

            for method in dangerous_methods:
                try:
                    resp = await client.request(method, target_url)
                    if resp.status_code not in [405, 501, 403, 400]:
                        detected_dangerous.append(f"{method} (HTTP Status {resp.status_code})")
                except Exception:
                    continue

        return {
            "target": target_url,
            "allowed_methods_header": allow_header,
            "dangerous_methods": detected_dangerous,
            "is_vulnerable": len(detected_dangerous) > 0
        }
    except Exception as e:
        return {"error": f"Lỗi kiểm tra HTTP Methods: {str(e)}"}

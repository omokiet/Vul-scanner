import httpx
from scanner.utils import resolve_target_url

async def check_methods(target_url: str):
    dangerous_methods = ["PUT", "DELETE", "CONNECT", "TRACE", "PATCH"]
    detected_dangerous = []

    try:
        async with httpx.AsyncClient(verify=False, follow_redirects=True, timeout=6.0) as client:
            url = await resolve_target_url(client, target_url)
            options_resp = await client.request("OPTIONS", url)
            allow_header = options_resp.headers.get("Allow", "")

            for method in dangerous_methods:
                try:
                    resp = await client.request(method, url)
                    if resp.status_code not in [405, 501, 403, 400]:
                        detected_dangerous.append(f"{method} (HTTP Status {resp.status_code})")
                except Exception:
                    continue

        return {
            "target": url,
            "allowed_methods_header": allow_header,
            "dangerous_methods": detected_dangerous,
            "is_vulnerable": len(detected_dangerous) > 0
        }
    except httpx.ReadTimeout:
        return {"error": "Mục tiêu mở cổng nhưng bỏ rơi request HTTP (Timeout / Firewall Block)"}
    except Exception as e:
        return {"error": f"Lỗi kiểm tra HTTP Methods: {str(e)}"}

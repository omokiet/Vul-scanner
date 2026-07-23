import httpx
from scanner.utils import resolve_target_url

async def check_cors(target_url: str):
    test_origins = ["http://evil-attacker-domain.com", "null"]
    vulnerabilities = []
    is_vulnerable = False
    acao = None
    acac = None
    resolved_url = target_url

    async with httpx.AsyncClient(verify=False, follow_redirects=True, timeout=6.0) as client:
        resolved_url = await resolve_target_url(client, target_url)
        for origin in test_origins:
            try:
                headers = {"Origin": origin}
                response = await client.get(resolved_url, headers=headers)
                
                resp_headers = response.headers
                curr_acao = resp_headers.get("Access-Control-Allow-Origin")
                curr_acac = resp_headers.get("Access-Control-Allow-Credentials")

                if not acao:
                    acao = curr_acao
                    acac = curr_acac

                if curr_acao == "*":
                    is_vulnerable = True
                    vulnerabilities.append("CORS cấu hình 'Access-Control-Allow-Origin: *' (Mức độ: Medium). Cho phép bất kỳ trang web nào đọc tài nguyên.")
                    break
                elif curr_acao == origin:
                    is_vulnerable = True
                    if origin == "null":
                        vulnerabilities.append("CORS tin tưởng Origin 'null' (Mức độ: High). Dễ dính đòn tấn công từ Sandboxed Iframe.")
                    elif curr_acac == "true":
                        vulnerabilities.append(f"CORS nguy hiểm: Phản hồi Origin '{origin}' kèm 'Access-Control-Allow-Credentials: true' (Mức độ: High). Tin tặc có thể đánh cắp Cookie/Session.")
                    else:
                        vulnerabilities.append(f"CORS tin tưởng Origin bất kỳ '{origin}' (Mức độ: Medium).")
            except Exception:
                continue

    return {
        "target": resolved_url,
        "vulnerable": is_vulnerable,
        "acao_header": acao,
        "acac_header": acac,
        "details": vulnerabilities
    }

import httpx

async def check_cors(target_url: str):
    if not target_url.startswith('http'):
        target_url = 'http://' + target_url

    test_origin = "http://evil-attacker-domain.com"
    headers = {"Origin": test_origin}

    try:
        async with httpx.AsyncClient(verify=False, follow_redirects=True, timeout=5.0) as client:
            response = await client.get(target_url, headers=headers)
        
        resp_headers = response.headers
        acao = resp_headers.get("Access-Control-Allow-Origin")
        acac = resp_headers.get("Access-Control-Allow-Credentials")

        vulnerabilities = []
        is_vulnerable = False

        if acao == "*":
            is_vulnerable = True
            vulnerabilities.append("CORS cấu hình 'Access-Control-Allow-Origin: *' (Mức độ: Medium). Cho phép bất kỳ trang web nào đọc tài nguyên.")
        elif acao == test_origin:
            is_vulnerable = True
            if acac == "true":
                vulnerabilities.append("CORS cực kỳ nguy hiểm: Phản hồi Wildcard/Arbitrary Origin kèm 'Access-Control-Allow-Credentials: true' (Mức độ: High). Tin tặc có thể đánh cắp Cookie/Session.")
            else:
                vulnerabilities.append(f"CORS tin tưởng Origin bất kỳ '{test_origin}' (Mức độ: Medium).")

        return {
            "target": target_url,
            "vulnerable": is_vulnerable,
            "acao_header": acao,
            "acac_header": acac,
            "details": vulnerabilities
        }
    except Exception as e:
        return {"error": f"Lỗi kiểm tra CORS: {str(e)}"}

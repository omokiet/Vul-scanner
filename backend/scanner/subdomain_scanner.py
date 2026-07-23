import httpx

async def enumerate_subdomains(domain: str):
    clean_domain = domain.replace("https://", "").replace("http://", "").split("/")[0]
    url = f"https://crt.sh/?q=%.{clean_domain}&output=json"

    try:
        async with httpx.AsyncClient(verify=False, timeout=10.0) as client:
            response = await client.get(url)
        
        if response.status_code == 200:
            try:
                data = response.json()
                subdomains = set()
                for entry in data:
                    name_value = entry.get('name_value', '')
                    lines = name_value.split('\n')
                    for line in lines:
                        if '*' not in line:
                            subdomains.add(line.strip())
                return {
                    "domain": clean_domain,
                    "total": len(subdomains),
                    "subdomains": list(subdomains)
                }
            except Exception:
                return {"error": "Lỗi phân tích dữ liệu JSON từ crt.sh."}
        else:
            return {"error": f"crt.sh phản hồi mã lỗi {response.status_code}. Thử lại sau."}
    except Exception as e:
        return {"error": f"Không thể kết nối tới dịch vụ crt.sh: {str(e)}"}

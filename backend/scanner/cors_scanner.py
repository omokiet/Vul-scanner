import requests
import logging

logger = logging.getLogger("CORSScanner")

def check_cors(target):
    if not target.startswith("http"):
        target = "http://" + target
    
    evil_origin = "https://evil-attacker.com"
    headers = {"Origin": evil_origin}
    
    try:
        response = requests.get(target, headers=headers, timeout=10, verify=False)
        acao = response.headers.get("Access-Control-Allow-Origin", "")
        acac = response.headers.get("Access-Control-Allow-Credentials", "")
        
        vulnerabilities = []
        is_vulnerable = False
        
        if acao == "*":
            vulnerabilities.append("CORS Wildcard (*) được phép. Dễ bị tấn công nếu có Allow-Credentials (Mức độ: Medium).")
            is_vulnerable = True
        elif acao == evil_origin:
            vulnerabilities.append("CORS Trust Arbitrary Origin: Bị phản xạ Origin độc hại. Rủi ro chiếm phiên cực cao (Mức độ: Critical).")
            is_vulnerable = True
            
        return {
            "vulnerable": is_vulnerable,
            "acao_header": acao,
            "acac_header": acac,
            "details": vulnerabilities
        }
    except requests.exceptions.SSLError:
        return {"error": "Server từ chối kết nối SSL/TLS (Cấu hình chứng chỉ bị lỗi hoặc bị chặn)."}
    except Exception as e:
        return {"error": str(e)}

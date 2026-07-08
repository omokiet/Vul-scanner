import requests
import logging

logger = logging.getLogger("HTTPMethodsScanner")

def check_methods(target):
    if not target.startswith("http"):
        target = "http://" + target
        
    try:
        # Kiem tra OPTIONS
        opts = requests.options(target, timeout=10, verify=False)
        allowed_methods = opts.headers.get("Allow", "")
        
        # Kiem tra TRACE
        trace = requests.request("TRACE", target, timeout=10, verify=False)
        
        dangerous_methods = []
        
        if "PUT" in allowed_methods: dangerous_methods.append("PUT (Ghi file trái phép)")
        if "DELETE" in allowed_methods: dangerous_methods.append("DELETE (Xóa file hệ thống)")
        
        if trace.status_code == 200 and "TRACE /" in trace.text:
            dangerous_methods.append("TRACE (Lỗ hổng Cross-Site Tracing - XST)")
            
        return {
            "allowed_methods_header": allowed_methods,
            "dangerous_methods": dangerous_methods,
            "is_vulnerable": len(dangerous_methods) > 0
        }
    except requests.exceptions.SSLError:
        return {"error": "Server từ chối kết nối SSL/TLS (Cấu hình chứng chỉ bị lỗi hoặc bị chặn)."}
    except Exception as e:
        return {"error": str(e)}

import ssl
import socket
from datetime import datetime, timezone

def check_ssl_certificate(hostname, port=443):
    clean_host = hostname.replace("https://", "").replace("http://", "").split("/")[0]
    context = ssl.create_default_context()
    
    result = {
        "hostname": clean_host,
        "is_valid": False,
        "subject": "",
        "issuer": "",
        "expires_on": "",
        "days_left": 0,
        "protocol": "",
        "vulnerabilities": []
    }

    try:
        with socket.create_connection((clean_host, port), timeout=5) as sock:
            with context.wrap_socket(sock, server_hostname=clean_host) as ssock:
                cert = ssock.getpeercert()
                result["protocol"] = ssock.version()
                
                subject = dict(x[0] for x in cert.get('subject', []))
                result["subject"] = subject.get('commonName', '')

                issuer = dict(x[0] for x in cert.get('issuer', []))
                result["issuer"] = issuer.get('commonName', issuer.get('organizationName', ''))

                date_fmt = r"%b %d %H:%M:%S %Y %Z"
                not_after = datetime.strptime(cert['notAfter'], date_fmt).replace(tzinfo=timezone.utc)
                now = datetime.now(timezone.utc)
                
                result["expires_on"] = cert['notAfter']
                days_left = (not_after - now).days
                result["days_left"] = days_left

                if days_left <= 0:
                    result["vulnerabilities"].append("Chứng chỉ SSL đã HẾT HẠN (Mức độ: High).")
                elif days_left < 15:
                    result["vulnerabilities"].append(f"Chứng chỉ SSL sắp hết hạn (còn {days_left} ngày) (Mức độ: Medium).")
                else:
                    result["is_valid"] = True

                if result["protocol"] in ["TLSv1", "TLSv1.1", "SSLv2", "SSLv3"]:
                    result["vulnerabilities"].append(f"Sử dụng giao thức mã hóa yếu/cũ: {result['protocol']} (Mức độ: High). Nên nâng cấp lên TLS 1.2 hoặc TLS 1.3.")

                return result

    except ssl.SSLError as e:
        result["vulnerabilities"].append(f"Lỗi SSL/TLS: {str(e)} (Mức độ: High).")
        return result
    except Exception as e:
        return {"error": f"Không thể kết nối SSL tới {clean_host}:{port} - {str(e)}"}

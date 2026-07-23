import socket
import ipaddress
from urllib.parse import urlparse
from fastapi import HTTPException

def validate_target(target: str) -> str:
    clean_target = target.strip()
    if clean_target.startswith("http://") or clean_target.startswith("https://"):
        clean_target = urlparse(clean_target).hostname
    else:
        clean_target = clean_target.split('/')[0]
        
    if not clean_target:
        raise HTTPException(status_code=400, detail="Target không hợp lệ.")

    try:
        ip = socket.gethostbyname(clean_target)
        ip_obj = ipaddress.ip_address(ip)
        if ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local:
            raise HTTPException(status_code=400, detail="SSRF Cảnh báo: Không quét IP nội bộ.")
    except socket.gaierror:
        raise HTTPException(status_code=400, detail="Không thể phân giải DNS.")
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"Lỗi: {str(e)}")
    return clean_target

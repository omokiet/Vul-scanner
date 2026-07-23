from fastapi import FastAPI, HTTPException, BackgroundTasks
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
import socket
import ipaddress
from urllib.parse import urlparse
import logging

from scanner.port_scanner import scan_ports
from scanner.web_scanner import check_security_headers, enumerate_directories
from scanner.subdomain_scanner import enumerate_subdomains
from scanner.ssl_scanner import check_ssl_certificate
from scanner.cors_scanner import check_cors
from scanner.http_methods_scanner import check_methods
from scanner.dns_scanner import check_dns
from scanner.tech_fingerprint import get_fingerprint
from scanner.upload_scanner import scan_upload_vulnerability

app = FastAPI(title="Vul-Scanner API")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

class ScanRequest(BaseModel):
    target: str
    ports: list[int] = [21, 22, 23, 80, 443, 3306, 8080]

def validate_target(target: str):
    clean_target = target.strip()
    if clean_target.startswith("http://") or clean_target.startswith("https://"):
        clean_target = urlparse(clean_target).hostname
    else:
        clean_target = clean_target.split('/')[0]
        
    try:
        ip = socket.gethostbyname(clean_target)
        ip_obj = ipaddress.ip_address(ip)
        if ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local:
            raise HTTPException(status_code=400, detail="SSRF Cảnh báo: Không quét IP nội bộ.")
    except socket.gaierror:
        raise HTTPException(status_code=400, detail="Không thể phân giải DNS.")
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"Lỗi: {str(e)}")
    return clean_target

@app.post("/api/scan/port")
def api_scan_port(req: ScanRequest):
    validate_target(req.target)
    result = scan_ports(req.target, req.ports)
    if "error" in result:
        raise HTTPException(status_code=400, detail=result["error"])
        
    # Banner grabbing for open ports
    from scanner.banner_scanner import analyze_banners
    banners = analyze_banners(result['ip'], result['open_ports']) if result.get('open_ports') else []
    
    return {"ip": result["ip"], "open_ports": result["open_ports"], "banners": banners}

@app.post("/api/scan/ssl")
def api_scan_ssl(req: ScanRequest):
    validate_target(req.target)
    result = check_ssl_certificate(req.target)
    if result.get("error") and not result.get("vulnerabilities"):
        raise HTTPException(status_code=400, detail=result["error"])
    return result

@app.post("/api/scan/header")
def api_scan_header(req: ScanRequest):
    validate_target(req.target)
    result = check_security_headers(req.target)
    if "error" in result:
        raise HTTPException(status_code=400, detail=result["error"])
    return result

@app.post("/api/scan/dir")
def api_scan_dir(req: ScanRequest):
    validate_target(req.target)
    # Target for dir fuzzing needs to keep http/https if provided, or default to http
    target = req.target.strip()
    if not target.startswith("http"):
        target = "http://" + target
    result = enumerate_directories(target)
    return {"directories": result}

@app.post("/api/scan/subdomain")
def api_scan_subdomain(req: ScanRequest):
    validate_target(req.target)
    result = enumerate_subdomains(req.target)
    if "error" in result:
        raise HTTPException(status_code=400, detail=result["error"])
    return result

@app.post("/api/scan/cors")
def api_scan_cors(req: ScanRequest):
    validate_target(req.target)
    result = check_cors(req.target)
    if "error" in result:
        raise HTTPException(status_code=400, detail=result["error"])
    return result

@app.post("/api/scan/methods")
def api_scan_methods(req: ScanRequest):
    validate_target(req.target)
    result = check_methods(req.target)
    if "error" in result:
        raise HTTPException(status_code=400, detail=result["error"])
    return result

@app.post("/api/scan/dns")
def api_scan_dns(req: ScanRequest):
    validate_target(req.target)
    result = check_dns(req.target)
    if "error" in result:
        raise HTTPException(status_code=400, detail=result["error"])
    return result

@app.post("/api/scan/fingerprint")
def api_scan_fingerprint(req: ScanRequest):
    validate_target(req.target)
    result = get_fingerprint(req.target)
    if "error" in result:
        raise HTTPException(status_code=400, detail=result["error"])
    return result

@app.post("/api/scan/upload")
def api_scan_upload(req: ScanRequest):
    validate_target(req.target)
    result = scan_upload_vulnerability(req.target)
    if "error" in result:
        raise HTTPException(status_code=400, detail=result["error"])
    return result

from fastapi import APIRouter, HTTPException

from app.schemas import ScanRequest
from app.dependencies import validate_target
from scanner.port_scanner import scan_ports
from scanner.banner_scanner import analyze_banners
from scanner.web_scanner import check_security_headers, enumerate_directories
from scanner.subdomain_scanner import enumerate_subdomains
from scanner.ssl_scanner import check_ssl_certificate
from scanner.cors_scanner import check_cors
from scanner.http_methods_scanner import check_methods
from scanner.dns_scanner import check_dns
from scanner.tech_fingerprint import get_fingerprint
from scanner.upload_scanner import scan_upload_vulnerability

router = APIRouter(prefix="/api/scan", tags=["Scan"])

@router.post("/port")
def api_scan_port(req: ScanRequest):
    validate_target(req.target)
    result = scan_ports(req.target, req.ports)
    if "error" in result:
        raise HTTPException(status_code=400, detail=result["error"])
        
    banners = analyze_banners(result['ip'], result['open_ports']) if result.get('open_ports') else []
    return {"ip": result["ip"], "open_ports": result["open_ports"], "banners": banners}

@router.post("/ssl")
def api_scan_ssl(req: ScanRequest):
    validate_target(req.target)
    result = check_ssl_certificate(req.target)
    if result.get("error") and not result.get("vulnerabilities"):
        raise HTTPException(status_code=400, detail=result["error"])
    return result

@router.post("/header")
def api_scan_header(req: ScanRequest):
    validate_target(req.target)
    result = check_security_headers(req.target)
    if "error" in result:
        raise HTTPException(status_code=400, detail=result["error"])
    return result

@router.post("/dir")
def api_scan_dir(req: ScanRequest):
    validate_target(req.target)
    target = req.target.strip()
    if not target.startswith("http"):
        target = "http://" + target
    result = enumerate_directories(target)
    return {"directories": result}

@router.post("/subdomain")
def api_scan_subdomain(req: ScanRequest):
    validate_target(req.target)
    result = enumerate_subdomains(req.target)
    if "error" in result:
        raise HTTPException(status_code=400, detail=result["error"])
    return result

@router.post("/cors")
def api_scan_cors(req: ScanRequest):
    validate_target(req.target)
    result = check_cors(req.target)
    if "error" in result:
        raise HTTPException(status_code=400, detail=result["error"])
    return result

@router.post("/methods")
def api_scan_methods(req: ScanRequest):
    validate_target(req.target)
    result = check_methods(req.target)
    if "error" in result:
        raise HTTPException(status_code=400, detail=result["error"])
    return result

@router.post("/dns")
def api_scan_dns(req: ScanRequest):
    validate_target(req.target)
    result = check_dns(req.target)
    if "error" in result:
        raise HTTPException(status_code=400, detail=result["error"])
    return result

@router.post("/fingerprint")
def api_scan_fingerprint(req: ScanRequest):
    validate_target(req.target)
    result = get_fingerprint(req.target)
    if "error" in result:
        raise HTTPException(status_code=400, detail=result["error"])
    return result

@router.post("/upload")
def api_scan_upload(req: ScanRequest):
    validate_target(req.target)
    result = scan_upload_vulnerability(req.target)
    if "error" in result:
        raise HTTPException(status_code=400, detail=result["error"])
    return result

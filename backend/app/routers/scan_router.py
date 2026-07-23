import httpx
from fastapi import APIRouter, HTTPException

from app.schemas import ScanRequest, StandardResponse
from app.dependencies import validate_target, detect_waf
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

async def check_target_waf(target: str) -> str | None:
    try:
        url = target if target.startswith("http") else f"http://{target}"
        async with httpx.AsyncClient(verify=False, timeout=3.0) as client:
            resp = await client.head(url)
            return detect_waf(dict(resp.headers))
    except Exception:
        return None

def make_response(target: str, data: dict, waf: str | None = None) -> StandardResponse:
    if "error" in data and not data.get("vulnerabilities") and not data.get("open_ports"):
        return StandardResponse(
            status="error",
            target=target,
            waf_detected=waf,
            error_message=str(data["error"])
        )
    return StandardResponse(
        status="ok",
        target=target,
        waf_detected=waf,
        data=data
    )

@router.post("/port", response_model=StandardResponse)
async def api_scan_port(req: ScanRequest):
    target = validate_target(req.target)
    result = scan_ports(target, req.ports)
    if "error" not in result and result.get('open_ports'):
        result['banners'] = analyze_banners(result['ip'], result['open_ports'])
    return make_response(target, result)

@router.post("/ssl", response_model=StandardResponse)
async def api_scan_ssl(req: ScanRequest):
    target = validate_target(req.target)
    result = check_ssl_certificate(target)
    return make_response(target, result)

@router.post("/header", response_model=StandardResponse)
async def api_scan_header(req: ScanRequest):
    target = validate_target(req.target)
    waf = await check_target_waf(target)
    result = await check_security_headers(target)
    return make_response(target, result, waf=waf)

@router.post("/dir", response_model=StandardResponse)
async def api_scan_dir(req: ScanRequest):
    target = validate_target(req.target)
    waf = await check_target_waf(target)
    url = target if target.startswith("http") else f"http://{target}"
    dirs = await enumerate_directories(url)
    return make_response(target, {"directories": dirs}, waf=waf)

@router.post("/subdomain", response_model=StandardResponse)
async def api_scan_subdomain(req: ScanRequest):
    target = validate_target(req.target)
    result = await enumerate_subdomains(target)
    return make_response(target, result)

@router.post("/cors", response_model=StandardResponse)
async def api_scan_cors(req: ScanRequest):
    target = validate_target(req.target)
    waf = await check_target_waf(target)
    result = await check_cors(target)
    return make_response(target, result, waf=waf)

@router.post("/methods", response_model=StandardResponse)
async def api_scan_methods(req: ScanRequest):
    target = validate_target(req.target)
    waf = await check_target_waf(target)
    result = await check_methods(target)
    return make_response(target, result, waf=waf)

@router.post("/dns", response_model=StandardResponse)
async def api_scan_dns(req: ScanRequest):
    target = validate_target(req.target)
    result = check_dns(target)
    return make_response(target, result)

@router.post("/fingerprint", response_model=StandardResponse)
async def api_scan_fingerprint(req: ScanRequest):
    target = validate_target(req.target)
    waf = await check_target_waf(target)
    result = await get_fingerprint(target)
    return make_response(target, result, waf=waf)

@router.post("/upload", response_model=StandardResponse)
async def api_scan_upload(req: ScanRequest):
    if not req.consent:
        raise HTTPException(
            status_code=403, 
            detail="Cần xác nhận quyền sở hữu mục tiêu (consent=True) để chạy Upload Scanner."
        )
    target = validate_target(req.target)
    waf = await check_target_waf(target)
    result = await scan_upload_vulnerability(target)
    return make_response(target, result, waf=waf)

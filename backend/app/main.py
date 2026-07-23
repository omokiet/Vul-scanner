from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from fastapi.middleware.cors import CORSMiddleware
from datetime import datetime, timezone

from app.routers.scan_router import router as scan_router
from app.schemas import StandardResponse

app = FastAPI(title="Vul-Scanner API", version="2.0.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(scan_router)

@app.exception_handler(Exception)
async def global_exception_handler(request: Request, exc: Exception):
    return JSONResponse(
        status_code=500,
        content=StandardResponse(
            status="error",
            target=str(request.url),
            error_message=f"Lỗi hệ thống: {str(exc)}",
            timestamp=datetime.now(timezone.utc).isoformat()
        ).model_dump()
    )

@app.get("/api/health", tags=["System"])
def health_check():
    return {"status": "ok", "service": "vul-scanner-backend"}

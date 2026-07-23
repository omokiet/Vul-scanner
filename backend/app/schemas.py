from typing import Any, Optional
from pydantic import BaseModel, Field
from datetime import datetime, timezone

class ScanRequest(BaseModel):
    target: str
    ports: list[int] = Field(default=[21, 22, 23, 80, 443, 3306, 8080])
    consent: bool = Field(default=False)

class StandardResponse(BaseModel):
    status: str = Field(description="ok hoặc error")
    target: str
    waf_detected: Optional[str] = Field(default=None)
    data: Optional[Any] = Field(default=None)
    error_message: Optional[str] = Field(default=None)
    timestamp: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

from pydantic import BaseModel, Field

class ScanRequest(BaseModel):
    target: str
    ports: list[int] = Field(default=[21, 22, 23, 80, 443, 3306, 8080])
    consent: bool = Field(default=False)

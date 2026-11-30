import datetime as dt

from pydantic import BaseModel, ConfigDict


class ScanRequest(BaseModel):
    include_docker: bool = True
    include_http: bool = True
    include_nmap: bool = False
    network_target: str = "127.0.0.1"
    include_kubernetes: bool = False
    include_cloud_discovery: bool = False
    include_cloud_logs: bool = False


class ScanRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    scan_type: str
    flags: str
    started_at: dt.datetime
    completed_at: dt.datetime | None
    assets_found: int
    findings_found: int
    status: str

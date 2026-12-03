from typing import Annotated, Literal
from uuid import UUID

from pydantic import AwareDatetime, BaseModel, StringConstraints

Severity = Literal["high", "medium", "low"]
AlertID = Annotated[str, StringConstraints(pattern=r"^alert-(?:[0-9]{3}|[0-9a-f]{32})$")]
FlowID = Annotated[str, StringConstraints(pattern=r"^flow-[0-9a-f]{32}$")]
HostID = Annotated[str, StringConstraints(pattern=r"^host-[0-9]{4,8}$")]
RunID = Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{32}$")]


class Alert(BaseModel):
    alert_id: str
    host_id: str
    severity: Severity
    event_time: AwareDatetime
    flow_count: int
    run_id: str | None = None
    flow_id: str | None = None
    score: float | None = None
    model_version: str | None = None


class AlertPage(BaseModel):
    items: list[Alert]
    next_offset: int | None = None


class FlowEvidence(BaseModel):
    run_id: str
    flow_id: str
    event_time: AwareDatetime
    source_host_id: str
    destination_host_id: str
    features: dict[str, float]


class FlowPage(BaseModel):
    items: list[FlowEvidence]
    next_offset: int | None = None


class TrafficBucket(BaseModel):
    start_at: AwareDatetime
    end_at: AwareDatetime
    flows: int
    alerts: int


class ReplayRun(BaseModel):
    run_id: str
    status: Literal["running", "paused", "completed", "superseded", "interrupted"]
    dataset: str
    revision: str
    model_version: str
    total_flows: int
    processed: int
    observed_at: AwareDatetime | None


class ReplayRequest(BaseModel):
    request_id: UUID


class ReplayCommand(ReplayRequest):
    action: Literal["pause", "resume", "reset"]


class ModelStatus(BaseModel):
    dataset: str
    model_version: str
    revision: str
    threshold: float | None

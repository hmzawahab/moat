from datetime import timedelta
from typing import Annotated, Literal
from uuid import UUID

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, StringConstraints

from api.contracts import AlertID, FlowID, HostID, RunID, Severity

Question = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=320)]
SourceID = Annotated[str, StringConstraints(pattern=r"^(?:T[0-9]{4}(?:\.[0-9]{3})?|RB-[A-Z0-9-]+)$")]


class CaseRequest(BaseModel):
    run_id: RunID
    alert_id: AlertID
    through: AwareDatetime


class CaseScope(CaseRequest):
    case_id: UUID
    host_id: HostID
    flow_id: FlowID
    model_version: str

    @property
    def since(self):
        return self.through - timedelta(days=7)


class ScopeGrant(BaseModel):
    scope: CaseScope
    token: str


class Source(BaseModel):
    source_id: SourceID
    title: str
    url: str
    version: str


class TechniqueHypothesis(BaseModel):
    model_config = ConfigDict(extra="forbid")

    technique_id: Annotated[str, StringConstraints(pattern=r"^T[0-9]{4}(?:\.[0-9]{3})?$")]
    flow_ids: list[FlowID] = Field(min_length=1, max_length=4)


class Assessment(BaseModel):
    model_config = ConfigDict(extra="forbid")

    verdict: Literal["confirmed", "false_alarm", "inconclusive"]
    severity: Severity
    summary: str = Field(min_length=1, max_length=700)
    disposition: Literal["monitor", "review_manually", "consider_simulated_block"]
    flow_ids: list[FlowID] = Field(max_length=10)
    source_ids: list[SourceID] = Field(max_length=5)
    hypotheses: list[TechniqueHypothesis] = Field(max_length=2)


class TraceEvent(BaseModel):
    tool: str
    at: AwareDatetime
    detail: str = Field(max_length=160)
    status: Literal["ok", "failed"]


class Investigation(BaseModel):
    scope: CaseScope
    question: Question | None
    assessment: Assessment
    status: Literal["complete", "partial"]
    reason: str | None = Field(max_length=160)
    evidence_ids: list[FlowID] = Field(max_length=11)
    sources: list[Source] = Field(max_length=5)
    coverage: str = Field(max_length=350)
    reference_version: str
    provider_model: str | None
    trace: list[TraceEvent] = Field(max_length=9)


class SaveInvestigation(BaseModel):
    session_id: UUID
    scope_token: str = Field(max_length=2400)
    result: Investigation

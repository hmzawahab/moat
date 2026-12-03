import os
from functools import lru_cache
from hmac import compare_digest
from typing import Annotated
from uuid import UUID

import httpx
from fastapi import APIRouter, Depends, FastAPI, Header, HTTPException
from pydantic import ValidationError

from pipeline.investigation.contracts import CaseRequest, Investigation, Question, ScopeGrant
from pipeline.investigation.provider import configured_provider
from pipeline.investigation.references import ReferenceIndex
from pipeline.investigation.workflow import investigate

app = FastAPI(title="Moat Investigation Service")
router = APIRouter()


class InvestigationRequest(CaseRequest):
    session_id: UUID
    question: Question | None = None


def service_token(token: Annotated[str | None, Header(alias="X-Moat-Investigation-Token")] = None):
    expected = os.environ.get("MOAT_INVESTIGATION_TOKEN", "")
    if len(expected) < 32 or not token or not compare_digest(expected.encode(), token.encode()):
        raise HTTPException(status_code=401, detail="An investigation credential is required")
    return token


@lru_cache
def reference_index():
    return ReferenceIndex()


@router.post("/v1/investigate")
async def run_investigation(body: InvestigationRequest, token: Annotated[str, Depends(service_token)]) -> Investigation:
    base_url = os.environ["MOAT_INTERNAL_API"]
    selection = body.model_dump(mode="json", include={"run_id", "alert_id", "through"})
    headers = {"X-Moat-Investigation-Token": token}
    try:
        async with httpx.AsyncClient(base_url=base_url, headers=headers, timeout=5) as client:
            if body.question:
                history = await client.get("/v1/investigations", params={
                    "session_id": str(body.session_id), "run_id": body.run_id, "alert_id": body.alert_id,
                })
                history.raise_for_status()
                if not history.json():
                    raise HTTPException(status_code=409, detail="Investigate this alert before asking a follow-up")
                previous = Investigation.model_validate(history.json()[0])
                selection["through"] = previous.scope.through.isoformat()
            granted = await client.post("/v1/investigations/scope", json=selection)
            granted.raise_for_status()
            grant = ScopeGrant.model_validate(granted.json())
            result = await investigate(grant, base_url, reference_index(), configured_provider(), question=body.question)
            saved = await client.put(f"/v1/investigations/{grant.scope.case_id}", json={
                "scope_token": grant.token, "session_id": str(body.session_id), "result": result.model_dump(mode="json"),
            })
            saved.raise_for_status()
    except httpx.HTTPStatusError as exc:
        if exc.response.status_code == 404:
            raise HTTPException(status_code=404, detail="The alert is outside the selected replay snapshot") from None
        raise HTTPException(status_code=502, detail="The investigation store was unavailable") from None
    except (httpx.RequestError, ValidationError):
        raise HTTPException(status_code=502, detail="The investigation service could not read the replay") from None
    return result


app.include_router(router)

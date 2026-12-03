import hmac
import os
from datetime import UTC, datetime, timedelta

import jwt

ISSUER = "moat-dashboard"
AUDIENCE = "moat-analyst-api"
LOCAL_ANALYST = "local-analyst"


def subjects(mode):
    if mode == "local":
        return {LOCAL_ANALYST}
    if mode == "oidc":
        return {part.strip() for part in os.environ.get("MOAT_ANALYST_SUBJECTS", "").split(",") if part.strip()}
    raise ValueError("MOAT_AUTH_MODE must be local or oidc")


def mint_analyst(secret: bytes, subject: str, *, now=None) -> str:
    now = now or datetime.now(UTC)
    return jwt.encode(
        {"iss": ISSUER, "aud": AUDIENCE, "sub": subject, "scope": "analyst", "iat": now,
         "exp": now + timedelta(minutes=2)},
        hmac.digest(secret, b"moat:analyst-assertion:v1", "sha256"), algorithm="HS256",
    )


def verify_analyst(secret: bytes, token: str, allowed: set[str]) -> str:
    if not secret or len(token) > 2400:
        raise jwt.InvalidTokenError("Analyst assertion is unavailable")
    payload = jwt.decode(
        token, hmac.digest(secret, b"moat:analyst-assertion:v1", "sha256"), algorithms=["HS256"],
        issuer=ISSUER, audience=AUDIENCE, options={"require": ["exp", "iat", "sub", "scope"]},
    )
    if payload["scope"] != "analyst" or payload["sub"] not in allowed:
        raise jwt.InvalidTokenError("Subject lacks analyst authority")
    return payload["sub"]

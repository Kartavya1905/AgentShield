"""Local authentication. Two random tokens in the data dir (gitignored): the operator token
may change things, the viewer token may only read. Agents use their own credentials."""

import hmac
import os
import secrets
from pathlib import Path

from fastapi import Depends, Header, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from agentshield.api.errors import ApiError
from agentshield.core.canonical import sha256_hex

_bearer = HTTPBearer(auto_error=False)


def load_or_create_token(path: Path) -> str:
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists():
        token = path.read_text(encoding="utf-8").strip()
        if len(token) < 32:
            raise RuntimeError(f"token at {path} is invalid; delete it to regenerate")
        return token
    token = secrets.token_urlsafe(32)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(token)
    return token


def token_digest(token: str) -> str:
    return sha256_hex(token.encode("utf-8"))


def require_operator(
    request: Request, credentials: HTTPAuthorizationCredentials | None = Depends(_bearer)
) -> str:
    # Compare fixed-length digests so timing does not depend on the token.
    if credentials is None or not hmac.compare_digest(
        token_digest(credentials.credentials), request.app.state.operator_token_digest
    ):
        raise ApiError(401, "UNAUTHORIZED", "invalid or missing operator token")
    return "operator"


def require_agent(
    request: Request,
    agent_id: str | None = Header(default=None, alias="X-AgentShield-Agent"),
    credentials: HTTPAuthorizationCredentials | None = Depends(_bearer),
) -> str:
    gateway = request.app.state.runtime.gateway
    if (
        not agent_id
        or credentials is None
        or not gateway.authenticate(agent_id, credentials.credentials)
    ):
        raise ApiError(401, "UNAUTHORIZED", "invalid or missing agent credentials")
    return agent_id


load_or_create_operator_token = load_or_create_token


def require_viewer(
    request: Request, credentials: HTTPAuthorizationCredentials | None = Depends(_bearer)
) -> str:
    """Read-only access: the viewer token, or the operator token."""
    if credentials is not None:
        digest = token_digest(credentials.credentials)
        if hmac.compare_digest(digest, request.app.state.operator_token_digest):
            return "operator"
        if hmac.compare_digest(digest, request.app.state.viewer_token_digest):
            return "viewer"
    raise ApiError(401, "UNAUTHORIZED", "invalid or missing token")

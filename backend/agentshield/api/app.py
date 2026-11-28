from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import APIRouter, Depends, FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware

from agentshield import __version__
from agentshield.api.auth import load_or_create_operator_token, require_operator, token_digest
from agentshield.api.errors import install_error_handlers
from agentshield.blackbox.store import EventStore
from agentshield.core.config import Settings
from agentshield.core.db import Database

router = APIRouter()


@router.get("/health")
def health(request: Request) -> dict:
    head = request.app.state.events.head()
    return {"status": "ok", "version": __version__, "events": {"head_seq": head.seq}}


@router.get("/auth/verify")
def verify_operator(role: str = Depends(require_operator)) -> dict:
    return {"role": role}


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or Settings.from_env()

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        settings.data_dir.mkdir(parents=True, exist_ok=True)
        db = Database(settings.db_path)
        db.migrate()
        token = load_or_create_operator_token(settings.operator_token_path)
        app.state.settings = settings
        app.state.db = db
        app.state.events = EventStore(db)
        app.state.operator_token_digest = token_digest(token)
        app.state.events.append("system.started", {"version": __version__})
        try:
            yield
        finally:
            db.close()

    app = FastAPI(title="AgentShield", version=__version__, lifespan=lifespan)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=list(settings.cors_origins),
        allow_methods=["GET", "POST", "PUT", "DELETE"],
        allow_headers=["Authorization", "Content-Type"],
    )
    install_error_handlers(app)
    app.include_router(router, prefix="/api/v1")
    return app

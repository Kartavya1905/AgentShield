from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager

from fastapi import APIRouter, Depends, FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from agentshield import __version__
from agentshield.agents.scenario import load_topology
from agentshield.api.auth import (
    load_or_create_token,
    require_operator,
    require_viewer,
    token_digest,
)
from agentshield.api.dashboard import router as dashboard_router
from agentshield.api.errors import install_error_handlers
from agentshield.api.investigate import router as investigate_router
from agentshield.api.v1 import router as v1_router
from agentshield.core.config import Settings
from agentshield.core.db import Database
from agentshield.environments.catalog import kit
from agentshield.immune.service import ImmuneConfig
from agentshield.llm.classifier import LLMInjectionClassifier
from agentshield.llm.client import OllamaModel
from agentshield.passport.keys import Issuer
from agentshield.runtime import Runtime

MAX_BODY_BYTES = 65_536
RuntimeFactory = Callable[[Settings, Database], Runtime]
router = APIRouter()


def default_runtime(settings: Settings, db: Database) -> Runtime:
    adapter = kit(settings.environment).adapter(load_topology(settings.topology_path))
    immune = ImmuneConfig()
    if settings.llm_model:
        model = OllamaModel(settings.llm_model, settings.ollama_url)
        immune = ImmuneConfig(classifiers=(LLMInjectionClassifier(model),))
    issuer = Issuer.load_or_create(settings.issuer_key_path)
    return Runtime.create(db, adapter, issuer, immune_config=immune)


@router.get("/health")
def health(request: Request) -> dict:
    head = request.app.state.events.head()
    return {"status": "ok", "version": __version__, "events": {"head_seq": head.seq}}


@router.get("/auth/verify")
def verify_operator(role: str = Depends(require_operator)) -> dict:
    return {"role": role}


@router.get("/auth/whoami")
def whoami(role: str = Depends(require_viewer)) -> dict:
    return {"role": role}


def create_app(
    settings: Settings | None = None, runtime_factory: RuntimeFactory = default_runtime
) -> FastAPI:
    settings = settings or Settings.from_env()

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        settings.data_dir.mkdir(parents=True, exist_ok=True)
        db = Database(settings.db_path)
        runtime = runtime_factory(settings, db)
        token = load_or_create_token(settings.operator_token_path)
        viewer = load_or_create_token(settings.viewer_token_path)
        app.state.settings = settings
        app.state.db = db
        app.state.runtime = runtime
        app.state.events = runtime.events
        app.state.operator_token_digest = token_digest(token)
        app.state.viewer_token_digest = token_digest(viewer)
        runtime.events.append("system.started", {"version": __version__})
        try:
            yield
        finally:
            # Export a signed anchor so truncation of the log can be detected later.
            runtime.blackbox.checkpoint(settings.data_dir / "anchors.jsonl")
            db.close()

    app = FastAPI(title="AgentShield", version=__version__, lifespan=lifespan)

    @app.middleware("http")
    async def limit_body(request: Request, call_next):
        length = request.headers.get("content-length")
        if length is not None and (not length.isdigit() or int(length) > MAX_BODY_BYTES):
            return JSONResponse(
                {"error": {"code": "PAYLOAD_TOO_LARGE", "message": "request body too large"}},
                status_code=413,
            )
        if length is None and "chunked" in request.headers.get("transfer-encoding", ""):
            return JSONResponse(
                {"error": {"code": "LENGTH_REQUIRED", "message": "chunked bodies not accepted"}},
                status_code=411,
            )
        return await call_next(request)

    app.add_middleware(
        CORSMiddleware,
        allow_origins=list(settings.cors_origins),
        allow_methods=["GET", "POST", "PUT", "DELETE"],
        allow_headers=["Authorization", "Content-Type", "X-AgentShield-Agent"],
    )
    install_error_handlers(app)
    app.include_router(router, prefix="/api/v1")
    app.include_router(v1_router, prefix="/api/v1")
    app.include_router(dashboard_router, prefix="/api/v1")
    app.include_router(investigate_router, prefix="/api/v1")
    return app

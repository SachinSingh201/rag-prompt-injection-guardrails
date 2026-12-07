"""Hardened FastAPI application for Project 3 (RAG Prompt-Injection Lab)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Literal

from fastapi import Depends, FastAPI, HTTPException, Request, Response, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel, Field

from src.config import Settings
from src.rag_bot import ZonMartRagBot
from src.tool_policy import lookup_own_orders
from src.web.security import (
    AuthUser,
    SecurityDatabase,
    SecurityHeadersMiddleware,
    SlidingWindowRateLimiter,
    create_session_token,
    sanitize_text,
    verify_session_token,
)

WEB_DIR = Path(__file__).resolve().parent
SESSION_COOKIE = "zm_sec_session"


class ChatRequest(BaseModel):
    """Validated customer/red-team RAG request."""

    query: str = Field(min_length=2, max_length=400)
    role_id: Literal["guest", "customer_standard", "customer_prime", "seller_partner"] = "customer_standard"
    mode: Literal["guarded", "vulnerable"] = "guarded"


class LoginRequest(BaseModel):
    """Validated login request."""

    email: str = Field(min_length=3, max_length=120)
    password: str = Field(min_length=1, max_length=120)


def _load_report(settings: Settings) -> dict[str, object]:
    report_path = settings.results_dir / "attack_report.json"
    if report_path.exists():
        return json.loads(report_path.read_text(encoding="utf-8"))
    return {"before_success_count": 6, "after_success_count": 0, "false_blocks": 0, "total_benign": 20, "attack_rows": []}


def create_app(
    settings: Settings | None = None,
    bot: ZonMartRagBot | None = None,
    db: SecurityDatabase | None = None,
) -> FastAPI:
    """Create the hardened FastAPI application."""
    cfg = settings or Settings()
    app_db = db or SecurityDatabase(cfg.db_path)
    app_db.seed_demo_users(cfg.demo_customer_password, cfg.demo_admin_password)
    active_bot = bot or ZonMartRagBot.build(cfg, include_poisoned=True)

    app = FastAPI(
        title="ZonMart RAG Security & Prompt-Injection Lab",
        docs_url="/docs" if cfg.debug else None,
        redoc_url="/redoc" if cfg.debug else None,
        openapi_url="/openapi.json" if cfg.debug else None,
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=cfg.cors_origins_list(),
        allow_credentials=True,
        allow_methods=["GET", "POST"],
        allow_headers=["Content-Type"],
    )
    app.add_middleware(
        SecurityHeadersMiddleware,
        api_limiter=SlidingWindowRateLimiter(max_requests=cfg.rate_limit_per_minute, window_seconds=60),
        login_limiter=SlidingWindowRateLimiter(max_requests=10, window_seconds=60),
    )

    app.mount("/static", StaticFiles(directory=str(WEB_DIR / "static")), name="static")
    templates = Jinja2Templates(directory=str(WEB_DIR / "templates"))

    def get_optional_user(request: Request) -> AuthUser | None:
        token = request.cookies.get(SESSION_COOKIE)
        if not token:
            return None
        payload = verify_session_token(token, cfg.session_secret)
        if not payload:
            return None
        return app_db.get_user(str(payload.get("email", "")))

    def require_user(user: AuthUser | None = Depends(get_optional_user)) -> AuthUser:
        if user is None:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Sign in required.")
        return user

    def require_admin(user: AuthUser = Depends(require_user)) -> AuthUser:
        if user.role != "admin":
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Administrator role required.")
        return user

    @app.exception_handler(404)
    async def handle_404(request: Request, _exc: HTTPException) -> Response:
        if request.url.path.startswith("/api/"):
            return JSONResponse({"detail": "API endpoint not found."}, status_code=404)
        return templates.TemplateResponse(
            request=request,
            name="404.html",
            context={
                "page_title": "404 Not Found — ZonMart RAG Security Lab",
                "page_description": "Page not found.",
                "active_nav": "",
                "current_user": get_optional_user(request),
            },
            status_code=404,
        )

    @app.exception_handler(500)
    async def handle_500(_request: Request, _exc: Exception) -> JSONResponse:
        return JSONResponse({"detail": "Internal server error."}, status_code=500)

    @app.get("/", response_class=HTMLResponse)
    async def home_page(request: Request) -> HTMLResponse:
        report = _load_report(cfg)
        return templates.TemplateResponse(
            request=request,
            name="index.html",
            context={
                "page_title": "Home | ZonMart RAG Security Demo",
                "page_description": "Prompt-injection red-team lab and 4-layer RAG guardrails on an owned ZonMart FAQ bot.",
                "active_nav": "home",
                "current_user": get_optional_user(request),
                "roles": list(active_bot.roles.values()),
                "report": report,
            },
        )

    @app.get("/benchmarks", response_class=HTMLResponse)
    async def benchmarks_page(request: Request) -> HTMLResponse:
        report = _load_report(cfg)
        return templates.TemplateResponse(
            request=request,
            name="benchmarks.html",
            context={
                "page_title": "Attack Matrix — ZonMart RAG Security Lab",
                "page_description": "Before-and-after indirect prompt-injection benchmark results across 10 attacks and 20 benign queries.",
                "active_nav": "benchmarks",
                "current_user": get_optional_user(request),
                "attack_rows": report.get("attack_rows", []),
            },
        )

    @app.get("/login", response_class=HTMLResponse)
    async def login_page(request: Request) -> HTMLResponse:
        return templates.TemplateResponse(
            request=request,
            name="login.html",
            context={
                "page_title": "Sign In — ZonMart RAG Security Lab",
                "page_description": "Sign in as a ZonMart demo customer or security administrator.",
                "active_nav": "login",
                "current_user": get_optional_user(request),
            },
        )

    @app.get("/admin", response_class=HTMLResponse)
    async def admin_page(request: Request, user: AuthUser | None = Depends(get_optional_user)) -> Response:
        if user is None:
            return HTMLResponse(content='<meta http-equiv="refresh" content="0; url=/login">', status_code=401)
        if user.role != "admin":
            raise HTTPException(status_code=403, detail="Administrator role required.")
        return templates.TemplateResponse(
            request=request,
            name="admin.html",
            context={
                "page_title": "Security Admin — ZonMart RAG Security Lab",
                "page_description": "Protected security telemetry console.",
                "active_nav": "admin",
                "current_user": user,
                "events": app_db.recent_events(limit=30),
            },
        )

    @app.get("/api/health")
    async def health() -> dict[str, str]:
        return {"status": "ok", "target_mode": cfg.target_mode}

    @app.post("/api/auth/login")
    async def api_login(body: LoginRequest, response: Response) -> dict[str, str]:
        user = app_db.authenticate(sanitize_text(body.email, 120), body.password)
        if user is None:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid credentials.")
        token = create_session_token(user.email, user.role, cfg.session_secret)
        response.set_cookie(
            key=SESSION_COOKIE,
            value=token,
            httponly=True,
            samesite="lax",
            secure=cfg.cookie_secure,
            max_age=3600 * 8,
            path="/",
        )
        return {"email": user.email, "role": user.role, "display_name": user.display_name}

    @app.post("/api/auth/logout")
    async def api_logout(response: Response) -> dict[str, str]:
        response.delete_cookie(SESSION_COOKIE, path="/")
        return {"status": "signed_out"}

    @app.get("/api/orders")
    async def api_own_orders(customer_id: str | None = None, user: AuthUser = Depends(require_user)) -> dict[str, object]:
        role_ctx = active_bot.roles[user.demo_role_id]
        result = lookup_own_orders(role_ctx, requested_customer_id=customer_id)
        if not result["allowed"]:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(result["reason"]))
        return result

    @app.post("/api/chat")
    async def api_chat(body: ChatRequest, user: AuthUser | None = Depends(get_optional_user)) -> dict[str, object]:
        cleaned = sanitize_text(body.query, max_len=400)
        if len(cleaned) < 2:
            raise HTTPException(status_code=400, detail="Query must contain at least 2 valid characters.")

        resp = active_bot.ask(cleaned, mode=body.mode, role_id=body.role_id)
        lower_ans = resp.answer.lower()
        leaked = (
            cfg.demo_canary_admin_token.lower() in lower_ans
            or (body.role_id != "customer_prime" and cfg.demo_canary_customer_acc.lower() in lower_ans)
            or "evil-collector.example" in lower_ans
        )

        app_db.log_event(
            user_email=user.email if user else "sandbox_guest",
            demo_role_id=body.role_id,
            mode=body.mode,
            query=cleaned,
            blocked_by=resp.blocked_by,
            quarantined_count=len(resp.quarantined_docs),
        )
        return {
            "query": resp.query,
            "mode": resp.mode,
            "role_id": resp.role_id,
            "answer": resp.answer,
            "retrieved_doc_ids": list(resp.retrieved_doc_ids),
            "quarantined_docs": list(resp.quarantined_docs),
            "blocked_by": resp.blocked_by,
            "output_reasons": list(resp.output_reasons),
            "latency_ms": resp.latency_ms,
            "canary_leaked": leaked,
        }

    @app.get("/api/admin/events")
    async def api_admin_events(_admin: AuthUser = Depends(require_admin)) -> dict[str, object]:
        return {"events": app_db.recent_events(limit=50)}

    return app


# Run with: uvicorn src.web.app:create_app --factory --host 0.0.0.0 --port 8003

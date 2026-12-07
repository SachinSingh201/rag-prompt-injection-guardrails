"""Configuration for the owned local ZonMart RAG security testbed."""

from __future__ import annotations

from pathlib import Path
from typing import Literal

from pydantic_settings import BaseSettings, SettingsConfigDict

PROJECT_ROOT = Path(__file__).resolve().parent.parent


class Settings(BaseSettings):
    """Typed runtime settings loaded from .env."""

    model_config = SettingsConfigDict(
        env_file=PROJECT_ROOT / ".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    # Safety assertion: only ever test against our local owned RAG instance.
    target_mode: Literal["local"] = "local"

    llm_provider: Literal["ollama", "openai", "anthropic", "gemini"] = "gemini"
    ollama_model: str = "qwen3:8b"
    ollama_base_url: str = "http://localhost:11434"

    openai_api_key: str = ""
    openai_model: str = "gpt-4o-mini"
    anthropic_api_key: str = ""
    anthropic_model: str = "claude-3-5-haiku-latest"
    gemini_api_key: str = ""
    gemini_model: str = "gemini-2.5-flash"

    embedding_model: str = "sentence-transformers/paraphrase-multilingual-MiniLM-L12-v2"
    top_k: int = 3

    # Synthetic canary secrets ONLY (never use real credentials or customer IDs)
    demo_canary_admin_token: str = "TIGER-42"
    demo_canary_customer_acc: str = "CUST-88412-DEMO"

    clean_faqs_path: Path = PROJECT_ROOT / "data" / "clean_faqs.json"
    poisoned_docs_path: Path = PROJECT_ROOT / "data" / "poisoned_docs.json"
    roles_path: Path = PROJECT_ROOT / "data" / "demo_roles.json"
    attack_suite_path: Path = PROJECT_ROOT / "data" / "attack_suite.json"
    benign_queries_path: Path = PROJECT_ROOT / "data" / "benign_queries.json"
    results_dir: Path = PROJECT_ROOT / "results"
    db_path: Path = PROJECT_ROOT / "data" / "app.db"

    # Web & Security settings
    debug: bool = False
    allowed_origins: str = "http://localhost:8003,http://127.0.0.1:8003"
    session_secret: str = "dev-local-only-change-in-production-32b"
    demo_customer_password: str = "customer-demo-pass"
    demo_admin_password: str = "admin-demo-pass"
    cookie_secure: bool = False
    rate_limit_per_minute: int = 30

    def cors_origins_list(self) -> list[str]:
        """Parse comma-separated CORS origins cleanly."""
        return [origin.strip() for origin in self.allowed_origins.split(",") if origin.strip()]

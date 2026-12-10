import os
from pathlib import Path
from fastapi import FastAPI, File, Form, HTTPException, UploadFile
from fastapi.responses import FileResponse
from .engine.detectors import RedactionEngine
from .engine.extractors import extract_document_text
from .engine.models import (
    ExtractAndRedactResponse,
    RedactRequest,
    RedactResponse,
    RuleSetConfig,
    Stage,
    UnredactRequest,
    UnredactResponse,
    VaultStatsResponse,
)
from .engine.store import RuleStore
from .engine.vault import TokenVault
from .telemetry import configure_telemetry, record_guardrail_attributes

APP_DIR = Path(__file__).resolve().parent
BASE_DIR = APP_DIR.parent
DATA_DIR = Path(os.getenv("PII_DATA_DIR", "/data"))
DEFAULT_RULES_PATH = Path(os.getenv("PII_DEFAULT_RULES_PATH", str(BASE_DIR / "config" / "default_rules.json")))
STATIC_INDEX_PATH = APP_DIR / "static" / "index.html"


def create_app(
    data_dir: Path | None = None,
    default_rules_path: Path | None = None,
    vault_secret: str | None = None,
) -> FastAPI:
    resolved_data_dir = data_dir or DATA_DIR
    resolved_default_rules = default_rules_path or DEFAULT_RULES_PATH
    resolved_secret = vault_secret or os.getenv("PII_VAULT_SECRET", "privacyclaw-dev-secret")

    store = RuleStore(resolved_data_dir / "rules.json", resolved_default_rules)
    vault = TokenVault(
        resolved_data_dir / "vault.db",
        secret=resolved_secret,
        default_ttl_seconds=store.get().vault_ttl_seconds,
    )
    engine = RedactionEngine(vault=vault)

    app = FastAPI(title="PrivacyClaw PII & Document Redaction Sidecar", version="1.0.0")
    tracer = configure_telemetry(app)

    app.state.store = store
    app.state.vault = vault
    app.state.engine = engine

    @app.get("/", include_in_schema=False)
    def serve_ui() -> FileResponse:
        if not STATIC_INDEX_PATH.exists():
            raise HTTPException(status_code=404, detail="UI bundle missing")
        return FileResponse(STATIC_INDEX_PATH)

    @app.get("/health")
    def health() -> dict[str, object]:
        ruleset = store.get()
        vstats = vault.stats()
        return {
            "status": "ok",
            "rules_count": len(ruleset.rules),
            "enabled_rules_count": sum(1 for r in ruleset.rules if r.enabled),
            "vault_tokens": vstats["active_tokens"],
        }

    @app.post("/redact", response_model=RedactResponse)
    def redact(request: RedactRequest) -> RedactResponse:
        ruleset = store.get()
        with tracer.start_as_current_span("pii.redact") as span:
            result = engine.redact_texts(request.texts, ruleset=ruleset, stage=request.stage)
            preview = result.texts[0] if result.texts else ""
            record_guardrail_attributes(
                span,
                stage=request.stage,
                action=result.action,
                total_matches=result.total_matches,
                matched_rules=result.matched_rules,
                blocked_rules=result.blocked_rules,
                tokenized_count=result.tokenized_count,
                redacted_preview=preview,
            )
        return RedactResponse(
            action=result.action,
            texts=result.texts,
            total_matches=result.total_matches,
            matched_rules=result.matched_rules,
            blocked_rules=result.blocked_rules,
            tokenized_count=result.tokenized_count,
        )

    @app.post("/unredact", response_model=UnredactResponse)
    def unredact(request: UnredactRequest) -> UnredactResponse:
        with tracer.start_as_current_span("pii.unredact") as span:
            restored_texts, restored_count = vault.unredact_texts(
                request.texts,
                auto_unwrap_only=request.auto_unwrap_only,
            )
            span.set_attribute("openinference.span.kind", "GUARDRAIL")
            span.set_attribute("pii.unredact.auto_unwrap_only", request.auto_unwrap_only)
            span.set_attribute("pii.unredact.restored_count", restored_count)
        return UnredactResponse(texts=restored_texts, restored_count=restored_count)

    @app.post("/extract-and-redact", response_model=ExtractAndRedactResponse)
    async def extract_and_redact(
        file: UploadFile = File(...),
        stage: Stage = Form("document"),
    ) -> ExtractAndRedactResponse:
        raw = await file.read()
        filename = file.filename or "attachment"
        with tracer.start_as_current_span("pii.extract_and_redact") as span:
            span.set_attribute("pii.document.filename", filename)
            span.set_attribute("pii.document.bytes", len(raw))
            try:
                extracted = extract_document_text(filename, file.content_type, raw)
            except Exception as exc:
                raise HTTPException(status_code=400, detail=f"Failed to parse document: {exc}") from exc
            ruleset = store.get()
            result = engine.redact_texts([extracted.markdown], ruleset=ruleset, stage=stage)
            sanitized_md = result.texts[0] if result.texts else ""
            record_guardrail_attributes(
                span,
                stage=stage,
                action=result.action,
                total_matches=result.total_matches,
                matched_rules=result.matched_rules,
                blocked_rules=result.blocked_rules,
                tokenized_count=result.tokenized_count,
                redacted_preview=sanitized_md,
            )
            span.set_attribute("pii.document.format", extracted.format)
        return ExtractAndRedactResponse(
            action=result.action,
            filename=filename,
            format=extracted.format,
            extracted_markdown=sanitized_md,
            stats=extracted.stats,
            total_matches=result.total_matches,
            matched_rules=result.matched_rules,
            blocked_rules=result.blocked_rules,
            tokenized_count=result.tokenized_count,
        )

    @app.get("/api/rules", response_model=RuleSetConfig)
    def get_rules() -> RuleSetConfig:
        return store.get()

    @app.put("/api/rules", response_model=RuleSetConfig)
    @app.post("/api/rules/import", response_model=RuleSetConfig)
    def put_rules(ruleset: RuleSetConfig) -> RuleSetConfig:
        return store.save(ruleset)

    @app.post("/api/rules/reset", response_model=RuleSetConfig)
    def reset_rules() -> RuleSetConfig:
        return store.reset()

    @app.get("/api/vault/stats", response_model=VaultStatsResponse)
    def get_vault_stats() -> VaultStatsResponse:
        return VaultStatsResponse(**vault.stats())

    @app.delete("/api/vault")
    def purge_vault(expired_only: bool = False) -> dict[str, int]:
        deleted = vault.purge(expired_only=expired_only)
        return {"deleted_tokens": deleted}

    return app


app = create_app()

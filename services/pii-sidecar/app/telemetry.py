import json
import os
from fastapi import FastAPI
from opentelemetry import trace
from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter
from opentelemetry.instrumentation.fastapi import FastAPIInstrumentor
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import BatchSpanProcessor

_TRACER_NAME = "privacyclaw.pii_sidecar"


def configure_telemetry(app: FastAPI) -> trace.Tracer:
    if os.getenv("OTEL_SDK_DISABLED", "").strip().lower() == "true":
        return trace.get_tracer(_TRACER_NAME)

    service_name = os.getenv("OTEL_SERVICE_NAME", "privacyclaw-pii-sidecar")
    endpoint = os.getenv("PHOENIX_COLLECTOR_ENDPOINT") or os.getenv(
        "OTEL_EXPORTER_OTLP_TRACES_ENDPOINT", ""
    )

    provider = TracerProvider(resource=Resource.create({"service.name": service_name}))
    if endpoint.strip():
        exporter = OTLPSpanExporter(endpoint=endpoint.strip())
        provider.add_span_processor(BatchSpanProcessor(exporter))
    trace.set_tracer_provider(provider)
    FastAPIInstrumentor.instrument_app(app, tracer_provider=provider)
    return trace.get_tracer(_TRACER_NAME)


def record_guardrail_attributes(
    span: trace.Span,
    *,
    stage: str,
    action: str,
    total_matches: int,
    matched_rules: dict[str, int],
    blocked_rules: list[str],
    tokenized_count: int,
    redacted_preview: str = "",
) -> None:
    span.set_attribute("openinference.span.kind", "GUARDRAIL")
    span.set_attribute("pii.stage", stage)
    span.set_attribute("pii.action", action)
    span.set_attribute("pii.total_matches", total_matches)
    span.set_attribute("pii.tokenized_count", tokenized_count)
    span.set_attribute("pii.matched_rules", json.dumps(matched_rules))
    if blocked_rules:
        span.set_attribute("pii.blocked_rules", json.dumps(blocked_rules))
    if redacted_preview:
        span.set_attribute("output.value", redacted_preview[:500])

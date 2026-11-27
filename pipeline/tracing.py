"""Opt-in OpenTelemetry tracing for the FastAPI services. Off unless OTEL_EXPORTER_OTLP_ENDPOINT is set; never raises."""
import os


def init_tracing(app, service_name):
    ep = os.environ.get("OTEL_EXPORTER_OTLP_ENDPOINT")
    if not ep:
        return False
    try:
        from opentelemetry import trace
        from opentelemetry.sdk.resources import Resource
        from opentelemetry.sdk.trace import TracerProvider
        from opentelemetry.sdk.trace.export import BatchSpanProcessor
        from opentelemetry.sdk.trace.sampling import ParentBased, TraceIdRatioBased
        from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter
        from opentelemetry.instrumentation.fastapi import FastAPIInstrumentor
    except ImportError as e:
        print("tracing disabled, missing package:", e, flush=True)
        return False
    ratio = float(os.environ.get("GHOST_OTEL_SAMPLE", "0.1"))
    provider = TracerProvider(resource=Resource.create({"service.name": service_name}), sampler=ParentBased(TraceIdRatioBased(ratio)))
    provider.add_span_processor(BatchSpanProcessor(OTLPSpanExporter(endpoint=ep.rstrip("/") + "/v1/traces")))
    trace.set_tracer_provider(provider)
    FastAPIInstrumentor.instrument_app(app, excluded_urls="/metrics,/health,/api/health")
    return True

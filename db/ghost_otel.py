"""Opt-in OpenTelemetry tracing for services that are not FastAPI (control, later detection and GCRF).
Off unless OTEL_EXPORTER_OTLP_ENDPOINT is set; never raises. GHOST_OTEL_SAMPLE is the sampled fraction (default 0.1).
No request contents or identities are put on spans: only the method name, status and counts."""
import contextlib
import os

_TRACER = None


def init(service_name, provider=None):
    """Returns the tracer, or None when tracing is off or its packages are missing. `provider` is for tests."""
    global _TRACER
    ep = os.environ.get("OTEL_EXPORTER_OTLP_ENDPOINT")
    if provider is None and not ep:
        return None
    try:
        from opentelemetry.sdk.resources import Resource
        from opentelemetry.sdk.trace import TracerProvider
        from opentelemetry.sdk.trace.export import BatchSpanProcessor
        from opentelemetry.sdk.trace.sampling import ParentBased, TraceIdRatioBased
        from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter
    except ImportError as e:
        print("tracing disabled, missing package:", e, flush=True)
        return None
    try:
        if provider is None:
            ratio = float(os.environ.get("GHOST_OTEL_SAMPLE", "0.1"))
            provider = TracerProvider(resource=Resource.create({"service.name": service_name}),
                                      sampler=ParentBased(TraceIdRatioBased(ratio)))
            provider.add_span_processor(BatchSpanProcessor(OTLPSpanExporter(endpoint=ep.rstrip("/") + "/v1/traces")))
        _TRACER = provider.get_tracer(service_name)
    except Exception as e:
        print("tracing disabled:", e, flush=True)
        return None
    return _TRACER


@contextlib.contextmanager
def span(name, **attrs):
    """A span around a block; yields None (and does nothing) when tracing is off."""
    t = _TRACER
    if t is None:
        yield None
        return
    with t.start_as_current_span(name) as sp:
        for k, v in attrs.items():
            sp.set_attribute(k, v)
        yield sp


def grpc_interceptors(tracer=None):
    """[] when tracing is off, else one server interceptor that opens a span per unary RPC."""
    t = tracer or _TRACER
    if t is None:
        return []
    import grpc
    from opentelemetry.trace import SpanKind, Status, StatusCode

    class _Interceptor(grpc.ServerInterceptor):
        def intercept_service(self, continuation, details):
            h = continuation(details)
            if h is None or h.unary_unary is None:
                return h
            method, inner = details.method, h.unary_unary

            def wrapped(request, context):
                with t.start_as_current_span(method.lstrip("/"), kind=SpanKind.SERVER) as sp:
                    sp.set_attribute("rpc.system", "grpc")
                    sp.set_attribute("rpc.method", method)
                    try:
                        return inner(request, context)
                    except Exception as e:
                        sp.record_exception(e)
                        sp.set_status(Status(StatusCode.ERROR))
                        raise
            return grpc.unary_unary_rpc_method_handler(wrapped, request_deserializer=h.request_deserializer,
                                                       response_serializer=h.response_serializer)
    return [_Interceptor()]


def record(name, start_ns, end_ns, **attrs):
    """A finished span made after the fact, for loops where only some iterations are worth a trace."""
    t = _TRACER
    if t is None:
        return
    try:
        sp = t.start_span(name, start_time=start_ns)
        for k, v in attrs.items():
            sp.set_attribute(k, v)
        sp.end(end_time=end_ns)
    except Exception:
        pass

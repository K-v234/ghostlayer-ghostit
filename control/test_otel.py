"""Run inside the control image:  python -m unittest control.test_otel"""
import os
import unittest
from concurrent import futures

import grpc
import ghost_otel
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import SimpleSpanProcessor
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter
from opentelemetry.trace import StatusCode


class Off(unittest.TestCase):
    def setUp(self):
        ghost_otel._TRACER = None
        self.old = os.environ.pop("OTEL_EXPORTER_OTLP_ENDPOINT", None)

    def tearDown(self):
        if self.old is not None:
            os.environ["OTEL_EXPORTER_OTLP_ENDPOINT"] = self.old

    def test_everything_is_a_no_op_without_an_endpoint(self):
        self.assertIsNone(ghost_otel.init("x"))
        self.assertEqual(ghost_otel.grpc_interceptors(), [])
        with ghost_otel.span("s") as sp:
            self.assertIsNone(sp)
        ghost_otel.record("x", 1, 2)


class On(unittest.TestCase):
    def setUp(self):
        self.ex = InMemorySpanExporter()
        p = TracerProvider(); p.add_span_processor(SimpleSpanProcessor(self.ex))
        ghost_otel._TRACER = None
        ghost_otel.init("svc", provider=p)

    def tearDown(self):
        ghost_otel._TRACER = None

    def test_a_span_carries_its_attributes_and_marks_errors(self):
        with ghost_otel.span("a", k=1) as sp:
            sp.set_attribute("n", 2)
        s = self.ex.get_finished_spans()[0]
        self.assertEqual((s.name, s.attributes["k"], s.attributes["n"]), ("a", 1, 2))
        with self.assertRaises(ValueError):
            with ghost_otel.span("b"):
                raise ValueError("x")
        self.assertEqual(self.ex.get_finished_spans()[1].status.status_code, StatusCode.ERROR)

    def test_record_makes_a_finished_span_after_the_fact(self):
        ghost_otel.record("loop", 1_000_000_000, 3_000_000_000, events=5)
        s = self.ex.get_finished_spans()[0]
        self.assertEqual((s.name, s.attributes["events"], s.end_time - s.start_time), ("loop", 5, 2_000_000_000))

    def _call(self, fn):
        server = grpc.server(futures.ThreadPoolExecutor(max_workers=2), interceptors=ghost_otel.grpc_interceptors())
        server.add_generic_rpc_handlers((grpc.method_handlers_generic_handler(
            "t.S", {"M": grpc.unary_unary_rpc_method_handler(fn)}),))
        port = server.add_insecure_port("127.0.0.1:0")
        server.start()
        try:
            with grpc.insecure_channel("127.0.0.1:%d" % port) as ch:
                return ch.unary_unary("/t.S/M")(b"x", timeout=5)
        finally:
            server.stop(0)

    def test_an_rpc_gets_a_server_span(self):
        self.assertEqual(self._call(lambda r, c: b"ok"), b"ok")
        s = self.ex.get_finished_spans()[0]
        self.assertEqual((s.name, s.attributes["rpc.system"], s.attributes["rpc.method"]), ("t.S/M", "grpc", "/t.S/M"))

    def test_a_failing_rpc_span_is_an_error(self):
        def bad(r, c):
            c.abort(grpc.StatusCode.FAILED_PRECONDITION, "no")
        with self.assertRaises(grpc.RpcError):
            self._call(bad)
        self.assertEqual(self.ex.get_finished_spans()[0].status.status_code, StatusCode.ERROR)

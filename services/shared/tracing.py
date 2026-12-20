"""Export application spans to the disposable runtime's console logs."""

import json
import logging

from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import SimpleSpanProcessor, SpanExporter, SpanExportResult
from opentelemetry.sdk.trace.sampling import ALWAYS_ON
from opentelemetry.trace.propagation.tracecontext import TraceContextTextMapPropagator

LOG = logging.getLogger("protected_read_spans")
TRACE_CONTEXT = TraceContextTextMapPropagator()


class ConsoleTraceExporter(SpanExporter):
    def export(self, spans):
        for span in spans:
            LOG.info(json.dumps({
                "event": "protected_read_span",
                "name": span.name,
                "kind": span.kind.name,
                "trace_id": f"{span.context.trace_id:032x}",
                "span_id": f"{span.context.span_id:016x}",
                "parent_span_id": f"{span.parent.span_id:016x}" if span.parent else None,
                "start_ns": span.start_time,
                "end_ns": span.end_time,
                "status": span.status.status_code.name,
                "attributes": dict(span.attributes),
            }, separators=(",", ":")))
        return SpanExportResult.SUCCESS


provider = TracerProvider(sampler=ALWAYS_ON)
provider.add_span_processor(SimpleSpanProcessor(ConsoleTraceExporter()))
tracer = provider.get_tracer("protected-read")


def span(name, *, kind, context=None):
    return tracer.start_as_current_span(name, kind=kind, context=context,
                                        record_exception=False, set_status_on_exception=False)


def incoming_context(environ):
    value = environ.get("HTTP_TRACEPARENT", "")
    return TRACE_CONTEXT.extract({"traceparent": value} if len(value) <= 64 else {})

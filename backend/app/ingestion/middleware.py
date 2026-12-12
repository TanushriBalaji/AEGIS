import json
import logging

from starlette.types import ASGIApp, Message, Receive, Scope, Send

from app.core.config import get_settings

audit_logger = logging.getLogger("aegis.audit")


class MaxBodySizeMiddleware:
    """ASGI middleware enforcing INGEST_MAX_BODY_BYTES for both Content-Length and chunked bodies."""

    def __init__(self, app: ASGIApp, *, path_prefix: str = "/api/v1/telemetry/") -> None:
        self.app = app
        self.path_prefix = path_prefix

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        path: str = scope.get("path", "")
        method: str = scope.get("method", "GET").upper()
        if method not in {"POST", "PUT", "PATCH"} or not path.startswith(self.path_prefix):
            await self.app(scope, receive, send)
            return

        max_bytes = get_settings().ingest_max_body_bytes
        headers = {k.lower(): v for k, v in scope.get("headers", [])}
        content_length_raw = headers.get(b"content-length")
        if content_length_raw is not None:
            try:
                content_length = int(content_length_raw.decode("ascii").strip())
            except ValueError:
                content_length = -1
            if content_length > max_bytes:
                audit_logger.warning(
                    "ingestion_payload_rejected",
                    extra={
                        "audit_event": "ingestion_payload_rejected",
                        "reason": "content_length_exceeded",
                        "path": path,
                        "limit_bytes": max_bytes,
                    },
                )
                await self._send_413(send)
                return

        # Read and count streamed bytes (protects chunked requests and spoofed Content-Length).
        chunks: list[bytes] = []
        received_bytes = 0
        more_body = True
        while more_body:
            message = await receive()
            msg_type = message.get("type")
            if msg_type == "http.disconnect":
                return
            if msg_type != "http.request":
                continue
            chunk = message.get("body", b"")
            received_bytes += len(chunk)
            if received_bytes > max_bytes:
                audit_logger.warning(
                    "ingestion_payload_rejected",
                    extra={
                        "audit_event": "ingestion_payload_rejected",
                        "reason": "streamed_body_exceeded",
                        "path": path,
                        "limit_bytes": max_bytes,
                    },
                )
                await self._send_413(send)
                return
            if chunk:
                chunks.append(chunk)
            more_body = bool(message.get("more_body", False))

        full_body = b"".join(chunks)
        body_sent = False

        async def replay_receive() -> Message:
            nonlocal body_sent
            if not body_sent:
                body_sent = True
                return {"type": "http.request", "body": full_body, "more_body": False}
            return await receive()

        await self.app(scope, replay_receive, send)

    @staticmethod
    async def _send_413(send: Send) -> None:
        body: bytes = json.dumps({"detail": "Request payload too large"}).encode("utf-8")
        await send(
            {
                "type": "http.response.start",
                "status": 413,
                "headers": [
                    (b"content-type", b"application/json"),
                    (b"content-length", str(len(body)).encode("ascii")),
                ],
            }
        )
        await send({"type": "http.response.body", "body": body})

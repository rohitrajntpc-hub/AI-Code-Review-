import json
import logging
from uuid import uuid4

from starlette.datastructures import MutableHeaders
from starlette.responses import JSONResponse

logger = logging.getLogger("reviewer")


class RequestPolicy:
    def __init__(self, app, body_limit: int):
        self.app = app
        self.body_limit = body_limit

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        request_id = uuid4().hex
        scope.setdefault("state", {})["request_id"] = request_id
        started = False

        async def send_response(message):
            nonlocal started
            if message["type"] == "http.response.start":
                started = True
                headers = MutableHeaders(scope=message)
                headers["X-Request-ID"] = request_id
                headers["X-Content-Type-Options"] = "nosniff"
                headers["X-Frame-Options"] = "DENY"
                headers["Referrer-Policy"] = "no-referrer"
                headers["Cache-Control"] = "no-store"
                logger.info(json.dumps({
                    "event": "http_request", "method": scope["method"],
                    "status": message["status"], "request_id": request_id,
                }))
            await send(message)

        if scope["method"] in {"POST", "PUT", "PATCH"}:
            body = bytearray()
            while True:
                message = await receive()
                if message["type"] == "http.disconnect":
                    return
                body.extend(message.get("body", b""))
                if len(body) > self.body_limit:
                    response = JSONResponse(
                        {"detail": "Request body is too large", "request_id": request_id}, 413
                    )
                    await response(scope, receive, send_response)
                    return
                if not message.get("more_body", False):
                    break
            original_receive = receive
            sent = False

            async def receive_buffered():
                nonlocal sent
                if sent:
                    return await original_receive()
                sent = True
                return {"type": "http.request", "body": bytes(body), "more_body": False}

            receive = receive_buffered
        try:
            await self.app(scope, receive, send_response)
        except Exception:
            logger.error(json.dumps({"event": "unhandled_request_error", "request_id": request_id}))
            if not started:
                response = JSONResponse(
                    {"detail": "The server could not complete this request", "request_id": request_id},
                    500,
                )
                await response(scope, receive, send_response)

import json
import secrets
from contextlib import aclosing, asynccontextmanager
from hashlib import sha256
from pathlib import Path
from time import time
from typing import Literal
from uuid import uuid4

from cryptography.exceptions import InvalidTag
from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.exception_handlers import http_exception_handler
from fastapi.responses import JSONResponse, StreamingResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from ..ai import generate_response
from ..audit.logger import AuditLogger
from ..config import get_required_env
from ..database import gateways, keys_dao
from ..database.connection import init_db
from .admin import admin_router
from .admin_session import Session


async def lifespan(app: FastAPI):
    """Open the database and logs for the application lifetime.

    :param app: Instance of FastAPI to store the logger.
    :raises OSError: Key file or log directory unavailable.
    :raises ValueError: Invalid key length or corrupt log.
    """
    logger = AuditLogger(
        get_required_env("MASTER_KEY_PATH"),
        get_required_env("LOG_DIR", "logs"),
    )
    app.state.audit_logger = logger
    try:
        await init_db(get_required_env("DB_PATH"))
        logger.system_logger.info("gateway_started")
        try:
            yield
        finally:
            logger.system_logger.info("gateway_stopped")
    finally:
        logger.close()


app = FastAPI(lifespan=asynccontextmanager(lifespan))
web_dir = Path(__file__).parent
app.mount("/static", StaticFiles(directory=web_dir / "static"), name="static")
ADMIN_SESSION = Session()


async def generate_api_key() -> str:
    return f"4ke-{secrets.token_urlsafe(32)}"


app.include_router(admin_router(ADMIN_SESSION, generate_api_key))


bearer = HTTPBearer(auto_error=False)


@app.exception_handler(HTTPException)
async def api_error(request: Request, exc: HTTPException):
    if not request.url.path.startswith("/v1/"):
        return await http_exception_handler(request, exc)
    code = {
        401: "invalid_api_key",
        403: "model_not_allowed",
        429: "insufficient_quota",
        502: "upstream_error",
        503: "upstream_unavailable",
        504: "upstream_timeout",
    }.get(exc.status_code, "invalid_request")
    return JSONResponse(
        {
            "error": {
                "message": exc.detail,
                "type": (
                    "server_error"
                    if exc.status_code >= 500
                    else "invalid_request_error"
                ),
                "param": None,
                "code": code,
            }
        },
        status_code=exc.status_code,
        headers=exc.headers,
    )


class Message(BaseModel):
    """Single text chat message."""

    model_config = ConfigDict(extra="forbid")

    role: Literal["system", "user", "assistant"]
    content: str = Field(max_length=100_000)


class StreamOptions(BaseModel):
    """Streaming response options."""

    model_config = ConfigDict(extra="forbid")

    include_usage: bool = False


class ChatRequest(BaseModel):
    """Text generation request parameters."""

    model_config = ConfigDict(extra="forbid")

    model: str = Field(min_length=1)
    messages: list[Message] = Field(min_length=1, max_length=100)
    stream: bool = False
    stream_options: StreamOptions | None = None
    temperature: float | None = Field(None, ge=0, le=2)
    top_p: float | None = Field(None, gt=0, le=1)
    max_completion_tokens: int | None = Field(None, gt=0, le=4096)
    max_tokens: int | None = Field(None, gt=0, le=4096)
    n: Literal[1] = 1
    user: str | None = Field(None, max_length=256)


async def active_key(
    request: Request,
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer),
):
    """Verify the Bearer token and log the authorization result.

    :param request: HTTP request with application context and client address.
    :param credentials: Credentials for Bearer authentication if provided.
    :returns: Original token and active key settings.
    :raises HTTPException: Missing, unknown or revoked token.
    """
    logger = request.app.state.audit_logger
    if credentials:
        key = await keys_dao.get_active_key(credentials.credentials)
        if key is not None:
            logger.log_audit_event(
                sha256(credentials.credentials.encode()).hexdigest(),
                "token_accepted",
                request.url.path,
            )
            return credentials.credentials, key
    logger.log_security_event(
        "WARNING",
        "invalid_api_key",
        request.client.host if request.client else None,
        "Client key validation failed",
    )
    raise HTTPException(401, "Invalid API key", headers={"WWW-Authenticate": "Bearer"})


@app.get("/health")
async def health():
    """Return the HTTP status of the application.

    :returns: Object with status ``ok``.
    """
    return {"status": "ok"}


@app.get("/v1/models")
async def models(auth=Depends(active_key)):
    """Return models available to the client key.

    :param auth: Bearer token and its database settings.
    :returns: Model list in OpenAI-compatible format.
    """
    _, key = auth
    return {
        "object": "list",
        "data": [
            {"id": model, "object": "model", "created": 0, "owned_by": "gateway"}
            for model in key["models_allow"]
        ],
    }


def sse(data: dict) -> str:
    return f"data: {json.dumps(data, ensure_ascii=False)}\n\n"


@app.post("/v1/chat/completions")
async def chat_completions(request: Request, auth=Depends(active_key)):
    """Accept text messages and call the model.

    :param request: JSON request with model and messages.
    :param auth: Bearer token and its database settings.
    :returns: JSON with the model response or SSE stream.
    """
    content_type = request.headers.get("content-type", "").partition(";")[0]
    if content_type.strip().lower() != "application/json":
        raise HTTPException(415, "Expected application/json")
    body = bytearray()
    async for chunk in request.stream():
        if len(body) + len(chunk) > 1024**2:
            raise HTTPException(413, "Request is too large")
        body.extend(chunk)
    try:
        chat = ChatRequest.model_validate_json(body)
    except ValidationError:
        raise HTTPException(400, "Invalid chat request") from None
    if chat.max_tokens is not None and chat.max_completion_tokens is not None:
        raise HTTPException(400, "Use only one token limit parameter")
    if chat.stream_options is not None and not chat.stream:
        raise HTTPException(400, "stream_options requires streaming")
    token, key = auth
    if chat.model not in key["models_allow"]:
        raise HTTPException(403, "Model is not allowed for this key")
    limit = key["tokens_limits"]
    if limit >= 0 and key["tokens_used"] >= limit:
        raise HTTPException(429, "Token quota exceeded")

    try:
        upstream = await gateways.resolve_model(chat.model)
    except (InvalidTag, OSError, ValueError):
        raise HTTPException(503, "Upstream credential unavailable") from None
    if upstream is None:
        raise HTTPException(503, "Model has no active gateway")
    url, upstream_key, upstream_model = upstream

    completion_id = f"chatcmpl-{uuid4().hex}"
    base = {"id": completion_id, "created": int(time()), "model": chat.model}
    metadata = {}
    options = chat.model_dump(
        include={"temperature", "top_p", "max_completion_tokens", "max_tokens"},
        exclude_none=True,
    )
    response = generate_response(
        url,
        "chat/completions",
        upstream_key,
        upstream_model,
        [message.model_dump() for message in chat.messages],
        user=sha256(token.encode()).hexdigest(),
        stream=chat.stream,
        options=options,
        metadata=metadata,
    )

    async def record_usage():
        usage = metadata.get("usage")
        if usage is not None:
            await keys_dao.add_tokens_used(token, usage["total_tokens"])
        return usage

    try:
        first = await anext(response, None)
    except TimeoutError:
        raise HTTPException(504, "Upstream timed out") from None
    except Exception as exc:
        print(
            "Upstream failure:",
            type(exc).__name__,
            "status:",
            getattr(exc, "status_code", None),
            "cause:",
            type(exc.__cause__).__name__ if exc.__cause__ else None,
            flush=True,
        )
        raise HTTPException(502, "Upstream request failed") from None

    if not chat.stream:
        await response.aclose()
        usage = await record_usage()
        result = {
            **base,
            "object": "chat.completion",
            "choices": [
                {
                    "index": 0,
                    "message": {"role": "assistant", "content": first or ""},
                    "finish_reason": metadata.get("finish_reason"),
                }
            ],
        }
        if usage is not None:
            result["usage"] = usage
        return JSONResponse(result)

    chunk_base = {**base, "object": "chat.completion.chunk"}

    def event(delta: dict, finish_reason: str | None = None):
        return sse(
            {
                **chunk_base,
                "choices": [
                    {
                        "index": 0,
                        "delta": delta,
                        "finish_reason": finish_reason,
                    }
                ],
            }
        )

    async def events():
        try:
            async with aclosing(response):
                yield event({"role": "assistant"})
                if first:
                    yield event({"content": first})
                async for text in response:
                    yield event({"content": text})
            usage = await record_usage()
            yield event({}, metadata.get("finish_reason"))
            if chat.stream_options and chat.stream_options.include_usage and usage:
                yield sse({**chunk_base, "choices": [], "usage": usage})
        except Exception:
            yield sse({"error": {"message": "Upstream stream failed"}})
            return
        yield "data: [DONE]\n\n"

    return StreamingResponse(events(), media_type="text/event-stream")

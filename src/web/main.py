"""Gateway HTTP API and FastAPI application lifecycle."""

import json
import logging
import secrets
from contextlib import aclosing, asynccontextmanager
from hashlib import sha256
from pathlib import Path
from sqlite3 import Error as SQLiteError
from time import time
from typing import Literal
from uuid import uuid4

from cryptography.exceptions import InvalidTag
from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.exception_handlers import http_exception_handler
from fastapi.responses import JSONResponse, StreamingResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from fastapi.staticfiles import StaticFiles
from jinja2 import TemplateError
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from ..ai import generate_response
from ..audit.logger import AuditLogger
from ..config import get_log_paths, get_required_env
from ..database import gateways, keys_dao
from ..database.connection import init_db
from .admin import admin_router
from .admin_session import Session


async def lifespan(app: FastAPI):
    """Initialize the database and manage application logs.

    :param app: Instance of FastAPI to store the logger.
    :returns: Asynchronous generator yielding ``None`` after startup
        and closing logs at shutdown.
    :raises ConfigError: Required setting missing.
    :raises OSError: Key file or log directory unavailable.
    :raises SQLiteError: Database failed to open or initialize.
    :raises ValueError: Invalid key length or corrupt log.
    """
    logger = None
    try:
        try:
            db_path = get_required_env("DB_PATH")
            logger = AuditLogger(
                get_required_env("MASTER_KEY_PATH"),
                **get_log_paths(),
            )
            await init_db(db_path)
        except (OSError, SQLiteError, ValueError) as exc:
            logging.getLogger("uvicorn.error").error(
                "Gateway startup failed: %s", exc
            )
            raise
        app.state.audit_logger = logger
        logger.system_logger.info("gateway_started")
        try:
            yield
        finally:
            logger.system_logger.info("gateway_stopped")
    finally:
        if logger is not None:
            logger.close()
            app.state.audit_logger = None


app = FastAPI(lifespan=asynccontextmanager(lifespan))
web_dir = Path(__file__).parent
static_dir = Path(
    get_required_env("STATIC_DIR", "") or web_dir / "static"
).expanduser()
app.mount("/static", StaticFiles(directory=static_dir), name="static")
ADMIN_SESSION = Session()


async def generate_api_key() -> str:
    """Generate a random client token.

    :returns: Token prefixed with 4ke-.
    """
    return f"4ke-{secrets.token_urlsafe(32)}"


app.include_router(admin_router(ADMIN_SESSION, generate_api_key))


bearer = HTTPBearer(auto_error=False)


@app.exception_handler(HTTPException)
async def api_error(request: Request, exc: HTTPException):
    """Convert an HTTP API error into a compatible JSON response.

    :param request: Incoming HTTP request.
    :param exc: HTTP error with status and details.
    :returns: HTTP error response.
    """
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


@app.exception_handler(TemplateError)
@app.exception_handler(SQLiteError)
@app.exception_handler(OSError)
async def storage_error(request: Request, exc: Exception):
    """Report an unavailable database or file.

    :param request: Incoming request.
    :param exc: Storage error.
    :returns: Response 503.
    """
    logger = getattr(request.app.state, "audit_logger", None)
    if logger:
        logger.system_logger.error("storage_error %s", type(exc).__name__)
    if isinstance(exc, TemplateError):
        return await api_error(
            request, HTTPException(503, "Admin page unavailable")
        )
    return await api_error(request, HTTPException(503, "Storage unavailable"))


class Message(BaseModel):
    """Single text chat message.

    :ivar role: Role system, user or assistant.
    :ivar content: Text of up to 100 000 characters.
    """

    model_config = ConfigDict(extra="forbid")

    role: Literal["system", "user", "assistant"]
    content: str = Field(max_length=100_000)


class StreamOptions(BaseModel):
    """Streaming response options.

    :ivar include_usage: Include token usage in a separate stream event.
    """

    model_config = ConfigDict(extra="forbid")

    include_usage: bool = False


class ChatRequest(BaseModel):
    """Text generation request parameters.

    :ivar model: Public model name.
    :ivar messages: One to one hundred messages.
    :ivar stream: Stream the response SSE.
    :ivar stream_options: Additional stream options.
    :ivar temperature: Sampling temperature from 0 to 2.
    :ivar top_p: Token selection threshold from 0 to 1, excluding 0.
    :ivar max_completion_tokens: Response token limit from 1 to 4096.
    :ivar max_tokens: Legacy alternative limit from 1 to 4096.
    :ivar n: Number of completions. Supported 1.
    :ivar user: Optional user label up to 256 characters.
    """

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
    raise HTTPException(
        401, "Invalid API key", headers={"WWW-Authenticate": "Bearer"}
    )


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
            {
                "id": model,
                "object": "model",
                "created": 0,
                "owned_by": "gateway",
            }
            for model in key["models_allow"]
        ],
    }


def sse(data: dict) -> str:
    """Encode an object as an event of type Server-Sent Events.

    :param data: Object serializable to JSON.
    :returns: SSE line with a trailing blank line.
    """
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
    logger = request.app.state.audit_logger
    actor = sha256(token.encode()).hexdigest()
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
        include={
            "temperature",
            "top_p",
            "max_completion_tokens",
            "max_tokens",
        },
        exclude_none=True,
    )
    response = generate_response(
        url,
        "chat/completions",
        upstream_key,
        upstream_model,
        [message.model_dump() for message in chat.messages],
        user=actor,
        stream=chat.stream,
        options=options,
        metadata=metadata,
    )

    async def record_usage():
        """Record provider usage for the current client key.

        :returns: Usage dictionary or None, if omitted by the provider.
        """
        usage = metadata.get("usage")
        if usage is not None:
            total = usage.get("total_tokens")
            if (
                type(total) is not int
                or not 0 <= total < 2**63 - key["tokens_used"]
            ):
                raise HTTPException(502, "Invalid upstream usage")
            await keys_dao.add_tokens_used(token, total)
        logger.log_audit_event(actor, "chat_completed", chat.model)
        return usage

    try:
        first = await anext(response, None)
        if not chat.stream:
            await response.aclose()
        if first is None and not metadata.get("finish_reason"):
            raise ValueError("Empty provider response")
    except TimeoutError:
        logger.system_logger.warning("chat_timeout")
        raise HTTPException(504, "Request timed out") from None
    except (SQLiteError, OSError):
        raise
    except Exception as exc:
        logger.system_logger.error("chat_failed %s", type(exc).__name__)
        raise HTTPException(502, "Upstream request failed") from None

    if not chat.stream:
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
        """Build one streaming response chunk.

        :param delta: Assistant message delta.
        :param finish_reason: Finish reason or None.
        :returns: Serialized SSE event.
        """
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
        """Forward response chunks and close the provider stream.

        :returns: Asynchronous event iterator SSE.
        """
        try:
            async with aclosing(response):
                yield event({"role": "assistant"})
                if first:
                    yield event({"content": first})
                async for text in response:
                    yield event({"content": text})
            usage = await record_usage()
            yield event({}, metadata.get("finish_reason"))
            if (
                chat.stream_options
                and chat.stream_options.include_usage
                and usage
            ):
                yield sse({**chunk_base, "choices": [], "usage": usage})
        except Exception as exc:
            logger.system_logger.error("stream_failed %s", type(exc).__name__)
            yield sse({"error": {"message": "Upstream stream failed"}})
            return
        yield "data: [DONE]\n\n"

    return StreamingResponse(events(), media_type="text/event-stream")

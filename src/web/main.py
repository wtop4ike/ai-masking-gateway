import json
import secrets
from contextlib import aclosing, asynccontextmanager
from hashlib import sha256
from pathlib import Path
from time import time
from typing import Literal
from uuid import uuid4

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.exception_handlers import http_exception_handler
from fastapi.responses import JSONResponse, StreamingResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from ..ai import generate_response
from ..config import get_required_env
from ..database import keys_dao
from ..database.connection import init_db
from .admin import admin_router
from .admin_session import Session

async def lifespan(app: FastAPI):
    await init_db(get_required_env("DB_PATH"))
    yield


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
        {"error": {
            "message": exc.detail,
            "type": "server_error" if exc.status_code >= 500 else "invalid_request_error",
            "param": None,
            "code": code,
        }},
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
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer),
):
    if credentials:
        key = await keys_dao.get_active_key(credentials.credentials)
        if key is not None:
            return credentials.credentials, key
    raise HTTPException(
        401, "Invalid API key", headers={"WWW-Authenticate": "Bearer"}
    )


@app.get("/health")
async def health():
    """Return the HTTP status of the application.

    @return: Object with status C{ok}.
    """
    return {"status": "ok"}


@app.get("/v1/models")
async def models(auth=Depends(active_key)):
    """Return models available to the client key.

    @param auth: Bearer token and its database settings.
    @return: Model list in OpenAI-compatible format.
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

    @param request: JSON request with model and messages.
    @param auth: Bearer token and its database settings.
    @return: JSON with the model response or SSE stream.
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

    url = get_required_env("UPSTREAM_BASE_URL", default="")
    upstream_key = get_required_env("UPSTREAM_API_KEY", default="")
    if not url or not upstream_key:
        raise HTTPException(503, "Upstream is not configured")

    completion_id = f"chatcmpl-{uuid4().hex}"
    base = {"id": completion_id, "created": int(time()), "model": chat.model}
    metadata = {}
    options = chat.model_dump(
        include={"temperature", "top_p", "max_completion_tokens", "max_tokens"},
        exclude_none=True,
    )
    response = generate_response(
        url, "chat/completions", upstream_key, chat.model,
        [message.model_dump() for message in chat.messages],
        user=sha256(token.encode()).hexdigest(),
        stream=chat.stream, options=options, metadata=metadata,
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
    except Exception:
        raise HTTPException(502, "Upstream request failed") from None

    if not chat.stream:
        await response.aclose()
        usage = await record_usage()
        result = {
            **base, "object": "chat.completion",
            "choices": [{
                "index": 0,
                "message": {"role": "assistant", "content": first or ""},
                "finish_reason": metadata.get("finish_reason"),
            }],
        }
        if usage is not None:
            result["usage"] = usage
        return JSONResponse(result)

    chunk_base = {**base, "object": "chat.completion.chunk"}

    def event(delta: dict, finish_reason: str | None = None):
        return sse({
            **chunk_base,
            "choices": [{
                "index": 0, "delta": delta, "finish_reason": finish_reason,
            }],
        })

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
import json
import secrets
from contextlib import aclosing, asynccontextmanager
from hashlib import sha256
from pathlib import Path
from time import time
from typing import Literal
from uuid import uuid4

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.exception_handlers import http_exception_handler
from fastapi.responses import JSONResponse, StreamingResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from ..ai import generate_response
from ..config import get_required_env
from ..database import keys_dao
from ..database.connection import init_db
from .admin import admin_router
from .admin_session import Session

async def lifespan(app: FastAPI):
    await init_db(get_required_env("DB_PATH"))
    yield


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
        {"error": {
            "message": exc.detail,
            "type": "server_error" if exc.status_code >= 500 else "invalid_request_error",
            "param": None,
            "code": code,
        }},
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
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer),
):
    if credentials:
        key = await keys_dao.get_active_key(credentials.credentials)
        if key is not None:
            return credentials.credentials, key
    raise HTTPException(
        401, "Invalid API key", headers={"WWW-Authenticate": "Bearer"}
    )


@app.get("/health")
async def health():
    """Return the HTTP status of the application.

    @return: Object with status C{ok}.
    """
    return {"status": "ok"}


@app.get("/v1/models")
async def models(auth=Depends(active_key)):
    """Return models available to the client key.

    @param auth: Bearer token and its database settings.
    @return: Model list in OpenAI-compatible format.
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

    @param request: JSON request with model and messages.
    @param auth: Bearer token and its database settings.
    @return: JSON with the model response or SSE stream.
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

    url = get_required_env("UPSTREAM_BASE_URL", default="")
    upstream_key = get_required_env("UPSTREAM_API_KEY", default="")
    if not url or not upstream_key:
        raise HTTPException(503, "Upstream is not configured")

    completion_id = f"chatcmpl-{uuid4().hex}"
    base = {"id": completion_id, "created": int(time()), "model": chat.model}
    metadata = {}
    options = chat.model_dump(
        include={"temperature", "top_p", "max_completion_tokens", "max_tokens"},
        exclude_none=True,
    )
    response = generate_response(
        url, "chat/completions", upstream_key, chat.model,
        [message.model_dump() for message in chat.messages],
        user=sha256(token.encode()).hexdigest(),
        stream=chat.stream, options=options, metadata=metadata,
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
    except Exception:
        raise HTTPException(502, "Upstream request failed") from None

    if not chat.stream:
        await response.aclose()
        usage = await record_usage()
        result = {
            **base, "object": "chat.completion",
            "choices": [{
                "index": 0,
                "message": {"role": "assistant", "content": first or ""},
                "finish_reason": metadata.get("finish_reason"),
            }],
        }
        if usage is not None:
            result["usage"] = usage
        return JSONResponse(result)

    chunk_base = {**base, "object": "chat.completion.chunk"}

    def event(delta: dict, finish_reason: str | None = None):
        return sse({
            **chunk_base,
            "choices": [{
                "index": 0, "delta": delta, "finish_reason": finish_reason,
            }],
        })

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

"""Asynchronous requests to an OpenAI-compatible API."""

from openai import APITimeoutError, AsyncOpenAI

from .prompt_secrets import redact_messages, restore_secrets, split_pending


async def generate_response(
    api_url: str,
    api_endpoint: str,
    api_key: str,
    model: str,
    messages: list[dict],
    *,
    user: str | None = None,
    stream: bool = True,
    options: dict | None = None,
    metadata: dict | None = None,
):
    """Generate a model response with optional streaming.

    @param api_url: Base API URL.
    @param api_endpoint: API endpoint.
    @param api_key: API key.
    @param model: Model name.
    @param messages: Message history.
    @param user: Client ID for secret statistics.
    @param stream: Request a streaming response from the provider.
    @param options: Additional generation options.
    @param metadata: Dictionary for the finish reason and token usage.
    @return: Response chunks.
    @raise TimeoutError: Provider timed out.
    """
    base_url = api_url.rstrip("/")
    endpoint = api_endpoint.strip("/")

    if endpoint.endswith("chat/completions"):
        endpoint = endpoint[:-len("chat/completions")].rstrip("/")
        if endpoint:
            base_url = f"{base_url}/{endpoint}"

    messages, originals = await redact_messages(messages, user)

    options = options or {}
    metadata = {} if metadata is None else metadata

    try:
        async with AsyncOpenAI(
            base_url=base_url,
            api_key=api_key, timeout=120.0
        ) as client:
            if not stream:
                response = await client.chat.completions.create(
                    model=model, messages=messages, stream=False, **options
                )
                metadata["finish_reason"] = response.choices[0].finish_reason
                if response.usage:
                    metadata["usage"] = response.usage.model_dump()
                text = response.choices[0].message.content or ""
                yield restore_secrets(text, originals)
                return
            pending = ""
            emitted = False
            try:
                stream = await client.chat.completions.create(
                    model=model,
                    messages=messages,
                    stream=True,
                    stream_options={"include_usage": True},
                    **options,
                )
                async for chunk in stream:
                    if chunk.usage:
                        metadata["usage"] = chunk.usage.model_dump()
                    if chunk.choices:
                        if chunk.choices[0].finish_reason:
                            metadata["finish_reason"] = chunk.choices[0].finish_reason
                        content = chunk.choices[0].delta.content
                        if content:
                            text, pending = split_pending(
                                pending + content, originals
                            )
                            if text:
                                emitted = True
                                yield restore_secrets(text, originals)
                if pending:
                    yield pending
            except Exception:
                if emitted:
                    raise
                response = await client.chat.completions.create(
                    model=model,
                    messages=messages,
                    stream=False,
                    **options,
                )
                metadata["finish_reason"] = response.choices[0].finish_reason
                if response.usage:
                    metadata["usage"] = response.usage.model_dump()
                text = response.choices[0].message.content or ""
                yield restore_secrets(text, originals)
    except APITimeoutError:
        raise TimeoutError("Upstream timed out") from None

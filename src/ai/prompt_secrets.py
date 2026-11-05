"""Replace secrets in text prompts before sending them to the model."""

import hmac
import re
from pathlib import Path
from uuid import uuid4

import regex

from ..config import get_required_env
from ..database.secrets_dao import get_secret_rules, register_secret

DEFAULT_RULES = (
    r"(?<![A-Za-z0-9_-])4ke-[A-Za-z0-9_-]{43}(?![A-Za-z0-9_-])"
    "\n"
    r"(?<![A-Za-z0-9_-])sk-[A-Za-z0-9_-]{20,}(?![A-Za-z0-9_-])"
)


ALIAS_PATTERN = re.compile(r"\[SECRET_[0-9a-f]{32}\]")


async def load_secret_rules() -> str:
    """Return saved rules or defaults."""
    rules = await get_secret_rules()
    return DEFAULT_RULES if rules is None else rules


def compile_secret_rules(rules: str) -> list[regex.Pattern]:
    """Validate and compile one expression per line."""
    patterns = []
    for line_no, line in enumerate(rules.splitlines(), start=1):
        if not line.strip():
            continue
        if len(patterns) >= 16 or len(line) > 500:
            raise ValueError("Up to 16 rules of up to 500 characters.")
        try:
            patterns.append(regex.compile(line))
        except regex.error:
            raise ValueError(f"Invalid regular expression on line {line_no}.") from None
    return patterns


def secret_spans(text: str, patterns: list[regex.Pattern]) -> list[tuple[int, int]]:
    """Merge overlaps to avoid exposing part of a secret."""
    spans = sorted(
        match.span()
        for pattern in patterns
        for match in pattern.finditer(text, timeout=0.05)
        if match.start() < match.end()
    )
    merged = []
    for start, end in spans:
        if merged and start < merged[-1][1]:
            left, right = merged[-1]
            merged[-1] = (left, max(right, end))
        else:
            merged.append((start, end))
    return merged


def restore_secrets(text: str, originals: dict[str, str]) -> str:
    """Restore secrets detected in the current request."""
    return ALIAS_PATTERN.sub(
        lambda match: originals.get(match.group(), match.group()), text
    )


def split_pending(text: str, originals: dict[str, str]) -> tuple[str, str]:
    """Split the chunk suffix if it may start an alias."""
    start = text.rfind("[")
    if start != -1:
        tail = text[start:]
        if any(alias.startswith(tail) and alias != tail for alias in originals):
            return text[:start], tail
    return text, ""


async def redact_messages(
    messages: list[dict], user: str | None = None
) -> tuple[list[dict], dict[str, str]]:
    """Replace detected API keys with stable aliases.

    @param messages: Text message history.
    @param user: Client ID for statistics.
    @return: Masked history and original values for the response.
    """
    patterns = compile_secret_rules(await load_secret_rules())
    key = None
    originals = {}

    async def redact(text: str) -> str:
        nonlocal key
        parts = []
        end = 0
        for start, stop in secret_spans(text, patterns):
            secret = text[start:stop]
            if key is None:
                key = Path(get_required_env("MASTER_KEY_PATH")).read_bytes()
                if len(key) != 32:
                    raise ValueError("MASTER_KEY_PATH must contain 32 bytes")
            digest = hmac.digest(key, secret.encode(), "sha256").hex()
            alias = await register_secret(
                digest, f"[SECRET_{uuid4().hex}]", user
            )
            originals[alias] = secret
            parts.extend((text[end:start], alias))
            end = stop
        return "".join(parts) + text[end:]

    result = []
    for message in messages:
        content = message.get("content")
        if isinstance(content, str):
            message = dict(message, content=await redact(content))
        result.append(message)
    return result, originals

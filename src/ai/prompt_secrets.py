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
    "\n"
    r"(?i)(?<![\w.+-])[\w.+-]+@[\w-]+(?:\.[\w-]+)+"
    "\n"
    r"(?<!\d)(?:\+7|8)[ -]?\(?\d{3}\)?[ -]?\d{3}[ -]?\d{2}[ -]?\d{2}(?!\d)"
    "\n"
    r"(?<!\d)\d{3}-\d{3}-\d{3}[ -]\d{2}(?!\d)"
    "\n"
    r"(?i)\b(?:\u043f\u0430\u0440\u043e\u043b\u044c|"
    r"password|api[_-]?key)\s*[:=]\s*\S+"
)


ALIAS_PATTERN = re.compile(r"\[SECRET_[0-9a-f]{32}\]")


async def load_secret_rules() -> str:
    """Read active detection rules.

    :returns: Saved rules or built-in patterns for API keys.
    """
    rules = await get_secret_rules()
    return DEFAULT_RULES if rules is None else rules


def compile_secret_rules(rules: str) -> list[regex.Pattern]:
    """Compile detection rules from text.

    :param rules: One regular expression per line.
    :returns: List of compiled expressions.
    :raises ValueError: Invalid expression or rule limit exceeded.
    """
    patterns = []
    for line_no, line in enumerate(rules.splitlines(), start=1):
        if not line.strip():
            continue
        if len(patterns) >= 16 or len(line) > 500:
            raise ValueError("Up to 16 rules of up to 500 characters.")
        try:
            patterns.append(regex.compile(line))
        except (regex.error, OverflowError, RecursionError):
            raise ValueError(
                f"Invalid regular expression on line {line_no}."
            ) from None
    return patterns


def secret_spans(
    text: str, patterns: list[regex.Pattern]
) -> list[tuple[int, int]]:
    """Find matches and merge overlapping ranges.

    :param text: Original text.
    :param patterns: Compiled rules.
    :returns: Pairs of start and exclusive end indices.
    :raises TimeoutError: Search timed out.
    """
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
    """Restore original values from exact aliases.

    :param text: Provider response.
    :param originals: Mapping of aliases to original values.
    :returns: Text with restored values.
    """
    return ALIAS_PATTERN.sub(
        lambda match: originals.get(match.group(), match.group()), text
    )


def split_pending(text: str, originals: dict[str, str]) -> tuple[str, str]:
    """Split an incomplete alias at a chunk boundary.

    :param text: Buffered suffix and new chunk.
    :param originals: Mapping of aliases to original values.
    :returns: Text ready to emit and buffered suffix.
    """
    start = text.rfind("[")
    if start != -1:
        tail = text[start:]
        if any(
            alias.startswith(tail) and alias != tail for alias in originals
        ):
            return text[:start], tail
    return text, ""


async def redact_messages(
    messages: list[dict], user: str | None = None
) -> tuple[list[dict], dict[str, str]]:
    """Replace matches with stable aliases.

    :param messages: Text message history.
    :param user: Client ID for statistics.
    :returns: Masked history and original values for the response.
    """
    patterns = compile_secret_rules(await load_secret_rules())
    key = None
    originals = {}

    async def redact(text: str) -> str:
        """Replace matches with aliases and collect original values.

        :param text: Single message text.
        :returns: Text sent to the provider.
        """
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

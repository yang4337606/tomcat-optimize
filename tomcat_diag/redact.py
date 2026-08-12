"""Defense-in-depth redaction for every user-visible diagnostic string."""

from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Any


REDACTED = "[REDACTED]"
_SENSITIVE_KEY = re.compile(
    r"(?:password|passwd|secret|token|credential|keypass|keystorepass)",
    re.IGNORECASE,
)
_ASSIGNMENT = re.compile(
    r"(?P<prefix>\b(?:[\w.-]*(?:password|passwd|secret|token|credential|keypass|keystorepass)[\w.-]*)\s*[:=]\s*)"
    r"(?P<quote>[\"']?)(?P<value>[^\s,;\"']+)(?P=quote)",
    re.IGNORECASE,
)
_AUTHORIZATION = re.compile(
    r"(?P<prefix>\bAuthorization\s*:\s*(?:Bearer|Basic)\s+)[^\s,;]+",
    re.IGNORECASE,
)
_URL_USERINFO = re.compile(
    r"(?P<prefix>(?:[a-z][a-z0-9+.-]*:)+//[^\s/:@]+:)[^\s/@]+@",
    re.IGNORECASE,
)


def redact_text(value: Any) -> str:
    """Return text with common credential forms removed."""

    text = str(value)
    text = _AUTHORIZATION.sub(lambda match: match.group("prefix") + REDACTED, text)
    text = _URL_USERINFO.sub(
        lambda match: match.group("prefix") + REDACTED + "@", text
    )
    text = _ASSIGNMENT.sub(
        lambda match: match.group("prefix") + match.group("quote") + REDACTED + match.group("quote"),
        text,
    )
    return text


def redact_mapping(value: Any) -> Any:
    """Recursively redact mappings and sequences, using both keys and values."""

    if isinstance(value, Mapping):
        return {
            key: REDACTED if _SENSITIVE_KEY.search(str(key)) else redact_mapping(item)
            for key, item in value.items()
        }
    if isinstance(value, list):
        return [redact_mapping(item) for item in value]
    if isinstance(value, tuple):
        return tuple(redact_mapping(item) for item in value)
    if isinstance(value, str):
        return redact_text(value)
    return value

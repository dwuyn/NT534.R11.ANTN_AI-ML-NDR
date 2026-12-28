"""Output validation and secret redaction for LLM triage."""

from __future__ import annotations

import ipaddress
import json
import re
from collections.abc import Callable

from pydantic import ValidationError

from ndr.llm.contracts import TriageOutput

_SECRET_PATTERNS = (
    re.compile(r"(?i)\b(?:password|token|api_key)\s*=\s*[^\s,;]+"),
    re.compile(r"(?i)\bauthorization\s*:\s*(?:[A-Za-z]+\s+)?[^\s,;]+"),
)
_ADDRESS_PATTERN = re.compile(
    r"\b(?:\d{1,3}\.){3}\d{1,3}\b"
    r"|(?<![\w:.])[0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4}){2,7}(?![\w:.]*\w)"
)
_QUOTED_NUMBER = re.compile(r"(?<![A-Za-z0-9_.])\d+(?:,\d{3})*(?:\.\d+)?")


def redact(text: str) -> str:
    """Replace inline credentials, leaving IPs and domains intact."""
    for pattern in _SECRET_PATTERNS:
        text = pattern.sub("[REDACTED]", text)
    return text


def validate_provider_output(text: str) -> TriageOutput:
    """Parse and strictly validate a raw provider response."""
    try:
        payload = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ValueError(f"invalid provider JSON: {exc.msg}") from exc
    if not isinstance(payload, dict):
        raise ValueError("invalid provider JSON: expected an object")
    try:
        return TriageOutput.model_validate(payload)
    except ValidationError as exc:
        raise ValueError(f"invalid triage output: {exc}") from exc


def _is_ip(text: str) -> bool:
    try:
        ipaddress.ip_address(text)
    except ValueError:
        return False
    return True


def replace_addresses(text: str, swap: Callable[[str], str]) -> str:
    """Rewrite every IPv4/IPv6 literal; clock times such as 04:21:00 stay."""

    return _ADDRESS_PATTERN.sub(lambda m: swap(m[0]) if _is_ip(m[0]) else m[0], text)


def ip_addresses(text: str) -> set[str]:
    """Return every IPv4 and IPv6 literal found in ``text``."""

    return {match for match in _ADDRESS_PATTERN.findall(text) if _is_ip(match)}


def quoted_numbers(text: str) -> set[float]:
    """Numbers a reader would take as measurements, addresses excluded.

    Digits glued to a word (``T1110``, ``SSH2``) are names, not quantities.
    """

    text = replace_addresses(text, lambda _: " ")
    return {float(item.replace(",", "")) for item in _QUOTED_NUMBER.findall(text)}


def known_numbers(text: str) -> set[float]:
    """Every number in the input, including the parts of its timestamps."""

    text = replace_addresses(text, lambda _: " ")
    return {float(item) for item in re.findall(r"\d+(?:\.\d+)?", text)}

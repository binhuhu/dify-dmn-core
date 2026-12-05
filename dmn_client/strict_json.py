"""Strict, bounded JSON parsing and byte-limit checks with zero transport dependencies."""

from __future__ import annotations

import json
import math
from typing import Any

MAX_INPUT_BYTES = 256 * 1024
MAX_RESPONSE_BYTES = 2 * 1024 * 1024
MAX_REQUEST_BYTES = 1_600_000
MAX_JSON_DEPTH = 64


class EngineError(Exception):
    """A deliberately sanitized error safe to expose to a workflow."""

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


def _bad_json(_: str) -> Any:
    raise ValueError("Non-finite JSON number")


def _finite_float(value: str) -> float:
    parsed = float(value)
    if not math.isfinite(parsed):
        raise ValueError("Non-finite JSON number")
    return parsed


def _unique_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate JSON key")
        result[key] = value
    return result


def _check_json_tree(value: Any) -> None:
    stack = [(value, 0)]
    while stack:
        item, depth = stack.pop()
        if depth > MAX_JSON_DEPTH:
            raise ValueError("JSON nesting limit exceeded")
        if type(item) is dict:
            for key, child in item.items():
                if type(key) is not str or key in {
                    "__proto__",
                    "prototype",
                    "constructor",
                    "services",
                }:
                    raise ValueError("Unsafe JSON object key")
                key.encode("utf-8")
                stack.append((child, depth + 1))
        elif type(item) is list:
            stack.extend((child, depth + 1) for child in item)
        elif type(item) is str:
            item.encode("utf-8")
        elif type(item) in (int, float):
            if (type(item) is int and abs(item) > 2**53 - 1) or (
                type(item) is float
                and (not math.isfinite(item) or (item.is_integer() and abs(item) > 2**53 - 1))
            ):
                raise ValueError("Non-finite or unsafe JSON number")
        elif item is not None and type(item) is not bool:
            raise ValueError("Only native JSON types are supported")


def strict_json_loads(raw: str | bytes) -> Any:
    text = raw.decode("utf-8") if isinstance(raw, bytes) else raw
    value = json.loads(
        text,
        parse_constant=_bad_json,
        parse_float=_finite_float,
        object_pairs_hook=_unique_pairs,
    )
    _check_json_tree(value)
    return value


def json_object(raw: Any, label: str, limit: int) -> dict[str, Any]:
    if type(raw) not in (str, dict):
        raise EngineError("INVALID_INPUT", f"{label} must be an object or JSON object string.")
    try:
        if type(raw) is dict:
            _check_json_tree(raw)
            raw = json.dumps(raw, ensure_ascii=False, separators=(",", ":"), allow_nan=False)
        if len(raw.encode("utf-8")) > limit:
            raise EngineError("INPUT_TOO_LARGE", f"{label} exceeds its UTF-8 byte limit.")
        value = strict_json_loads(raw)
    except (ValueError, TypeError, OverflowError, UnicodeError, RecursionError) as exc:
        raise EngineError("INVALID_JSON", f"{label} must be safe strict JSON.") from exc
    if type(value) is not dict:
        raise EngineError("INVALID_INPUT", f"{label} must encode a JSON object.")
    return value

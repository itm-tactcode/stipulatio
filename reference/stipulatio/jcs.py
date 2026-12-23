"""JSON loading and RFC 8785 (JCS) canonicalization for Stipulatio JSON input.

Stdlib only. Numbers are kept as exact decimals (JsonNumber), never as
binary floats, so comparisons follow the exact-decimal rule of the check
program specification. JCS serialization of a number follows RFC 8785
section 3.2.2.3, which writes the IEEE 754 double closest to the literal with
the ECMAScript Number::toString algorithm.
"""

from __future__ import annotations

import json
import math
import re
from decimal import Decimal
from typing import Any

MAX_DEPTH = 32
MAX_INT_DIGITS = 4300


class JsonError(ValueError):
    """The bytes are not an acceptable JSON document."""


class JsonNumber:
    """A JSON number, kept as its literal text and its exact Decimal value."""

    __slots__ = ("text", "value")

    def __init__(self, text: str):
        self.text = text
        self.value = Decimal(text)

    @property
    def is_integral_literal(self) -> bool:
        return "." not in self.text and "e" not in self.text and "E" not in self.text

    def __repr__(self) -> str:
        return f"JsonNumber({self.text})"

    def __eq__(self, other: object) -> bool:
        return isinstance(other, JsonNumber) and self.value == other.value

    def __hash__(self) -> int:
        return hash(self.value)


def _check_number_literal(text: str) -> None:
    mantissa = re.split(r"[eE]", text)[0]
    if sum(ch.isdigit() for ch in mantissa) > MAX_INT_DIGITS:
        raise JsonError(f"number literal with more than {MAX_INT_DIGITS} digits")
    m = re.search(r"[eE]([+-]?[0-9]+)$", text)
    if m and abs(int(m.group(1))) > 100000:
        raise JsonError("number exponent out of range")


def loads(data: bytes | str, *, max_depth: int = MAX_DEPTH) -> Any:
    """Parse JSON strictly.

    Rejects invalid UTF-8, duplicate object keys, NaN/Infinity, trailing
    data, lone surrogates, and nesting deeper than max_depth containers. A
    single leading BOM is removed.
    Numbers come back as JsonNumber.
    """
    if isinstance(data, bytes):
        if data.startswith(b"\xef\xbb\xbf"):
            data = data[3:]
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise JsonError(f"invalid UTF-8: {exc}") from None
    else:
        text = data
        if text.startswith("\ufeff"):
            text = text[1:]

    def pairs(items):
        obj = {}
        for k, v in items:
            if k in obj:
                raise JsonError(f"duplicate object key {json.dumps(k)}")
            obj[k] = v
        return obj

    def number(lit: str) -> JsonNumber:
        _check_number_literal(lit)
        return JsonNumber(lit)

    def constant(name: str):
        raise JsonError(f"{name} is not allowed in JSON")

    try:
        value = json.loads(text, object_pairs_hook=pairs, parse_int=number,
                           parse_float=number, parse_constant=constant)
    except JsonError:
        raise
    except RecursionError:
        raise JsonError("nesting too deep") from None
    except ValueError as exc:
        raise JsonError(f"invalid JSON: {exc}") from None
    _check_tree(value, max_depth)
    return value


def _check_tree(value: Any, max_depth: int) -> None:
    stack = [(value, 0)]
    while stack:
        v, depth = stack.pop()
        if isinstance(v, (dict, list)):
            depth += 1
            if depth > max_depth:
                raise JsonError(f"nesting deeper than {max_depth} containers")
            children = v.values() if isinstance(v, dict) else v
            for c in children:
                stack.append((c, depth))
        elif isinstance(v, str):
            _check_string(v)
        if isinstance(v, dict):
            for k in v:
                _check_string(k)


def _check_string(s: str) -> None:
    for ch in s:
        if 0xD800 <= ord(ch) <= 0xDFFF:
            raise JsonError("lone surrogate in a string")


def plain(value: Any) -> Any:
    """Convert JsonNumber values to int (integral literals) or float."""
    if isinstance(value, JsonNumber):
        return int(value.text) if value.is_integral_literal else float(value.value)
    if isinstance(value, list):
        return [plain(v) for v in value]
    if isinstance(value, dict):
        return {k: plain(v) for k, v in value.items()}
    return value


def es_number(x: float) -> str:
    """ECMAScript Number::toString for a finite double (RFC 8785 section 3.2.2.3)."""
    if math.isnan(x) or math.isinf(x):
        raise JsonError("NaN and Infinity cannot be canonicalized")
    if x == 0:
        return "0"
    sign = "-" if x < 0 else ""
    r = repr(abs(x))
    if "e" in r:
        mant, exp_s = r.split("e")
        exp = int(exp_s)
    else:
        mant, exp = r, 0
    if "." in mant:
        ip, fp = mant.split(".")
    else:
        ip, fp = mant, ""
    alld = ip + fp
    stripped = alld.lstrip("0")
    n = len(ip) - (len(alld) - len(stripped)) + exp
    digits = stripped.rstrip("0") or "0"
    k = len(digits)
    if k <= n <= 21:
        out = digits + "0" * (n - k)
    elif 0 < n <= 21:
        out = digits[:n] + "." + digits[n:]
    elif -6 < n <= 0:
        out = "0." + "0" * (-n) + digits
    else:
        e = n - 1
        m = digits[0] + ("." + digits[1:] if k > 1 else "")
        out = m + "e" + ("+" if e >= 0 else "-") + str(abs(e))
    return sign + out


def _number_text(num: JsonNumber) -> str:
    if num.is_integral_literal:
        # Stipulatio writes integers in full (verdict format, section 1).
        return str(int(num.text))
    try:
        x = float(num.text)
    except (OverflowError, ValueError):
        raise JsonError(f"number {num.text} is outside the IEEE 754 range") from None
    if math.isinf(x):
        raise JsonError(f"number {num.text} is outside the IEEE 754 range")
    return es_number(x)


_SHORT = {"\b": "\\b", "\t": "\\t", "\n": "\\n", "\f": "\\f", "\r": "\\r"}


def _string(s: str) -> str:
    out = ['"']
    for ch in s:
        o = ord(ch)
        if ch == '"':
            out.append('\\"')
        elif ch == "\\":
            out.append("\\\\")
        elif ch in _SHORT:
            out.append(_SHORT[ch])
        elif o < 0x20:
            out.append("\\u%04x" % o)
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def canonicalize(value: Any) -> bytes:
    """The JCS bytes of a value produced by loads (or built from plain JSON types)."""
    out: list[str] = []
    _encode(value, out)
    return "".join(out).encode("utf-8")


def _encode(value: Any, out: list[str]) -> None:
    if value is None:
        out.append("null")
    elif value is True:
        out.append("true")
    elif value is False:
        out.append("false")
    elif isinstance(value, JsonNumber):
        out.append(_number_text(value))
    elif isinstance(value, int):
        out.append(str(value))
    elif isinstance(value, float):
        out.append(es_number(value))
    elif isinstance(value, str):
        out.append(_string(value))
    elif isinstance(value, list):
        out.append("[")
        for i, item in enumerate(value):
            if i:
                out.append(",")
            _encode(item, out)
        out.append("]")
    elif isinstance(value, dict):
        out.append("{")
        for i, key in enumerate(sorted(value, key=lambda k: k.encode("utf-16-be"))):
            if i:
                out.append(",")
            out.append(_string(key))
            out.append(":")
            _encode(value[key], out)
        out.append("}")
    else:
        raise TypeError(f"cannot canonicalize {type(value).__name__}")

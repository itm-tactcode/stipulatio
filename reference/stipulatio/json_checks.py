"""Reference checker for Stipulatio JSON input (draft, see spec/check-program.md section 10).

Stdlib only, deterministic: no I/O inside evaluation, no clock, no randomness.
The deliverable is one JSON document given as bytes. Every check is one of a
closed vocabulary of json.* types. Results are PASS, FAIL or INDETERMINATE
with the reason codes of the verdict format; the checker never decides
settlement.
"""

from __future__ import annotations

import hashlib
import re
from decimal import Decimal
from typing import Any

from . import jcs
from .jcs import JsonError, JsonNumber

LIBRARY_NAME = "tactcode-rules-json"
LIBRARY_VERSION = "0.1.0"

STRUCTURAL = "structural"
VALUE = "value"
EVIDENCE = "evidence"

# type -> (class, allowed params, required params)
CHECK_TYPES = {
    "json.required": (STRUCTURAL, {"paths"}, {"paths"}),
    "json.equals": (VALUE, {"path", "equals"}, {"path", "equals"}),
    "json.request_hash": (STRUCTURAL, {"path", "equals"}, {"path", "equals"}),
    "json.contains": (VALUE, {"text"}, {"text"}),
    "json.sha256": (STRUCTURAL, {"equals", "over"}, {"equals"}),
    "json.evidence": (EVIDENCE, {"path"}, {"path"}),
    "json.schema": (VALUE, {"schema"}, {"schema"}),
    "bytes.sha256_equals": (STRUCTURAL, {"expected"}, {"expected"}),
}

_HEX64 = re.compile(r"(0x)?[0-9a-fA-F]{64}")
_LOWER_HEX64 = re.compile(r"[0-9a-f]{64}")
_INDEX = re.compile(r"0|[1-9][0-9]*")


class ProgramInvalid(ValueError):
    """The program cannot be run as written."""


# ---------------------------------------------------------------- pointers

def parse_pointer(pointer: Any) -> list[str]:
    """RFC 6901 tokens with strict escapes; raises ProgramInvalid."""
    if not isinstance(pointer, str):
        raise ProgramInvalid("a JSON pointer must be a string")
    if pointer == "":
        return []
    if not pointer.startswith("/"):
        raise ProgramInvalid(f"JSON pointer {pointer!r} must be empty or start with '/'")
    tokens = []
    for raw in pointer.split("/")[1:]:
        out = []
        i = 0
        while i < len(raw):
            ch = raw[i]
            if ch == "~":
                if i + 1 >= len(raw) or raw[i + 1] not in "01":
                    raise ProgramInvalid(f"invalid '~' escape in JSON pointer {pointer!r}")
                out.append("~" if raw[i + 1] == "0" else "/")
                i += 2
            else:
                out.append(ch)
                i += 1
        tokens.append("".join(out))
    return tokens


def resolve(doc: Any, tokens: list[str]) -> tuple[bool, Any]:
    cur = doc
    for tok in tokens:
        if isinstance(cur, dict):
            if tok not in cur:
                return False, None
            cur = cur[tok]
        elif isinstance(cur, list):
            if not _INDEX.fullmatch(tok) or int(tok) >= len(cur):
                return False, None
            cur = cur[int(tok)]
        else:
            return False, None
    return True, cur


# ---------------------------------------------------------------- equality

def _num(v: Any) -> Decimal | None:
    if isinstance(v, bool):
        return None
    if isinstance(v, JsonNumber):
        return v.value
    if isinstance(v, int):
        return Decimal(v)
    if isinstance(v, float):
        return Decimal(repr(v))
    return None


def json_equal(a: Any, b: Any) -> bool:
    """JSON equality: booleans are never numbers, numbers compare by exact value."""
    if isinstance(a, bool) or isinstance(b, bool):
        return a is b
    na, nb = _num(a), _num(b)
    if na is not None or nb is not None:
        return na is not None and nb is not None and na == nb
    if a is None or b is None:
        return a is None and b is None
    if isinstance(a, str) and isinstance(b, str):
        return a == b
    if isinstance(a, list) and isinstance(b, list):
        return len(a) == len(b) and all(json_equal(x, y) for x, y in zip(a, b))
    if isinstance(a, dict) and isinstance(b, dict):
        return a.keys() == b.keys() and all(json_equal(a[k], b[k]) for k in a)
    return False


# ---------------------------------------------------------------- schema subset

SCHEMA_KEYS = {
    "type", "enum", "const", "required", "properties", "additionalProperties",
    "items", "minItems", "maxItems", "uniqueItems", "minLength", "maxLength",
    "minimum", "maximum", "exclusiveMinimum", "exclusiveMaximum",
}
TYPES = {"object", "array", "string", "number", "integer", "boolean", "null"}


def _num_decimal(v: Any) -> Decimal | None:
    """Exact value of a JSON number, or of a native int/float from a Python caller (never bool)."""
    if isinstance(v, bool):
        return None
    if isinstance(v, JsonNumber):
        return v.value
    if isinstance(v, int):
        return Decimal(v)
    if isinstance(v, float):
        if v != v or v in (float("inf"), float("-inf")):
            return None
        return Decimal(repr(v))
    return None


def _is_number(v: Any) -> bool:
    return _num_decimal(v) is not None


def _is_int(v: Any) -> bool:
    d = _num_decimal(v)
    if d is None:
        return False
    if isinstance(v, float) and not v.is_integer():
        return False
    return d == d.to_integral_value()


def _nonneg_int(v: Any) -> bool:
    return _is_int(v) and _num_decimal(v) >= 0


def _int_value(v: Any) -> int:
    return int(_num_decimal(v))


def validate_schema(schema: Any, where: str = "schema") -> None:
    if isinstance(schema, bool):
        return
    if not isinstance(schema, dict):
        raise ProgramInvalid(f"{where} must be an object or boolean")
    for k, v in schema.items():
        if k not in SCHEMA_KEYS:
            raise ProgramInvalid(f"{where}: unsupported keyword {k!r}")
        if k == "type":
            names = v if isinstance(v, list) else [v]
            if not names or not all(isinstance(n, str) and n in TYPES for n in names):
                raise ProgramInvalid(f"{where}: bad type")
        elif k == "enum":
            if not isinstance(v, list) or not v:
                raise ProgramInvalid(f"{where}: enum must be a non-empty array")
        elif k == "required":
            if not isinstance(v, list) or not all(isinstance(n, str) for n in v) or len(set(v)) != len(v):
                raise ProgramInvalid(f"{where}: required must be an array of distinct strings")
        elif k == "properties":
            if not isinstance(v, dict):
                raise ProgramInvalid(f"{where}: properties must be an object")
            for name, sub in v.items():
                validate_schema(sub, f"{where}.properties.{name}")
        elif k in ("additionalProperties", "items"):
            validate_schema(v, f"{where}.{k}")
        elif k in ("minItems", "maxItems", "minLength", "maxLength"):
            if not _nonneg_int(v):
                raise ProgramInvalid(f"{where}: {k} must be a non-negative integer")
        elif k == "uniqueItems":
            if not isinstance(v, bool):
                raise ProgramInvalid(f"{where}: uniqueItems must be a boolean")
        elif k in ("minimum", "maximum", "exclusiveMinimum", "exclusiveMaximum"):
            if not _is_number(v):
                raise ProgramInvalid(f"{where}: {k} must be a number")


def _type_ok(value: Any, name: str) -> bool:
    if name == "object":
        return isinstance(value, dict)
    if name == "array":
        return isinstance(value, list)
    if name == "string":
        return isinstance(value, str)
    if name == "number":
        return isinstance(value, JsonNumber)
    if name == "integer":
        return isinstance(value, JsonNumber) and value.value == value.value.to_integral_value()
    if name == "boolean":
        return isinstance(value, bool)
    return value is None


def schema_valid(value: Any, schema: Any) -> tuple[bool, str]:
    if schema is True:
        return True, ""
    if schema is False:
        return False, "false schema"
    if "type" in schema:
        names = schema["type"] if isinstance(schema["type"], list) else [schema["type"]]
        if not any(_type_ok(value, n) for n in names):
            return False, f"not of type {names}"
    if "const" in schema and not json_equal(value, schema["const"]):
        return False, "not equal to const"
    if "enum" in schema and not any(json_equal(value, e) for e in schema["enum"]):
        return False, "not in enum"
    if isinstance(value, dict):
        for name in schema.get("required", []):
            if name not in value:
                return False, f"missing required property {name!r}"
        props = schema.get("properties", {})
        for name, sub in props.items():
            if name in value:
                ok, why = schema_valid(value[name], sub)
                if not ok:
                    return False, f"/{name}: {why}"
        if "additionalProperties" in schema:
            for name in value:
                if name not in props:
                    ok, why = schema_valid(value[name], schema["additionalProperties"])
                    if not ok:
                        return False, f"/{name}: {why}"
    if isinstance(value, list):
        if "minItems" in schema and len(value) < _int_value(schema["minItems"]):
            return False, "fewer items than minItems"
        if "maxItems" in schema and len(value) > _int_value(schema["maxItems"]):
            return False, "more items than maxItems"
        if schema.get("uniqueItems"):
            for i in range(len(value)):
                for j in range(i + 1, len(value)):
                    if json_equal(value[i], value[j]):
                        return False, "items not unique"
        if "items" in schema:
            for i, item in enumerate(value):
                ok, why = schema_valid(item, schema["items"])
                if not ok:
                    return False, f"/{i}: {why}"
    if isinstance(value, str):
        if "minLength" in schema and len(value) < _int_value(schema["minLength"]):
            return False, "shorter than minLength"
        if "maxLength" in schema and len(value) > _int_value(schema["maxLength"]):
            return False, "longer than maxLength"
    if isinstance(value, JsonNumber):
        x: Decimal = value.value
        if "minimum" in schema and x < _num_decimal(schema["minimum"]):
            return False, "below minimum"
        if "maximum" in schema and x > _num_decimal(schema["maximum"]):
            return False, "above maximum"
        if "exclusiveMinimum" in schema and x <= _num_decimal(schema["exclusiveMinimum"]):
            return False, "not above exclusiveMinimum"
        if "exclusiveMaximum" in schema and x >= _num_decimal(schema["exclusiveMaximum"]):
            return False, "not below exclusiveMaximum"
    return True, ""


# ---------------------------------------------------------------- programs

def _hex_param(v: Any, allow_0x: bool) -> str:
    if not isinstance(v, str):
        raise ProgramInvalid("hash parameter must be a string")
    if allow_0x:
        if not _HEX64.fullmatch(v):
            raise ProgramInvalid("hash parameter must be 64 hex characters, optionally prefixed 0x")
        return v[2:].lower() if v.lower().startswith("0x") else v.lower()
    if not _LOWER_HEX64.fullmatch(v):
        raise ProgramInvalid("expected must be 64 lowercase hex characters")
    return v


def validate_program(program: Any) -> dict:
    """Check a JSON-input program; returns a normalized description or raises ProgramInvalid."""
    if not isinstance(program, dict):
        raise ProgramInvalid("program must be an object")
    if program.get("program_format") != "tactcode-rules/1":
        raise ProgramInvalid("program_format must be 'tactcode-rules/1'")
    inp = program.get("input")
    if not isinstance(inp, dict) or inp.get("kind") != "file" or inp.get("media_type") != "application/json":
        raise ProgramInvalid("input must be {kind: 'file', media_type: 'application/json'}")
    if program.get("combine", "all") != "all":
        raise ProgramInvalid("combine must be 'all'")
    limits = program.get("limits", {})
    if not isinstance(limits, dict):
        raise ProgramInvalid("limits must be an object")
    for k, v in limits.items():
        if k not in ("input_bytes", "wall_ms", "cpu_ms", "memory_bytes"):
            raise ProgramInvalid(f"unknown limit {k!r}")
        if not _nonneg_int(v):
            raise ProgramInvalid(f"limit {k} must be a non-negative integer")
    for k in ("wall_ms", "cpu_ms"):
        if k in limits and _num_decimal(limits[k]) > 600000:
            raise ProgramInvalid(f"{k} above 600000")
    checks = program.get("checks")
    if not isinstance(checks, list) or not checks:
        raise ProgramInvalid("checks must be a non-empty array")
    ids = set()
    norm = []
    for i, c in enumerate(checks):
        if not isinstance(c, dict) or set(c) != {"id", "type", "params"}:
            raise ProgramInvalid(f"check {i} must have exactly id, type and params")
        cid, ctype, params = c["id"], c["type"], c["params"]
        if not isinstance(cid, str) or not cid or cid in ids:
            raise ProgramInvalid(f"check {i}: id must be a non-empty unique string")
        ids.add(cid)
        if not isinstance(ctype, str) or ctype not in CHECK_TYPES:
            raise ProgramInvalid(f"check {cid}: unknown type {ctype!r}")
        if not isinstance(params, dict):
            raise ProgramInvalid(f"check {cid}: params must be an object")
        klass, allowed, required = CHECK_TYPES[ctype]
        extra = set(params) - allowed
        if extra:
            raise ProgramInvalid(f"check {cid}: unknown parameter(s) {sorted(extra)}")
        missing = required - set(params)
        if missing:
            raise ProgramInvalid(f"check {cid}: missing parameter(s) {sorted(missing)}")
        p = dict(params)
        if ctype == "json.required":
            if not isinstance(p["paths"], list) or not p["paths"]:
                raise ProgramInvalid(f"check {cid}: paths must be a non-empty array")
            p["_tokens"] = [parse_pointer(x) for x in p["paths"]]
        elif ctype in ("json.equals", "json.request_hash"):
            p["_tokens"] = parse_pointer(p["path"])
        elif ctype == "json.evidence":
            p["_tokens"] = parse_pointer(p["path"])
        elif ctype == "json.contains":
            if not isinstance(p["text"], str) or p["text"] == "":
                raise ProgramInvalid(f"check {cid}: text must be a non-empty string")
        elif ctype == "json.sha256":
            p["_hex"] = _hex_param(p["equals"], True)
            over = p.get("over", "deliverable")
            if over not in ("deliverable", "stored", "jcs"):
                raise ProgramInvalid(f"check {cid}: over must be deliverable, stored or jcs")
            p["_over"] = over
        elif ctype == "bytes.sha256_equals":
            p["_hex"] = _hex_param(p["expected"], False)
        elif ctype == "json.schema":
            validate_schema(p["schema"])
        norm.append({"index": i, "id": cid, "type": ctype, "class": klass, "params": p})
    lim = {k: _int_value(v) for k, v in limits.items()}
    return {"checks": norm, "limits": lim}


# ---------------------------------------------------------------- evaluation

def deliverable_bytes(raw: bytes, doc: Any) -> bytes:
    """Bytes a 'deliverable' hash covers: UTF-8 of a top-level string, else JCS of the document."""
    if isinstance(doc, str):
        return doc.encode("utf-8")
    return jcs.canonicalize(doc)


def _stored_text(raw: bytes) -> str:
    if raw.startswith(b"\xef\xbb\xbf"):
        raw = raw[3:]
    return raw.decode("utf-8")


def _row(c: dict, passed: bool | None, detail: str) -> dict:
    row = {"index": c["index"], "id": c["id"], "type": c["type"], "passed": bool(passed)}
    if detail:
        row["detail"] = detail
    return row


def evaluate(program: Any, raw: bytes | None) -> dict:
    """Run a JSON-input program on deliverable bytes (None = no delivery).

    Returns verdict, reason_code, rows, missing (ids of evidence checks whose
    evidence is absent), and parse detail. Raises ProgramInvalid.
    """
    prog = validate_program(program)
    checks = prog["checks"]
    limits = prog["limits"]

    def result(verdict, reason, rows, missing=(), detail=""):
        return {"verdict": verdict, "reason_code": reason, "rows": rows,
                "missing": list(missing), "detail": detail, "limits": limits}

    if raw is None:
        rows = [{"index": 0, "id": "parse", "type": "parse", "passed": False, "detail": "no delivery"}]
        return result("FAIL", "OUTPUT_ABSENT", rows)
    if "input_bytes" in limits and len(raw) > limits["input_bytes"]:
        rows = [{"index": 0, "id": "parse", "type": "parse", "passed": False, "detail": "over input_bytes"}]
        return result("FAIL", "OUTPUT_MALFORMED", rows)
    try:
        doc = jcs.loads(raw)
    except JsonError as exc:
        rows = [{"index": 0, "id": "parse", "type": "parse", "passed": False, "detail": str(exc)}]
        return result("FAIL", "OUTPUT_MALFORMED", rows)

    # Deliverable bytes are computed only when a json.sha256 check needs them, so a
    # number outside the IEEE 754 range does not make an otherwise valid document malformed.
    dbytes: bytes | None = None

    rows, missing, failed = [], [], False
    for c in checks:
        t, p = c["type"], c["params"]
        ok: bool = False
        detail = ""
        if t == "json.required":
            absent = [path for path, toks in zip(p["paths"], p["_tokens"]) if not resolve(doc, toks)[0]]
            ok = isinstance(doc, (dict, list)) and not absent
            detail = "all paths present" if ok else ("deliverable is not an object or array" if not isinstance(doc, (dict, list)) else "missing " + ", ".join(absent))
        elif t in ("json.equals", "json.request_hash"):
            found, v = resolve(doc, p["_tokens"]) if isinstance(doc, (dict, list)) else (False, None)
            ok = found and json_equal(v, p["equals"])
            label = "request_hash" if t == "json.request_hash" else "value"
            if not found:
                detail = f"no value at {p['path']}"
            else:
                detail = f"{label} at {p['path']} {'equals' if ok else 'does not equal'} the expected value"
        elif t == "json.contains":
            text = doc if isinstance(doc, str) else _stored_text(raw)
            ok = p["text"] in text
            detail = "text found" if ok else "text not found"
        elif t == "json.sha256":
            over = p["_over"]
            try:
                if over == "stored":
                    data = raw
                elif over == "jcs":
                    data = jcs.canonicalize(doc)
                else:
                    if dbytes is None:
                        dbytes = deliverable_bytes(raw, doc)
                    data = dbytes
            except JsonError as exc:
                rows.append(_row(c, False, f"cannot compute {over} bytes: {exc}"))
                failed = True
                continue
            h = hashlib.sha256(data).hexdigest()
            ok = h == p["_hex"]
            detail = f"sha256({over} bytes) = 0x{h}"
        elif t == "bytes.sha256_equals":
            h = hashlib.sha256(raw).hexdigest()
            ok = h == p["_hex"]
            detail = f"sha256(stored bytes) = {h}"
        elif t == "json.evidence":
            found, _ = resolve(doc, p["_tokens"])
            if not found:
                missing.append(c["id"])
                rows.append(_row(c, False, f"evidence missing at {p['path']}"))
                continue
            ok = True
            detail = f"evidence present at {p['path']}"
        elif t == "json.schema":
            ok, why = schema_valid(doc, p["schema"])
            detail = "schema satisfied" if ok else why
        rows.append(_row(c, ok, detail))
        failed = failed or not ok

    if failed:
        return result("FAIL", "SPEC_MISMATCH", rows, missing)
    if missing:
        return result("INDETERMINATE", "MISSING_EVIDENCE", rows, missing)
    return result("PASS", "SPEC_MATCH", rows)

"""Signed Stipulatio verdicts (verdict format v0.8) for JSON-input runs.

Builds the six-field SAR core, receipt_id, task_id_hash and the Ed25519
signature exactly as spec/verdict-format.md defines them, and verifies them
again offline.
"""

from __future__ import annotations

import warnings
import base64
import datetime
import re
import hashlib
from typing import Any

from . import ed25519, jcs
from . import x402 as X
from .json_checks import LIBRARY_NAME, LIBRARY_VERSION

# RFC 8032 section 7.1 TEST 1: a published test key, not a production key.
TEST_SEED = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
TEST_PUBLIC = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"

CORE_FIELDS = ["task_id_hash", "verdict", "confidence", "reason_code", "ts", "verifier_kid"]
PREIMAGE_FIELDS = ["checks", "contract_hash", "limits_declared", "outside_verdict",
                   "program_hash", "result_digest", "runtime", "tier"]


def sha256_tag(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def jcs_tag(value: Any) -> str:
    return sha256_tag(jcs.canonicalize(value))


def runtime() -> dict:
    lib = hashlib.sha256(f"{LIBRARY_NAME}/{LIBRARY_VERSION}".encode()).hexdigest()
    return {"name": LIBRARY_NAME, "version": LIBRARY_VERSION, "library_sha256": "sha256:" + lib}


def program_hash(program: dict) -> str:
    return jcs_tag(program["checks"])


def limits_declared(program: dict) -> dict:
    lim = jcs.plain(program.get("limits", {}))
    return {k: lim.get(k) for k in ("cpu_ms", "memory_bytes", "input_bytes")}


_UNSET = object()


class _Missing:
    def __repr__(self) -> str:
        return "MISSING"


MISSING = _Missing()
"""Sentinel for a delivery that the party running the check declares missing.

Pass `delivered=MISSING` to `build_verdict`. `None` is refused, so a missing delivery
cannot come from a variable that happens to be `None`, such as a failed read.
"""


def delivery_digest(delivered: Any) -> str | None:
    """result_digest of one delivered file, hashed as stored; MISSING means a declared missing delivery.

    None is refused: a missing delivery must be declared with the MISSING sentinel.
    """
    if delivered is MISSING:
        return None
    if delivered is None:
        raise TypeError("delivered is None; pass the delivered bytes, or MISSING to declare a missing delivery")
    if not isinstance(delivered, bytes):
        raise TypeError("delivered must be bytes or MISSING")
    return sha256_tag(delivered)


def build_verdict(result: dict, program: dict, contract_hash: str, result_digest: Any = _UNSET,
                  ts: str = "", kid: str = "", seed: bytes = b"", *, delivered: Any = _UNSET,
                  digest_from_caller: bool = False) -> dict:
    """Build and sign a verdict.

    Pass `delivered`, the delivered bytes the verifier read, or the MISSING sentinel when
    the party running the check declares that no delivery was provided: the result_digest
    is computed from them, and is null for MISSING. `delivered=None` is refused.
    A `result_digest` given as well must match.
    A caller that has no bytes can pass only `result_digest` together with
    `digest_from_caller=True`. That deprecated path signs a digest the caller supplies,
    which the signing verifier must not do (verdict format section 2.2), and it emits a
    DeprecationWarning. Without `delivered` and without the opt-in, the call is refused.
    """
    if digest_from_caller is not True and digest_from_caller is not False:
        raise TypeError("digest_from_caller must be True or False")
    if delivered is not _UNSET:
        if digest_from_caller is True:
            raise TypeError("digest_from_caller cannot be combined with delivered")
        computed = delivery_digest(delivered)
        if result_digest is not _UNSET and result_digest != computed:
            raise ValueError("result_digest does not match the delivered bytes")
        result_digest = computed
    elif result_digest is _UNSET:
        raise TypeError("build_verdict needs delivered, the bytes the verifier read")
    elif digest_from_caller is not True:
        raise TypeError("build_verdict needs delivered, the bytes the verifier read; to sign a "
                        "caller-supplied result_digest instead (deprecated), pass digest_from_caller=True")
    else:
        warnings.warn("build_verdict with a caller-supplied result_digest is deprecated: pass delivered, "
                      "the bytes the verifier read, so the digest is computed from them",
                      DeprecationWarning, stacklevel=2)
    rows = result["rows"]
    mask = 0
    for row in rows:
        if row["passed"] and row["type"] != "parse":
            mask |= 1 << row["index"]
    verdict = result["verdict"]
    digest_0x = None if result_digest is None else "0x" + result_digest.split(":", 1)[1]
    outside = {
        "paymentInfoHash": None,
        "termsHash": None,
        "deliverableHash": digest_0x,
        "resultDigest": digest_0x,
        "passMask": mask,
        "payoutBps": 10000 if verdict == "PASS" else 0,
        "reasonHash": "0x" + hashlib.sha256(jcs.canonicalize(rows)).hexdigest(),
    }
    ext = {
        "schema_id": "tactcode.verdict.v0",
        "tier": "cheap",
        "contract_hash": contract_hash,
        "program_hash": program_hash(program),
        "runtime": runtime(),
        "result_digest": result_digest,
        "checks": rows,
        "limits_declared": limits_declared(program),
        "verifier_pubkey": ed25519.public_key(seed).hex(),
        "outside_verdict": outside,
    }
    preimage = {k: ext[k] for k in PREIMAGE_FIELDS}
    core = {
        "task_id_hash": jcs_tag(preimage),
        "verdict": verdict,
        "confidence": 0 if verdict == "INDETERMINATE" else 1,
        "reason_code": result["reason_code"],
        "ts": ts,
        "verifier_kid": kid,
    }
    core_digest = hashlib.sha256(jcs.canonicalize(core)).digest()
    sig = base64.urlsafe_b64encode(ed25519.sign(seed, core_digest)).rstrip(b"=").decode()
    out = {"receipt_version": "0.1", "receipt_id": "sha256:" + core_digest.hex()}
    out.update(core)
    out["sig_alg"] = "Ed25519"
    out["sig"] = sig
    out["_ext"] = {"tactcode": ext}
    return out


def _b64url_decode(text: str) -> bytes | None:
    if not isinstance(text, str) or "=" in text:
        return None
    try:
        raw = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    except (ValueError, TypeError):
        return None
    return raw if base64.urlsafe_b64encode(raw).rstrip(b"=").decode() == text else None



# Verdict format section 8: the only (verdict, reason_code) pairs.
REASON_CODES = {
    "PASS": {"SPEC_MATCH"},
    "FAIL": {"SPEC_MISMATCH", "OUTPUT_ABSENT", "OUTPUT_MALFORMED", "TIMEOUT"},
    "INDETERMINATE": {"PROGRAM_INVALID", "INTERNAL_ERROR", "SPEC_AMBIGUOUS", "EVALUATOR_TIMEOUT", "CONFLICT",
                      "MISSING_EVIDENCE", "X402_TERMS_INVALID", "X402_TERMS_HASH_MISMATCH", "X402_CRITERIA_MISMATCH",
                      "X402_SALT_MISMATCH", "X402_PAYMENT_INFO_INVALID", "X402_PAYMENT_INFO_MISMATCH"},
}
# Section 3: the six core fields. Section 10: receipt fields, _ext and the advisory _perf.
TOP_LEVEL_FIELDS = set(CORE_FIELDS) | {"receipt_version", "receipt_id", "sig", "sig_alg", "_ext", "_perf"}
EXT_FIELDS = {"schema_id", "tier", "contract_hash", "program_hash", "result_digest", "checks", "runtime",
              "limits_declared", "verifier_pubkey", "outside_verdict", "sig_suite", "sigs", "x402"}
_TS = re.compile(r"([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})(?:\.[0-9]+)?Z")


def _valid_ts(ts: Any) -> bool:
    m = _TS.fullmatch(ts) if isinstance(ts, str) else None
    if m is None:
        return False
    y, mo, d, h, mi, se = (int(g) for g in m.groups())
    if se > 59:
        return False
    try:
        datetime.datetime(y, mo, d, h, mi, se)
    except ValueError:
        return False
    return True


def _structure_problems(v: dict, ext: dict, rows: Any) -> list[str]:
    """Section 10 steps 4 and 5: fields, schema, ts, reason codes, rows and verdict consistency."""
    out: list[str] = []
    if set(v) - TOP_LEVEL_FIELDS:
        out.append("unknown top-level field")
    if not isinstance(v.get("_ext"), dict) or set(v["_ext"]) != {"tactcode"}:
        out.append("_ext must have exactly the member tactcode")
    if set(ext) - EXT_FIELDS:
        out.append("unknown _ext.tactcode field")
    if ext.get("schema_id") != "tactcode.verdict.v0":
        out.append("schema_id is not tactcode.verdict.v0")
    rt = ext.get("runtime")
    if not isinstance(rt, dict) or not isinstance(rt.get("name"), str) or not isinstance(rt.get("version"), str) \
            or rt.get("library_sha256") != "sha256:" + hashlib.sha256(f"{rt['name']}/{rt['version']}".encode()).hexdigest():
        out.append("runtime.library_sha256 does not match runtime name/version")
    if not _valid_ts(v.get("ts")):
        out.append("ts is not an RFC 3339 UTC timestamp")
    kid = v.get("verifier_kid")
    if not isinstance(kid, str) or not kid:
        out.append("verifier_kid is empty")
    verdict, reason = v.get("verdict"), v.get("reason_code")
    if reason not in REASON_CODES.get(verdict, set()) if isinstance(verdict, str) else True:
        out.append("(verdict, reason_code) is not a pair in the reason code table")
    if not isinstance(rows, list) or not all(isinstance(r, dict) for r in rows):
        out.append("checks is not a list of rows")
        return out
    for i, row in enumerate(rows):
        if type(row.get("index")) is not int or row["index"] != i:
            out.append("check indexes are not 0..n-1 in order")
            break
    passed = [row.get("passed") is True for row in rows]
    if verdict == "PASS":
        if not rows or not all(passed):
            out.append("PASS requires at least one check and every check to pass")
    elif verdict == "FAIL":
        if not rows:
            if reason not in ("OUTPUT_ABSENT", "TIMEOUT"):
                out.append("a FAIL with no check rows must be OUTPUT_ABSENT or TIMEOUT")
        elif all(passed):
            out.append("a FAIL whose check rows all passed is rejected")
    return out


def verify_verdict(v: Any, public_key_hex: str | None = None) -> list[str]:
    """Return a list of problems; empty means the verdict verifies."""
    problems: list[str] = []
    try:
        ext = v["_ext"]["tactcode"]
        if v.get("receipt_version") != "0.1":
            problems.append("receipt_version is not 0.1")
        if v.get("sig_alg") != "Ed25519":
            problems.append("sig_alg is not Ed25519")
        if v.get("verdict") not in ("PASS", "FAIL", "INDETERMINATE"):
            problems.append("unknown verdict")
        core = {k: v[k] for k in CORE_FIELDS}
        digest = hashlib.sha256(jcs.canonicalize(core)).digest()
        if v.get("receipt_id") != "sha256:" + digest.hex():
            problems.append("receipt_id does not match the core")
        pub_hex = ext.get("verifier_pubkey")
        if public_key_hex is not None and pub_hex != public_key_hex:
            problems.append("verifier_pubkey is not the expected key")
        sig = _b64url_decode(v.get("sig"))
        if sig is None or not isinstance(pub_hex, str) or not ed25519.verify(bytes.fromhex(pub_hex), digest, sig):
            problems.append("Ed25519 signature does not verify")
        fields = list(PREIMAGE_FIELDS) + [k for k in ("x402", "sig_suite") if k in ext]
        preimage = {k: ext[k] for k in fields}
        if v.get("task_id_hash") != jcs_tag(preimage):
            problems.append("task_id_hash does not match its preimage")
        rows = ext["checks"]
        problems.extend(_structure_problems(v, ext, rows))
        outside = ext["outside_verdict"]
        if outside.get("reasonHash") != "0x" + hashlib.sha256(jcs.canonicalize(rows)).hexdigest():
            problems.append("reasonHash does not match the check rows")
        mask = 0
        for row in rows:
            if row.get("passed") is True and row.get("type") != "parse":
                mask |= 1 << row["index"]
        pm = outside.get("passMask")
        if type(pm) is not int or pm != mask:
            problems.append("passMask does not match the check rows")
        want_conf = 0 if v.get("verdict") == "INDETERMINATE" else 1
        conf = v.get("confidence")
        if type(conf) is not int or conf != want_conf:
            problems.append("confidence does not match the verdict")
        payout = outside.get("payoutBps")
        if type(payout) is not int:
            problems.append("payoutBps is not an integer")
        elif "x402" in ext:
            # Section 11: the member must be a valid x402 binding, and payout follows section 11.4.
            x_problems, want_payout = X.check_binding(v, ext)
            problems.extend(x_problems)
            if want_payout is None or payout != want_payout:
                problems.append("payoutBps does not follow the x402 payout table")
        else:
            if payout != (10000 if v.get("verdict") == "PASS" else 0):
                problems.append("payoutBps does not match the verdict")
            if outside.get("termsHash") is not None or outside.get("paymentInfoHash") is not None:
                problems.append("termsHash and paymentInfoHash must be null without an x402 member")
        rd = ext.get("result_digest")
        if rd is not None and not (isinstance(rd, str) and rd.startswith("sha256:")):
            problems.append("result_digest is malformed")
        else:
            want_0x = None if rd is None else "0x" + rd.split(":", 1)[1]
            if outside.get("deliverableHash") != want_0x:
                problems.append("deliverableHash does not match result_digest")
            if outside.get("resultDigest") != want_0x:
                problems.append("resultDigest does not match result_digest")
    except Exception as exc:  # noqa: BLE001 - any malformed verdict is a verification failure
        problems.append(f"malformed verdict: {exc}")
    return problems

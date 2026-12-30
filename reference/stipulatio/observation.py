"""Signed observation statements (verdict format v0.9, section 12).

An observation statement is an optional record kept next to a signed verdict,
never inside it. It states that an observer read the delivered bytes itself
and computed result_digest from them, with the hash algorithm, the byte
length and the representation (x402 #4324 section 5a).

The signature is Ed25519 over SHA-256 of a context string, a zero byte and
the JCS of the statement without its signature. The context string keeps an
observation signature from being read as a verdict signature, or the reverse.
"""

from __future__ import annotations

import base64
import hashlib
import re
from typing import Any

from . import ed25519, jcs
from . import tree
from . import verdict as V

SCHEMA = "stipulatio.observation.v1"
CONTEXT = b"stipulatio/observation-statement/v1"
SIGNED_FIELDS = ("schema", "receipt_id", "result_digest", "hash_alg", "byte_length",
                 "representation", "provenance", "observer_kid", "observer_pubkey", "sig_alg")
ALL_FIELDS = frozenset(SIGNED_FIELDS) | {"sig"}
REPRESENTATIONS = ("stored", "tree")

_SHA256_TAG = re.compile(r"sha256:[0-9a-f]{64}")
_HEX64 = re.compile(r"[0-9a-f]{64}")


class ObservationError(ValueError):
    """The statement cannot be built from the given inputs."""


def delivered_digest(data: bytes | None, representation: str = "stored") -> str | None:
    """result_digest of delivered bytes the caller read; None means no delivery."""
    if representation not in REPRESENTATIONS:
        raise ObservationError(f"representation must be one of {REPRESENTATIONS}")
    if data is None:
        return None
    if not isinstance(data, bytes):
        raise ObservationError("delivered bytes must be bytes or None")
    return V.sha256_tag(data)


def statement_digest_input(statement: dict) -> bytes:
    """The 32-byte value the observer signs: SHA-256(CONTEXT || 0x00 || JCS(statement without sig))."""
    body = {k: statement[k] for k in SIGNED_FIELDS}
    return hashlib.sha256(CONTEXT + b"\x00" + jcs.canonicalize(body)).digest()


def observation_digest(statement: dict) -> str:
    """\"sha256:\" + SHA-256 of the JCS of the complete statement, signature included.

    This is the digest by which a settler's record cites the statement. The verdict itself does not cite it.
    """
    return V.sha256_tag(jcs.canonicalize(statement))


def build_observation(verdict: dict, delivered: bytes | None, seed: bytes, kid: str,
                      representation: str = "stored") -> dict:
    """Build and sign a statement for a verdict, from the delivered bytes the observer read.

    No statement is issued when the verdict's result_digest is null (no delivery).
    """
    problems = V.verify_verdict(verdict)
    if problems:
        raise ObservationError(f"verdict does not verify: {problems}")
    ext = verdict["_ext"]["tactcode"]
    rd = ext.get("result_digest")
    if rd is None:
        raise ObservationError("the verdict's result_digest is null (no delivery); no observation statement is issued")
    if delivered is None:
        raise ObservationError("no delivered bytes were read, but the verdict names a result_digest")
    if representation == "tree":
        problem = tree.preimage_problem(delivered)
        if problem:
            raise ObservationError(f"the tree preimage is not well formed (section 2.1): {problem}")
    digest = delivered_digest(delivered, representation)
    if digest != rd:
        raise ObservationError("the delivered bytes do not hash to the verdict's result_digest")
    stmt = {
        "schema": SCHEMA,
        "receipt_id": verdict["receipt_id"],
        "result_digest": rd,
        "hash_alg": "sha256",
        "byte_length": len(delivered),
        "representation": representation,
        "provenance": "observed",
        "observer_kid": kid,
        "observer_pubkey": ed25519.public_key(seed).hex(),
        "sig_alg": "Ed25519",
    }
    sig = ed25519.sign(seed, statement_digest_input(stmt))
    stmt["sig"] = base64.urlsafe_b64encode(sig).rstrip(b"=").decode()
    return stmt


def _b64url_decode(text: Any) -> bytes | None:
    if not isinstance(text, str) or "=" in text:
        return None
    try:
        raw = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    except (ValueError, TypeError):
        return None
    return raw if base64.urlsafe_b64encode(raw).rstrip(b"=").decode() == text else None


def verify_observation(statement: Any, verdict: Any, *, delivered: bytes | None = None,
                       tree_preimage: bytes | None = None,
                       trusted_observers: set[str] | list[str] | None = None,
                       cited_digest: str | None = None) -> list[str]:
    """Check a statement against a verdict (section 12.5). Empty list means it checks out.

    delivered / tree_preimage: optional bytes the settler holds, recomputed and compared.
    trusted_observers: public keys (hex) the settler trusts besides the verdict signer.
    cited_digest: the observation digest cited for this verdict. Required when the observer
    is not the verdict signer (section 12.5, step 7).
    """
    p: list[str] = []
    if not isinstance(statement, dict):
        return ["statement is not an object"]
    if set(statement) != ALL_FIELDS:
        missing = sorted(ALL_FIELDS - set(statement))
        extra = sorted(set(statement) - ALL_FIELDS)
        if missing:
            p.append(f"missing fields: {missing}")
        if extra:
            p.append(f"unknown fields: {extra}")
        if missing:
            return p
    if statement.get("schema") != SCHEMA:
        p.append(f"schema is not {SCHEMA}")
    if statement.get("sig_alg") != "Ed25519":
        p.append("sig_alg is not Ed25519")
    if statement.get("hash_alg") != "sha256":
        p.append("hash_alg is not sha256")
    if statement.get("provenance") != "observed":
        p.append("provenance is not observed")
    rep = statement.get("representation")
    if rep not in REPRESENTATIONS:
        p.append("representation is not stored or tree")
    bl = statement.get("byte_length")
    if type(bl) is not int or bl < 0:
        p.append("byte_length is not a non-negative integer")
    rd = statement.get("result_digest")
    if not (isinstance(rd, str) and _SHA256_TAG.fullmatch(rd)):
        p.append("result_digest is not sha256: followed by 64 lowercase hex digits")
    rid = statement.get("receipt_id")
    if not (isinstance(rid, str) and _SHA256_TAG.fullmatch(rid)):
        p.append("receipt_id is not sha256: followed by 64 lowercase hex digits")
    kid = statement.get("observer_kid")
    if not isinstance(kid, str) or not kid:
        p.append("observer_kid is empty")
    pub = statement.get("observer_pubkey")
    if not (isinstance(pub, str) and _HEX64.fullmatch(pub)):
        p.append("observer_pubkey is not 64 lowercase hex digits")

    # Statement signature.
    sig = _b64url_decode(statement.get("sig"))
    try:
        ok = (sig is not None and isinstance(pub, str) and _HEX64.fullmatch(pub) is not None
              and ed25519.verify(bytes.fromhex(pub), statement_digest_input(statement), sig))
    except (KeyError, ValueError, TypeError, jcs.JsonError):
        ok = False
    if not ok:
        p.append("observation signature does not verify")

    # Verdict.
    if not isinstance(verdict, dict):
        return p + ["verdict is not an object"]
    vp = V.verify_verdict(verdict)
    if vp:
        p.append(f"verdict does not verify: {vp}")
    if rid != verdict.get("receipt_id"):
        p.append("receipt_id does not match the verdict")
    try:
        ext = verdict["_ext"]["tactcode"]
        v_rd = ext.get("result_digest")
        signer = ext.get("verifier_pubkey")
    except (KeyError, TypeError):
        v_rd, signer = None, None
    if v_rd is None:
        p.append("the verdict's result_digest is null (no delivery); no observation statement applies")
    elif rd != v_rd:
        p.append("result_digest does not match the verdict")

    # Observer: the verdict signer, or a key the settler trusts.
    trusted = {k.lower() for k in (trusted_observers or [])}
    if isinstance(pub, str) and pub != signer and pub.lower() not in trusted:
        p.append("observer is neither the verdict signer nor a trusted observer")

    # Recomputation from bytes the settler holds; required for tree statements (section 12.5, step 8).
    if rep == "tree" and tree_preimage is None:
        p.append("a tree statement requires the tree preimage or the directory")
    if delivered is not None and tree_preimage is not None:
        p.append("give either delivered bytes or a tree preimage, not both")
    elif delivered is not None:
        if rep != "stored":
            p.append("delivered bytes were given but representation is not stored")
        else:
            if V.sha256_tag(delivered) != rd:
                p.append("delivered bytes do not hash to result_digest")
            if type(bl) is int and len(delivered) != bl:
                p.append("delivered bytes length does not match byte_length")
    elif tree_preimage is not None:
        if rep != "tree":
            p.append("a tree preimage was given but representation is not tree")
        else:
            problem = tree.preimage_problem(tree_preimage)
            if problem:
                p.append(f"tree preimage is not well formed (section 2.1): {problem}")
            if V.sha256_tag(tree_preimage) != rd:
                p.append("tree preimage does not hash to result_digest")
            if type(bl) is int and len(tree_preimage) != bl:
                p.append("tree preimage length does not match byte_length")

    separate = isinstance(pub, str) and isinstance(signer, str) and pub != signer
    if cited_digest is None and separate:
        p.append("the observer is not the verdict signer, so the cited observation digest is required")
    if cited_digest is not None:
        try:
            if observation_digest(statement) != cited_digest:
                p.append("statement digest does not match the cited observation digest")
        except (TypeError, ValueError, jcs.JsonError):
            p.append("statement cannot be canonicalized")
    return p

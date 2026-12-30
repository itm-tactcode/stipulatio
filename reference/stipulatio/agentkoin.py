"""Offline runner for AgentKoin's verify-bundle fixture archive.

Verifies the archive manifest, maps each verify-bundle-criteria/v1 check to a
Stipulatio JSON-input check (spec/check-program.md section 10), evaluates it
with the reference checker, signs a Stipulatio verdict per vector, compares
with the published dry-run output, and can verify a finished run again.

The dry-run payloads carry the deliverable inline. The runner evaluates the
archived artifact bytes and requires them to be the JCS bytes (or, for a
string deliverable, the UTF-8 bytes) of that inline deliverable.
"""

from __future__ import annotations

import hashlib
import io
import json
import tarfile
from pathlib import Path, PurePosixPath
from typing import Any

from . import jcs
from . import verdict as V
from .json_checks import CHECK_TYPES, ProgramInvalid, evaluate, validate_program

DEFAULT_TS = "2026-12-23T00:00:00.000000Z"
DEFAULT_KID = "stipulatio-json-input-test-ed25519-01"
MAX_MEMBER_BYTES = 16 * 1024 * 1024
MAX_TOTAL_BYTES = 64 * 1024 * 1024
MAX_MEMBERS = 1024

MAPPING = {
    "required": "json.required",
    "equals": "json.equals",
    "request_hash": "json.request_hash",
    "contains": "json.contains",
    "sha256": "json.sha256",
    "evidence": "json.evidence",
}


class ArchiveError(ValueError):
    """The archive or its manifest does not verify."""


# ---------------------------------------------------------------- archive

def _safe_name(name: str) -> str:
    if not isinstance(name, str):
        raise ArchiveError(f"path is not a string: {name!r}")
    p = PurePosixPath(name)
    if p.is_absolute() or ".." in p.parts or not name or "\\" in name:
        raise ArchiveError(f"unsafe path in archive: {name!r}")
    if str(p) != name:
        raise ArchiveError(f"path is not in normal form: {name!r}")
    return name


def read_archive(source: str | Path | bytes) -> dict[str, bytes]:
    """Read a .tar.gz archive (path or bytes) or an extracted directory into {path: bytes}."""
    files: dict[str, bytes] = {}
    if isinstance(source, (str, Path)) and Path(source).is_dir():
        root = Path(source)
        total = 0
        count = 0
        for p in sorted(root.rglob("*")):
            if p.is_symlink():
                raise ArchiveError(f"symlink in archive directory: {p.name}")
            if p.is_file():
                count += 1
                size = p.stat().st_size
                if count > MAX_MEMBERS:
                    raise ArchiveError(f"more than {MAX_MEMBERS} files")
                if size > MAX_MEMBER_BYTES:
                    raise ArchiveError(f"file too large: {p.name!r}")
                total += size
                if total > MAX_TOTAL_BYTES:
                    raise ArchiveError(f"files exceed {MAX_TOTAL_BYTES} bytes in total")
                files[_safe_name(p.relative_to(root).as_posix())] = p.read_bytes()
        return files
    data = source if isinstance(source, bytes) else Path(source).read_bytes()
    try:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tf:
            total = 0
            count = 0
            for m in tf:
                count += 1
                if count > MAX_MEMBERS:
                    raise ArchiveError(f"more than {MAX_MEMBERS} members")
                if m.isdir():
                    continue
                if not m.isfile():
                    raise ArchiveError(f"non-regular member in archive: {m.name!r}")
                if m.size > MAX_MEMBER_BYTES:
                    raise ArchiveError(f"member too large: {m.name!r}")
                total += m.size
                if total > MAX_TOTAL_BYTES:
                    raise ArchiveError(f"members exceed {MAX_TOTAL_BYTES} bytes in total")
                name = _safe_name(m.name)
                if name in files:
                    raise ArchiveError(f"duplicate member: {name!r}")
                f = tf.extractfile(m)
                files[name] = f.read() if f else b""
    except (tarfile.TarError, EOFError, OSError) as exc:
        raise ArchiveError(f"cannot read archive: {exc}") from None
    return files


def verify_manifest(files: dict[str, bytes]) -> dict:
    """Check every manifest entry (bytes and sha256), the content hash, and that no file is unlisted."""
    if "manifest.json" not in files:
        raise ArchiveError("manifest.json missing")
    try:
        manifest = jcs.plain(jcs.loads(files["manifest.json"]))
    except jcs.JsonError as exc:
        raise ArchiveError(f"manifest.json is not valid JSON: {exc}") from None
    if not isinstance(manifest, dict):
        raise ArchiveError("manifest.json is not an object")
    listed = manifest.get("files")
    if not isinstance(listed, list):
        raise ArchiveError("manifest has no files list")
    if len(listed) > MAX_MEMBERS:
        raise ArchiveError(f"manifest lists more than {MAX_MEMBERS} files")
    report = []
    names = set()
    for entry in listed:
        if not isinstance(entry, dict):
            raise ArchiveError("manifest entry is not an object")
        if not isinstance(entry.get("path"), str):
            raise ArchiveError("manifest entry has no string path")
        if not isinstance(entry.get("sha256"), str):
            raise ArchiveError(f"manifest entry {entry['path']!r} has no string sha256")
        size = entry.get("bytes")
        if isinstance(size, bool) or not isinstance(size, int) or size < 0:
            raise ArchiveError(f"manifest entry {entry['path']!r} has no byte count")
        path = _safe_name(entry["path"])
        names.add(path)
        data = files.get(path)
        actual = hashlib.sha256(data).hexdigest() if data is not None else None
        ok = data is not None and actual == entry.get("sha256") and len(data) == entry.get("bytes")
        report.append({"path": path, "kind": entry.get("kind"), "bytes": entry.get("bytes"),
                       "sha256": entry.get("sha256"), "actual_sha256": actual, "ok": ok})
    unlisted = sorted(set(files) - names - {"manifest.json"})
    content = hashlib.sha256(b"".join(
        f"{e['path']}\0{e['sha256']}\n".encode() for e in sorted(listed, key=lambda e: e["path"].encode())
    )).hexdigest()
    content_ok = content == manifest.get("contentSha256")
    ok = all(r["ok"] for r in report) and not unlisted and content_ok
    return {"ok": ok, "files": report, "unlisted": unlisted,
            "contentSha256": manifest.get("contentSha256"), "computed_contentSha256": content,
            "content_ok": content_ok, "manifest": manifest}


# ---------------------------------------------------------------- vectors

def vectors(fixtures: dict) -> list[dict]:
    out = []
    for f in fixtures["fixtures"]:
        base = {"fixture": f["id"], "provenance": f.get("provenance")}
        if "dryRunPayload" in f:
            out.append({**base, "vector": f["id"], "variant": None, "payload": f["dryRunPayload"],
                        "expected_verdict": f.get("expectedVerdict"),
                        "payload_sha256": f.get("sha256") if f.get("sha256Of") == "dryRunPayload" else None,
                        "settlement_policy": f.get("settlementPolicy")})
            continue
        variants = []
        for k in ("withoutRequestBinding", "withRequestBinding"):
            if k in f:
                variants.append((k, f[k]))
        for v in f.get("variants", []):
            variants.append((v["id"], v))
        for name, v in variants:
            out.append({**base, "vector": f"{f['id']}.{name}", "variant": name, "payload": v["dryRunPayload"],
                        "expected_verdict": v.get("expectedVerdict"),
                        "payload_sha256": v.get("sha256"),
                        "settlement_policy": v.get("settlementPolicy", f.get("settlementPolicy"))})
    return out


def _exact_payload(fixtures: Any, vec: dict) -> Any:
    """The vector's dryRunPayload from the exact-number parse of fixtures.json."""
    for f in fixtures["fixtures"]:
        if f["id"] != vec["fixture"]:
            continue
        if vec["variant"] is None:
            return f["dryRunPayload"]
        if vec["variant"] in f:
            return f[vec["variant"]]["dryRunPayload"]
        for v in f.get("variants", []):
            if v["id"] == vec["variant"]:
                return v["dryRunPayload"]
    raise ArchiveError(f"payload for {vec['vector']} not found")


def expected_for(files: dict[str, bytes], vec: dict) -> dict:
    exp = jcs.plain(jcs.loads(files[f"expected/{vec['fixture']}.json"]))
    if vec["variant"] is not None:
        exp = exp[vec["variant"]]
    return exp


def field_bytes(value: Any, raw_text: str | None = None) -> bytes:
    """AgentKoin field bytes: UTF-8 of a string, JCS of an object or array."""
    if isinstance(value, str):
        return value.encode("utf-8")
    return jcs.canonicalize(value)


def translate(criteria: dict) -> tuple[dict, list[dict]]:
    """Map verify-bundle-criteria/v1 to a Stipulatio JSON-input program."""
    if not isinstance(criteria, dict) or criteria.get("schema") != "verify-bundle-criteria/v1":
        raise ProgramInvalid("criteria schema must be verify-bundle-criteria/v1")
    checks = criteria.get("checks")
    if not isinstance(checks, list) or not checks:
        raise ProgramInvalid("criteria has no checks")
    mapped, notes = [], []
    for c in checks:
        t = c.get("type")
        cid = c.get("id")
        if t not in MAPPING:
            # Unknown source type: keep it, so the program is invalid rather than silently weaker.
            mapped.append({"id": cid, "type": f"agentkoin.{t}", "params": {}})
            notes.append({"id": cid, "source_type": t, "mapped_type": None})
            continue
        if t == "required":
            params = {"paths": c.get("paths")}
        elif t in ("equals", "request_hash"):
            params = {"path": c.get("path"), "equals": c.get("equals")}
        elif t == "contains":
            params = {"text": c.get("text")}
        elif t == "sha256":
            params = {"equals": c.get("equals")}
        else:
            params = {"path": "/artifacts/" + str(c.get("artifact")).replace("~", "~0").replace("/", "~1")}
        mapped.append({"id": cid, "type": MAPPING[t], "params": params})
        notes.append({"id": cid, "source_type": t, "mapped_type": MAPPING[t]})
    program = {
        "program_format": "tactcode-rules/1",
        "input": {"kind": "file", "media_type": "application/json"},
        "checks": mapped,
        "combine": "all",
    }
    return program, notes


def _norm_verdict(s: Any) -> str:
    return str(s or "").upper()


def run(source, ts: str = DEFAULT_TS, seed: bytes = V.TEST_SEED, kid: str = DEFAULT_KID) -> dict:
    files = read_archive(source)
    man = verify_manifest(files)
    if not man["ok"]:
        bad = [r["path"] for r in man["files"] if not r["ok"]]
        raise ArchiveError(f"manifest verification failed: mismatched {bad}, unlisted {man['unlisted']}, content hash ok={man['content_ok']}")
    fixtures_raw = files["fixtures.json"]
    fixtures = jcs.loads(fixtures_raw)
    results = []
    for vec in vectors(jcs.plain(fixtures)):
        payload = _exact_payload(fixtures, vec)
        criteria = payload["criteria"]
        deliverable = payload["deliverable"]
        art_path = f"artifacts/{vec['fixture']}.json"
        art = files.get(art_path)
        problems = []
        inline_bytes = field_bytes(deliverable)
        if art is None:
            problems.append(f"{art_path} missing")
        elif art != inline_bytes:
            problems.append(f"{art_path} is not the field bytes of the payload deliverable")
        crit_hash = "0x" + hashlib.sha256(jcs.canonicalize(criteria)).hexdigest()
        deliv_hash = "0x" + hashlib.sha256(inline_bytes).hexdigest()
        payload_hash = "0x" + hashlib.sha256(jcs.canonicalize(payload)).hexdigest()
        exp = expected_for(files, vec)
        program, notes = translate(criteria)
        contract_hash = "sha256:" + crit_hash[2:]
        raw = art
        try:
            validate_program(program)
            res = evaluate(program, raw)
        except ProgramInvalid as exc:
            res = {"verdict": "INDETERMINATE", "reason_code": "PROGRAM_INVALID", "rows": [], "missing": [],
                   "detail": str(exc), "limits": {}}
        result_digest = None if raw is None else V.sha256_tag(raw)
        # An artifact absent from the archive is a declared missing delivery.
        signed = V.build_verdict(res, program, contract_hash, result_digest, ts, kid, seed,
                                 delivered=V.MISSING if raw is None else raw)
        classes = {c["id"]: CHECK_TYPES.get(c["type"], ("unknown",))[0] for c in program["checks"]}
        rows = []
        for row in signed["_ext"]["tactcode"]["checks"]:
            rows.append({**row, "class": classes.get(row["id"], "structural"),
                         "status": "missing" if row["id"] in res["missing"] else ("pass" if row["passed"] else "fail")})
        preview = exp.get("evaluationPreview", {})
        assessment = preview.get("assessment", {})
        exp_rows = {c["id"]: c["result"] for c in preview.get("checks", [])}
        rows_agree = all(exp_rows.get(r["id"]) == ("unverifiable" if r["status"] == "missing" else r["status"]) for r in rows) and len(exp_rows) == len(rows)
        exp_status = _norm_verdict(assessment.get("assessmentStatus"))
        exp_v = _norm_verdict(preview.get("verdict"))
        if exp_status == "INDETERMINATE" or exp_v == "UNVERIFIABLE":
            agree = res["verdict"] == "INDETERMINATE"
        else:
            agree = res["verdict"] == exp_v
        exp_payout = assessment.get("payoutBps")
        hashes = {
            "criteriaHash_jcs": crit_hash,
            "expected_criteriaHash": exp.get("criteriaHash"),
            "deliverableHash_field_bytes": deliv_hash,
            "expected_deliverableHash": exp.get("deliverableHash"),
            "artifact_stored_sha256": None if art is None else "0x" + hashlib.sha256(art).hexdigest(),
            "payload_sha256_jcs": payload_hash,
            "expected_payload_sha256": vec["payload_sha256"],
            "contract_hash": contract_hash,
            "program_hash": signed["_ext"]["tactcode"]["program_hash"],
            "result_digest": result_digest,
        }
        hash_ok = (crit_hash == exp.get("criteriaHash") and deliv_hash == exp.get("deliverableHash")
                   and (vec["payload_sha256"] is None or payload_hash == vec["payload_sha256"]))
        policy = vec["settlement_policy"] or (criteria.get("settlementPolicy") if isinstance(criteria, dict) else None)
        results.append({
            "vector": vec["vector"],
            "fixture": vec["fixture"],
            "provenance": vec["provenance"],
            "expected": {"verdict": preview.get("verdict"), "assessmentStatus": assessment.get("assessmentStatus"),
                         "reasonCode": assessment.get("reasonCode"), "payoutBps": exp_payout},
            "stipulatio": {"verdict": res["verdict"], "reason_code": res["reason_code"],
                           "passMask": signed["_ext"]["tactcode"]["outside_verdict"]["passMask"],
                           "payoutBps": signed["_ext"]["tactcode"]["outside_verdict"]["payoutBps"]},
            "checks": rows,
            "agree": agree and rows_agree and not problems,
            "check_rows_agree": rows_agree,
            "hashes": hashes,
            "hashes_ok": hash_ok,
            "artifact": art_path,
            "artifact_matches_payload": not problems,
            "problems": problems,
            "declared_settlement_policy": policy,
            "settlement": "not decided by the verdict",
            "mapping": notes,
            "program": program,
            "verdict_file": f"verdicts/{vec['vector']}.json",
            "signed_verdict": signed,
        })
    manifest_summary = {k: man[k] for k in ("ok", "files", "unlisted", "contentSha256", "computed_contentSha256", "content_ok")}
    manifest_summary["fixtures_json_sha256"] = hashlib.sha256(fixtures_raw).hexdigest()
    manifest_summary["manifest_sha256"] = hashlib.sha256(files["manifest.json"]).hexdigest()
    return {"manifest": manifest_summary, "vectors": results, "files": files}


def dump(obj: Any) -> str:
    return json.dumps(obj, indent=2, ensure_ascii=False) + "\n"

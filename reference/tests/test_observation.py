"""Tests for v0.9: digest from delivered bytes, and observation statements."""

from __future__ import annotations

import base64
import copy
import hashlib
import json
import subprocess
import sys
import unittest
import warnings
from pathlib import Path

REF = Path(__file__).resolve().parents[1]
ROOT = REF.parent
sys.path.insert(0, str(REF))

from stipulatio import ed25519, jcs, observation as O, verdict as V  # noqa: E402
from stipulatio.json_checks import evaluate  # noqa: E402

VECTORS = ROOT / "examples"
PROGRAM = json.loads((VECTORS / "worked-vector-04" / "program.json").read_text())
DELIVERY = (VECTORS / "worked-vector-04" / "delivery.json").read_bytes()
CONTRACT = V.sha256_tag((VECTORS / "worked-vector-04" / "contract.txt").read_bytes())
TEST2_SEED = bytes.fromhex("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb")
TEST2_PUBLIC = "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c"
TS = "2026-12-23T00:00:00.000000Z"


def make_verdict(raw):
    res = evaluate(PROGRAM, None if raw is V.MISSING else raw)
    return V.build_verdict(res, PROGRAM, CONTRACT, ts=TS, kid="test-kid", seed=V.TEST_SEED, delivered=raw)


class BuildVerdictDigest(unittest.TestCase):
    def test_digest_computed_from_delivered_bytes(self):
        v = make_verdict(DELIVERY)
        self.assertEqual(v["_ext"]["tactcode"]["result_digest"], "sha256:" + hashlib.sha256(DELIVERY).hexdigest())
        self.assertEqual(V.verify_verdict(v), [])

    def test_supplied_digest_must_match_delivered_bytes(self):
        res = evaluate(PROGRAM, DELIVERY)
        wrong = "sha256:" + "00" * 32
        with self.assertRaises(ValueError):
            V.build_verdict(res, PROGRAM, CONTRACT, wrong, TS, "k", V.TEST_SEED, delivered=DELIVERY)
        ok = V.build_verdict(res, PROGRAM, CONTRACT, V.sha256_tag(DELIVERY), TS, "test-kid", V.TEST_SEED, delivered=DELIVERY)
        self.assertEqual(ok, make_verdict(DELIVERY))

    def test_caller_supplied_digest_needs_explicit_opt_in(self):
        res = evaluate(PROGRAM, DELIVERY)
        with self.assertRaises(TypeError):
            V.build_verdict(res, PROGRAM, CONTRACT, V.sha256_tag(DELIVERY), TS, "test-kid", V.TEST_SEED)

    def test_caller_supplied_digest_opt_in_is_deprecated(self):
        res = evaluate(PROGRAM, DELIVERY)
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always")
            legacy = V.build_verdict(res, PROGRAM, CONTRACT, V.sha256_tag(DELIVERY), TS, "test-kid", V.TEST_SEED,
                                     digest_from_caller=True)
        self.assertEqual(legacy, make_verdict(DELIVERY))
        self.assertTrue(any(issubclass(w.category, DeprecationWarning) for w in caught))
        with self.assertRaises(TypeError):
            V.build_verdict(res, PROGRAM, CONTRACT, ts=TS, kid="k", seed=V.TEST_SEED,
                            delivered=DELIVERY, digest_from_caller=True)

    def test_missing_delivery_is_null_and_empty_delivery_is_hashed(self):
        missing = make_verdict(V.MISSING)
        self.assertIsNone(missing["_ext"]["tactcode"]["result_digest"])
        self.assertEqual(missing["reason_code"], "OUTPUT_ABSENT")
        empty = make_verdict(b"")
        self.assertEqual(empty["_ext"]["tactcode"]["result_digest"],
                         "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
        self.assertEqual(empty["reason_code"], "OUTPUT_MALFORMED")

    def test_digest_from_caller_must_be_boolean(self):
        res = evaluate(PROGRAM, DELIVERY)
        for value in ("no", "yes", "", 1, 0, None, [True]):
            with self.subTest(value=repr(value)):
                with self.assertRaises(TypeError):
                    V.build_verdict(res, PROGRAM, CONTRACT, V.sha256_tag(DELIVERY), TS, "test-kid", V.TEST_SEED,
                                    digest_from_caller=value)
                with self.assertRaises(TypeError):
                    V.build_verdict(res, PROGRAM, CONTRACT, ts=TS, kid="test-kid", seed=V.TEST_SEED,
                                    delivered=DELIVERY, digest_from_caller=value)

    def test_neither_digest_nor_bytes_is_an_error(self):
        with self.assertRaises(TypeError):
            V.build_verdict(evaluate(PROGRAM, DELIVERY), PROGRAM, CONTRACT, ts=TS, kid="k", seed=V.TEST_SEED)


class ObservationStatements(unittest.TestCase):
    def setUp(self):
        self.v = make_verdict(DELIVERY)
        self.same = O.build_observation(self.v, DELIVERY, V.TEST_SEED, "observer-1")
        self.other = O.build_observation(self.v, DELIVERY, TEST2_SEED, "observer-2")

    def test_fields_and_values(self):
        self.assertEqual(set(self.other), set(O.ALL_FIELDS))
        self.assertEqual(self.other["schema"], "stipulatio.observation.v1")
        self.assertEqual(self.other["receipt_id"], self.v["receipt_id"])
        self.assertEqual(self.other["result_digest"], self.v["_ext"]["tactcode"]["result_digest"])
        self.assertEqual(self.other["byte_length"], len(DELIVERY))
        self.assertEqual(self.other["representation"], "stored")
        self.assertEqual(self.other["provenance"], "observed")
        self.assertEqual(self.other["observer_pubkey"], TEST2_PUBLIC)

    def test_observer_is_verdict_signer(self):
        self.assertEqual(O.verify_observation(self.same, self.v), [])
        self.assertEqual(O.verify_observation(self.same, self.v, delivered=DELIVERY), [])

    def test_separate_observer_needs_trust(self):
        problems = O.verify_observation(self.other, self.v)
        self.assertIn("observer is neither the verdict signer nor a trusted observer", problems)
        cited = O.observation_digest(self.other)
        self.assertEqual(O.verify_observation(self.other, self.v, trusted_observers={TEST2_PUBLIC},
                                              cited_digest=cited), [])

    def test_separate_observer_requires_cited_digest(self):
        required = "the observer is not the verdict signer, so the cited observation digest is required"
        self.assertIn(required, O.verify_observation(self.other, self.v, trusted_observers=[TEST2_PUBLIC]))
        # A second statement by the same trusted observer, with another observer_kid, is a different statement.
        substitute = O.build_observation(self.v, DELIVERY, TEST2_SEED, "observer-2-again")
        self.assertNotEqual(O.observation_digest(substitute), O.observation_digest(self.other))
        self.assertIn(required, O.verify_observation(substitute, self.v, trusted_observers=[TEST2_PUBLIC]))
        self.assertIn("statement digest does not match the cited observation digest",
                      O.verify_observation(substitute, self.v, trusted_observers=[TEST2_PUBLIC],
                                           cited_digest=O.observation_digest(self.other)))
        # The verdict signer's own statement needs no citation, but a citation given for it is still checked.
        self.assertEqual(O.verify_observation(self.same, self.v), [])
        self.assertIn("statement digest does not match the cited observation digest",
                      O.verify_observation(self.same, self.v, cited_digest=O.observation_digest(self.other)))

    def test_cited_digest(self):
        d = O.observation_digest(self.other)
        self.assertEqual(d, "sha256:" + hashlib.sha256(jcs.canonicalize(self.other)).hexdigest())
        self.assertEqual(O.verify_observation(self.other, self.v, trusted_observers=[TEST2_PUBLIC], cited_digest=d), [])
        self.assertIn("statement digest does not match the cited observation digest",
                      O.verify_observation(self.other, self.v, trusted_observers=[TEST2_PUBLIC],
                                           cited_digest="sha256:" + "11" * 32))

    def test_domain_separation(self):
        body = {k: self.same[k] for k in O.SIGNED_FIELDS}
        plain = hashlib.sha256(jcs.canonicalize(body)).digest()
        sig = base64.urlsafe_b64decode(self.same["sig"] + "=" * (-len(self.same["sig"]) % 4))
        pub = bytes.fromhex(self.same["observer_pubkey"])
        self.assertFalse(ed25519.verify(pub, plain, sig))
        self.assertTrue(ed25519.verify(pub, O.statement_digest_input(self.same), sig))
        # A verdict signature does not verify as an observation signature.
        core = {k: self.v[k] for k in V.CORE_FIELDS}
        verdict_sig = base64.urlsafe_b64decode(self.v["sig"] + "=" * (-len(self.v["sig"]) % 4))
        forged = dict(self.same, sig=self.v["sig"])
        self.assertFalse(ed25519.verify(pub, O.statement_digest_input(forged), verdict_sig))
        self.assertTrue(ed25519.verify(pub, hashlib.sha256(jcs.canonicalize(core)).digest(), verdict_sig))

    def test_tampering_is_detected(self):
        for key, value in (("byte_length", len(DELIVERY) + 1), ("representation", "tree"),
                           ("observer_kid", "someone"), ("provenance", "declared"), ("hash_alg", "keccak256")):
            bad = dict(self.same, **{key: value})
            self.assertTrue(O.verify_observation(bad, self.v), key)

    def test_unknown_or_missing_member_rejected(self):
        extra = dict(self.same, note="x")
        self.assertTrue(any(p.startswith("unknown fields") for p in O.verify_observation(extra, self.v)))
        missing = dict(self.same)
        del missing["byte_length"]
        self.assertTrue(any(p.startswith("missing fields") for p in O.verify_observation(missing, self.v)))

    def test_statement_for_another_verdict_rejected(self):
        other = json.loads((VECTORS / "worked-vector-01" / "verdict.json").read_text())
        problems = O.verify_observation(self.same, other)
        self.assertIn("receipt_id does not match the verdict", problems)
        self.assertIn("result_digest does not match the verdict", problems)

    def test_delivered_bytes_mismatch(self):
        problems = O.verify_observation(self.same, self.v, delivered=DELIVERY + b" ")
        self.assertIn("delivered bytes do not hash to result_digest", problems)
        self.assertIn("delivered bytes length does not match byte_length", problems)

    def test_no_delivery_issues_no_statement(self):
        missing = make_verdict(V.MISSING)
        with self.assertRaises(O.ObservationError):
            O.build_observation(missing, None, V.TEST_SEED, "o")
        problems = O.verify_observation(self.same, missing)
        self.assertIn("the verdict's result_digest is null (no delivery); no observation statement applies", problems)

    def test_empty_delivery_gets_statement_with_length_zero(self):
        empty = make_verdict(b"")
        stmt = O.build_observation(empty, b"", V.TEST_SEED, "o")
        self.assertEqual(stmt["byte_length"], 0)
        self.assertEqual(O.verify_observation(stmt, empty, delivered=b""), [])

    def test_build_refuses_bytes_that_do_not_match(self):
        with self.assertRaises(O.ObservationError):
            O.build_observation(self.v, DELIVERY + b"\n", V.TEST_SEED, "o")
        with self.assertRaises(O.ObservationError):
            O.build_observation(self.v, None, V.TEST_SEED, "o")

    def test_tree_representation(self):
        preimage = b"a.txt\t" + b"00" * 32 + b"\nb/c.txt\t" + b"11" * 32
        v = copy.deepcopy(self.v)
        # Build a verdict-like record whose digest is the tree hash, re-signed with the test key.
        stmt_digest = V.sha256_tag(preimage)
        res = evaluate(PROGRAM, DELIVERY)
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", DeprecationWarning)
            tv = V.build_verdict(res, PROGRAM, CONTRACT, stmt_digest, TS, "test-kid", V.TEST_SEED,
                                 digest_from_caller=True)
        stmt = O.build_observation(tv, preimage, TEST2_SEED, "tree-observer", representation="tree")
        self.assertEqual(stmt["byte_length"], len(preimage))
        cited = O.observation_digest(stmt)
        self.assertEqual(O.verify_observation(stmt, tv, tree_preimage=preimage, trusted_observers=[TEST2_PUBLIC],
                                              cited_digest=cited), [])
        self.assertIn("a tree preimage was given but representation is not tree",
                      O.verify_observation(self.other, self.v, tree_preimage=preimage, trusted_observers=[TEST2_PUBLIC],
                                           cited_digest=O.observation_digest(self.other)))
        del v

    def test_tree_statement_requires_preimage(self):
        import tempfile
        good = b"a.txt\t" + V.sha256_tag(b"abc").split(":", 1)[1].encode()
        bad = b"not a tree preimage at all"
        res = evaluate(PROGRAM, DELIVERY)
        for preimage, valid in ((good, True), (b"", True), (bad, False)):
            with self.subTest(preimage=preimage):
                with warnings.catch_warnings():
                    warnings.simplefilter("ignore", DeprecationWarning)
                    tv = V.build_verdict(res, PROGRAM, CONTRACT, V.sha256_tag(preimage), TS, "test-kid",
                                         V.TEST_SEED, digest_from_caller=True)
                if valid:
                    stmt = O.build_observation(tv, preimage, V.TEST_SEED, "tree-observer", representation="tree")
                else:
                    stmt = O.build_observation(tv, preimage, V.TEST_SEED, "tree-observer", representation="stored")
                    stmt["representation"] = "tree"
                    body = {k: v for k, v in stmt.items() if k != "sig"}
                    sig = ed25519.sign(V.TEST_SEED, O.statement_digest_input(body))
                    stmt["sig"] = base64.urlsafe_b64encode(sig).rstrip(b"=").decode()
                required = "a tree statement requires the tree preimage or the directory"
                self.assertIn(required, O.verify_observation(stmt, tv))
                problems = O.verify_observation(stmt, tv, tree_preimage=preimage)
                if valid:
                    self.assertEqual(problems, [])
                else:
                    self.assertTrue(any("tree preimage is not well formed" in x for x in problems), problems)
                self.assertIn("tree preimage does not hash to result_digest",
                              O.verify_observation(stmt, tv, tree_preimage=b"z\t" + b"0" * 64))

                with tempfile.TemporaryDirectory() as tmp:
                    tdir = Path(tmp)
                    (tdir / "v.json").write_text(json.dumps(tv))
                    (tdir / "o.json").write_text(json.dumps(stmt))
                    (tdir / "pre").write_bytes(preimage)
                    cmd = [sys.executable, "-m", "stipulatio", "verify-observation", str(tdir / "o.json"),
                           "--verdict", str(tdir / "v.json")]
                    r = subprocess.run(cmd, cwd=REF, capture_output=True, text=True)
                    self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
                    self.assertIn(required, r.stdout)
                    r = subprocess.run(cmd + ["--tree-preimage", str(tdir / "pre")], cwd=REF,
                                       capture_output=True, text=True)
                    self.assertEqual(r.returncode, 0 if valid else 1, r.stdout + r.stderr)
                    if valid:
                        d = tdir / "dir"
                        d.mkdir()
                        if preimage:
                            (d / "a.txt").write_bytes(b"abc")
                        r = subprocess.run(cmd + ["--tree", str(d)], cwd=REF, capture_output=True, text=True)
                        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    def test_worked_vector_04(self):
        d = VECTORS / "worked-vector-04"
        verdict = json.loads((d / "verdict.json").read_text())
        stmt = json.loads((d / "observation.json").read_text())
        expected = json.loads((d / "expected.json").read_text())
        raw = (d / "delivery.json").read_bytes()
        self.assertEqual(O.verify_observation(stmt, verdict, delivered=raw,
                                              trusted_observers=expected["trusted_observers"],
                                              cited_digest=expected["observation_digest"]), [])
        rebuilt = O.build_observation(verdict, raw, TEST2_SEED, stmt["observer_kid"])
        self.assertEqual(rebuilt, stmt)

    def test_verdicts_unchanged_by_statements(self):
        for name in ("worked-vector-01", "worked-vector-02"):
            v = json.loads((VECTORS / name / "verdict.json").read_text())
            self.assertEqual(V.verify_verdict(v), [], name)
        with_extra = copy.deepcopy(self.v)
        with_extra["observation"] = self.same
        self.assertIn("unknown top-level field", V.verify_verdict(with_extra))


class ObservationCLI(unittest.TestCase):
    def run_cli(self, *args):
        return subprocess.run([sys.executable, "-m", "stipulatio", *args], cwd=REF,
                              capture_output=True, text=True)

    def test_observe_and_verify(self):
        import tempfile
        d = VECTORS / "worked-vector-04"
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "obs.json"
            r = self.run_cli("observe", "--verdict", str(d / "verdict.json"), "--input", str(d / "delivery.json"),
                             "--observer-seed-file", str(d / "observer-seed.hex"),
                             "--observer-kid", "stipulatio-worked-vector-observer-ed25519-02", "--out", str(out))
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(json.loads(out.read_text()), json.loads((d / "observation.json").read_text()))
            cited = json.loads((d / "expected.json").read_text())["observation_digest"]
            base = ["verify-observation", str(out), "--verdict", str(d / "verdict.json"),
                    "--input", str(d / "delivery.json"), "--trusted-observer", TEST2_PUBLIC]
            r = self.run_cli(*base, "--cited-digest", cited)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            # Separate observer without the cited digest: rejected.
            r = self.run_cli(*base)
            self.assertEqual(r.returncode, 1)
            self.assertIn("cited observation digest is required", r.stdout)
            r = self.run_cli("verify-observation", str(out), "--verdict", str(d / "verdict.json"))
            self.assertEqual(r.returncode, 1)
            r = self.run_cli("verify-observation", str(out),
                             "--verdict", str(VECTORS / "worked-vector-02" / "verdict.json"),
                             "--trusted-observer", TEST2_PUBLIC)
            self.assertEqual(r.returncode, 1)

    def test_check_writes_observation(self):
        import tempfile
        d = VECTORS / "worked-vector-04"
        with tempfile.TemporaryDirectory() as tmp:
            vout, oout = Path(tmp) / "v.json", Path(tmp) / "o.json"
            r = self.run_cli("check", "--program", str(d / "program.json"), "--input", str(d / "delivery.json"),
                             "--contract", str(d / "contract.txt"), "--out", str(vout), "--observation-out", str(oout))
            self.assertEqual(r.returncode, 0, r.stderr)
            stmt = json.loads(oout.read_text())
            verdict = json.loads(vout.read_text())
            self.assertEqual(stmt["observer_pubkey"], verdict["_ext"]["tactcode"]["verifier_pubkey"])
            self.assertEqual(O.verify_observation(stmt, verdict, delivered=(d / "delivery.json").read_bytes()), [])
            # No delivery: no statement.
            oout2 = Path(tmp) / "o2.json"
            r = self.run_cli("check", "--program", str(d / "program.json"), "--contract", str(d / "contract.txt"), "--missing",
                             "--out", str(Path(tmp) / "v2.json"), "--observation-out", str(oout2))
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertFalse(oout2.exists())
            # No delivery, and an earlier statement at the path: the earlier file is removed.
            oout2.write_text((d / "observation.json").read_text())
            r = self.run_cli("check", "--program", str(d / "program.json"), "--contract", str(d / "contract.txt"), "--missing",
                             "--out", str(Path(tmp) / "v3.json"), "--observation-out", str(oout2))
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertFalse(oout2.exists())
            self.assertIn("removed the earlier file", r.stderr)
            # --out and --observation-out naming the same file is refused before anything is written.
            same = Path(tmp) / "same.json"
            r = self.run_cli("check", "--program", str(d / "program.json"), "--input", str(d / "delivery.json"),
                             "--contract", str(d / "contract.txt"), "--out", str(same), "--observation-out", str(same))
            self.assertEqual(r.returncode, 2)
            self.assertFalse(same.exists())

    def test_unreadable_inputs_are_clean_errors(self):
        import tempfile
        d = VECTORS / "worked-vector-04"
        with tempfile.TemporaryDirectory() as tmp:
            missing = str(Path(tmp) / "missing.json")
            r = self.run_cli("check", "--program", str(d / "program.json"), "--input", tmp,
                             "--contract", str(d / "contract.txt"))
            self.assertEqual(r.returncode, 2, r.stderr)
            self.assertNotIn("Traceback", r.stderr)
            for args in (["--input", missing], ["--input", tmp], ["--tree-preimage", tmp]):
                r = self.run_cli("observe", "--verdict", str(d / "verdict.json"), *args)
                self.assertEqual(r.returncode, 2, r.stderr)
                self.assertNotIn("Traceback", r.stderr)
            r = self.run_cli("verify-observation", str(d / "observation.json"), "--verdict", str(d / "verdict.json"),
                             "--input", missing)
            self.assertEqual(r.returncode, 1, r.stdout)
            self.assertNotIn("Traceback", r.stderr)


if __name__ == "__main__":
    unittest.main()

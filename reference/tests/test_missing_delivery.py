"""Tests for declared missing deliveries (verdict format section 2.2)."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REF = Path(__file__).resolve().parents[1]
ROOT = REF.parent
sys.path.insert(0, str(REF))

from stipulatio import verdict as V  # noqa: E402
from stipulatio.json_checks import evaluate  # noqa: E402

VECTOR = ROOT / "examples" / "worked-vector-04"
PROGRAM = json.loads((VECTOR / "program.json").read_text())
DELIVERY = (VECTOR / "delivery.json").read_bytes()
CONTRACT = V.sha256_tag((VECTOR / "contract.txt").read_bytes())
TS = "2026-12-23T00:00:00.000000Z"


def build(raw_for_eval, **kw):
    res = evaluate(PROGRAM, raw_for_eval)
    return V.build_verdict(res, PROGRAM, CONTRACT, ts=TS, kid="test-kid", seed=V.TEST_SEED, **kw)


class LibraryMissing(unittest.TestCase):
    def test_declared_missing_is_null(self):
        v = build(None, delivered=V.MISSING)
        self.assertIsNone(v["_ext"]["tactcode"]["result_digest"])
        self.assertIsNone(v["_ext"]["tactcode"]["outside_verdict"]["deliverableHash"])
        self.assertEqual((v["verdict"], v["reason_code"]), ("FAIL", "OUTPUT_ABSENT"))
        self.assertEqual(V.verify_verdict(v), [])

    def test_none_is_refused(self):
        with self.assertRaises(TypeError):
            build(None, delivered=None)
        with self.assertRaises(TypeError):
            V.delivery_digest(None)

    def test_missing_is_not_empty_bytes(self):
        empty = build(b"", delivered=b"")
        self.assertEqual(empty["_ext"]["tactcode"]["result_digest"],
                         "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")

    def test_supplied_null_must_agree_with_missing(self):
        res = evaluate(PROGRAM, None)
        with self.assertRaises(ValueError):
            V.build_verdict(res, PROGRAM, CONTRACT, V.sha256_tag(b""), TS, "k", V.TEST_SEED, delivered=V.MISSING)


class CliMissing(unittest.TestCase):
    def run_cli(self, *args):
        return subprocess.run([sys.executable, "-m", "stipulatio", *args], cwd=REF,
                              capture_output=True, text=True)

    def base(self, out):
        return ["check", "--program", str(VECTOR / "program.json"), "--contract", str(VECTOR / "contract.txt"),
                "--out", str(out)]

    def test_missing_flag_signs_absent(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "v.json"
            r = self.run_cli(*self.base(out), "--missing")
            self.assertEqual(r.returncode, 0, r.stderr)
            v = json.loads(out.read_text())
            self.assertEqual((v["verdict"], v["reason_code"]), ("FAIL", "OUTPUT_ABSENT"))
            self.assertIsNone(v["_ext"]["tactcode"]["result_digest"])
            self.assertEqual(v["ts"], "2026-12-23T00:00:00.000000Z")
            self.assertEqual(v["_ext"]["tactcode"]["checks"][0]["detail"], "no delivery")

    def test_omitted_input_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "v.json"
            r = self.run_cli(*self.base(out))
            self.assertEqual(r.returncode, 2)
            self.assertFalse(out.exists())
            self.assertIn("--missing", r.stderr)
            self.assertNotIn("Traceback", r.stderr)

    def test_nonexistent_input_is_refused_and_writes_nothing(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "v.json"
            stale = Path(tmp) / "o.json"
            stale.write_text("earlier")
            r = self.run_cli(*self.base(out), "--input", str(Path(tmp) / "nope.json"),
                             "--observation-out", str(stale))
            self.assertEqual(r.returncode, 2)
            self.assertFalse(out.exists())
            self.assertEqual(stale.read_text(), "earlier")
            self.assertEqual(len(r.stderr.strip().splitlines()), 1, r.stderr)
            self.assertNotIn("Traceback", r.stderr)

    def test_dangling_symlink_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            link = Path(tmp) / "dangling.json"
            link.symlink_to(Path(tmp) / "nowhere.json")
            out = Path(tmp) / "v.json"
            r = self.run_cli(*self.base(out), "--input", str(link))
            self.assertEqual(r.returncode, 2)
            self.assertFalse(out.exists())

    def test_missing_with_input_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "v.json"
            r = self.run_cli(*self.base(out), "--missing", "--input", str(VECTOR / "delivery.json"))
            self.assertEqual(r.returncode, 2)
            self.assertFalse(out.exists())

    def test_observe_nonexistent_input_writes_nothing(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "obs.json"
            r = self.run_cli("observe", "--verdict", str(VECTOR / "verdict.json"),
                             "--input", str(Path(tmp) / "nope.json"), "--out", str(out))
            self.assertEqual(r.returncode, 2)
            self.assertFalse(out.exists())
            self.assertNotIn("Traceback", r.stderr)


if __name__ == "__main__":
    unittest.main()

import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import minify_binaries as minify


class FakeUpx:
    """Small in-process UPX double; writes deterministic bytes to the candidate."""

    def __init__(self, packed=b"UPX!", compress_rc=0, test_rc=0, restore_rc=0, restored=None, version="upx 5.3.1 test"):
        self.packed = packed
        self.compress_rc = compress_rc
        self.test_rc = test_rc
        self.restore_rc = restore_rc
        self.restored = restored
        self.version = version
        self.calls = []

    def __call__(self, executable, args, timeout):
        self.calls.append(tuple(args))
        if "--version" in args:
            return subprocess.CompletedProcess(args, 0, self.version + "\n", "")
        if "-t" in args:
            return subprocess.CompletedProcess(args, self.test_rc, "tested ok\n" if self.test_rc == 0 else "", "" if self.test_rc == 0 else "corrupt\n")
        if "-d" in args:
            if self.restore_rc == 0 and self.restored is not None:
                Path(args[args.index("-o") + 1]).write_bytes(self.restored)
            return subprocess.CompletedProcess(args, self.restore_rc, "unpacked\n" if self.restore_rc == 0 else "", "" if self.restore_rc == 0 else "UnpackException\n")
        candidate = Path(args[-1])
        if self.compress_rc == 0:
            candidate.write_bytes(self.packed)
        return subprocess.CompletedProcess(args, self.compress_rc, "packed\n" if self.compress_rc == 0 else "", "" if self.compress_rc == 0 else "CantPackException: unsupported\n")


class OptimizeBinaryTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="frpx-minify-test-")
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name) / "frpx-server"
        self.original = b"ORIGINAL-RUST-BINARY-" * 64
        self.path.write_bytes(self.original)

    def run_with(self, fake, **kwargs):
        if isinstance(fake, FakeUpx) and fake.restored is None:
            fake.restored = self.original
        with patch.object(minify, "_invoke", fake):
            return minify.optimize_binary(self.path, "fake-upx", **kwargs)

    def test_smaller_verified_binary_is_replaced(self):
        fake = FakeUpx(packed=b"packed-small")
        entry = self.run_with(fake)
        self.assertEqual(entry["status"], "compressed")
        self.assertEqual(self.path.read_bytes(), b"packed-small")
        self.assertEqual(entry["before_bytes"], len(self.original))
        self.assertEqual(entry["after_bytes"], len(b"packed-small"))
        self.assertEqual(entry["saved_bytes"], len(self.original) - len(b"packed-small"))
        self.assertEqual(entry["before_sha256"], minify.sha256_from_bytes(self.original))
        self.assertEqual(entry["after_sha256"], minify.sha256_from_bytes(b"packed-small"))
        self.assertTrue(any("--best" in a and "--lzma" in a for a in fake.calls))
        self.assertTrue(all("--no-env" in a for a in fake.calls))
        self.assertTrue(any("-t" in a for a in fake.calls))
        self.assertTrue(any("-d" in a for a in fake.calls))
        self.assertEqual([p.name for p in Path(self.tmp.name).iterdir()], ["frpx-server"])

    def test_not_smaller_keeps_original(self):
        for packed in (self.original, self.original + b"bigger"):
            fake = FakeUpx(packed=packed)
            entry = self.run_with(fake)
            self.assertEqual(entry["status"], "kept")
            self.assertIn("not smaller", entry["reason"])
            self.assertEqual(self.path.read_bytes(), self.original)
            self.assertFalse(any("-t" in a for a in fake.calls))

    def test_compression_failure_keeps_original(self):
        fake = FakeUpx(compress_rc=2)
        entry = self.run_with(fake)
        self.assertEqual(entry["status"], "upx_failed")
        self.assertIn("CantPackException", entry["reason"])
        self.assertEqual(self.path.read_bytes(), self.original)

    def test_timeout_keeps_original(self):
        def timeout(_exe, args, _timeout):
            raise subprocess.TimeoutExpired(args, 1)

        entry = self.run_with(timeout)
        self.assertEqual(entry["status"], "upx_failed")
        self.assertEqual(self.path.read_bytes(), self.original)

    def test_failed_upx_selftest_discards_candidate(self):
        fake = FakeUpx(packed=b"small-but-broken", test_rc=1)
        entry = self.run_with(fake)
        self.assertEqual(entry["status"], "verify_failed")
        self.assertEqual(entry["candidate_bytes"], len(b"small-but-broken"))
        self.assertEqual(self.path.read_bytes(), self.original)
        self.assertEqual([p.name for p in Path(self.tmp.name).iterdir()], ["frpx-server"])

    def test_roundtrip_mismatch_discards_candidate(self):
        fake = FakeUpx(packed=b"small-but-different", restored=b"not the original")
        entry = self.run_with(fake)
        self.assertEqual(entry["status"], "verify_failed")
        self.assertIn("differ", entry["reason"])
        self.assertEqual(self.path.read_bytes(), self.original)
        self.assertFalse(any("replace" in a for a in []))

    def test_roundtrip_failure_discards_candidate(self):
        fake = FakeUpx(packed=b"small-but-broken", restore_rc=1)
        entry = self.run_with(fake)
        self.assertEqual(entry["status"], "verify_failed")
        self.assertEqual(self.path.read_bytes(), self.original)

    def test_dry_run_does_not_replace(self):
        fake = FakeUpx(packed=b"small")
        entry = self.run_with(fake, dry_run=True)
        self.assertEqual(entry["status"], "would_compress")
        self.assertEqual(entry["after_bytes"], 5)
        self.assertEqual(self.path.read_bytes(), self.original)

    def test_replace_failure_is_reported(self):
        fake = FakeUpx(packed=b"small")
        with patch.object(minify.os, "replace", side_effect=PermissionError("busy")):
            entry = self.run_with(fake)
        self.assertEqual(entry["status"], "replace_failed")
        self.assertIn("busy", entry["reason"])
        self.assertEqual(self.path.read_bytes(), self.original)

    def test_empty_input_is_kept(self):
        self.path.write_bytes(b"")
        entry = self.run_with(FakeUpx())
        self.assertEqual(entry["status"], "kept")
        self.assertEqual(entry["reason"], "empty input")


class MainTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="frpx-minify-main-")
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.first = self.root / "frpx-server"
        self.second = self.root / "frpx-client"
        self.first.write_bytes(b"A" * 200)
        self.second.write_bytes(b"B" * 180)

    def test_mixed_results_written_to_report_and_summary(self):
        fake = FakeUpx(packed=b"tiny")
        report_path = self.root / "out" / "report.json"
        summary_path = self.root / "summary.md"
        fake.restored = b"A" * 200
        with patch.object(minify, "_invoke", fake), patch.object(minify.shutil, "which", return_value="fake-upx"):
            rc = minify.main([str(self.first), "--upx", "fake-upx", "--report", str(report_path), "--github-summary", str(summary_path)])
        self.assertEqual(rc, 0)
        report = json.loads(report_path.read_text(encoding="utf-8"))
        self.assertEqual(report["version"], "upx 5.3.1 test")
        self.assertEqual(report["files"][0]["status"], "compressed")
        self.assertEqual(report["total_before_bytes"], 200)
        self.assertEqual(report["total_after_bytes"], 4)
        self.assertEqual(report["total_saved_bytes"], 196)
        self.assertIn("frpx-server", summary_path.read_text(encoding="utf-8"))

    def test_missing_upx_or_input_fails_without_touching_file(self):
        self.assertEqual(minify.main([str(self.first), "--upx", ""]), 2)
        self.assertEqual(minify.main([str(self.first), "--upx", "no-such-upx"]), 2)
        with patch.object(minify.shutil, "which", return_value="fake-upx"):
            self.assertEqual(minify.main([str(self.root / "absent"), "--upx", "fake-upx"]), 2)
        self.assertEqual(self.first.read_bytes(), b"A" * 200)

    def test_hard_replacement_failure_returns_nonzero(self):
        fake = FakeUpx(packed=b"tiny")
        fake.restored = b"A" * 200
        with patch.object(minify, "_invoke", fake), patch.object(minify.shutil, "which", return_value="fake-upx"), patch.object(minify.os, "replace", side_effect=OSError("denied")):
            rc = minify.main([str(self.first), "--upx", "fake-upx"])
        self.assertEqual(rc, 1)
        self.assertEqual(self.first.read_bytes(), b"A" * 200)


if __name__ == "__main__":
    unittest.main()

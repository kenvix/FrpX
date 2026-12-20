import json
import os
import tempfile
from pathlib import Path
from subprocess import CompletedProcess
from unittest import TestCase, main
from unittest.mock import patch

import publish_release as release


@patch.dict("os.environ", GITHUB_REPOSITORY="example/FrpX", GITHUB_SHA="source", MIPS_ONLY="false")
class PublisherTests(TestCase):
    tag = "v1.1.0"

    def setUp(self):
        self.body = "FrpX"
        self.assets = None
        self.conflict = False
        self.creates = 0
        self.uploads = []
        self.clobbered = False
        self.created = None
        gh = patch.object(release, "gh", side_effect=self.github)
        gh.start()
        self.addCleanup(gh.stop)

    def github(self, *args):
        if args[0] == "api" and "/compare/" in args[1]:
            return CompletedProcess(args, 0, "ahead", "")
        if args[0] == "api":
            return CompletedProcess(args, 0, "source", "")
        if args[1] == "create":
            self.creates += 1
            self.created = args
            self.assets = []
            if self.conflict:
                return CompletedProcess(args, 1, "", "HTTP 422")
        elif args[1] == "edit":
            self.body = args[-1]
        elif args[1] == "view" and args[-1] == ".body":
            return CompletedProcess(args, 0, self.body, "")
        elif args[1] == "view":
            if self.assets is None:
                return CompletedProcess(args, 1, "", "release not found")
            data = {"isDraft": False, "assets": self.assets}
            return CompletedProcess(args, 0, json.dumps(data), "")
        elif args[1] == "upload":
            for path in args[5:]:
                if path == "--clobber":
                    self.clobbered = True
                    continue
                self.assets.append({"name": Path(path).name, "state": "uploaded"})
                self.uploads.append(path)
        else:
            self.fail(args)
        return CompletedProcess(args, 0, "", "")

    def test_first_and_later_platforms_and_retry(self):
        for name in ("Cargo.toml", "README.md", "Cargo.toml"):
            release.publish(self.tag, [Path(name)])
        self.assertEqual(self.creates, 1)
        self.assertEqual(self.uploads, ["Cargo.toml", "README.md"])

    def test_another_runner_creates_release(self):
        self.conflict = True
        release.publish(self.tag, [Path("Cargo.toml")])
        self.assertEqual(self.uploads, ["Cargo.toml"])

    def test_metadata_never_creates_release(self):
        with self.assertRaises(RuntimeError):
            release.publish(self.tag, [Path("Cargo.toml")], metadata=True)
        self.assertEqual(self.creates, 0)

    @patch.dict("os.environ", MIPS_ONLY="true", GITHUB_SHA="fix")
    def test_mips_supplement(self):
        with tempfile.TemporaryDirectory() as td:
            files = [Path(td) / name for name in ("frpx-linux-mipsle.tar.gz", "frpx_1.1.0_mipsel_24kc.ipk")]
            for f in files:
                f.write_bytes(b"release")
            with self.assertRaises(RuntimeError):
                release.publish(self.tag, files)
            self.assets = []
            with self.assertRaises(ValueError):
                release.publish(self.tag, [Path(td) / "frpx-android.zip"])
            release.publish(self.tag, files)
            release.publish(self.tag, files)
            self.assertEqual(self.creates, 0)
            self.assertEqual(self.uploads, list(map(str, files)))
            self.assertEqual(self.body.count("https://github.com/example/FrpX/tree/fix"), 1)

    def test_missing_file(self):
        with self.assertRaises(ValueError):
            release.publish(self.tag, [Path("missing-archive")])
        self.assertEqual(self.creates, 0)

    def test_v140_notes_and_title(self):
        release.publish("v1.4.0", [Path("Cargo.toml")])
        self.assertEqual(self.creates, 1)
        self.assertEqual(self.created[self.created.index("--title") + 1], "FrpX v1.4.0")
        notes = self.created[self.created.index("--notes") + 1]
        for needle in ("performance", "min-size-oz", "-Os", "-Oz", "UPX", "FrpX"):
            self.assertIn(needle, notes)
        self.assertIn("x86_64", notes)

    def test_metadata_is_reuploaded_with_clobber(self):
        self.assets = [{"name": "SHA256SUMS", "state": "uploaded"}]
        with tempfile.TemporaryDirectory() as td:
            sums = Path(td) / "SHA256SUMS"
            sums.write_text("new sums\n", encoding="utf-8")
            variant_bundle = Path(td) / "frpx-min-size-linux-amd64.tar.gz.bundle"
            variant_bundle.write_text("new signature\n", encoding="utf-8")
            release.publish(self.tag, [sums, variant_bundle], metadata=True)
        self.assertTrue(self.clobbered)
        self.assertEqual(self.uploads, [str(sums), str(variant_bundle)])
        # A later normal package upload must not clobber immutable binaries.
        self.clobbered = False
        release.publish(self.tag, [Path("Cargo.toml")])
        self.assertFalse(self.clobbered)

    @patch.dict("os.environ", MIPS_ONLY="true", GITHUB_SHA="fix")
    def test_mips_supplement_accepts_profile_variants(self):
        self.assets = []
        with tempfile.TemporaryDirectory() as td:
            def make(*names):
                files = [Path(td) / name for name in names]
                for f in files:
                    f.write_bytes(b"release")
                return files
            for arch in ("mipsel_24kc", "mips_24kc"):
                for variant in ("performance", "min-size", "min-size-oz"):
                    platform = "linux-mipsle" if arch.startswith("mipsel") else "linux-mips"
                    files = make(f"frpx-{variant}-{platform}.tar.gz", f"frpx-{variant}_1.4.0_{arch}.ipk")
                    release.publish("v1.4.0", files)
            self.assertEqual(self.creates, 0)
            with self.assertRaises(ValueError):
                release.publish("v1.4.0", make("frpx-min-size-oz-linux-arm64.tar.gz"))

    @patch.dict("os.environ", GITHUB_SHA="other")
    def test_wrong_source(self):
        with self.assertRaises(RuntimeError):
            release.publish(self.tag, [Path("Cargo.toml")])
        self.assertEqual(self.creates, 0)


class VariantAssetTests(TestCase):
    def test_valid_pairs(self):
        for variant, platform, arch in [
            ("performance", "linux-amd64", "x86_64"),
            ("performance", "linux-arm64", "aarch64_cortex-a53"),
            ("performance", "linux-arm-hf", "arm_cortex-a7_neon-vfpv4"),
            ("min-size", "linux-amd64", "x86_64"),
            ("min-size", "linux-arm64", "aarch64_cortex-a53"),
            ("min-size", "linux-arm-hf", "arm_cortex-a7_neon-vfpv4"),
            ("min-size", "linux-mipsle", "mipsel_24kc"),
            ("min-size", "linux-mips", "mips_24kc"),
            ("min-size-oz", "linux-mipsle", "mipsel_24kc"),
            ("min-size-oz", "linux-mips", "mips_24kc"),
        ]:
            files = [Path(f"frpx-{variant}-{platform}.tar.gz"), Path(f"frpx-{variant}_1.4.0_{arch}.ipk")]
            release.validate_variant_assets("v1.4.0", "1.4.0", files)

    def test_rejects_bad_pairs(self):
        cases = [
            ("v1.4.0", "1.4.0", [Path("frpx-min-size-oz-linux-arm64.tar.gz"), Path("frpx-min-size-oz_1.4.0_aarch64_cortex-a53.ipk")]),
            ("v1.4.0", "1.4.0", [Path("frpx-performance-linux-arm64.tar.gz"), Path("frpx-min-size_1.4.0_aarch64_cortex-a53.ipk")]),
            ("v1.4.0", "1.4.0", [Path("frpx-min-size-linux-arm64.tar.gz"), Path("frpx-min-size_1.3.0_aarch64_cortex-a53.ipk")]),
            ("v1.3.0", "1.3.0", [Path("frpx-min-size-linux-arm64.tar.gz"), Path("frpx-min-size_1.3.0_aarch64_cortex-a53.ipk")]),
            ("v1.4.0", "1.4.0", [Path("frpx-min-size-linux-arm64.tar.gz")]),
            ("v1.4.0", "1.4.0", [Path("frpx-min-size-linux-arm64.tar.gz"), Path("frpx-min-size_1.4.0_aarch64_cortex-a53.ipk"), Path("extra")]),
            ("v1.4.0", "1.4.0", [Path("frpx-min-size-linux-mipsel.tar.gz"), Path("frpx-min-size_1.4.0_mipsel_24kc.ipk")]),
        ]
        for tag, version, files in cases:
            with self.subTest(tag=tag, files=[f.name for f in files]), self.assertRaises(ValueError):
                release.validate_variant_assets(tag, version, files)

    def test_main_assets_mode_validates_before_publish(self):
        with patch.dict(os.environ, RELEASE_TAG="v1.4.1"), patch.object(release, "publish") as publish:
            release.main(["--assets", "frpx-performance-linux-arm64.tar.gz", "frpx-performance_1.4.1_aarch64_cortex-a53.ipk"])
        self.assertEqual(
            [f.name for f in publish.call_args.args[1]],
            ["frpx-performance-linux-arm64.tar.gz", "frpx-performance_1.4.1_aarch64_cortex-a53.ipk"],
        )

    def test_v141_notes_cover_ci_windows_icon_and_docker_hub(self):
        notes = release.RELEASE_NOTES["v1.4.1"]
        for needle in ("maxminddb", "RUSTSEC-2025-0132", "kenvix/frpx-server", "kenvix/frpx-client", ":latest", "Orbital Relay"):
            self.assertIn(needle, notes)
        self.assertNotIn("ghcr.io", notes)


if __name__ == "__main__":
    main()

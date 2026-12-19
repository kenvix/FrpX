import json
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
    @patch.object(Path, "stat", return_value=Path("Cargo.toml").stat())
    def test_mips_supplement(self, _stat):
        files = [Path("nfrp-linux-mipsle.tar.gz"), Path("nfrp_1.1.0_mipsel_24kc.ipk")]
        with self.assertRaises(RuntimeError):
            release.publish(self.tag, files)
        self.assets = []
        with self.assertRaises(ValueError):
            release.publish(self.tag, [Path("nfrp-android.zip")])
        release.publish(self.tag, files)
        release.publish(self.tag, files)
        self.assertEqual(self.creates, 0)
        self.assertEqual(self.uploads, list(map(str, files)))
        self.assertEqual(self.body.count("https://github.com/example/FrpX/tree/fix"), 1)

    def test_missing_file(self):
        with self.assertRaises(ValueError):
            release.publish(self.tag, [Path("missing-archive")])
        self.assertEqual(self.creates, 0)

    @patch.dict("os.environ", GITHUB_SHA="other")
    def test_wrong_source(self):
        with self.assertRaises(RuntimeError):
            release.publish(self.tag, [Path("Cargo.toml")])
        self.assertEqual(self.creates, 0)


if __name__ == "__main__":
    main()

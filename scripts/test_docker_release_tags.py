import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

import docker_release_tags as docker_tags


class DockerTagTests(unittest.TestCase):
    def test_newest_release_gets_latest(self):
        self.assertEqual(
            docker_tags.image_tags("kenvix/frpx-server", "v1.4.1", ["v1.3.0", "v1.4.0", "v1.4.1"]),
            ["kenvix/frpx-server:v1.4.1", "kenvix/frpx-server:latest"],
        )
        self.assertEqual(
            docker_tags.image_tags("kenvix/frpx-client", "v1.5.0", ["v1.4.1", "v1.3.0"]),
            ["kenvix/frpx-client:v1.5.0", "kenvix/frpx-client:latest"],
        )

    def test_old_release_rerun_does_not_move_latest_backwards(self):
        tags = docker_tags.image_tags("kenvix/frpx-server", "v1.4.0", ["v1.4.1", "v1.4.0", "v1.3.0"])
        self.assertEqual(tags, ["kenvix/frpx-server:v1.4.0"])

    def test_semantic_not_lexical_version_order(self):
        self.assertTrue(docker_tags.is_newest_stable("v1.10.0", ["v1.9.9", "v1.2.0"]))
        self.assertFalse(docker_tags.is_newest_stable("v1.9.9", ["v1.10.0"]))
        self.assertTrue(docker_tags.is_newest_stable("v2.0.0", ["v1.99.99"]))

    def test_non_stable_tags_do_not_win_latest(self):
        self.assertEqual(
            docker_tags.image_tags("kenvix/frpx-server", "v1.4.1", ["v1.4.0", "v1.5.0-rc.1", "nightly", "v9.0.0-draft"]),
            ["kenvix/frpx-server:v1.4.1", "kenvix/frpx-server:latest"],
        )
        self.assertTrue(docker_tags.is_newest_stable("v1.4.1", ["v1.5.0-rc.1", "nightly"]))

    def test_invalid_current_tag_rejected(self):
        with self.assertRaises(ValueError):
            docker_tags.image_tags("kenvix/frpx-server", "1.4.1", [])
        with self.assertRaises(ValueError):
            docker_tags.parse_stable("v1.4.1-rc.1")

    def test_fetch_filters_draft_and_prerelease(self):
        body = json.dumps([
            {"tag_name": "v1.4.1", "draft": False, "prerelease": False},
            {"tag_name": "v1.5.0", "draft": True, "prerelease": False},
            {"tag_name": "v1.6.0-rc.1", "draft": False, "prerelease": True},
        ]).encode()
        class Response(io.BytesIO):
            def __enter__(self): return self
            def __exit__(self, *args): self.close()
        with patch.object(docker_tags.urllib.request, "urlopen", return_value=Response(body)) as mocked:
            tags = docker_tags.fetch_published_tags("kenvix/FrpX", "secret-token")
        self.assertEqual(tags, ["v1.4.1"])
        request = mocked.call_args.args[0]
        self.assertEqual(request.full_url, "https://api.github.com/repos/kenvix/FrpX/releases?per_page=100")
        self.assertEqual(request.get_header("Authorization"), "Bearer secret-token")

    def test_main_writes_multiline_github_output(self):
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "out.txt"
            env = {"RELEASE_TAG": "v1.4.0", "GITHUB_REPOSITORY": "kenvix/FrpX", "GITHUB_TOKEN": "x"}
            with patch.dict(os.environ, env, clear=False), patch.object(docker_tags, "fetch_published_tags", return_value=["v1.4.0", "v1.4.1"]):
                with redirect_stdout(io.StringIO()):
                    rc = docker_tags.main(["--image", "kenvix/frpx-client", "--output", str(out)])
            self.assertEqual(rc, 0)
            self.assertEqual(
                out.read_text(encoding="utf-8"),
                "tags<<__FRPX_DOCKER_TAGS__\nkenvix/frpx-client:v1.4.0\n__FRPX_DOCKER_TAGS__\n",
            )


if __name__ == "__main__":
    unittest.main()

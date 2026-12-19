"""Publish one platform to the GitHub Release for the current FrpX tag."""

import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time


def gh(*args):
    return subprocess.run(
        ["gh", *args], capture_output=True, text=True, encoding="utf-8", check=False
    )


def publish(tag, files, *, metadata=False):
    if not files or any(not f.is_file() or not f.stat().st_size for f in files):
        raise ValueError(f"Missing or empty release files: {files}")
    repo = os.environ["GITHUB_REPOSITORY"]
    commit = gh("api", f"repos/{repo}/commits/{tag}", "--jq", ".sha")
    if commit.returncode or commit.stdout.strip() != os.environ["GITHUB_SHA"]:
        raise RuntimeError(f"{tag} must point to the workflow commit. {commit.stderr}")

    def view():
        result = gh("release", "view", tag, "--repo", repo, "--json", "isDraft,assets")
        if result.returncode:
            if "release not found" in result.stderr.lower() or "404" in result.stderr:
                return None
            raise RuntimeError(result.stderr)
        release = json.loads(result.stdout)
        if release["isDraft"]:
            raise RuntimeError(f"{tag} is a draft")
        return {a["name"] for a in release["assets"] if a["state"] == "uploaded"}

    existing = view()
    if existing is None:
        if metadata:
            raise RuntimeError("No platform release to update")
        # GitHub enforces a single published release per tag. Concurrent
        # publishers use the winning release as soon as it becomes visible.
        result = gh("release", "create", tag, "--repo", repo, "--verify-tag",
                    "--title", f"FrpX {tag}", "--notes",
                    "FrpX 首个正式版本。支持 Nginx 动态网站注册与 HoneyPot 共享封禁表。"
                    "各平台的软件包构建完成后会依次发布到此处。" if tag == "v1.1.0"
                    else "各平台的软件包构建完成后会依次发布到此处。")
        for delay in (0, 1, 2, 4, 8):
            time.sleep(delay)
            existing = view()
            if existing is not None:
                break
        if existing is None:
            raise RuntimeError(result.stderr or f"Cannot find release {tag}")

    pending = [str(f) for f in files if f.name not in existing]
    if pending:
        result = gh("release", "upload", tag, "--repo", repo, *pending)
        if result.returncode:
            raise RuntimeError(result.stderr)
    print(f"https://github.com/{repo}/releases/tag/{tag} ({len(pending)} uploaded)")


def main(args):
    tag = os.environ["RELEASE_TAG"]
    version = re.search(r'^version\s*=\s*"(\d+\.\d+\.\d+)"', Path("Cargo.toml").read_text("utf-8"), re.M)[1]
    if tag != f"v{version}":
        raise ValueError(f"Expected v{version}, got {tag}")
    if args == ["--metadata"]:
        out = Path("out")
        publish(tag, [out / "SHA256SUMS", *out.glob("*.bundle"), *out.glob("*.cdx.json")],
                metadata=True)
    else:
        archive, *arch = args
        files = [Path(archive)]
        if arch:
            files.append(Path(f"nfrp_{version}_{arch[0]}.ipk"))
        publish(tag, files)


if __name__ == "__main__":
    main(sys.argv[1:])

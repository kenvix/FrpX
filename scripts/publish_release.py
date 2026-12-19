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
    source = os.environ["GITHUB_SHA"]
    supplemental = os.environ.get("MIPS_ONLY") == "true"
    if commit.returncode:
        raise RuntimeError(commit.stderr)
    if supplemental:
        if not metadata and not all(re.fullmatch(
            r"nfrp-linux-mips(?:le)?[.]tar[.]gz|nfrp_[0-9.]+_mips(?:el)?_24kc[.]ipk", f.name
        ) for f in files):
            raise ValueError("Only MIPS packages may be appended")
        compare = gh("api", f"repos/{repo}/compare/{tag}...{source}", "--jq", ".status")
        if compare.returncode or compare.stdout.strip() not in {"ahead", "identical"}:
            raise RuntimeError(f"The MIPS source must descend from {tag}")
    elif commit.stdout.strip() != source:
        raise RuntimeError(f"{tag} must point to the workflow commit")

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
        if metadata or supplemental:
            raise RuntimeError("No platform release to update")
        # GitHub enforces a single published release per tag. Concurrent
        # publishers use the winning release as soon as it becomes visible.
        result = gh("release", "create", tag, "--repo", repo, "--verify-tag",
                    "--title", f"FrpX {tag}", "--notes",
                    "FrpX 首个正式版本。支持 Nginx 动态网站注册与 HoneyPot 共享封禁表。"
                    "各平台的软件包构建完成后会依次发布到此处。" if tag == "v1.1.0"
                    else "新版 frps 控制台提供密码登录、实时流量图、客户端地图和代理管理。"
                    "管理 API 改用会话 Cookie，原有 HTTP Basic 调用需要更新。"
                    if tag == "v1.2.0" else "frpc 支持通过 Unix 套接字或 Windows 命名管道查询来源地址和上报封禁。"
                    "frps 可独立封禁，也可与 Nginx HoneyPot 共用封禁表。"
                    if tag == "v1.3.0" else "各平台的软件包构建完成后会依次发布到此处。")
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
    if supplemental and not metadata:
        link = f"https://github.com/{repo}/tree/{source}"
        notes = gh("release", "view", tag, "--repo", repo, "--json", "body", "--jq", ".body")
        if notes.returncode:
            raise RuntimeError(notes.stderr)
        if link not in notes.stdout:
            body = notes.stdout.rstrip() + f"\n\n[MIPS 和 MIPSLE 构建源码]({link})"
            result = gh("release", "edit", tag, "--repo", repo, "--notes", body)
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

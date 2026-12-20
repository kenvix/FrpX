#!/usr/bin/env python3
"""Compute Docker Hub tags for one FrpX image during a GitHub release.

``latest`` is a moving pointer to the highest stable semantic version known to
GitHub Releases (including the tag being built). Re-running or republishing an
older release therefore publishes only its immutable ``:vX.Y.Z`` tag and never
moves ``latest`` backwards.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import urllib.request
from pathlib import Path

STABLE_TAG = re.compile(r"^v(\d+)\.(\d+)\.(\d+)$")


def parse_stable(tag: str) -> tuple[int, int, int]:
    match = STABLE_TAG.fullmatch(tag)
    if not match:
        raise ValueError(f"Not a stable vMAJOR.MINOR.PATCH tag: {tag!r}")
    return tuple(int(part) for part in match.groups())  # type: ignore[return-value]


def is_newest_stable(tag: str, published_tags: list[str]) -> bool:
    current = parse_stable(tag)
    newer = [
        other
        for other in published_tags
        if STABLE_TAG.fullmatch(other) and parse_stable(other) > current
    ]
    return not newer


def image_tags(image: str, tag: str, published_tags: list[str]) -> list[str]:
    parse_stable(tag)
    tags = [f"{image}:{tag}"]
    if is_newest_stable(tag, published_tags):
        tags.append(f"{image}:latest")
    return tags


def fetch_published_tags(repo: str, token: str, api_url: str = "https://api.github.com") -> list[str]:
    request = urllib.request.Request(
        f"{api_url.rstrip('/')}/repos/{repo}/releases?per_page=100",
        headers={
            "Accept": "application/vnd.github+json",
            "Authorization": f"Bearer {token}",
            "User-Agent": "frpx-release-tags",
            "X-GitHub-Api-Version": "2022-11-28",
        },
    )
    with urllib.request.urlopen(request, timeout=30) as response:
        releases = json.load(response)
    return [
        release["tag_name"]
        for release in releases
        if not release.get("draft") and not release.get("prerelease")
    ]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image", required=True, help="Docker Hub repository, e.g. kenvix/frpx-server")
    parser.add_argument("--output", default=os.environ.get("GITHUB_OUTPUT"), help="GitHub Actions output file")
    args = parser.parse_args(argv)
    tag = os.environ["RELEASE_TAG"]
    repo = os.environ["GITHUB_REPOSITORY"]
    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    if not token:
        raise SystemExit("GITHUB_TOKEN is required to inspect published releases")
    published = fetch_published_tags(repo, token, os.environ.get("GITHUB_API_URL", "https://api.github.com"))
    tags = image_tags(args.image, tag, published)
    print(f"{args.image}: {', '.join(tags)} (published tags: {', '.join(sorted(set(published)))})")
    if args.output:
        with Path(args.output).open("a", encoding="utf-8", newline="\n") as output:
            output.write("tags<<__FRPX_DOCKER_TAGS__\n")
            output.write("\n".join(tags) + "\n")
            output.write("__FRPX_DOCKER_TAGS__\n")
    else:
        print("\n".join(tags))
    return 0


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Conditionally post-process already-built FrpX binaries with UPX.

UPX is opportunistic here: a binary is replaced only when UPX exits cleanly,
the packed candidate passes ``upx -t`` and it is strictly smaller than the
input. Every other outcome keeps the original bytes untouched.

Usage:
    python scripts/minify_binaries.py target/.../frpx-server target/.../frpx-client \
        --report dist/min-size-report.json
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

sys.stdout.reconfigure(encoding="utf-8", errors="replace")

COMMON_ARGS = ("--no-env", "--no-color", "--no-progress")
COMPRESS_ARGS = (*COMMON_ARGS, "--best", "--lzma", "-q")
TEST_ARGS = (*COMMON_ARGS, "-t", "-q")
VERIFY_RESTORE_ARGS = (*COMMON_ARGS, "-d", "-q")


def log(message: str) -> None:
    print(f"[minify] {message}", flush=True)


def sha256(path: Path) -> str:
    return sha256_from_bytes(path.read_bytes())


def sha256_from_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _invoke(executable: str, args: list[str], timeout: int) -> subprocess.CompletedProcess:
    return subprocess.run(
        [executable, *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
        check=False,
    )


def tool_version(upx: str) -> str:
    try:
        result = _invoke(upx, [*COMMON_ARGS, "--version"], 30)
    except (OSError, subprocess.TimeoutExpired):
        return "unknown"
    output = ((result.stdout or "") + "\n" + (result.stderr or "")).strip()
    return output.splitlines()[0].strip() if result.returncode == 0 and output else "unknown"


def _short_error(result: subprocess.CompletedProcess) -> str:
    text = ((result.stdout or "") + "\n" + (result.stderr or "")).strip()
    return " / ".join(line.strip() for line in text.splitlines() if line.strip())[:500]


def optimize_binary(path: Path, upx: str, *, timeout: int = 600, dry_run: bool = False) -> dict:
    """Compress one file transactionally, falling back to the original bytes."""
    original_size = path.stat().st_size
    original_sha = sha256(path)
    entry = {
        "path": str(path),
        "before_bytes": original_size,
        "after_bytes": original_size,
        "before_sha256": original_sha,
        "after_sha256": original_sha,
        "status": "kept",
    }
    if original_size == 0:
        entry["reason"] = "empty input"
        return entry

    with tempfile.TemporaryDirectory(prefix="frpx-upx-", dir=str(path.parent)) as td:
        candidate = Path(td) / path.name
        shutil.copy2(path, candidate)
        try:
            packed = _invoke(upx, [*COMPRESS_ARGS, str(candidate)], timeout)
        except (OSError, subprocess.TimeoutExpired) as exc:
            entry.update(status="upx_failed", reason=str(exc))
            return entry
        if packed.returncode != 0:
            entry.update(status="upx_failed", reason=_short_error(packed) or f"exit {packed.returncode}")
            return entry

        packed_size = candidate.stat().st_size
        entry["candidate_bytes"] = packed_size
        if packed_size >= original_size:
            entry["reason"] = f"not smaller ({original_size} -> {packed_size} bytes)"
            return entry

        try:
            verified = _invoke(upx, [*TEST_ARGS, str(candidate)], timeout)
        except (OSError, subprocess.TimeoutExpired) as exc:
            entry.update(status="verify_failed", reason=str(exc))
            return entry
        if verified.returncode != 0:
            entry.update(status="verify_failed", reason=_short_error(verified) or f"exit {verified.returncode}")
            return entry

        # -t only proves the compressed payload can be decoded; also unpack the
        # whole file and require the restored bytes to equal the input exactly.
        restored = Path(td) / (path.name + ".restored")
        try:
            roundtrip = _invoke(upx, [*VERIFY_RESTORE_ARGS, "-o", str(restored), str(candidate)], timeout)
        except (OSError, subprocess.TimeoutExpired) as exc:
            entry.update(status="verify_failed", reason=str(exc))
            return entry
        if roundtrip.returncode != 0 or not restored.is_file():
            entry.update(status="verify_failed", reason=_short_error(roundtrip) or "decompress failed")
            return entry
        if sha256(restored) != original_sha:
            entry.update(status="verify_failed", reason="decompressed bytes differ from input")
            return entry

        packed_sha = sha256(candidate)
        if dry_run:
            entry.update(
                status="would_compress",
                after_bytes=packed_size,
                after_sha256=packed_sha,
                saved_bytes=original_size - packed_size,
            )
            return entry
        try:
            os.replace(candidate, path)
        except OSError as exc:
            entry.update(status="replace_failed", reason=str(exc))
            return entry
        entry.update(
            status="compressed",
            after_bytes=packed_size,
            after_sha256=packed_sha,
            saved_bytes=original_size - packed_size,
        )
        return entry


def render_summary(report: dict) -> str:
    lines = [
        "| Binary | Before (bytes) | After (bytes) | Saved | Result |",
        "|---|---:|---:|---:|---|",
    ]
    for item in report["files"]:
        saved = item["before_bytes"] - item["after_bytes"]
        percent = f"{saved / item['before_bytes'] * 100:.1f}%" if saved > 0 and item["before_bytes"] else "0%"
        result = item["status"] + (f" ({item['reason']})" if item.get("reason") else "")
        lines.append(
            f"| `{Path(item['path']).name}` | {item['before_bytes']} | {item['after_bytes']} | "
            f"{saved} ({percent}) | {result} |"
        )
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="仅在能减小体积且通过校验时用 UPX 替换产物")
    parser.add_argument("files", nargs="+", type=Path, help="待优化的可执行文件")
    parser.add_argument(
        "--upx",
        default=os.environ.get("FRPX_UPX_BIN") or shutil.which("upx"),
        help="UPX 可执行文件（也可用 FRPX_UPX_BIN；不要用 UPX 环境变量，它会被 UPX 当作选项串）",
    )
    parser.add_argument("--timeout", type=int, default=600, help="单个 UPX 调用的超时秒数")
    parser.add_argument("--report", type=Path, help="写入 JSON 报告的路径")
    parser.add_argument("--github-summary", type=Path, help="可选 GitHub Step Summary 文件")
    parser.add_argument("--dry-run", action="store_true", help="尝试压缩但不替换原文件")
    args = parser.parse_args(argv)

    upx = shutil.which(args.upx) if args.upx else None
    if not upx:
        log("找不到 UPX；请安装 upx-ucl/upx 或通过 --upx/FRPX_UPX_BIN 指定路径")
        return 2
    for path in args.files:
        if not path.is_file():
            log(f"找不到输入文件：{path}")
            return 2

    version = tool_version(upx)
    if version == "unknown":
        log(f"UPX 不可用：{upx}")
        return 2
    log(f"UPX: {upx} ({version})")
    report = {"tool": upx, "version": version, "options": ["--best", "--lzma", "--no-env"], "files": []}
    started = time.monotonic()
    for path in args.files:
        entry = optimize_binary(path, upx, timeout=args.timeout, dry_run=args.dry_run)
        report["files"].append(entry)
        if entry["status"] in ("compressed", "would_compress"):
            log(
                f"{path.name}: {entry['before_bytes']} -> {entry['after_bytes']} bytes "
                f"(-{entry['saved_bytes']} bytes)，sha256 {entry['before_sha256'][:16]} -> {entry['after_sha256'][:16]}"
            )
        else:
            log(f"{path.name}: 保留原文件（{entry['status']}: {entry.get('reason', '')}）")
    report["elapsed_seconds"] = round(time.monotonic() - started, 3)
    report["total_before_bytes"] = sum(x["before_bytes"] for x in report["files"])
    report["total_after_bytes"] = sum(x["after_bytes"] for x in report["files"])
    report["total_saved_bytes"] = report["total_before_bytes"] - report["total_after_bytes"]
    summary = render_summary(report)
    log(f"合计：{report['total_before_bytes']} -> {report['total_after_bytes']} 字节，节省 {report['total_saved_bytes']} 字节")
    if args.report:
        args.report.parent.mkdir(parents=True, exist_ok=True)
        args.report.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8", newline="\n")
    if args.github_summary:
        with args.github_summary.open("a", encoding="utf-8", newline="\n") as handle:
            handle.write("\n### FrpX binary size optimization\n\n" + summary + "\n")
    hard_failures = [x for x in report["files"] if x["status"] in ("replace_failed",)]
    return 1 if hard_failures else 0


if __name__ == "__main__":
    sys.exit(main())

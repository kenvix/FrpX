"""Publish one platform to the GitHub Release for the current FrpX tag."""

import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time

RELEASE_NOTES = {
    "v1.4.5": (
        "FrpX 1.4.5 通过 WebSocket 和 WSS 分段转发数据，收到首批载荷后即可开始处理。"
        "接收端使用 16 KiB 的预读窗口，较大的数据块可直接读入调用方的缓冲区。\n\n"
        "客户端直接连接 frps 时复用现有配置，减少代理数量较多时的内存分配。"
        "多个地址共用连接超时时间，首个连接成功后取消其余尝试。"
        "关闭 TCP 多路复用保活后，接收数据时跳过计时。\n\n"
        "客户端停止时，等待控制会话的访问者会及时退出。使用 -V 查看 FrpX 版本，使用 -v 查看兼容的上游 frp 版本。"
    ),
    "v1.4.4": (
        "FrpX 1.4.4 按需分配 TCP 转发缓冲区，空闲连接不再各自保留 256 KiB。WebSocket 按 16 字节分块处理掩码。\n\n"
        "KCP 逐片计算纠错数据并复用缓冲区，改进了快速重传和接收窗口管理。"
        "纠错运算新增 SSSE3 和 ARM64 NEON 实现，保留 AVX-512BW、AVX2 和通用实现。仅支持 SSE2 的 x64 处理器也可以使用同一份安装包。"
    ),
    "v1.4.3": (
        "FrpX 1.4.3 使用 maxminddb 0.31.0 限制 GeoIP 数据解码时的资源消耗（RUSTSEC-2026-0712）。\n\n"
        "x86、x64 和 ARM 默认使用全局 O3，Linux ARM 和 Android ARM64 另提供 min-size 版。"
        "KCP 纠错自动选择 AVX-512BW、AVX2 或通用实现，Snappy 帧校验支持 SSE4.2 和 ARM64 CRC 扩展。"
    ),
    "v1.4.2": (
        "FrpX 1.4.2 默认以全局 O3 构建 x86、x64 和 ARM 程序。Linux x64 和 ARM 的 performance 包与默认包使用同一份二进制文件。"
        "Linux ARM 和 Android ARM64 另提供 min-size 版，MIPS 保留原有选项。\n\n"
        "KCP 纠错会在运行时选择 AVX-512BW、AVX2 或通用实现。Snappy 帧校验支持 SSE4.2 和 ARM64 CRC 扩展。旧处理器无需单独下载兼容版。"
    ),
    "v1.1.0": (
        "FrpX 首个正式版本。支持 Nginx 动态网站注册与 HoneyPot 共享封禁表。"
        "各平台的软件包构建完成后会依次发布到此处。"
    ),
    "v1.2.0": (
        "新版 frps 控制台提供密码登录、实时流量图、客户端地图和代理管理。"
        "管理 API 改用会话 Cookie，原有 HTTP Basic 调用需要更新。"
    ),
    "v1.3.0": (
        "frpc 支持通过 Unix 套接字或 Windows 命名管道查询来源地址和上报封禁。"
        "frps 可独立封禁，也可与 Nginx HoneyPot 共用封禁表。"
    ),
    "v1.4.0": (
        "本次发布完成品牌与产品标识统一，启用全新的纯图形网络主题 Logo「Orbital Relay／轨道中继」"
        "（经纬线地球×路由轨道×中继节点，无任何文字字标），并新增按部署目标取舍的构建版本。\n\n"
        "### 新增构建选项\n"
        "- **performance**：全局 O3，面向吞吐与延迟敏感场景。\n"
        "- **min-size**：全局 `-Os`，面向闪存/内存受限的 ARMv7、ARMv8、OpenWrt（含 x86_64）及 MIPS 设备；仅当 UPX `--best --lzma` "
        "实测能进一步减小二进制，且 `upx -t` 与 `upx -d` 还原哈希均通过时才采用压缩产物，否则保留未压缩文件。\n"
        "- **min-size-oz**（仅 MIPS）：全局 `-Oz`，进一步极限压缩体积，同样仅在 UPX 有净收益且校验通过时启用。\n"
        "- 原有默认 `release` 构建继续保留。各变体使用独立的压缩包与 OpenWrt `ipk` 文件名。\n\n"
        "### 命名迁移\n"
        "crate、可执行文件、发行包、systemd 服务名、安装目录示例、环境变量、指标前缀、管理接口及 NLink 扩展标识统一为 "
        "FrpX / `frpx`。命令行程序现为 `frpx-server` / `frpx-client`；环境变量为 `FRPX_*`；管理写请求头为 "
        "`X-Frpx-Client` / `X-Frpx-Csrf`；原生状态格式为 `?format=frpx`。从 1.3.0 升级时请同步更新脚本与配置；"
        "FrpX 1.3.0 与本版之间的私有扩展标识不同，混用时相关增强能力可能回退，官方 frp 线协议兼容路径保留。\n\n"
        "本次发布移除旧品牌与历史个人署名/版权行，许可证仍为 Apache-2.0。"
    ),
    "v1.4.1": (
        "本次维护版本修复持续集成并改进 Windows 与容器交付。\n\n"
        "### 修复\n"
        "- 将 GeoIP 读取库升级到 `maxminddb 0.27.3`（修复 RUSTSEC-2025-0132），同步更新锁文件与供应链豁免。\n"
        "- 修复 Web/Metrics TLS 默认配置序列化后产生空表、再次解析被误判为显式启用的问题，并加入往返回归测试。\n"
        "- 修复 Windows 网卡名/8.3 短路径与 macOS 回环别名相关的单元测试假设，集成测试构建超时调整为 30 分钟。\n\n"
        "### Windows 与容器\n"
        "- Windows 构建的 `frpx-server.exe` 与 `frpx-client.exe` 现内嵌 Orbital Relay 多分辨率图标（16–256 px）与应用版本元数据。\n"
        "- 容器镜像不再发布到 GHCR，改用 Docker Hub：`kenvix/frpx-server`（仅 frps）与 `kenvix/frpx-client`（仅 frpc），均为 linux/amd64 + linux/arm64。"
        "每次发布提供不可变 `:vX.Y.Z` 标签；`:latest` 仅指向最新稳定语义化版本，旧版本重跑不会回退 `latest`。"
    ),
}
DEFAULT_RELEASE_NOTES = "各平台的软件包构建完成后会依次发布到此处。"

VARIANT_ARCH = {
    "linux-amd64": "x86_64",
    "linux-arm64": "aarch64_cortex-a53",
    "linux-arm-hf": "arm_cortex-a7_neon-vfpv4",
    "linux-mipsle": "mipsel_24kc",
    "linux-mips": "mips_24kc",
}


def validate_variant_assets(tag: str, version: str, files: list[Path]) -> None:
    """Allow only matching archive+ipk pairs for a profile introduced in v1.4.0."""
    if tuple(int(x) for x in version.split(".")) < (1, 4, 0):
        raise ValueError(f"Profile variants require v1.4.0 or newer, got {tag}")
    if len(files) != 2:
        raise ValueError("A profile upload must contain exactly one archive and one ipk")
    by_name = {f.name: f for f in files}
    archives = [f for f in files if f.name.endswith(".tar.gz")]
    ipks = [f for f in files if f.name.endswith(".ipk")]
    if len(archives) != 1 or len(ipks) != 1 or len(by_name) != 2:
        raise ValueError("A profile upload must contain exactly one .tar.gz and one .ipk")
    archive = re.fullmatch(
        r"frpx-(performance|min-size|min-size-oz)-linux-(amd64|arm64|arm-hf|mipsle|mips)[.]tar[.]gz",
        archives[0].name,
    )
    if not archive:
        raise ValueError(f"Unexpected profile archive name: {archives[0].name}")
    variant, short_platform = archive.group(1), archive.group(2)
    platform = f"linux-{short_platform}"
    if variant == "min-size-oz" and platform not in {"linux-mipsle", "linux-mips"}:
        raise ValueError("min-size-oz is only available for MIPS and MIPSLE")
    expected_ipk = f"frpx-{variant}_{version}_{VARIANT_ARCH[platform]}.ipk"
    if ipks[0].name != expected_ipk:
        raise ValueError(f"{archives[0].name} must be paired with {expected_ipk}, got {ipks[0].name}")


def gh(*args):
    return subprocess.run(
        ["gh", *args], capture_output=True, text=True, encoding="utf-8", check=False
    )


def publish(tag, files, *, metadata=False):
    if not files or any(not f.is_file() or not f.stat().st_size for f in files):
        raise ValueError(f"Missing or empty release files: {files}")
    if not metadata and any(re.match(r"frpx-(?:performance|min-size|min-size-oz)[-_]", f.name) for f in files):
        validate_variant_assets(tag, tag.removeprefix("v"), files)
    repo = os.environ["GITHUB_REPOSITORY"]
    commit = gh("api", f"repos/{repo}/commits/{tag}", "--jq", ".sha")
    source = os.environ["GITHUB_SHA"]
    supplemental = os.environ.get("MIPS_ONLY") == "true"
    if commit.returncode:
        raise RuntimeError(commit.stderr)
    if supplemental:
        if not metadata and not all(re.fullmatch(
            r"frpx-(?:(?:performance|min-size|min-size-oz)-)?linux-mips(?:le)?[.]tar[.]gz"
            r"|frpx(?:-(?:performance|min-size|min-size-oz))?_[0-9.]+_mips(?:el)?_24kc[.]ipk",
            f.name,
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
                    RELEASE_NOTES.get(tag, DEFAULT_RELEASE_NOTES))
        for delay in (0, 1, 2, 4, 8):
            time.sleep(delay)
            existing = view()
            if existing is not None:
                break
        if existing is None:
            raise RuntimeError(result.stderr or f"Cannot find release {tag}")

    # Generated metadata is always uploaded (with --clobber above) so a rerun
    # cannot leave stale checksums/signatures next to freshly built packages.
    pending = [str(f) for f in files if metadata or f.name not in existing]
    if pending:
        # Metadata (SHA256SUMS / signatures / SBOM) is regenerated on every
        # run and must replace stale copies when a release is re-run. Binary
        # package assets remain immutable: an already-uploaded name is skipped.
        args = ["release", "upload", tag, "--repo", repo]
        if metadata:
            args.append("--clobber")
        result = gh(*args, *pending)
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
    elif args and args[0] == "--assets":
        if len(args) < 2:
            raise SystemExit("--assets 至少需要一个文件")
        files = [Path(name) for name in args[1:]]
        validate_variant_assets(tag, version, files)
        publish(tag, files)
    else:
        archive, *arch = args
        files = [Path(archive)]
        if arch:
            files.append(Path(f"frpx_{version}_{arch[0]}.ipk"))
        publish(tag, files)


if __name__ == "__main__":
    main(sys.argv[1:])

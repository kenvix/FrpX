# FrpX 构建配置

## 一、选择安装包

在 [GitHub Releases](https://github.com/kenvix/FrpX/releases) 下载与运行环境匹配的安装包。Linux x64 和 ARM 服务器直接使用默认包即可。MIPS 设备若优先考虑吞吐量，可选择 `performance`。磁盘空间有限时，先比较目标平台的实际文件大小。

| 平台 | 默认包 | 其他选项 |
|---|---|---|
| Windows x64、Android x64、Android ARM64 | 全局 O3 | Android ARM64 另提供 `frpx-android-arm64-min-size.zip` |
| Linux x64 | 全局 O3 | `performance` 与默认包使用相同的二进制文件 |
| Linux ARMv7、ARM64 | 全局 O3 | `performance` 与默认包使用相同的二进制文件，`min-size` 使用全局 `-Os` |
| MIPS、MIPSLE | `mips-default`，全局 `-Oz`，中继、加密和压缩依赖使用 O3 | `performance`、`min-size`、`min-size-oz` |

`cargo build --release` 默认使用 `opt-level = 3`。各配置都使用 fat LTO、`codegen-units = 1`、`panic = "abort"` 和 `strip = true`。Linux x64 和 ARM 的发布任务只编译一次高性能版，再分别用默认包名和 `performance` 包名打包。Docker 镜像使用默认包。

### 运行时指令集选择

同一架构只需安装一份程序。编译时的 O3 优化级别与运行时选择的指令集相互独立。

| 处理器 | KCP 纠错使用的实现，按优先顺序排列 |
|---|---|
| x86、x64 | AVX-512F 与 AVX-512BW、AVX2 与 SSSE3、SSSE3、通用实现 |
| ARM64 | NEON、通用实现 |
| 其他架构 | 通用实现 |

KCP 编码和丢包恢复共用同一组函数。x86 和 x64 版首次处理至少 16 字节的分片时检测处理器和操作系统的支持情况，随后复用选定的函数。更短的分片直接使用通用实现。较早的 x64 处理器即使只支持 SSE2，也可以使用同一份安装包。

Snappy 接收端单独检测 SSE4.2 或 ARM64 CRC 扩展。缺少相应指令集时使用查表算法。普通 TCP 转发不执行 KCP 纠错。

## 二、Cargo 构建命令与输出目录

在仓库根目录执行以下命令，同时构建服务端和客户端。示例使用默认的 Cargo 输出目录。MIPS 和 MIPSLE 需要先准备 OpenWrt SDK 和 Rust nightly 工具链，配置方法见[本地构建与打包](#七本地构建与打包)。

| 构建配置 | 命令 | 输出目录（未指定 / 指定 `--target`） |
|---|---|---|
| `release` | `cargo build --release --locked -p frpx-server -p frpx-client` | `target/release/` / `target/<triple>/release/` |
| `mips-default` | `cargo +nightly build --locked --profile mips-default --workspace -Z build-std=std,panic_abort --target <triple> -p frpx-server -p frpx-client` | `target/<triple>/mips-default/` |
| `performance` | `cargo build --profile performance --locked -p frpx-server -p frpx-client` | `target/performance/` / `target/<triple>/performance/` |
| `min-size` | `cargo build --profile min-size --locked -p frpx-server -p frpx-client` | `target/min-size/` / `target/<triple>/min-size/` |
| `min-size-oz` | `cargo build --profile min-size-oz --locked -p frpx-server -p frpx-client` | `target/min-size-oz/` / `target/<triple>/min-size-oz/` |

`--release` 等价于 `--profile release`。其他配置使用 `--profile <name>`，输出目录以配置名命名。Cargo 构建的程序名为 `frpx-server`、`frpx-client`，打包时分别改为 `frps`、`frpc`。

运行 `frps -V` 或 `frpc -V` 查看 FrpX 版本。各构建配置使用相同的版本号。选择安装包时请核对文件名和目标平台。更新已有服务时，请参阅[升级与回退](operations.md)。

## 三、Linux 目标平台与安装包名称

| rustc target | 安装包平台名 `<platform>` | OpenWrt `DISTRIB_ARCH` | IPK `Architecture` | 构建配置 |
|---|---|---|---|---|
| `x86_64-unknown-linux-musl` | `linux-amd64` | `x86_64` | `x86_64` | `release` / `performance` |
| `aarch64-unknown-linux-musl` | `linux-arm64` | `aarch64_*` | `aarch64_cortex-a53` | `release` / `performance` / `min-size` |
| `armv7-unknown-linux-musleabihf` | `linux-arm-hf` | `arm_cortex-a*` 带 vfp / neon | `arm_cortex-a7_neon-vfpv4` | `release` / `performance` / `min-size` |
| `mipsel-unknown-linux-musl` | `linux-mipsle` | `mipsel_24kc` | `mipsel_24kc` | `mips-default` / `performance` / `min-size` / `min-size-oz` |
| `mips-unknown-linux-musl` | `linux-mips` | `mips_24kc` | `mips_24kc` | `mips-default` / `performance` / `min-size` / `min-size-oz` |

### Linux 压缩包

默认包的文件名为 `frpx-<platform>.tar.gz`。其他安装包的文件名中还包含构建配置，格式为 `frpx-<variant>-<platform>.tar.gz`。

| 示例文件名 | 适用平台与构建配置 |
| --- | --- |
| `frpx-linux-amd64.tar.gz` | Linux x64 默认包 |
| `frpx-performance-linux-amd64.tar.gz` | Linux x64 高性能包，程序与默认包相同 |
| `frpx-min-size-linux-arm-hf.tar.gz` | ARMv7 硬浮点，按体积优化 |
| `frpx-min-size-oz-linux-mipsle.tar.gz` | 小端 MIPS，使用 `-Oz` |

每个压缩包中都有 `frps` 和 `frpc`。各构建配置使用相同的命令行参数、配置格式和通信协议。

### OpenWrt IPK

默认软件包名为 `frpx`，文件名为 `frpx_<version>_<arch>.ipk`。其他软件包的名称包含构建配置，例如 `frpx-min-size_<version>_aarch64_cortex-a53.ipk`。其中 `<version>` 取自 Cargo 工作区版本，`<arch>` 对应上表的 `Architecture` 列。

各版本都安装到相同的 `/usr/bin` 和 `/etc` 路径。其他构建配置的 IPK 在控制文件中声明 `Provides: frpx` 和 `Conflicts: frpx`。在同一台设备上切换软件包时，请先备份配置，再卸载原软件包并安装新软件包。

## 四、UPX 压缩

Linux 的 `min-size` 和 `min-size-oz` 发布任务使用 UPX 5.3.1。CI 在 x64 Linux 构建机上运行 [minify_binaries.py](../scripts/minify_binaries.py)，用 `--no-env --no-color --no-progress -q --best --lzma` 压缩每个程序的临时副本。设备上无需安装 UPX。

压缩文件更小、通过 `upx -t` 且解压结果与输入一致时，脚本才会替换原文件。使用 `--dry-run` 时保留原文件。

| 报告状态 | 处理结果 | 退出码 |
| --- | --- | ---: |
| `compressed` | 已替换为压缩文件 | 0 |
| `would_compress` | 试运行时满足替换条件 | 0 |
| `kept` | 压缩后体积未减小，保留原文件 | 0 |
| `upx_failed` | UPX 执行失败或超时，保留原文件 | 0 |
| `verify_failed` | 完整性检查未通过，保留原文件 | 0 |
| `replace_failed` | 无法替换原文件 | 1 |
| 无报告 | 缺少 UPX 或输入文件 | 2 |

发布任务在 `dist/upx-<variant>-<platform>.json` 中记录工具版本、压缩前后的字节数、状态和耗时。也可以在 GitHub Actions 的任务摘要中查看结果。构建配置由安装包名标明，`frpc` 和 `frps` 是否使用了 UPX 则分别记录在报告中。

## 五、性能与体积

先根据业务选择传输协议，再在相同的 TLS、多路复用和压缩设置下，比较空闲连接的常驻内存、持续传输的 CPU 用量及吞吐量。短连接还应记录从建立连接到收到首批数据的时间。KCP 纠错和 WebSocket 掩码的内存测试只计入相应操作的开销。测试环境和测量结果见[质量与测试](../QUALITY.md)。

在存储空间有限的设备上，分别记录下载包大小、安装后占用的空间、启动时间和运行时的峰值内存。UPX 在程序启动时解压，启动耗时会受到处理器性能的影响。

## 六、OpenWrt 兼容性

| 运行环境 | 需要确认的条件 |
| --- | --- |
| ARMv7 | 硬浮点 ABI 与设备的 VFP、NEON 支持情况 |
| MIPS | 区分大端 `mips_24kc` 和小端 `mipsel_24kc`，使用与目标系统匹配的 musl 加载器 |
| 原生 Linux | 压缩前用 `file` 和 `readelf -l` 查看程序的架构、链接方式和解释器路径 |

Linux 的五个目标平台均使用 musl。x64、ARM64 和 ARMv7 使用 `cross` 构建，MIPS 使用 OpenWrt SDK 的 GCC。如果 `readelf -l` 显示 MIPS 程序使用动态链接，运行时还需要与其字节序和 ABI 匹配的 `/lib/ld-musl-<arch>-sf.so.1`。

使用 QEMU 用户模式运行动态链接的程序时，通过 `-L` 指定 SDK 中包含加载器和共享库的根目录。以下示例使用小端 MIPS，假定 SDK 的目标根目录为 `/opt/openwrt/mipsel-root`。

```text
qemu-mipsel-static -L /opt/openwrt/mipsel-root ./frps -V
```

可在仿真环境中检查程序能否启动和解析配置。在实际设备上检查 procd 启停、日志、重载、TLS 和 OIDC 登录、代理注册及持续转发。仿真进程的内存占用和吞吐量包含 QEMU 自身的开销。

## 七、本地构建与打包

在 Linux 构建机上进入仓库根目录。[发布工作流](../.github/workflows/release.yml)列出了各平台所用的 Rust 工具链、SDK 和环境变量。

### 1. 编译

使用 `cross` 构建 ARM64 的小体积版本。

```text
cross build --locked --profile min-size --workspace --target aarch64-unknown-linux-musl
```

程序位于 `target/aarch64-unknown-linux-musl/min-size/`，文件名为 `frpx-server` 和 `frpx-client`。

MIPS 需要 nightly 工具链、`rust-src` 组件及 OpenWrt SDK。按目标字节序配置 `PATH`、`STAGING_DIR`、链接器和相应的 `CC_*`、`AR_*`，再编译标准库及项目。以下示例为小端 MIPS 的 `min-size-oz` 版本。

```text
cargo +nightly build --locked --profile min-size-oz --workspace -Z build-std=std,panic_abort --target mipsel-unknown-linux-musl -p frpx-server -p frpx-client
```

大端 MIPS 使用 `mips-unknown-linux-musl`。需要 `-Os` 时将构建配置改为 `min-size`。

### 2. 压缩副本

以下示例在 Linux 上使用 PowerShell 7。准备与 CI 同版本的 UPX，将 `$upx` 改为实际路径。只复制待打包的文件，保留 Cargo 输出目录中的原程序，以便在目标设备上比较两者的启动时间和吞吐量。

```powershell
$upx = '/opt/upx/upx'
$source = 'target/aarch64-unknown-linux-musl/min-size'
$work = New-Item -ItemType Directory -Path ('dist/arm64-' + [Guid]::NewGuid().ToString('N'))
foreach ($name in 'frpx-server', 'frpx-client') {
    Copy-Item -LiteralPath (Join-Path $source $name) -Destination $work.FullName -ErrorAction Stop
}
$server = Join-Path $work.FullName 'frpx-server'
$client = Join-Path $work.FullName 'frpx-client'
$report = Join-Path $work.FullName 'upx-arm64.json'
python3 scripts/minify_binaries.py $server $client --upx $upx --report $report
```

查看报告中的 `status`、`before_bytes` 和 `after_bytes`。仅需预览压缩效果时，在命令末尾加上 `--dry-run`。

### 3. 打包

沿用上一步的 PowerShell 会话，生成 ARM64 压缩包和 OpenWrt IPK。

```powershell
$target = 'linux-arm64:' + $work.FullName
python3 scripts/release.py pack --variant min-size --target $target --out dist/min-size
python3 scripts/build_ipk.py --bin-dir $work.FullName --arch aarch64_cortex-a53 --package-name frpx-min-size --out dist/min-size
```

`release.py pack` 的 `--variant` 选项决定安装包的名称。先用对应的 Cargo 配置编译，按需压缩，再传入准备好的程序目录。默认包省略 `--variant`，IPK 软件包名使用 `frpx`。其他配置的 IPK 软件包名使用 `frpx-<variant>`。

### 4. 在目标设备上比较性能

将两个目录中的程序分别放在目标设备的独立目录里。保持处理器、OpenWrt 和 musl 版本、可用内存、传输协议与代理配置一致，重复运行相同的负载。记录每组的启动时间、峰值内存、吞吐量及测量次数。

在装有 Python 3 的目标设备上进入仓库根目录，运行 [bench_relay.py](../scripts/bench_relay.py) 测试回环转发。下例分别从两个目录读取程序，启用代理加密，关闭 TCP 多路复用，重复传输三次，每次 128 MiB。

```text
python3 scripts/bench_relay.py --frpx-bin-dir /opt/frpx/raw --encrypt --no-tcp-mux --mib 128 --repeat 3 --json raw.json
python3 scripts/bench_relay.py --frpx-bin-dir /opt/frpx/packed --encrypt --no-tcp-mux --mib 128 --repeat 3 --json packed.json
```

两个目录都应包含 `frpx-server` 和 `frpx-client`，也可以使用发行包中的 `frps` 和 `frpc`。脚本默认只测试 FrpX。需要与上游 frp 比较时，用 `--official-bin-dir` 指定同时包含上游服务端和客户端的目录。

此脚本测试 v1 协议的转发，启用代理加密时使用 CFB。在 Linux 上加上 `--rss` 可同时采样常驻内存。[bench_mem.py](../scripts/bench_mem.py) 仅支持 Linux，通过 `/proc` 读取进程的内存占用。以下示例比较注册 0 条和 100 条代理时的结果。

```text
python3 scripts/bench_mem.py --frpx-bin-dir /opt/frpx/raw --tunnels 0,100 --repeat 3
```

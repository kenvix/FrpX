# 构建档位与体积优先产物

本文说明 Linux 发布资产的四个构建档位、命名和选择边界。测试与发布校验见 [QUALITY.md](../QUALITY.md)，OpenWrt 安装见 [openwrt/README.md](../openwrt/README.md)。

> **现状边界**：`performance`、`min-size`、`min-size-oz` 尚无 ARMv7 / ARMv8 / MIPS 真机性能或内存实测；流水线对 UPX 候选只做 `upx -t` 完整性验证，不执行真机运行或性能测试。下面区分设计意图与已验证事实，**不声称任一档位更快、更小或更省内存**。

## 一、先选档位

| profile | 定位 | 优化级别 | UPX |
|---|---|---|---|
| `release` | 兼容默认档，介于性能与体积之间；资产短名不变 | 全局 `z`，热点包覆盖为 `3` | 否 |
| `performance` | 性能优先，面向吞吐、延迟敏感的部署 | 全局 `3`（O3） | 否 |
| `min-size` | 普通体积优先，适合闪存或安装包空间紧的设备 | 全局 `s`（`-Os`），原热点包覆盖也改为 `s` | 有条件 |
| `min-size-oz` | 仅 MIPS / MIPSLE 的额外极限体积档 | 全局 `z`（`-Oz`） | 有条件 |

四档都沿用 `release` 的 fat LTO、`codegen-units = 1`、`panic = "abort"`、`strip = true`。默认 `release` 的“热点包”包括 `frpx-common`、AES-GCM 相关依赖和 `snap` 等；`performance` 全局 O3，不再需要这些覆盖。

- 想保持现有行为、现有脚本和短文件名：选 `release`。它不是纯性能档，也不是纯体积档。
- 更在意吞吐/延迟，且能接受更激进的优化可能带来的代码体积增长：试 `performance`。它不做 UPX，因此没有 UPX 的启动解压开销。
- ARMv7、ARMv8、OpenWrt x86_64，或愿意尝试普通体积优化：选 `min-size`。`-Os` 可能牺牲 AES-GCM、v1 CFB 等热点的吞吐。
- 仅 MIPS / MIPSLE：在 `min-size` 之外还可选 `min-size-oz`。`-Oz` 比 `-Os` 更偏向体积，但不保证一定更小，也不保证更快；请按实际字节和真机体验二选一。其他架构没有 `min-size-oz` 资产。

## 二、Cargo 用法与产物目录

在仓库根目录执行，下面以同时构建服务端和客户端为例：

| 档位 | 命令 | 原始产物目录（未指定 / 指定 `--target`） |
|---|---|---|
| `release` | `cargo build --release --locked -p frpx-server -p frpx-client` | `target/release/` / `target/<triple>/release/` |
| `performance` | `cargo build --profile performance --locked -p frpx-server -p frpx-client` | `target/performance/` / `target/<triple>/performance/` |
| `min-size` | `cargo build --profile min-size --locked -p frpx-server -p frpx-client` | `target/min-size/` / `target/<triple>/min-size/` |
| `min-size-oz` | `cargo build --profile min-size-oz --locked -p frpx-server -p frpx-client` | `target/min-size-oz/` / `target/<triple>/min-size-oz/` |

`--release` 等价于 `--profile release`；其他档位直接传 `--profile <name>`。输出目录名是 profile 名，不是资产里的 variant 名。Cargo 原始产物始终叫 `frpx-server`、`frpx-client`；打包时才改成 `frps`、`frpc`。

## 三、目标平台、资产名与安装关系

| rustc target | 资产平台名 `<platform>` | OpenWrt `DISTRIB_ARCH` | IPK `Architecture` | 可用档位 |
|---|---|---|---|---|
| `x86_64-unknown-linux-musl` | `linux-amd64` | `x86_64` | `x86_64` | `release` / `performance` / `min-size` |
| `aarch64-unknown-linux-musl` | `linux-arm64` | `aarch64_*` | `aarch64_cortex-a53` | `release` / `performance` / `min-size` |
| `armv7-unknown-linux-musleabihf` | `linux-arm-hf` | `arm_cortex-a*` 带 vfp / neon | `arm_cortex-a7_neon-vfpv4` | `release` / `performance` / `min-size` |
| `mipsel-unknown-linux-musl` | `linux-mipsle` | `mipsel_24kc` | `mipsel_24kc` | `release` / `performance` / `min-size` / `min-size-oz` |
| `mips-unknown-linux-musl` | `linux-mips` | `mips_24kc` | `mips_24kc` | `release` / `performance` / `min-size` / `min-size-oz` |

`performance`、`min-size` 覆盖全部五行；`min-size-oz` 只覆盖最后两行。平台名固定用 `linux-mipsle`（不是 `mipsel`）、`linux-arm-hf`（不是 `armhf`）。Windows、Android 等不在本文的变体范围。

**tar.gz**：默认档是短名 `frpx-<platform>.tar.gz`，即 `frpx-linux-amd64.tar.gz`、`frpx-linux-arm64.tar.gz`、`frpx-linux-arm-hf.tar.gz`、`frpx-linux-mipsle.tar.gz`、`frpx-linux-mips.tar.gz`。其他档位是：

```text
frpx-<variant>-<platform>.tar.gz
variant ∈ { performance, min-size, min-size-oz }

例：frpx-performance-linux-amd64.tar.gz
    frpx-min-size-linux-arm-hf.tar.gz
    frpx-min-size-oz-linux-mipsle.tar.gz
```

**IPK**：默认包名 `frpx`，文件名 `frpx_<version>_<arch>.ipk`；变体包名 `frpx-<variant>`，文件名 `frpx-<variant>_<version>_<arch>.ipk`，例如 `frpx-min-size_<version>_aarch64_cortex-a53.ipk`。`<version>` 取构建时 workspace 版本，`<arch>` 见上表。

命名和内容边界：

- `scripts/release.py pack --variant <variant>` 只决定资产前缀，不会选择 Cargo profile，也不会运行 UPX。先用对应 profile 构建，再按需压缩，最后用同一 variant 打包。
- tar.gz 与 IPK 内仍是 `frps`、`frpc`、示例配置和 OpenWrt 启动脚本；命令行、配置、线协议及 `-v` 输出不因档位改变。UPX 同样不改这些接口。
- 所有档位安装同一组 `/usr/bin` 与 `/etc` 路径。变体 IPK 在 control 中声明 `Provides: frpx`、`Conflicts: frpx`，与默认包及其他档位互斥；同一设备只装一个档位，切换前先卸载原档位。
- 压缩发生在打包之前。`release.py pack` 的包内自检和最终 `SHA256SUMS`、签名针对压缩后的最终字节；`dist/upx-<variant>-<platform>.json` 记录同一二进制的压缩前后值，两者不要混用。

## 四、UPX：什么时候压缩，什么时候保留原件

只有 `min-size` 和 `min-size-oz` 会尝试 UPX；`performance` 和默认 `release` 不动。流水线在 x86_64 Linux 构建机固定下载并校验 UPX 5.3.1 的 `amd64_linux` 包，不依赖 runner 自带版本。UPX 是构建机工具，不会进入路由器。

`scripts/minify_binaries.py` 对每个二进制调用 `--no-env --no-color --no-progress --best --lzma`（`--no-env` 防止宿主 `UPX` 环境变量被当作选项；二进制路径用 `--upx` 或 `FRPX_UPX_BIN` 指定），在临时副本上尝试压缩；规则是**压缩成功、`upx -t` 通过、`upx -d` 还原后的 SHA-256 与原文件一致、且候选严格小于原字节**才替换。两个二进制独立判断，可以出现一个被压缩、另一个保留原件。输入文件不存在或 UPX 缺失/不可用时，脚本直接以退出码 2 结束，不改动任何文件。

| 结果 | 对原文件 | 报告 `status` | 脚本退出码 |
|---|---|---|---:|
| 候选更小，且 `upx -t` 通过 | 替换为候选 | `compressed` | 0 |
| 候选不比原件小（含相等） | 保持原字节 | `kept` | 0 |
| UPX 返回非零、无法执行或超时 | 保持原字节 | `upx_failed` | 0 |
| 候选更小，但 `upx -t` 失败、`upx -d` 还原失败或还原哈希不等 | 保持原字节，丢弃候选 | `verify_failed` | 0 |
| 找不到 UPX，或输入文件不存在 | 不修改文件，不生成报告 | — | 2 |
| 替换原文件失败 | 保留原文件 | `replace_failed` | 1 |

`--dry-run` 不替换原文件；本可压缩时报告状态是 `would_compress`，其余判定与正式运行相同。报告 JSON 包含工具路径/版本、每个二进制的 `before_bytes`、`after_bytes`、`before_sha256`、`after_sha256`、`status`、原因与节省字节，以及汇总和耗时；CI 还把结果写入 GitHub Step Summary。流水线在压缩步骤前已安装固定 UPX，所以缺少 UPX 的退出码 2 表示构建环境不完整，而不是“已跳过压缩”。

必须注意：

- 资产名带 `min-size` 不保证其中的二进制都被 UPX 压缩；是否压缩以报告为准。`--variant` 不含 UPX 状态，文件名里也没有对应的 “upx” 标记。
- 条件里的“更小”只比较**同一个二进制压缩前后**，不比较 `min-size` 与 `release`，也不比较 `-Oz` 与 `-Os`。`min-size` 里没有被替换的二进制仍是原样的 `-Os` 产物；即使替换成功，也不保证比默认包小。
- `upx -t` 只验证压缩数据可完整还原；本步骤不运行压缩后的二进制，更不代表目标路由器上的性能或兼容性已验证。UPX 下载包的 SHA-256 校验和 `upx -t` 是两件事。

## 五、性能、体积与内存权衡

**`performance`**：全局 O3 可能让计算密集路径（加密、压缩、转发循环）受益，但默认 `release` 已把热点包设为 O3，差别主要在其余 crate；更激进的优化也可能增大代码体积。没有新档位的实测数字，不能承诺相对默认一定更快。相比体积档，它没有 UPX 解压开销。

**`min-size` / `min-size-oz`**：降低了原热点包的优化级别，可能减少磁盘占用，但 AES-GCM、v1 CFB 等热点吞吐可能下降。`-Oz`（Rust `opt-level="z"`，对应 LLVM `-Oz` 语义档）比 `-Os` 更激进地偏向体积；Rust 的 `s` 与 `z` 都已关闭循环向量化，但不同后端/目标上的字节数仍不保证单调。在计算能力弱、缓存小的 MIPS 设备上更应关注实际吞吐；`-Os` / `-Oz` 都不保证相对默认或彼此一定更小、更快。`min-size-oz` 不是默认升级项，只有目标设备确实需要极限体积且能接受取舍时才选。

**UPX**：压缩成功时减少的是可执行文件的磁盘字节，启动时要把程序解压到内存，增加启动 CPU 与延迟；`--lzma` 通常比 UPX 默认的 NRV 解压更慢。Linux ELF 解压后的代码不再像普通 ELF 那样按文件页在多进程间共享，常驻内存（RSS）可能高于未压缩版本，解压峰值也需要余量。长期驻留的守护进程只在启动时付一次解压成本，但内存占用会持续；配置多个实例时更应实测。tar.gz / IPK 本身已经压缩，最终下载包不一定等比例缩小。不能把 UPX 描述为省内存。

旧 [QUALITY.md](../QUALITY.md) 中的体积和吞吐表来自默认 `release` 的历史测量，不是这三个新档位或 UPX 的实测结论。新档位缺少实测时，不引用旧数字代替，也不把“采用体积优化”写成“已证实更小”。

## 六、qemu、musl 与 OpenWrt 边界

- 五个目标都用 musl，但 **musl 不等于全静态**。`x86_64`、`aarch64`、`armv7` 由 `cross` 构建；`mips`、`mipsel` 由 OpenWrt SDK 的 gcc 构建，当前默认产物是动态 musl PIE，依赖目标系统匹配的 `/lib/ld-musl-<arch>-sf.so.1` 加载器。其他目标是否静态、是否 PIE，以未压缩产物的 `file` / `readelf -l` 为准；不要从一个架构外推另一个，也不要在文档里统称“全静态”。
- `armv7-unknown-linux-musleabihf` 只适用于带 VFP / NEON 的硬浮点 OpenWrt ARMv7；MIPS 大端 `mips_24kc` 与小端 `mipsel_24kc` 不能混装，`min-size-oz` 也只接受这两个架构。
- qemu-user 测试动态 MIPS 时必须提供 SDK sysroot 中的 musl loader，例如 `qemu-mipsel-static -L "$SYSROOT" <bin> -v`；只有 `qemu-*-static` 而没有 `-L` 不足以运行动态产物。ARM 动态产物同理，静态产物无需 loader。
- qemu-user 只仿真用户态指令，不覆盖路由器内核、procd、logd、opkg、文件系统与真实 CPU/内存；x86_64 的 OpenWrt rootfs 容器也只覆盖 x86_64。已有 MIPS qemu 冒烟针对的是默认、未 UPX 的构建，不是新档位或压缩候选。qemu 的 RSS、启动耗时与吞吐包含仿真开销，不能当 MIPS/ARM 真机数据。
- UPX 后 `file`、`ldd`、`size` 等可能只看到解压 stub 而失真；格式和链接方式检查放在压缩前做，压缩后以 `upx -t`、最终哈希和实际运行结果为准。`upx -t` 通过仍不等于在目标 OpenWrt 上可运行。

## 七、本地复现

要尽量接近流水线结果，使用相同的 rustc、`cross` 或 OpenWrt SDK、以及同版本 UPX；工具链或 UPX 版本不同，字节数和是否被压缩都可能不同。以下在 Linux 仓库根目录执行。

### 1. 构建

ARMv8 的 `min-size` 示例（`cross` 与对应 target 的安装同 [release.yml](../.github/workflows/release.yml) 的 `variants-linux`；x86_64、ARMv7 只需换 `--target`，`--profile performance` 得到性能档）：

```bash
cross build --locked --profile min-size --workspace \
  --target aarch64-unknown-linux-musl
# 输出：target/aarch64-unknown-linux-musl/min-size/frpx-server、frpx-client
```

MIPS 是 Tier 3 目标，需要 nightly、`rust-src` 和 `-Zbuild-std=std,panic_abort`；用 OpenWrt SDK 的 gcc，并按 [release.yml](../.github/workflows/release.yml) 的 `variants-mips` 设置 `PATH`、`STAGING_DIR` 及 MIPS/MIPSEL 对应的 linker、`CC_*`、`AR_*`：

```bash
# 小端 -Oz；大端换 --target mips-unknown-linux-musl，普通体积档换 --profile min-size
cargo +nightly build --locked --profile min-size-oz --workspace \
  -Z build-std=std,panic_abort \
  --target mipsel-unknown-linux-musl
# 输出：target/mipsel-unknown-linux-musl/min-size-oz/frpx-server、frpx-client
```

### 2. 用固定 UPX 条件压缩，保留原件供对比

下面先按流水线的方式取得 UPX 5.3.1（仅 x86_64 Linux 主机可执行；其他宿主可改用系统 UPX，但报告版本会不同）：

```bash
curl -fsSL -o upx.tar.xz \
  https://github.com/upx/upx/releases/download/v5.3.1/upx-5.3.1-amd64_linux.tar.xz
echo "a559745c9de96101f77cab4a71c396556181b748fcade73e51cc5a6268dcecad  upx.tar.xz" | sha256sum -c -
mkdir -p upx-bin && tar -xJf upx.tar.xz -C upx-bin --strip-components=1
UPX_BIN="$PWD/upx-bin/upx"
"$UPX_BIN" --version | head -n1
```

脚本会**原地替换**，先各留一份未压缩与待压缩目录（不存在的 `/tmp` 目标）：

```bash
RAW=/tmp/frpx-arm64-raw
PACKED=/tmp/frpx-arm64-packed
cp -a target/aarch64-unknown-linux-musl/min-size "$RAW"
cp -a "$RAW" "$PACKED"

# 可先加 --dry-run 只观察判定和字节差
python3 scripts/minify_binaries.py "$PACKED/frpx-server" "$PACKED/frpx-client" \
  --upx "$UPX_BIN" --report /tmp/upx-arm64.json
```

MIPS 将目录改为 `target/mipsel-unknown-linux-musl/min-size-oz`（或 `min-size`）；`performance` 与默认 `release` 不需要这一步。

### 3. 打包、校验与回归

```bash
python3 scripts/release.py pack --variant min-size \
  --target linux-arm64:"$PACKED" --out dist/min-size
python3 scripts/build_ipk.py --bin-dir "$PACKED" --arch aarch64_cortex-a53 \
  --package-name frpx-min-size --out dist/min-size

# 对最终 tar/IPK 重新计算校验和；签名走发布密钥/流程
( cd dist/min-size && sha256sum frpx-min-size-linux-arm64.tar.gz frpx-min-size_*.ipk > SHA256SUMS )

python3 scripts/test_minify_binaries.py
python3 scripts/check-openwrt-naming.py
```

默认档省略 `--variant`（或传 `default`）、`--package-name` 默认 `frpx`；`performance` 用 `--variant performance`、`--package-name frpx-performance`，且不要先用 UPX。`min-size-oz` 的 `--variant`、`--package-name` 同名替换，且只用于最后两个 MIPS 平台。

### 4. 只在仿真里冒烟，再上真机量

```bash
# 例：小端 MIPS；$SYSROOT 是 OpenWrt SDK 中含 lib/ld-musl-mipsel-sf.so.1 的目录
# 先按第 2 步另留一份未压缩 MIPS 产物；以下沿用第 2 步 ARMv8 的 $RAW、$PACKED
qemu-mipsel-static -L "$SYSROOT" /tmp/frpx-mipsel-raw/frpx-server -v

# 对比未压缩/压缩后的吞吐（两边用同一组参数，分别跑）
python3 scripts/bench_relay.py --frpx-bin-dir "$RAW" \
  --encrypt --no-tcp-mux --mib 128 --repeat 3 --json /tmp/bench-raw.json
python3 scripts/bench_relay.py --frpx-bin-dir "$PACKED" \
  --encrypt --no-tcp-mux --mib 128 --repeat 3 --json /tmp/bench-packed.json
```

`bench_relay.py` 只测 v1/CFB，没有 `--protocol v2`；需要内存基线时在 Linux 原生主机或真机上用 `scripts/bench_mem.py --frpx-bin-dir <RAW|PACKED> --tunnels 0,100 --repeat 3`，它读取进程 `/proc/<pid>/status`，不要把 qemu-user 的进程 RSS 当目标机 RSS。冷启动时间、峰值内存、procd 托管、重载、TLS/OIDC、真实转发与长时间稳定性仍需在目标路由器上测；每次记录设备/CPU、OpenWrt 与 musl 版本、rustc/SDK、UPX 版本、配置和重复次数。

## 八、目前不能声称

- 任一档位在 ARMv7 / ARMv8 / MIPS 真机上更快、更慢、更省内存或启动更快；
- `min-size` 一定比默认 `release` 小，或 `min-size-oz` 一定比 `min-size` 小；
- 每个目标、每个二进制都会被 UPX 压缩，或 tar.gz / IPK 下载包一定等比例缩小；
- UPX 后 RSS 一定下降，或 `upx -t` 通过、qemu 冒烟通过就等于真机验收通过。

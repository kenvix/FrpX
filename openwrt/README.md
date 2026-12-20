# FrpX on OpenWrt

提供预编译的 musl 二进制、procd 启动脚本与示例配置，以 tar.gz 和 ipk 两种形式交付，不提供 apk 包。默认 `release` 资产保留原短名；另提供 `performance`、`min-size` 档位，仅 MIPS / MIPSLE 额外提供 `min-size-oz`。档位取舍、UPX 条件和真机验证边界见 [构建档位与体积优先产物](../docs/build-profiles.md)。

## 支持架构与包名

| OpenWrt `DISTRIB_ARCH` | 默认发布包（`release`） | rustc target | 可选的额外档位 |
|---|---|---|---|
| `aarch64_*` | `frpx-linux-arm64.tar.gz` | aarch64-unknown-linux-musl | `performance`、`min-size` |
| `arm_cortex-a*` 带 vfp / neon | `frpx-linux-arm-hf.tar.gz` | armv7-unknown-linux-musleabihf | `performance`、`min-size` |
| `x86_64` | `frpx-linux-amd64.tar.gz` | x86_64-unknown-linux-musl | `performance`、`min-size` |
| `mipsel_24kc` | `frpx-linux-mipsle.tar.gz` | mipsel-unknown-linux-musl | `performance`、`min-size`、`min-size-oz` |
| `mips_24kc` | `frpx-linux-mips.tar.gz` | mips-unknown-linux-musl | `performance`、`min-size`、`min-size-oz` |

## 档位与产物怎么选

| 档位 | 编译口径 | UPX | 资产示例（ARMv8 / MIPSLE） |
|---|---|---|---|
| `release` | 全局 `z`，热点包覆盖 `3`；保持原行为 | 否 | `frpx-linux-arm64.tar.gz`、`frpx_<version>_aarch64_cortex-a53.ipk` |
| `performance` | 全局 O3，性能优先 | 否 | `frpx-performance-linux-arm64.tar.gz`、`frpx-performance_<version>_aarch64_cortex-a53.ipk` |
| `min-size` | 全局 `-Os`，原热点包覆盖也降为 `s` | 有条件 | `frpx-min-size-linux-arm64.tar.gz`、`frpx-min-size_<version>_aarch64_cortex-a53.ipk` |
| `min-size-oz` | 全局 `-Oz`，仅 MIPS / MIPSLE | 有条件 | `frpx-min-size-oz-linux-mipsle.tar.gz`、`frpx-min-size-oz_<version>_mipsel_24kc.ipk` |

变体 tar 统一为 `frpx-<variant>-<platform>.tar.gz`，默认短名仍是 `frpx-<platform>.tar.gz`。IPK 文件名是 `<package>_<version>_<arch>.ipk`：默认 `package=frpx`，变体为 `frpx-<variant>`。`min-size-oz` 只存在 `frpx-min-size-oz-linux-mipsle.tar.gz` 与 `frpx-min-size-oz-linux-mips.tar.gz`，其他架构没有对应的 tar 或 ipk。

怎么选：

- 想沿用原行为、原脚本和短文件名：选 `release`。
- 更在意吞吐与延迟、空间相对宽裕：试 `performance`。它不做 UPX，没有启动解压开销。
- 闪存或安装包空间紧，愿意尝试体积优先：ARMv7、ARMv8、OpenWrt x86_64 与 MIPS 都可选 `min-size`。
- 仅 MIPS / MIPSLE：可再考虑 `min-size-oz`。它与 `min-size` 二选一，不保证一定更小或更快。

**注意**：新档位尚无 ARMv7 / ARMv8 / MIPS 真机性能或内存实测，不能保证比默认更小或更快。`min-size`、`min-size-oz` 降低了原热点包的优化级别，可能牺牲 AES-GCM、v1 CFB 等热点吞吐；`-Os`、`-Oz` 都不保证相对默认或彼此必然更小。

## UPX 与验证边界

只有 `min-size`、`min-size-oz` 会尝试 UPX；`performance` 与默认 `release` 不压缩。流水线固定使用 UPX 5.3.1（`amd64_linux`，下载后校验 SHA-256），以 `--best --lzma` 对 `frpx-server`、`frpx-client` **各自独立**判断：只有压缩成功、`upx -t` 通过且严格小于原字节才替换；压缩失败、超时、未变小或自检失败都保留原件。缺少 UPX 时脚本退出 2 且不改文件（流水线在压缩步骤前必装 UPX）；替换原文件失败退出 1。报告写在流水线的 `dist/upx-<variant>-<platform>.json` 并汇总到 Actions Step Summary，含每项的 `status`、压缩前后字节数与 SHA-256。

因此，**资产名带 `min-size` 不代表其中每个二进制都被压缩**；同一个档位可以一个二进制已压缩、另一个未压缩。脚本只做 `upx -t` 完整性校验，不运行压缩后的二进制，也没有真机性能/内存实测；压缩包 SHA-256 校验、`upx -t` 和真机验收是三件事。UPX 减少的是二进制在磁盘上的字节，启动时仍需解压，会增加启动 CPU/延迟，常驻内存（RSS）可能升高；tar.gz / IPK 已经压缩，下载体积不一定等比例缩小。`min-size` 未压缩的二进制仍是 `-Os` 产物，`min-size-oz` 未压缩的仍是 `-Oz` 产物；是否压缩、收益多少以实际报告为准。

`qemu-user`（例如 `qemu-mipsel-static -L <SDK sysroot>`）与 x86_64 的 OpenWrt rootfs 容器只提供仿真/冒烟验证：前者不覆盖路由器内核、procd、logd、opkg 与真实 CPU/内存，后者只覆盖 x86_64。已有 MIPS qemu 冒烟针对默认、未压缩的构建，不代表新档位或 UPX 产物已在真机验证。qemu 的 RSS、启动耗时和吞吐不能当作 MIPS / ARM 真机数据；上线前应在目标路由器上验证 procd 启停、TLS/转发、启动时间与内存。

## 安装

### tar.gz（安装器）

默认档使用原有短名：

```sh
sh install-openwrt.sh /path/to/dist
```

含变体的发布目录用 `FRPX_VARIANT` 选择档位（默认是 `default`）：

```sh
FRPX_VARIANT=performance sh install-openwrt.sh /path/to/dist
FRPX_VARIANT=min-size sh install-openwrt.sh /path/to/dist
FRPX_VARIANT=min-size-oz sh install-openwrt.sh /path/to/dist   # 仅 MIPS / MIPSLE
```

也可以直接传变体 tar 的路径，安装器按文件名自动识别档位：

```sh
sh install-openwrt.sh /path/to/frpx-min-size-linux-arm64.tar.gz
```

把 `SHA256SUMS` 或 `SHA256SUMS.txt`（两者都接受）与 tar.gz 放在同一目录，然后在路由器上安装。安装器会：

1. 读 `/etc/openwrt_release` 的 `DISTRIB_ARCH`，结合档位选择唯一对应的 tar.gz；认不出架构、档位未知、文件名与架构不符，或对非 MIPS 架构指定 `min-size-oz` 都会报错退出，不猜测。
2. 用同目录的 `SHA256SUMS` / `SHA256SUMS.txt` 校验包的 SHA-256；不匹配立即拒绝。
3. 替换 `/usr/bin/frpc`、`/usr/bin/frps`；`/etc/init.d` 脚本与示例配置只在不存在时写入，已有文件保留不覆盖。

tar 包名不带版本号，全部用连字符。v0.7.7 之前的下划线旧名（如 `frpx-linux_amd64.tar.gz`）只有默认档保留兼容，变体只用连字符。

### ipk

在路由器上安装对应架构的包，例如：

```sh
opkg install frpx_<version>_<arch>.ipk             # 默认档
opkg install frpx-min-size_<version>_<arch>.ipk    # 以 min-size 为例
```

各架构的 `<arch>` 与可用档位见上表。默认包名是 `frpx`；变体包名是 `frpx-performance`、`frpx-min-size`、`frpx-min-size-oz`。所有档位安装同一组二进制、init 脚本与配置路径，不能并存：变体 control 声明 `Provides: frpx`、`Conflicts: frpx`，与默认包及其他档位互斥。切换档位前先卸载当前档位包（默认 `frpx`，或对应 `frpx-<variant>`），再安装目标包；不要同时安装两个档位。

## 启用

```sh
/etc/init.d/frpc enable
/etc/init.d/frpc start
# 服务端同理 /etc/init.d/frps
```

改完配置用 `/etc/init.d/frpc reload`（走 `reload_config`）或直接 `restart`

## 目录说明

- `etc/init.d/frpc` `etc/init.d/frps`：procd 脚本 `USE_PROCD=1` + respawn 日志交给 logd
  启动前等 WAN 与系统时间就绪（路由器无 RTC 1970 年时间会破坏 TLS / OIDC）
- `etc/frp/frpc.toml` `etc/frp/frps.toml`：最小示例 不含任何默认代理 不暴露 SSH

## 几个刻意的设计

- **日志和 Store 默认不写 flash**：不配 `[log].to` 时日志走标准输出由 logd 存内存
  用 `logread -e frpc` 查看；动态代理的 `[store]` 默认不落盘。想持久化请指向
  U 盘等可写介质 并自行承担 flash 寿命代价（示例配置里有注释）
- **不自动开放防火墙**：`frps` 的 `bind_port`（默认 7000）需要手动放行
  用 fw4 / nftables 在 `/etc/config/firewall` 加 rule 见 `etc/init.d/frps` 顶部注释。
  面板端口不要对公网开放
- **不暴露 SSH**：示例配置里没有任何把 22 端口转发出去的代理

## 二进制口径

- 所有档位、tar 与 ipk 内的二进制都叫 `frps` / `frpc`（由 Cargo 产物 `frpx-server` / `frpx-client` 改名而来）。档位只改编译优化与是否 UPX，不改命令行、配置和线协议；`frpc -v` / `frps -v` 仍输出裸 `0.72.1`，线协议魔术字与版本串与官方 0.72.1 互通不退化。
- 五个 Linux 目标都是 musl，但 **musl 不等于全静态**：ARMv7 只适用于带 VFP / NEON 的硬浮点目标，不能用于软浮点 ARM；x86_64 / ARMv7 / ARMv8 由 `cross` 构建，MIPS / MIPSLE 由 OpenWrt SDK 的 gcc 构建，当前默认产物是动态 musl PIE，依赖设备上匹配的 `/lib/ld-musl-<arch>-sf.so.1` 加载器。其他目标是否静态、是否 PIE，以未压缩产物的 `file` / `readelf -l` 为准；不要把一个架构的链接方式套到另一个上。
- UPX 会改变外部形态，压缩后 `file`、`ldd` 等输出可能只反映解压 stub，格式与链接检查应在压缩前做；压缩后只做 `upx -t` 完整性验证，运行兼容性仍以目标设备为准。

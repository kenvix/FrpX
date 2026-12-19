# 质量保障与安全门

> 这份文件收纳 README 里放不下的质量细节。README 只留一句话概述 + 指向这里。
>
> 对应版本：**v0.7.11** · 最后核对：2026-12-19

---

## 一、本地三道门

提交前依次跑：

```bash
cargo fmt --all -- --check                 # 格式
cargo clippy --workspace --all-targets -- -D warnings   # 静态检查，当前 0 告警
cargo test --workspace                     # 2970 个测试通过
```

三项全绿才算过。CI 上跑的是同一组命令，参数一致，不存在"本地过了 CI 不过"。

---

## 二、测试分布（v0.7.11，Round 32 实测）

`cargo test --workspace` 实测输出：

| 目标 | 通过 | 忽略 |
|---|---|---|
| `nfrp-client` 单元测试 | 536 |  |
| `nfrp-client` 开机自启端到端（真进程） | 2 |  |
| `nfrp-client` 管理 API/资产/stop 契约 | 3 |  |
| `nfrp-client` HTTP Upgrade 传输端到端 | 1 |  |
| `nfrp-client` KCP 默认 TLS 互操作 | 3 |  |
| `nfrp-client` NatHoleSid SNI 容忍 | 1 |  |
| `nfrp-client` 官方 frps WebSocket 互操作 | 1 |  |
| `nfrp-client` OIDC tokenSource | 4 |  |
| `nfrp-client` proxyURL 环境变量回落 | 1 |  |
| `nfrp-client` reload 证书刷新端到端 | 1 |  |
| `nfrp-client` 官方 store 兼容互操作 | 1 |  |
| `nfrp-client` tokenSource exec 大管道排空 | 2 |  |
| `nfrp-client` verify 官方配置校验 | 2 |  |
| `nfrp-client` Windows 调试栈溢出端到端 | 1 |  |
| `nfrp-client` verify tokenSource/TokenSourceExec | 4 |  |
| `nfrp-client` WebSocket→TLS 顺序官方互操作 | 2 |  |
| `nfrp-client` Windows 服务 CLI | 18 |  |
| `nfrp-client` 网络启动失败重试（真进程） | 9 |  |
| `nfrp-common` 单元测试（lib） | 1110 | 5（3 Wintun 真机 + 2 手动微基准） |
| `nfrp-common` strict CLI 配置校验 | 7 |  |
| `nfrp-common` 整数型浮点配置 | 7 |  |
| `nfrp-common` serverPort 越界/负值配置 | 3 |  |
| `nfrp-common` 配置面 Round 29 回归 | 4 |  |
| `nfrp-common` 配置面 Round 30 回归 | 8 |  |
| `nfrp-common` HTTP relay 分配回归 | 1 |  |
| `nfrp-common` HTTP Upgrade 配置/握手 | 9 |  |
| `nfrp-common` kcp-go FEC 编解码 golden | 8 |  |
| `nfrp-common` 默认 relay 分配回归 | 1 |  |
| `nfrp-common` OIDC 空 sub 身份 | 5 |  |
| `nfrp-common` 集成测试（OIDC） | 14 |  |
| `nfrp-common` OIDC JWKS 轮换/同步刷新 | 14 |  |
| `nfrp-common` OIDC 空 sub 身份回显 | 6 |  |
| `nfrp-common` OIDC 信任库 parity | 5 |  |
| `nfrp-common` 线协议 golden（字节字面量） | 5 |  |
| `nfrp-common` 属性测试（proptest） | 6 |  |
| `nfrp-common` QUIC P-521 | 1 |  |
| `nfrp-common` QUIC transport 选项 | 4 |  |
| `nfrp-common` TLS P-521 | 5 |  |
| `nfrp-common` scoped IPv6 TLS | 1 |  |
| `nfrp-common` QUIC `tls.enable=false` 选项 | 2 |  |
| `nfrp-common` 负 keepalive 配置 | 3 |  |
| `nfrp-common` VNet frame cursor | 1 |  |
| `nfrp-common` Round 25 流截断区回归 | 3 |  |
| `nfrp-common` raw relay TLS tail flush | 2 |  |
| `nfrp-common` VirtualNet IPv6 配置 | 7 |  |
| `nfrp-common` Windows 服务/ACL 核心 | 26 |  |
| `nfrp-server` 单元测试（lib） | 867 | 1（手动微基准） |
| `nfrp-server` 单元测试（bin） | 55 |  |
| `nfrp-server` Round 28 admin API 字段/时间/编码 | 1 |  |
| `nfrp-server` CLI 退出码/持久参数 | 4 |  |
| `nfrp-server` tokenSource 检查 | 3 |  |
| `nfrp-server` 端到端集成测试（含 HTTP.sys 用例） | 68 |  |
| `nfrp-server` webServer/metricsServer HTTP.sys offload | 7 |  |
| `nfrp-server` HTTP.sys 优雅 drain | 2 |  |
| `nfrp-server` HTTP Upgrade 传输端到端 | 2 |  |
| `nfrp-server` HTTP.sys FFI 真实队列/101/URL 绑定 | 9 |  |
| `nfrp-server` KCP TLS 顺序与明文回退 | 3 |  |
| `nfrp-server` metricsServer Host 闸门 | 2 |  |
| `nfrp-server` 访客长名拒绝 | 4 |  |
| `nfrp-server` NLink 端到端 | 24 |  |
| `nfrp-server` QUIC 握手超时 | 1 |  |
| `nfrp-server` QUIC 并发流上限 | 2 |  |
| `nfrp-server` pprof/assetsDir 契约矩阵 | 1 |  |
| `nfrp-server` raw relay TLS tail flush 端到端 | 4 |  |
| `nfrp-server` 热重载需重启字段回归 | 4 |  |
| `nfrp-server` 热重载 CLI token 回归 | 5 |  |
| `nfrp-server` 热重载 tokenSource 回归 | 4 |  |
| `nfrp-server` 优雅关闭在途连接 drain | 5 |  |
| `nfrp-server` vhost absolute-form parity | 10 |  |
| `nfrp-server` WebSocket→TLS 顺序 | 2 |  |
| `nfrp-server` Windows 服务 CLI | 18 |  |
| `nfrp-server` Windows 服务暂停门闩 | 1 |  |
| 文档测试（common） | 2 | 5 |
| 文档测试（server） | 0 | 5 |
| **合计** | **2970** | **16**（Windows）/ **13**（Linux） |

<!-- test-ignored: windows=16 linux=13 -->

**关于 ignored 数**：Windows 的 16 条 = 3 条**需要管理员权限与 `wintun.dll`** 的
Wintun 设备测试（所在模块是 `#![cfg(target_os = "windows")]`，Linux 根本不编译）
+ 3 条手动微基准（`server` 的 `bench_vhost_lookup`，`--release --ignored --nocapture`；
  `common` 的 `微基准_批量拆帧_游标与_take_frame` 与 `微基准_定长中继_scratch_与_take`）
+ 10 条文档示例里明确标注 `ignore` 的代码块；Linux 只有后两类共 13 条（不是失败/
被跳过的问题测试）。Wintun 真机测试在有权限的环境里可以用 `cargo test -- --ignored`
单独跑。

**数字对不上时以 `cargo test` 输出为准** —— 这张表是人手抄的，会漂移。

---

## 三、测试覆盖了什么

不只是单元测试，以下几类是有实际抓包/真栈参与的：

| 类型 | 说明 |
|---|---|
| 真实 QUIC 栈握手 | 起真 `quinn` endpoint，不是 mock |
| 端到端集成 | 真 frps + 真 frpc + 真内网回显服务 |
| 官方密文解密回归 | 用官方 frpc/frps 真实抓下来的密文做解密断言 |
| NLink 逐项覆盖 | `server/tests/nlink_e2e.rs` 的 16 条用例一一对应 8 项能力 |
| 打包产物核对 | 包内二进制与源产物逐个 sha256 比对 |

---

## 三之二、值得记住的修复

有些缺陷不值得单独写一篇文档，但"为什么代码长成这样"必须留个记号，
否则将来有人会"顺手简化"掉关键的几行。

| 版本 | 缺陷 | 关键点 |
|---|---|---|
| **0.7.7** | SSH 网关 token 认证**永远失败** | `--token` 是用户在 SSH 命令行给的**原始 token**，代码却拿去比对 `auth_key(token, ts)` 派生值（复用了 `verify_login`）。加到 CI 的 `e2e_ssh_gateway.py` 一跑就暴露：任何正确 token 都被拒。修法：新增 `verify_raw_token` 做常量时间原始值比较；OIDC 模式明确拒绝 `--token` 并提示用 authorizedKeysFile |
| **0.7.7** | OIDC 部署下**所有工作连接被拒** | 工作连接固定发 `auth_key(token, ts)`，而 OIDC 分支要解析 JWT ⇒ 报「不是合法的 JWT（应当有 3 段，实际 1 段）」。表现为控制连接登录成功、面板显示已注册，但一条隧道都用不了。修法：`Credential::wire_value(ts)` 决定线上形态，`ServerLink` 持有 `token_source`，每条工作连接现取 |
| **0.7.4** | 限流转发在半关闭后不释放工作连接 | `relay_throttled` 原先用 `try_join!` 等两个方向都结束。客户端只关一个方向时，另一侧的 `read()` 一直挂着，`try_join!` 永不返回 ⇒ 工作连接与 fd 泄漏。修法：`copy_throttled` 读到 EOF 后**主动 shutdown 写端**，对端收到 FIN 也会读到 EOF。测试 `限流转发在半关闭后必须返回释放连接`，用 `timeout` 包住，回归时 2 秒失败而不是挂死 |
| **0.7.4** | `ResumeCommit` 分片上限按"片数"限不合理 | 0.7.2 写死"最多 64 片"（≈512 KiB）。改成按**字节预算**（8 MiB），片数由预算推出。额外加了一道"累计字节"检查——片数合法但每片塞满时仍可能超预算 |
| **0.7.4** | HTTP vhost CONNECT 的早期数据被丢掉 | 客户端没等 200 就把隧道数据发来时，`read_head` 已把字节预读进 `HttpIo` 缓冲；随后直接对底层流做 `relay_between` 会跳过缓冲。修法：CONNECT 分支先 `take_buffered()` 补写上游，再用 `PrefixedStream` 把工作连接预读字节补回下游。带正 `Content-Length` 或 `Transfer-Encoding` 的 CONNECT 按官方口径回 400 |
| **0.7.4** | VNet 重连后旧地址/旧路由残留，连续失败重试无上限 | `ip addr replace` / `New-NetIPAddress` 换 IP 时会留下旧地址和旧直连路由；改为显式删除旧地址。连续失败改为指数退避并封顶 300 秒，同时把超大失败计数限制在安全移位范围内，避免溢出成 0 后疯狂重试；并为每次登记分配代次，旧 `JoinGuard` 晚到的 Drop 只能跳过，不能删新连接的路由 |
| **0.7.3** | NatHole 的六个 mode 分支只测了一个 | 补 `mode_选择的六个分支与官方一致`，把六种 `(easy, hard, regular)` 组合的首选 mode 全钉死。之前只测 `easy==2` 那一支，其余写错不会被发现 |
| **0.7.2** | 续传是 bearer 会话（`user + client_id + session_id`） | 三个值都是**标识**不是凭证。加一次性令牌（HMAC 绑定四项 + 用一次就作废）。但明文链路上仍可被抢先消费——`transport.tls.force = true` 才是根治 |
| **0.7.2** | `ResumeCommit` 超 8 KiB 静默降级 | 名单装不下时客户端只能拒发，对账能力退化成 10 秒宽限期。改自动分片，单帧时线上格式不变 |
| **0.7.1** | 续传只恢复"名单"，没恢复监听器 | 之前续传回 `ok=1` 但端口没保留，等于重连。改成保留同一份 `ClientState`（监听器 / 端口 / vhost / visitor 全在） |
| **0.7.0** | HTTP 插件在 Linux 上偶发挂起 | `HttpIo::fill()` 改用 `read_buf` 直接写自有缓冲——`select!` 取消 future 时，局部数组里的字节会跟着消失 |

---

## 四、CI

`.github/workflows/ci.yml` 在每次 push / PR 上跑：

1. `fmt --check` + `clippy -D warnings`
2. Linux / Windows / macOS 三系统全量测试
3. 三个 musl 目标的交叉构建
4. 端到端冒烟，含四个真二进制 e2e：
   `e2e_vhost_crypto.py`（加密压缩矩阵）、`e2e_ssh_gateway.py`（SSH 网关数据面）、
   `e2e_oidc.py`（自建 IdP + RS256 验签）、
   `e2e_interop_reverse.py`（官方 frps 0.72.1 + nfrp frpc，tcp / http）
5. 文档生成物漂移拦截：`sync_nlink_doc.py --check`
6. 文档数字一致性：`check-docs-consistency.py --test-output`（读 test job 报告，
   不重跑测试；版本号 + 真实测试总数 + 按平台的 ignored 数）
7. MSRV 门：用 1.89.0 工具链 `cargo build --workspace`
8. fuzz 冒烟：6 个 `cargo-fuzz` target 各跑 60 秒，崩溃产物作为 artifact
9. 供应链基线：`cargo vet --locked`（`supply-chain/` 与 `Cargo.lock` 必须同步；
   exemption 过期或新依赖没有覆盖时直接红灯）
10. 依赖告警门禁：`cargo audit --deny warnings --ignore RUSTSEC-2026-0543`
    （`rustsec/audit-check` 只对 vulnerability 判红，warning 由这一步显式拦截；
    唯一放行的是 chrono 的无修复 unmaintained 告警）

`e2e_nathole_netns.py` 需要 root 与 iproute2/iptables，**不进 CI**，手动跑。

**第三方 GitHub Action 全部 pin 到 commit SHA**（不用浮动 tag，避免上游被投毒）。
cosign 签名失败即红灯，不会"警告后继续"。

---

## 五、依赖安全：做到哪一步，把措辞说准

这一节刻意写得很啰嗦，因为这类描述最容易被读成比实际更强的承诺。

| 工具 | 实际管什么 | 当前状态 |
|---|---|---|
| `cargo audit` | 与**已公开的 RUSTSEC 公告**做比对 | **0 条 vulnerability、1 条 allowed warning**（`chrono 0.4.45` unmaintained，RUSTSEC-2026-0543，上游无修复版本；371 个 lockfile 包 / 367 个外部依赖；cargo-audit 0.23.0 / RustSec DB 2026-12-17） |
| `cargo deny` | 许可证、来源、重复依赖 | 通过 |
| `cargo vet` | 人工审计记录 | **370 条 exemption（config 371 条条目）；`cargo vet --locked` 通过** |

**关键澄清**：`cargo vet` 的 370 条 exemption 的意思是「**暂时接受、未经人工审计**」，
**不等于"依赖经过人工审计"**。本仓库任何地方都不该被读成后者。
`Cargo.lock` 共 371 个包（367 外部 + 3 个 NFRP crate + 1 个 vendored `rustls`）；
`supply-chain/config.toml` 有 371 条 exemption 条目，其中 `rustls` 是本地 path crate，
不计入 cargo-vet 的 370 条 exemption。CI 的 `cargo vet --locked` 会在 store 与
lockfile 不同步时直接红灯。

**`cargo audit` 的 exit 0 只表示"没有 vulnerability"**：`unmaintained` / `unsound`
的 warning 默认只打印、不改变退出码（`rustix 1.1.5` 的 unsound
RUSTSEC-2026-0486 就曾在 exit 0 下被漏掉；锁文件已升到 1.1.6）。CI 因此另外跑
`cargo audit --deny warnings --ignore RUSTSEC-2026-0543`，把 warning 当失败；当前
唯一放行的是 `chrono 0.4.45` 的无修复 unmaintained 告警（经 `russh-util` 进入
SSH 网关的依赖图）。将来出现新的 warning 会直接红灯，必须升级消除，或带理由加进
`--ignore` 并同步更新本节。

`cargo audit` 的 "0 条 vulnerability" 也不等于"没有漏洞"——它只能发现**已经公开
并收录**的公告。

---

## 六、发布产物校验

每次发版必须过这几道：

```bash
# 打三平台包（包内统一命名 frps / frpc，附示例配置与 README）
# `@release` = `cargo metadata` 认定的 target_directory + /release，
# 不要写死 `target/release`：本机构建目录可能被挪到别的盘。
python scripts/release.py pack \
  --target windows_amd64:@release \
  --target linux_amd64:/path/to/amd64 \
  --target linux_arm64:/path/to/arm64 \
  --target linux_arm_hf:/path/to/armhf \
  --target linux_mipsle:/path/to/mipsel \
  --target linux_mips:/path/to/mips \
  --out dist/release

# 源码包（可复现：同一个树打两次字节一致，脚本自己验）
python scripts/make_src_tarball.py

# 生成校验和 + Ed25519 分离签名
python scripts/release.py checksum --dir dist/release --sign \
    --key dist/keys/release.key --pub dist/keys/release.pub

# 本地验签 + 校验
python scripts/release.py verify --dir dist/release

# 发版闸门：本地 dist/release 与 GitHub Release 资产一一对应
python scripts/verify_dist_matches_release.py --check-android
```

`pack` 打完包会**自动解包自检**：包内 `frps` / `frpc` 与源产物逐个 sha256 比对，
不一致直接非零退出。最后那道闸门核对**资产名称 + sha256 全部一致**，任何一侧
多了少了都会红。

`release.py` 不依赖第三方 Python 包，也不依赖 Rust 工具链。签名缺失或失败会
**非零退出**；确实要发未签名制品需显式加 `--allow-unsigned`。

### 签名密钥

Ed25519，公钥指纹 `763896b5d759c6cbe1f208c3c35c9f71`，历次发布用同一把，可以连续验签。

### 跨平台构建要点

**Linux amd64**：在 Linux 机器上原生 `cargo build --release`，产物是 glibc 动态链接。

**Linux arm64**：用 `aarch64-linux-gnu-gcc` 交叉编译，并加
`RUSTFLAGS="-C target-feature=+crt-static"` 得到全静态、无 glibc 依赖的二进制。
`aws-lc-rs`（`aws-lc-sys`）需要 C/C++ 工具链（非 FIPS 构建不需要 CMake），交叉时
**必须**同时指明两个变量：

```bash
export CC_aarch64_unknown_linux_gnu=aarch64-linux-gnu-gcc
export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER=aarch64-linux-gnu-gcc
```

> 漏掉 `CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER` 会退到主机链接器，
> 报 `rust-lld: error: --fix-cortex-a53-843419 is only supported on AArch64` ——
> 这个报错看着像架构问题，实际是链接器选错了。

**内存**：fat LTO（`lto=true, codegen-units=1`）的单次链接峰值约 1.34 GB。
在 1.8 GB 内存的机器上会被 OOM 杀掉（`signal: 9, SIGKILL`），`-j 1` 也救不了
——因为它是**单次链接**就要这么多，不是并发导致的。两种情况下的对策：
机器内存 ≥ 2.5 GB 用默认 fat LTO；不够就设 `CARGO_PROFILE_RELEASE_LTO=thin`
（产物约大 20%，功能一致）。

**Android**：先编出两个 target，再交给 `pack_android.py`：

```bash
NDK=/path/to/android-ndk
BIN=$NDK/toolchains/llvm/prebuilt/linux-x86_64/bin   # Windows 上是 windows-x86_64
export CC_aarch64_linux_android=$BIN/aarch64-linux-android26-clang
export AR_aarch64_linux_android=$BIN/llvm-ar
export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER=$CC_aarch64_linux_android
export CC_x86_64_linux_android=$BIN/x86_64-linux-android26-clang
export AR_x86_64_linux_android=$BIN/llvm-ar
export CARGO_TARGET_X86_64_LINUX_ANDROID_LINKER=$CC_x86_64_linux_android

cargo build --release --target aarch64-linux-android -p nfrp-server -p nfrp-client
cargo build --release --target x86_64-linux-android  -p nfrp-server -p nfrp-client
python scripts/pack_android.py
```

包名里的 `26` 是 `minSdk 26`；用别的 API 级别就把文件名后缀一起改掉。

### 为什么这些闸门是必须的

历史上有过两次真实事故：

- **v0.5.6 安卓包**打进了上一版的二进制；
- **8.0 MB 异常包**（正常 4 MB 左右，多出的是没被清掉的调试产物）。

两次都是"包名和版本号都对，但里面的东西不对"。所以现在的原则是：
**不信任文件名和 Cargo.toml 里的版本号，只信任二进制本身**。

---

## 七、性能基准与 I/O 模型

> 下面的数字都绑定「某台主机 + 某个负载 + 某组构建选项」；它们不是 WAN 吞吐
> 保证，也不是 CI 门禁。仓库目前没有性能 CI job。引用时请连同条件一起引用。

### 内存：3.5 MB 是空载值，不是 100 条隧道的值

round-11 在单台 Windows 11 + WSL2 Ubuntu 22.04.5 主机（AMD Ryzen 9 7945HX，
32 逻辑 CPU，内核 `4.4.0-26100-Microsoft`；4 CPU 行用 `taskset -c 0-3` +
`TOKIO_WORKER_THREADS=4` + `GOMAXPROCS=4`）上，用 `scripts/bench_mem.py` 对
HEAD `493e35d` 的 release 构建实测（官方 0.72.1，VmRSS 中位数）：

| 场景 | nfrp-server VmRSS | 官方 frps 0.72.1 VmRSS | 比值 |
|---|---:|---:|---:|
| 空载（无客户端） | 3,528 KiB（3.45 MiB） | 18,012 KiB（17.6 MiB） | 5.1× |
| 客户端已登录，0 条隧道（32 逻辑 CPU） | 4,704 KiB | 19,168 KiB | 4.1× |
| 100 条隧道（32 逻辑 CPU） | 11,748 KiB（11.5 MiB） | 24,892 KiB（24.3 MiB） | 2.1× |
| 客户端已登录，0 条隧道（4 CPU 固定） | 4,248 KiB | 17,792 KiB | 4.2× |
| 100 条隧道（4 CPU 固定） | 7,620 KiB（7.4 MiB） | 21,696 KiB（21.2 MiB） | 2.8× |
| 1000 条隧道（4 CPU 固定，单次） | 8,032 KiB | 33,320 KiB（32.5 MiB） | 4.1× |

* 官方对照臂是**官方 frps 0.72.1 + 本仓库 nfrp-client**（`bench_mem.py` 的方式），
  不是官方 frpc 配对；官方空载 18,012 KiB 是 5 次采样中位数。
* `bench_mem.py` 探测完每个 `remote_port` 后立即关闭连接，所以这些是稳态会话表
  开销，**不含正在传输的连接**。3.5 MB 只在空载（连客户端都没有）时复现：
  3,528 KiB = 3.45 MiB。
* 活跃转发另算：4 CPU 下 10→100 条持续持有 128 KiB 回显的 TCP 转发，nfrp
  每连接增加 224–244 KiB（两轮 244.0 / 224.4），官方 219.3 / 206.0；100 条
  活跃连接时 nfrp 服务端约 27–29 MiB，与 `2 × 128 KiB` relay buffer 的量级一致。
* 旧文案「同负载下 3.5 MB vs 28.8–31.8 MB」把空载 nfrp 与更重负载的官方数字
  放在一起；同机官方 0.72.1 在 N=1000 时是 32.5 MiB。各负载点实测差距是
  **2.1–5.1 倍，不是数量级**。
* round-12 在更新构建（`ac1a0ca`，WSL2）上复跑同一脚本：空载 3,504 KiB、
  N=100 32-CPU 11,176 KiB、4-CPU 7,132 KiB、0 隧道 4,752 / 4,300 KiB；同机
  官方在噪声内。量级与上表一致，比值 2.3–5.2 倍；N=1000 与活跃转发未重跑。

### 吞吐：回环基线

`scripts/bench_relay.py` 在回环上测一条 TCP 代理的端到端 goodput（Python 对端 /
后端，计时只含传输阶段；`--direction up` 或 `down`）。round-11 的 4 CPU WSL2
审计（默认 tcpMux、TCP 代理、256 MiB、3 次）为：nfrp 77.7 / 98.8 / 87.8 →
中位数 **87.8 MiB/s**；官方 frps+frpc 0.72.1 92.0 / 85.3 / 66.8 → **85.3 MiB/s**。
round-12 没有重跑这一组（存储日志仍支持该结果）。这是同机基线，不是通用吞吐
保证；旧源码注释里的 1.6 Gbps / 530 Mbps 等绝对数字属于没有保留原始记录的轶事
（见下）。

同一脚本在 **Windows 11 本机**（AMD Ryzen 9 7945HX，32 逻辑 CPU，Python 3.12.2，
release 构建自 `77a59a3`，128 MiB / 单流 / MiB/s）上的加密数据面 profile 对比。
round-11 单批中位数是 tcpMux 开 59.2 / 54.8 / 69.8 / 69.2、关 46.0 / 54.2 /
63.5 / 62.7（z / 包级 3 / 全局 3 / 官方）。round-12 用同一批二进制复跑，并做了
4 轮交错（每轮轮换 profile 顺序；每格 10 个样本，官方 6 个），合并中位数：

| 模式 | z+LTO | 包级 opt-level 3 | 全局 opt-level 3 | 官方 0.72.1\* |
|---|---:|---:|---:|---:|
| 加密，tcpMux 开 | 56.37 | 54.88 | 61.34 | 69.09 |
| 加密，tcpMux 关 | 54.64 | 53.47 | 63.72 | 68.51 |

\* 官方列是两批共 n=6 的合并中位数（round-11 的 69.15 / 62.72 与 round-12 的
56.10 / 72.94）；同轮 `--official-bin-dir` 的 nfrp 臂是包级 3，合并中位数
57.23 / 55.89。官方臂波动很大：仅跨一批 69.2→56.1（tcpMux 开）、
62.7→72.9（关）；明文更甚（官方明文 tcpMux 开：round-11 60.9–115.9，
round-12 54.0–128.2）。**不要把单个官方点或单批中位数当精确基线。**

按 10 样本合并中位数：**包级 3 相对 z 是 −2.6%（tcpMux 开）/ −2.2%（关）**，
在 v1 加密端到端上属噪声内（round-12 单批复跑：关 52.7 vs 55.6、开 58.5 vs
56.6；4 轮交错：开 +3.2% / 关 −3.6%）。**全局 3 相对 z 是 +8.8% / +16.6%**
（单批复跑：开 +8.9% / 关 +27.3%），方向稳定为正，但不是 round-11 单批的 18–38%。
相对 `493e35d` 的全新重建基线（49.7 / 38.0 MiB/s），当前 z 合并中位数
56.4 / 54.6 是 **+13.4% / +43.9%**；单个 59.2 / 46.0 批次噪声大，不能当固定值。
同机官方加密仍快于 nfrp（合并 nfrp 包级 3 57.23 / 55.89 vs 官方 69.09 / 68.51，
约 +21–23%），但不再是 2 倍。

round-11 明文批次里常被引用的 44.6 与 70.9 也要按原始数据读：
`pkg3-plain-mux` 那批三个样本是 [44.63, 40.46, 73.83]（中位数 44.63，三取二
低于 45），不是「偶尔一次」；70.9 是另一个 `official-plain-mux` 批里 **nfrp
臂**的值（nfrp 70.89，官方 94.19），44.6 那批没有同轮官方值。round-12 复测
`pkg3-plain-mux` 中位数 82.35（80.5–97.5），44.6 不具代表性。明文单批波动
极大（`z` 明文 tcpMux 开 28.5–75.5；官方明文 tcpMux 开 54.0–128.2，跨度
137%）：**单批中位数不能支持 <20% 的 profile 差异判断，要看合并/交错样本与
min–max**；官方对照也需更多重复与交错。

### release profile：为什么默认还是 z，但 nfrp-common 用 3

同一 probe 源码、同一主机、仅改 `opt-level`（LTO 开），内存内微基准。round-11
首测后，round-12 用同一批 probe 二进制顺序复测两轮（MiB/s，复测范围）：

| 路径（MiB/s） | z+LTO | 包级 3 | 全局 3 |
|---|---:|---:|---:|
| v1 CFB 加密 | 480.5–506.6 | 529.3–531.5 | 670.8–676.3 |
| v1 CFB 解密 | 492.2–508.5 | 507.1–507.7 | 676.0–679.4 |
| `ProxyStream` 仅加密 写 / 读 | 471.4–482.4 / 491.8–493.2 | 496.6–514.6 / 474.6–485.9 | 648.9–660.6 / 659.5–663.4 |
| `AeadWriter::seal` | 228.2–249.2 | 596.1–621.2 | 767.5–838.0 |
| raw AES-256-GCM | 268.4–283.5 | 393.2–409.2 | 2019.6–2023.9 |

round-11 首测的单次值（z / 包级 / 全局）：v1 CFB 加密 497.1 / 424.8 / 668.8、
解密 497.1 / 414.0 / 675.7；`ProxyStream` 写 469.3 / 520.5 / 622.1、读
470.2 / 506.5 / 652.1；`AeadWriter::seal` 236.1 / 591.7 / 744.2；raw
AES-256-GCM 273.5 / 401.2 / 2004.8。

* **AES-GCM / AEAD 的包级收益可复现**：`AeadWriter::seal` 236→596–621 MiB/s
  （约 2.5–2.6×），raw AES-256-GCM 273→393–409（+47%）；全局 3 的 raw GCM 约
  2020、seal 768–838。包级 3 的 v1 CFB 复测比 z 快约 6%（529–532 vs 480–507），
  round-11 的「424.8 / 414.0 低于 z」是单次噪声。
* **`ProxyStream` 的包级 +10% 没有稳定复现**：复测写 +3–7%、读反而略低于 z
  （474.6–485.9 vs 491.8–493.2）。它不再是包级 3 的主要依据。
* **端到端只测了 v1/CFB**：`scripts/bench_relay.py` 没有 `--protocol v2`；
  AES-GCM 路径的端到端尚未测。包级 3 的 v1 E2E 10 样本合并中位数相对 z 为
  −2.6% / −2.2%（噪声内）；它的定位是「体积代价小 + AEAD 微基准收益明确 +
  v1 E2E 持平」，不是 E2E 更快。
* 全局 3 的 v1 CFB 复测约为 z 的 1.3–1.4×，`ProxyStream` 约 1.3–1.4×，raw GCM
  约 7.3–7.5×；端到端加密相对 z 为 +8.8% / +16.6%（10 样本合并）。

release 二进制大小（Windows x86_64、相同 LTO / `codegen-units=1` / `panic=abort` /
`strip`）。round-11 在 rustc 1.92.0、HEAD `77a59a3` 上测过三档 profile：

| 配置 | nfrp-server | nfrp-client |
|---|---:|---:|
| z+LTO（原默认） | 5,770,752 B | 4,595,200 B |
| 包级 3（`nfrp-common` + 加密依赖） | 6,316,544 B（+9.5%） | 5,127,168 B（+11.6%） |
| 全局 3 | 9,232,384 B（+60.0%） | 6,797,312 B（+47.9%） |

当前发布 profile（z+LTO + 包级 3）在提交前 HEAD `7e88a13` 的干净 `git archive`
快照上重测（Windows x86_64、rustc 1.100.1、`cargo build --release --locked`；
2026-12-18，同一快照分别加/不加本轮 aws-lc-rs 统一补丁）：

| 配置 | nfrp-server | nfrp-client |
|---|---:|---:|
| 包级 3，统一前（rcgen/russh/OIDC 仍用 ring） | 7,268,864 B | 5,874,688 B |
| 包级 3，统一后（rcgen/russh/OIDC 复用 aws-lc-rs） | 6,909,952 B | 5,587,968 B |
| 差值 | −358,912 B（−4.94%） | −286,720 B（−4.88%） |

统一后二进制里 `ring-0.17` 标记 0 次（统一前 server / client 为 36 / 20 次），
`aws_lc_0_48` 两边均 9 次，`cargo tree --locked -i ring` 为空。统一后仍比上表
round-11 的包级 3 值大 593,408 B（+9.4%）/ 460,800 B（+9.0%），来自 aws-lc-rs
与当前 rustc，不是 ring 残留；z / 全局 3 两档没有在 1.100.1 上重测。

结论：round-11 的 profile 对比里，全局 3 的体积代价 +48–60%，v1 加密端到端相对 z
约 **+9–17%**（10 样本合并；单批复测 +8.9% / +27.3%），相对包级 3 约 +12–19%；
回环明文没有稳定收益。按「体积优先」的产品目标，保留 `opt-level="z"` 作为整体
默认，只给 `nfrp-common` 与 `aes` / `aes-gcm` / `ghash` / `polyval` / `ctr` /
`aead` / `universal-hash` / `snap` 设 `opt-level=3`（当时测得的体积 +9.5% /
+11.6%；依据是 AES-GCM 微基准，不是 v1 E2E）。如果更看重加密吞吐，可以把默认改成
`"3"` 并删掉包级表——按当时数据换来 v1 加密回环约 +9–17%（相对 z）与 raw GCM 约
7.3–7.5×，代价是 +48–60% 体积。再改 profile 或热点代码后请按上述方法重测。

### I/O 模型：默认 Tokio/mio；io_uring 是可选 Linux 裸 TCP 后端

* **Linux socket（默认）**：Tokio 的 I/O driver → mio epoll（`epoll_create1` /
  `epoll_wait` / `epoll_ctl`）。未启用 `tokio_unstable`，也不使用 Tokio 自带的
  `io-uring` feature（它只覆盖文件系统 I/O）。
* **Windows socket**：Tokio → mio 的 `CompletionPort` +
  `GetQueuedCompletionStatusEx`，socket 就绪由 AFD poll 的完成包通知。可以叫
  「IOCP-backed readiness」，但**不是项目自有 IOCP**，也没有 overlapped
  `WSARecv` / `WSASend`。
* **Linux io_uring（可选，默认关，round-12 `71f4061` 起）**：
  `common/src/io_uring_relay.rs` 用 `io-uring 0.7.17` 的低层 ring + 预注册固定
  缓冲 + `IORING_OP_READ_FIXED` / `WRITE_FIXED` + eventfd 通知（Tokio `AsyncFd`
  等待），只服务**两端都是裸 `TcpStream`** 的中继（允许隔着已消费前缀的
  `PrefixedStream` / `BoxStream`）。开关分两层：编译期
  `--features nfrp-common/io-uring`（Linux 专属可选依赖，默认关），运行期
  `NFRP_IO_URING=off|auto|require`（不设置即 Off；`1`/`on`/`true` 等价于
  `auto`；`require` 在安装失败时报错）。TLS / yamux / 加密 / 压缩 / 限流等
  包装层仍走 epoll。`auto` 只在**安装阶段**失败时回退 epoll（此时还没读走
  字节），运行期错误直接返回。另可设置 `NFRP_IO_URING_SPLICE=1`（默认关）启用
  `IORING_OP_SPLICE` 的 socket→pipe→socket 零拷贝路径；启动时 pipe 探针遇
  `EINVAL`/`ENOSYS`/`EOPNOTSUPP` 会在同一 ring 内回退固定缓冲 READ/WRITE。
  WSL2（内核 6.18）上做过真实 server+client e2e、strace 与 SHA-256 校验，
  WSL1（4.4）验证 `ENOSYS` → `auto` 回退；WSL2 回环中位数 epoll 131.6 vs
  uring-fixed 122.0 vs uring-rw 129.1 vs splice 约 116 MiB/s，**吞吐提升未定论**
  （噪声大、非裸机，splice 在 6.18 常经 io-wq）。微基准里 io_uring 的 read/write
  操作数明显更少，但端到端 strace 显示控制面和其他路径仍走 epoll，总 syscall
  数不一定下降。

  **Round 29 复测（HEAD `3e15eae`，WSL2 6.18，release，Idle）**：客户端默认
  `tls_enable=true` + `tcp_mux=true`，工作连接会套 TLS / yamux，**默认配置下
  io_uring 快路径不生效**；必须两端同时 `tls_enable=false` + `tcp_mux=false`，
  并编译 feature、设置 `NFRP_IO_URING=auto|require`，才会进入裸 `TcpStream` 分支。
  无 TLS / 无 mux 端到端中位数（3 次）：epoll 21.0 vs uring-fixed 17.9 vs
  uring-splice 21.3 MiB/s；`io_uring_relay_bench`（256 MiB × 5）：epoll 85.7 vs
  fixed 87.3 vs rw 60.5 vs splice 84.1 MiB/s。**吞吐没有可复现收益**，splice 的
  CPU 约 1.7×；WSL1 4.4 上 `auto` 实测 `ENOSYS`→epoll 回退成功（65.8 MiB/s），
  `require` 按预期失败。因此 release 仍不默认编译/开启 io_uring；CI 新增 feature
  编译与 `io_uring_relay` 单测，防止可选路径腐烂。
* **Windows Wintun**：不是 IOCP —— 专用阻塞线程 `WaitForMultipleObjectsEx` +
  字节预算 RX 队列（round-12 起为 4 MiB，旧版 256 槽）；满环时使用可复用
  `timeBeginPeriod(1)` 高精度 timer 重试。Wintun 只暴露 waitable event，没有 completion handle。
* **Linux TUN**：`AsyncFd` + 每包一次非阻塞 `read` / `write`，没有 io_uring、
  没有批量收包。
* **relay**：默认 `copy_bidirectional_with_sizes(..., 128 KiB, 128 KiB)`；每条
  活跃 relay 有 2 × 128 KiB 堆缓冲（Tokio `Box<[u8]>`），没有 pooling。只有
  开了 io_uring feature + `NFRP_IO_URING` 且两端为裸 TCP 时才走上面的固定缓冲
  后端。

### 复现

```bash
# 内存（仅 Linux，读 /proc/<pid>/status）。官方对照臂是官方 frps + nfrp-client。
python3 scripts/bench_mem.py --nfrp-bin-dir target/release --tunnels 0,100 --repeat 3
python3 scripts/bench_mem.py --nfrp-bin-dir target/release \
  --official-frps /path/to/frp_0.72.1_linux_amd64/frps --tunnels 0,100 --repeat 3

# 回环 TCP goodput（Windows / Linux）；--rss 仅 Linux，采样传输期间的 VmRSS。
# 注意：只测 v1/CFB，没有 --protocol v2。
python3 scripts/bench_relay.py --nfrp-bin-dir target/release
python3 scripts/bench_relay.py --nfrp-bin-dir target/release \
  --official-bin-dir /path/to/frp_0.72.1_linux_amd64
python3 scripts/bench_relay.py --nfrp-bin-dir target/release \
  --encrypt --no-tcp-mux --mib 128 --repeat 3 --json bench.json
python3 scripts/bench_relay.py --nfrp-bin-dir target/release \
  --streams 10 --mib 8 --rss

# 可选 Linux io_uring 裸 TCP 后端（默认关；需要 Linux + 支持 io_uring 的内核）。
cargo build --release -p nfrp-server -p nfrp-client --features nfrp-common/io-uring
NFRP_IO_URING=auto ./target/release/nfrp-server -c frps.toml
cargo run --release -p nfrp-common --example io_uring_relay_bench --features io-uring -- \
  --mib=256 --runs=5 --slots=2 --buf=131072
```

两个 bench 脚本都要求 release 二进制，都不是 CI 门禁。`bench_mem.py` 的官方
对照臂是官方 frps + nfrp-client；`bench_relay.py --official-bin-dir` 是官方
frps + frpc 配对，别混用两组数字。`io_uring_relay_bench` 只是示例程序，也
不是 CI 门禁。

---

## 八、发版前的人工核对清单

脚本能查的都查了，剩下这几条得人来看：

- [ ] `cargo test --workspace` 全绿，失败数为 0
- [ ] `cargo clippy --workspace --all-targets -- -D warnings` 0 告警
- [ ] 每个包里的二进制版本串与本次发版号一致（Windows 包直接跑 `-V` 验证）
- [ ] 发版闸门 `verify_dist_matches_release.py` 输出"完全一致"
- [ ] README 的版本徽章、文档站版本号、`Cargo.toml` 三处已同步
- [ ] 改过 relay / crypto / 发布配置时，按「性能基准与 I/O 模型」重跑并更新数字
- [ ] Release 说明里如实写了没做的事（不为了清单好看去勾）

# FrpX 质量与测试

## 一、构建与测试

在工作区根目录运行以下命令。

```text
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
```

## 二、Linux 测试分布

以下结果使用工作区的默认功能集。各操作系统还会运行相应的平台专用测试。

| 目标 | 通过 | 忽略 |
|---|---|---|
| 客户端单元测试 | 537 | 0 |
| 公共库单元测试 | 1120 | 7 |
| 服务端库单元测试 | 847 | 1 |
| 服务端命令行单元测试 | 49 | 0 |
| 集成测试 | 293 | 0 |
| 文档示例 | 2 | 10 |
| **合计** | **2848** | **18** |

<!-- test-ignored: windows=21 linux=18 -->

## 三、测试范围

| 功能 | 检查内容 |
| --- | --- |
| 端到端转发 | 启动 frps、frpc 和回显服务，核对经过隧道的实际数据 |
| QUIC | 使用 Quinn 端点完成握手和数据传输 |
| frp 兼容性 | 读取上游客户端和服务端生成的消息，核对编解码结果 |
| NLink | [端到端测试](server/tests/nlink_e2e.rs)覆盖协商、恢复和扩展能力 |
| WebSocket | 分段读取带掩码和不带掩码的数据，核对帧边界、控制帧、截断处理和 Pong 队列上限 |
| TCP 多路复用 | 分别检查客户端和服务端的保活超时、持续接收数据、关闭保活和并发流数量限制 |
| 访问者重连 | 检查等待控制会话的 15 秒超时，以及开始等待前或等待期间关闭通知通道时的退出行为 |
| 地址选择 | 核对单地址建连、多地址回退、共享超时及其余连接尝试的取消行为 |

### WebSocket 回环转发

使用 FrpX 1.4.5 的源码构建 frps 和 frpc，在 WSL2 中通过回环网络连接回显服务。使用 `transport.protocol = "websocket"`，分别开启和关闭 TLS 与 TCP 多路复用，组成四种配置。每种配置都测试短消息、双向传输 2 MiB 数据和并发传输 512 KiB 数据。共完成 60 次字节比对，发送和接收的数据均一致。

### 协议细节

- SSH 网关的 `verify_raw_token` 验证原始令牌。OIDC 模式的工作连接通过 `Credential::wire_value` 获取线上凭据。
- 限速转发在一个方向读到 EOF 后关闭对应的写端，另一个方向仍可交付剩余数据。HTTP CONNECT 在转发前保留双方已经读入缓冲区的数据。
- 会话恢复使用一次性令牌，保留监听端口、虚拟主机和访问者状态。`ResumeCommit` 的分片总量受 8 MiB 的字节预算限制。
- VNet 重新连接后更新本地地址和路由。重试间隔按指数增长，最长为 300 秒。NatHole 测试覆盖六种模式选择分支。

## 四、持续集成

[CI 工作流](.github/workflows/ci.yml)包含以下检查。

| 类别 | 范围 |
| --- | --- |
| 编译与代码检查 | Rustfmt、Clippy、关闭默认功能后的编译检查，以及 Rust 1.89.0 兼容性 |
| 测试 | 在 Linux、Windows 和 macOS 上执行工作区测试。Linux 另有发布模式集成测试、Miri 和模糊测试 |
| 跨平台构建 | Linux x64、ARM64 和 ARMv7 的 musl 构建、OpenWrt x86_64 容器测试，以及 MIPS 和 MIPSLE 的试验性构建 |
| 互操作性 | 虚拟主机、加密和压缩、SSH 网关、OIDC、上游 frp 互操作和故障恢复 |
| 文档 | 比较 NLink 生成结果，读取测试日志并核对文档中的版本、测试总数及各平台忽略的测试数 |
| 依赖 | 检查依赖公告及 `cargo vet` 记录，具体设置见下一节 |

可复用已成功完成的测试日志核对文档。以下示例使用 Linux 测试日志。

```text
python scripts/sync_nlink_doc.py --check
python scripts/check-docs-consistency.py --platform linux --test-output test-output.txt
```

## 五、依赖检查

| 工具 | 检查内容 |
| --- | --- |
| `cargo audit` | 按 `Cargo.lock` 中的版本查找 RustSec 已发布的公告 |
| `cargo deny` | 许可证、依赖来源及重复依赖 |
| `cargo vet` | 依赖版本是否有相应的审计或豁免记录 |

CI 将 `cargo audit` 的警告视为错误，针对 `chrono` 的 RUSTSEC-2026-0543 单独设置了例外。更新依赖时，请同时检查 [CI 配置](.github/workflows/ci.yml)和 [cargo vet 配置](supply-chain/config.toml)。`exemptions` 列出暂时接受、尚未完成人工审计的版本。

## 六、发布与安装包

[发布工作流](.github/workflows/release.yml)按目标平台构建。首个发布任务创建对应版本的 GitHub Release，后续任务把各自的安装包添加到同一版本。因此某个平台的文件可能稍晚出现。各平台的进度可在 [GitHub Actions](https://github.com/kenvix/FrpX/actions/workflows/release.yml) 中查看。

| 目标 | 构建方式 |
| --- | --- |
| Windows x64 | 使用 MSVC 工具链，发行包内为 `frps.exe` 和 `frpc.exe` |
| Linux x64、ARM64、ARMv7 | 使用 musl 目标。默认包和 `performance` 包共用 O3 构建结果 |
| MIPS、MIPSLE | 使用对应的 OpenWrt SDK 和字节序。核对目标设备的 musl 加载器和 IPK 架构 |
| Android ARM64、x64 | 使用 NDK，最低 API 级别为 26。ARM64 另提供小体积安装包 |
| Docker | 客户端和服务端分别发布镜像，使用对应架构的 Linux 默认包 |

[构建配置](docs/build-profiles.md)列出了不同架构的安装包、Cargo 配置、编译命令和输出路径。GitHub Release 的签名由 CI 使用 Cosign 生成。安装时用大写的 `-V` 核对程序版本，再按[升级与回退指南](docs/operations.md)检查服务和应用。

## 七、性能基准与 I/O 模型

本节按测试环境和负载列出测量结果。历史版本的内存占用、编译选项和吞吐量仅适用于对应的构建。当前安装包的配置见[构建配置](docs/build-profiles.md)。

### 服务端常驻内存

以下数据来自提交 `493e35d` 的发布构建。测试环境为 Windows 11 上的 Ubuntu 22.04.5，处理器为 AMD Ryzen 9 7945HX，共 32 个逻辑处理器。限制为 4 个逻辑处理器时，测试进程绑定到 CPU 0 至 3，`TOKIO_WORKER_THREADS` 和 `GOMAXPROCS` 均设为 4。

两组均使用 FrpX 客户端。表中列出服务端常驻内存的中位数和上游 frps 与 FrpX 的比值，单次测量另有标注。`bench_mem.py` 在采样前关闭测试连接，因此表中数据反映隧道注册后的内存占用。

| 场景 | frpx-server VmRSS | 官方 frps 0.72.1 VmRSS | 比值 |
|---|---:|---:|---:|
| 空载（无客户端） | 3,528 KiB（3.45 MiB） | 18,012 KiB（17.6 MiB） | 5.1× |
| 客户端已登录，0 条隧道（32 逻辑 CPU） | 4,704 KiB | 19,168 KiB | 4.1× |
| 100 条隧道（32 逻辑 CPU） | 11,748 KiB（11.5 MiB） | 24,892 KiB（24.3 MiB） | 2.1× |
| 客户端已登录，0 条隧道（4 CPU 固定） | 4,248 KiB | 17,792 KiB | 4.2× |
| 100 条隧道（4 CPU 固定） | 7,620 KiB（7.4 MiB） | 21,696 KiB（21.2 MiB） | 2.8× |
| 1000 条隧道（4 CPU 固定，单次） | 8,032 KiB | 33,320 KiB（32.5 MiB） | 4.1× |

在提交 `ac1a0ca` 上重复测量，空载为 3,504 KiB。注册 100 条隧道后，使用 32 个和 4 个逻辑处理器时分别为 11,176 KiB 和 7,132 KiB。

在另一组 4 个逻辑处理器的测试中，持续发送 128 KiB 回显数据的 TCP 连接从 10 条增加到 100 条。每增加一条活动连接，旧版 FrpX 服务端的 RSS 增加约 224 至 244 KiB。1.4.4 引入按需借用缓冲区的机制，空闲连接的测量结果见下文。

### 回环吞吐量

`scripts/bench_relay.py` 只对实际传输阶段计时。在 4 个逻辑处理器的 WSL2 环境中，使用默认 TCP 多路复用传输 256 MiB，三轮测得的吞吐量中位数分别为 FrpX 87.8 MiB/s、上游 frp 0.72.1 85.3 MiB/s。

下表记录 Windows 11 x64 上的加密 TCP 回环测试。使用 Ryzen 9 7945HX、Python 3.12.2、提交 `77a59a3` 的发布构建，每次通过单条连接传输 128 MiB。三种 FrpX 配置交替运行，每种取 10 个样本，上游版本取 6 个样本。单位为 MiB/s，表中列出中位数。

| 模式 | z+LTO | 包级 opt-level 3 | 全局 opt-level 3 | 官方 0.72.1 |
|---|---:|---:|---:|---:|
| 加密，tcpMux 开 | 56.37 | 54.88 | 61.34 | 69.09 |
| 加密，tcpMux 关 | 54.64 | 53.47 | 63.72 | 68.51 |

相对于按体积优化的构建，全局 O3 在开启和关闭 TCP 多路复用时的吞吐量中位数分别提高 8.8% 和 16.6%。这些数据来自 v1 协议的 CFB 加密转发。独立的 AES-GCM 运算测试见下表。

### 编译优化级别的历史对比

下表比较三种构建配置。三组都启用 LTO，仅调整优化等级。“包级 3”指主程序按体积优化，`frpx-common` 和部分加密依赖使用 O3。表中数据为同一台主机上两轮内存测试的范围。

| 路径（MiB/s） | z+LTO | 包级 3 | 全局 3 |
|---|---:|---:|---:|
| v1 CFB 加密 | 480.5–506.6 | 529.3–531.5 | 670.8–676.3 |
| v1 CFB 解密 | 492.2–508.5 | 507.1–507.7 | 676.0–679.4 |
| `ProxyStream` 仅加密 写 / 读 | 471.4–482.4 / 491.8–493.2 | 496.6–514.6 / 474.6–485.9 | 648.9–660.6 / 659.5–663.4 |
| `AeadWriter::seal` | 228.2–249.2 | 596.1–621.2 | 767.5–838.0 |
| raw AES-256-GCM | 268.4–283.5 | 393.2–409.2 | 2019.6–2023.9 |

在相同的 LTO、`codegen-units=1`、`panic=abort` 和符号剥离设置下，Windows x64 的程序大小如下。该组测试使用 rustc 1.92.0 和提交 `77a59a3`。

| 配置 | frpx-server | frpx-client |
|---|---:|---:|
| z+LTO（原默认） | 5,770,752 B | 4,595,200 B |
| 包级 3（`frpx-common` + 加密依赖） | 6,316,544 B（+9.5%） | 5,127,168 B（+11.6%） |
| 全局 3 | 9,232,384 B（+60.0%） | 6,797,312 B（+47.9%） |

2026 年 12 月 18 日在 Windows x64 上使用 rustc 1.100.1 和提交 `7e88a13`，比较了采用包级 O3 时各个依赖共用 aws-lc-rs 前后的程序大小。

| 配置 | frpx-server | frpx-client |
|---|---:|---:|
| 包级 3，统一前（rcgen/russh/OIDC 仍用 ring） | 7,268,864 B | 5,874,688 B |
| 包级 3，统一后（rcgen/russh/OIDC 复用 aws-lc-rs） | 6,909,952 B | 5,587,968 B |
| 差值 | −358,912 B（−4.94%） | −286,720 B（−4.88%） |

### FrpX 1.4.5 客户端建立连接

客户端直接连接 frps 时，将现有配置的引用传给连接函数。只有一个候选地址时，当前任务直接建立连接。多个地址共用超时时间，一个地址连接成功后就取消其余尝试。

下表只统计传递一次配置所需的堆分配。测试环境为 WSL2、Ubuntu 22.04.5 x64、Rust 1.100.1，编译选项为 `opt-level=0`。从默认的 `ClientConfig` 创建配置，关闭 TLS，添加指定数量的 TCP 代理。代理名称使用 `tcp-0000` 等格式，本地地址为 `127.0.0.1:22`，远端端口从 6000 起依次递增。每组重复三次，结果一致。

| 代理数量 | 1.4.4 分配次数 | 1.4.4 申请字节数 | 1.4.5 分配次数 | 1.4.5 申请字节数 |
| ---: | ---: | ---: | ---: | ---: |
| 0 | 12 | 2,170 | 0 | 0 |
| 100 | 313 | 98,870 | 0 | 0 |
| 1,000 | 3,013 | 969,170 | 0 | 0 |

计数器只在执行 `Arc::new(cfg.clone())` 或向闭包传递配置引用时开启，累计成功的 `alloc`、`alloc_zeroed` 和 `realloc` 请求。数据不包含配置构造、域名解析、建立套接字和 TLS 握手。申请字节数是累计值，进程常驻内存另行测量。

### FrpX 1.4.5 WebSocket 接收

在 WSL2 的 Ubuntu 22.04 x64 中，用 Rust 1.100.1 的发布配置编译，处理器为 Ryzen 9 7945HX。内存流每次最多提供 16 KiB，调用方的缓冲区为 64 KiB。各版本交替运行五轮，表中列出中位数。计时从读取帧开始，到交付全部载荷结束，不计入测试数据的生成、输出缓冲区的创建或结果检查。

#### 独立读取一帧

每轮分别读取 200 个 64 KiB 帧、16 个 1 MiB 帧和 4 个 4 MiB 帧。每帧使用新的接收流。下表中的容量是 `WsStream::raw` 的最大容量，不含调用方缓冲区、TLS 和发送队列。

| 帧载荷 | 1.4.4 接收缓冲区峰值 | 1.4.5 接收缓冲区峰值 |
| ---: | ---: | ---: |
| 64 KiB | 128 KiB | 16 KiB |
| 1 MiB | 2 MiB | 16 KiB |
| 4 MiB | 8 MiB | 16 KiB |

对于带掩码的 64 KiB 帧，1.4.4 在交付首批载荷前读取了 65,550 字节，1.4.5 读取了 16,384 字节。实际使用时，只要帧头完整且已有载荷到达，就可以开始交付数据，无需等待预读缓冲区填满。

#### 在同一连接上连续读取

每轮通过同一个 `WsStream` 连续读取 128 个 64 KiB 帧，共 8 MiB 载荷。吞吐量按有效载荷计算。

| 帧类型 | 1.4.5 吞吐量（MiB/s） | 相比 1.4.4 | 每 MiB 底层读取次数 |
| --- | ---: | ---: | ---: |
| 不带掩码 | 7,567 | 约 +40% | 64.12 |
| 带掩码 | 6,764 | 约 +38% | 64.12 |

调用方平均分五次读完一个 64 KiB 帧。帧尾不足 4 KiB 时，接收端可同时预读下一帧的开头，避免为少量剩余字节单独读取底层流。这里测量的是内存流持续可读时的处理速度。实际转发还包括网络收发、加密和任务调度等开销。

### FrpX 1.4.5 TCP 多路复用

在 Windows 11 x64 上用 Rust 1.100.1 的发布模式编译 `TapStream::poll_read` 测试程序。处理器为 Ryzen 9 7945HX。底层流每次返回 1 字节或 `Pending`，每组轮询 1,000 万次。下表列出 11 组的中位数，单位为纳秒/次。

| 底层读取结果 | 保活 | 1.4.4 | 1.4.5 |
| --- | --- | ---: | ---: |
| 返回 1 字节 | 开启 | 28.70 | 28.45 |
| 返回 1 字节 | 关闭 | 29.52 | 2.71 |
| 等待数据 | 开启 | 3.01 | 2.55 |
| 等待数据 | 关闭 | 3.13 | 1.85 |

关闭保活后，读取 1 字节的耗时中位数减少 26.81 纳秒。启用保活时，两组成功读取的四分位区间重叠。测试仅计入读取操作和保活计时，不含套接字收发、TLS 或 yamux 协议处理。

### FrpX 1.4.4 转发性能

Windows x64，AMD Ryzen 9 7945HX。使用 `rustc -O` 独立编译测试程序，在同一台机器上各运行七轮，取中位数。表中吞吐量按输入字节数计算，单位为 MiB/s。测试只计入内存中的计算和写入，不含网络收发、TLS 或磁盘操作。

| 操作 | 输入长度 | 1.4.3 | 1.4.4 |
|---|---:|---:|---:|
| KCP 纠错编码，UDP 发送端使用的接口 | 1,400 字节 | 7,212 | 17,381 |
| WebSocket 原地解除掩码 | 1,400 字节 | 6,635 | 59,163 |
| WebSocket 写入带掩码的载荷 | 1,400 字节 | 3,057 | 37,204 |
| WebSocket 原地解除掩码 | 16,384 字节 | 6,718 | 63,341 |
| WebSocket 写入带掩码的载荷 | 16,384 字节 | 3,046 | 29,873 |

KCP 发送端通过 `encode_batch` 借用当前批次的数据。调用方若需独立持有所有数据报，可继续使用 `encode`，该接口在相同条件下测得 8,180 MiB/s。WebSocket 测试以逐字节异或为参照。

#### WebSocket 端到端传输

在 Windows 11 x64 本机回环上，开启 TLS 和 tcpMux，关闭代理层的额外加密与压缩。每次由后端发送 256 MiB，经 `frpc` 和 `frps` 交付给访问者。测试进程使用空闲优先级。预热后交替运行两个版本，记录 12 组配对结果。

| 客户端和服务端版本 | 吞吐量中位数（MiB/s） | 吞吐量四分位区间（MiB/s） | 两端合计 CPU 时间中位数（秒/GiB） |
|---|---:|---:|---:|
| 1.4.3 | 86.15 | 84.28 至 89.22 | 17.53 |
| 1.4.4 | 83.82 | 77.48 至 88.14 | 16.41 |

12 组中两个版本各有 6 组更快。逐组计算新版相对旧版的变化，吞吐量变化的中位数为 +1.06%。两端合计 CPU 时间的中位数减少约 6.4%。单次结果波动较大，未观察到稳定的吞吐量提升。交换新旧客户端和服务端后，另有 8 组交叉测试全部完成。

#### TCP 转发缓冲区

在 WSL2 Ubuntu 22.04 的转发测试中，512 个空闲转发方向按原方式预分配时共持有 64 MiB 缓冲区，按需借用时为 0。若每个方向都有尚未写完的数据，两种方式均持有 64 MiB。这里仅统计各方向持有的缓冲区。每个工作线程另缓存至多两块 128 KiB 的缓冲区。

在 QEMU 的 `qemu64` 和 `Conroe-v1` 两种 x64 处理器配置下，分别验证了 SSE2 环境中的通用实现和 SSSE3 实现。两种配置都未启用 AVX 或 SSE4.2。ARM64 使用 `qemu-aarch64` 验证 NEON 和 CRC 扩展。本机直接调用 AVX2 和 AVX-512BW 实现，逐字节比较运算结果。每种环境均通过 13 项 KCP 纠错测试和 2 项 Snappy 帧校验测试。

在仓库根目录执行以下命令，可分别测量纠错编码、掩码处理和转发缓冲区的使用情况。

```text
cargo test --release -p frpx-common --lib benchmark_fec_encoder_and_batch -- --ignored --nocapture
cargo test --release -p frpx-common --lib benchmark_mask_helpers_against_scalar_loops -- --ignored --nocapture
cargo test -p frpx-common --lib benchmark_relay_buffer_idle_memory_and_sustained_throughput -- --ignored --nocapture
```

### FrpX 1.4.3 运行时指令集测试

在支持 AVX2、AVX-512BW 和 SSE4.2 的 x86_64 主机上运行以下测试。每组测试取七轮中位数。KCP 测试覆盖全部 256 个纠错系数、非对齐内存和分片边界。Snappy 测试覆盖不同偏移和最长 64 KiB 的输入。

```text
cargo test --release -p frpx-common --lib benchmark_fec_simd_throughput -- --ignored --nocapture
cargo test --release -p frpx-common --lib throughput_portable_vs_dispatched -- --ignored --nocapture
```

在 AMD Ryzen 9 7945HX 和 Windows x64 上，使用 `rustc -O` 单独编译测试程序。下表列出七轮测试的吞吐量中位数，单位为 MiB/s。

| 测试 | 通用实现 | AVX2 | AVX-512BW | 自动选择 |
|---|---:|---:|---:|---:|
| KCP 纠错编码，1,400 字节 | 642 | 6,142 | 7,353 | 7,321 |
| Snappy 帧校验，1,400 字节 | 619.5 | — | — | 14,404.7 |
| Snappy 帧校验，65,536 字节 | 608.2 | — | — | 13,159.0 |

KCP 编码测试每轮调用 `FecEncoder::encode` 一万次，计入分片分配和释放，按输入报文的字节数计算吞吐量。Snappy 帧校验使用 SSE4.2。以上测量均在内存中进行，不包含网络收发。仓库中的 `benchmark_fec_simd_throughput` 单独测量纠错运算，范围小于完整编码测试。

### I/O 与内存管理

| 路径 | 实现 |
| --- | --- |
| Linux 套接字 | Tokio 通过 mio 使用 epoll |
| Windows 套接字 | mio 使用 IOCP 接收 AFD 的就绪通知 |
| Linux TUN | 通过 `AsyncFd` 执行非阻塞读写 |
| Windows Wintun | 专用线程等待接收事件，接收队列的字节预算为 4 MiB |
| TCP 双向转发 | 每个方向按需借用 128 KiB 缓冲区。没有待写数据时归还缓冲区，每个工作线程最多缓存两块 |
| WebSocket 和 WSS | 1.4.5 按帧头解析载荷长度，分段交付数据。单帧载荷上限为 16 MiB，预读窗口为 16 KiB |
| yamux | 1.4.5 在驱动任务中记录接收时间。将 `transport.tcpMuxKeepaliveInterval` 设为 `0` 时跳过接收计时，服务端仍检查没有活跃流的空闲会话 |

WebSocket 的预读窗口仅指接收端从底层流预读的数据。握手时已读入的数据、调用方的缓冲区、TLS 缓冲区和发送队列单独计算。当前帧还有数据尚未到达时，若剩余载荷和调用方的可写空间均不少于 4 KiB，接收端会直接读入调用方的缓冲区。较小的读取请求和不足 4 KiB 的帧尾共用预读窗口，下一帧的字节保留到解析其帧头时再处理。Ping、Pong 和 Close 始终按完整控制帧处理。

#### Linux 可选的 io_uring 后端

编译时启用 `--features frpx-common/io-uring`，并在运行时设置 `FRPX_IO_URING`。默认值为 `off`。`auto` 在初始化失败时回退到 epoll，`require` 则报告错误。一旦开始传输，运行时错误会直接返回。

只有两端都能直接取得 TCP 套接字的转发才使用此后端。TLS、yamux、加密、压缩和限速等路径继续使用 Tokio。默认开启 TLS 和 TCP 多路复用的工作连接也使用 Tokio。

[io_uring 实现](common/src/io_uring_relay.rs)使用固定缓冲区和 eventfd 通知。可选的 `FRPX_IO_URING_SPLICE=1` 通过管道执行 splice。不支持该操作时，初始化阶段可改用固定缓冲区读写。

在 WSL2 6.18 上使用提交 `3e15eae` 的发布构建，关闭 TLS 和多路复用后的三轮回环传输中位数如下。

| 路径 | 端到端吞吐量（MiB/s） | 独立转发测试（256 MiB，5 轮，MiB/s） |
| --- | ---: | ---: |
| epoll | 21.0 | 85.7 |
| io_uring 固定缓冲区 | 17.9 | 87.3 |
| io_uring 普通读写 | 未测量 | 60.5 |
| io_uring splice | 21.3 | 84.1 |

该环境下各轮端到端吞吐量差异较大，未观察到稳定的提升。部署前可在目标机器上使用实际业务负载比较吞吐量和 CPU 时间。

### 复现性能测试

先构建发布版的服务端和客户端。以下命令假设使用 Cargo 默认输出目录。

```text
cargo build --release --locked -p frpx-server -p frpx-client
python scripts/bench_mem.py --frpx-bin-dir target/release --tunnels 0,100 --repeat 3
python scripts/bench_relay.py --frpx-bin-dir target/release
python scripts/bench_relay.py --frpx-bin-dir target/release --encrypt --no-tcp-mux --mib 128 --repeat 3
python scripts/bench_relay.py --frpx-bin-dir target/release --streams 10 --mib 8 --rss
```

`bench_mem.py` 和 `--rss` 需要 Linux 的 `/proc`。`bench_mem.py --official-frps` 使用上游服务端与 FrpX 客户端配对。`bench_relay.py --official-bin-dir` 同时使用上游服务端和客户端，测量 v1 协议的回环传输。

在支持 io_uring 的 Linux 内核上，可独立比较转发后端。

```text
cargo run --locked --release -p frpx-common --example io_uring_relay_bench --features io-uring -- --mib=256 --runs=5 --slots=2 --buf=131072
```

## 八、发布前检查

- 确认工作区测试、格式检查和 Clippy 已通过，测试报告与文档中的数字一致。
- 核对 `Cargo.toml`、发行标签、程序的 `-V` 输出和文档站版本号。
- 运行与本次改动相关的传输和互操作测试，并在相同负载下比较性能。
- 检查各目标平台的构建结果、发布文件及镜像，记录实际测试的操作系统和架构。

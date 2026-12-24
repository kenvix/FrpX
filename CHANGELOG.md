# Changelog

格式参考 [Keep a Changelog 1.1.0](https://keepachangelog.com/zh-CN/1.1.0/)，
版本号遵循 [Semantic Versioning](https://semver.org/lang/zh-CN/)。

## [Unreleased]

## [1.4.5] - 2026-12-24

### Changed

- 客户端直接借用现有配置建立连接。只有一个候选地址时，直接在当前任务中连接。多个候选地址共用超时时间，首个连接成功后取消其余尝试。
- WebSocket 和 WSS 共用增量握手解析器，直接读取原始缓冲区中的字段和首帧数据。
- WebSocket 和 WSS 分段交付数据帧。收到首批载荷后即可开始转发，接收缓冲区无需容纳整帧。
- TCP 多路复用的客户端和服务端共用保活计时逻辑。关闭保活后，接收数据时跳过计时。启用保活时，驱动任务通过原子变量记录最近一次读取的时间。服务端每个会话复用一个定时器。

### Fixed

- 客户端停止时，等待控制会话的访问者立即结束等待。控制连接暂时中断时，SUDP 访问者等待会话恢复，随后重新建立工作连接。
- WebSocket 握手按完整协议名称匹配 Upgrade 字段，握手头上限为 16 KiB。
- WebSocket 在读取帧头时拒绝未知操作码、分片控制帧及超过 125 字节的控制帧。
- 命令行帮助区分 FrpX 发行版本（`-V`）和兼容的上游 frp 版本（`-v`、`--version` 或 `--frp-version`）。

## [1.4.4] - 2026-12-24

### Changed

- TCP 双向转发按需借用缓冲区。空闲连接无需保留两个 128 KiB 的缓冲区，部分写入时保留剩余数据。
- KCP 发送端逐片计算纠错数据，复用数据报和校验分片的缓冲区。接收端按顺序直接交付数据，减少复制和内存分配。
- KCP 独占 UDP 端口时直接使用接收缓冲区。多个会话共享端口时，每个会话最多暂存两个接收窗口的数据报。
- KCP 纠错新增 SSSE3 和 ARM64 NEON 实现。程序在运行时选择指令集，仅支持 SSE2 的 x64 处理器使用通用实现。
- WebSocket 按 16 字节分块处理掩码，发送时直接写入输出缓冲区。

### Fixed

- KCP 根据后续报文的确认情况快速重传缺失的段。接收窗口重新开放后继续交付暂存的数据，序号回绕时保持纠错窗口大小不变。

## [1.4.3] - 2026-12-24

### Security

- 将 GeoIP 读取库升级到 maxminddb 0.31.0，限制单次解码的数据量，修复 [RUSTSEC-2026-0712](https://rustsec.org/advisories/RUSTSEC-2026-0712.html)。

## [1.4.2] - 2026-12-24

### Changed

- x86、x64 和 ARM 默认使用全局 O3。Linux x64 和 ARM 的默认包与 `performance` 包共用一次编译结果。ARM 另提供 `min-size`，MIPS 保留原有构建选项。
- KCP 纠错在运行时选择 AVX-512BW、AVX2 或通用实现。Snappy 接收端可使用 SSE4.2 或 ARM64 CRC 扩展处理帧校验。

## [1.4.1] - 2026-12-20

### Fixed

- **GeoIP 依赖安全更新**：`maxminddb` 从 `0.24` 升至 `0.27.3`（`ipnetwork 0.21.1`），修复 `RUSTSEC-2025-0132`；`open_city` 仍由项目显式使用 `memmap2`，查询改用 0.27 的延迟解码句柄并按 `geoip2::Names` 取 `zh-CN` / `en` 名称。同步更新 `Cargo.lock` 与 `supply-chain/config.toml` 的豁免版本。
- **配置序列化往返**：默认未配置的 `[webServer.tls]` / `[metricsServer.tls]` 不再被序列化为空表，避免回读时被识别为“显式启用 TLS”而缺证书报错；显式空表仍被校验拒绝。修复 fuzz `config_toml` 基线，并新增默认配置往返单测。
- **CI 跨平台稳定性**：Windows DNS 单测选择不含空白的网卡名，服务 ACL 规划测试按 canonicalize 后路径比较；macOS 的回环别名单测在 `127.0.0.2` 不可用时使用本机另一可用 IPv4 或回退；发布测试改用真实临时文件；`e2e smoke` 的 release 集成测试编译/运行预算由 10 调到 30 分钟。

### Added

- **Windows 可执行文件图标**：由 Orbital Relay 母版生成含 16/20/24/32/40/48/64/128/256 px 的 `assets/icons/frpx.ico`；`client/build.rs` 与 `server/build.rs` 在 Windows 目标通过 `winresource` 只为 `frpx-client.exe` / `frpx-server.exe` 嵌入图标、`ProductName`、`FileDescription`、`OriginalFilename` 等资源。非 Windows 目标不调用资源编译器。

### Changed

- **容器发布改用 Docker Hub**：不再向 GHCR 推送。官方镜像拆分为 `kenvix/frpx-server`（仅 `frps` + 服务端示例配置）与 `kenvix/frpx-client`（仅 `frpc` + 客户端示例配置），均支持 `linux/amd64` 与 `linux/arm64`、非 root 运行并包含 CA 证书。工作流使用 `DOCKER_USERNAME` / `DOCKER_PASSWORD` 登录 Docker Hub，发布不可变 `:vX.Y.Z` 标签；`:latest` 通过 `scripts/docker_release_tags.py` 比较所有已发布稳定语义版本，仅当前版本是最新稳定版时附加，旧版本重跑不会回退 `latest`。四语 README 与镜像说明同步更新。
- **版本**：`1.4.0` → `1.4.1`。

## [1.4.0] - 2026-12-20

### Added

- **多档构建选项**：保留默认 `release`（全局 `z` + 热点依赖 `O3`）及原有无后缀资产名的同时，为 Linux/OpenWrt 的 `linux-amd64`（x86_64）、`linux-arm64`（aarch64）、`linux-arm-hf`（ARMv7 硬浮点）、`linux-mipsle`、`linux-mips` 新增 `performance`（Rust 目标 crate 全局 `opt-level=3`，性能优先）与 `min-size`（全局 `opt-level="s"`，对应 LLVM `-Os` 档，体积优先）构建。`min-size` 会把 `frpx-common` 与加密/压缩热点依赖从继承的 `O3` 显式重置为 `s`，保留 release 的 fat LTO、`codegen-units=1`、`panic=abort`、`strip`。Windows、Android 仍仅发布默认档。归档名为 `frpx-<variant>-<platform>.tar.gz`，OpenWrt 包为 `frpx-<variant>_<version>_<arch>.ipk`。
- **MIPS 极限体积档**：`linux-mipsle` / `linux-mips` 在上述两档之外额外发布 `min-size-oz`，Rust 目标 crate 全局 `opt-level="z"`（对应 LLVM `-Oz` 档）。三档配置与选型见 [docs/build-profiles.md](docs/build-profiles.md)；原生 C 依赖、构建脚本与真机性能/内存需按各自工具链实测。
- **UPX 条件压缩与互斥 OpenWrt 包**：仅 `min-size` / `min-size-oz` 在发布流水线尝试固定版本 UPX 5.3.1（`--no-env --best --lzma`）；只有压缩成功、`upx -t` 通过、`upx -d` 还原后的 SHA-256 与原件相同且严格小于原字节时才原子替换，每个二进制独立判定，失败、未变小或自检失败均保留原文件（`replace_failed` 硬失败）。`upx -t`/`-d` 只验证自解压完整性，不代替目标机/qemu 运行与资源测试；压缩后启动需要解压，可能增加启动时间、首次峰值内存并失去代码页共享。`ipk` 的 `Package` 为 `frpx-performance` / `frpx-min-size` / `frpx-min-size-oz`，变体声明 `Provides: frpx`、`Conflicts: frpx`，同一设备只装一个档位。`scripts/minify_binaries.py` 带单元测试；OpenWrt 安装器支持 `FRPX_VARIANT`，并同时识别 `SHA256SUMS` 与 `SHA256SUMS.txt`。

### Changed

- **品牌与标识统一为 FrpX**：crate、构建产物与命令改为 `frpx-common`、`frpx-server`、`frpx-client`，发行包统一 `frpx-*`（`frpx-linux-*.tar.gz`、`frpx-android.zip`、`frpx-src.tar.gz`、`frpx_<version>_<arch>.ipk`）；发行包/容器内可执行文件仍叫 `frps` / `frpc`。systemd/Wintun 示例与默认服务名、配置目录、环境变量统一为 `frpx` / `FRPX_*`（原有封禁/HoneyPot 的 `FRPX_*` 不变）。Prometheus 扩展指标改为 `frpx_*` / `frpxclient_*`，`go_info` 版本标签改为 `rust-frpx-*`。管理写请求头改为 `X-Frpx-Client` / `X-Frpx-Csrf`，原生列表/状态协商参数改为 `?format=frpx` / `?envelope=frpx`。私有能力字段 `_frpx` 与 NLink 标识 `FRPXLNK1` / `FRPXCMT2` / `FRPXKNOCK` / `frpx-nlink` 同步迁移；1.3.0 与本版混用时私有增强能力可能回退，NLink 两端需同时升级，标准 frp 的公开 ALPN 仍为 `frp`。仓库与文档站点统一到 `kenvix/FrpX` / `kenvix.github.io/FrpX`。
- **全新纯图形网络主题 Logo（Orbital Relay／轨道中继）**：替换旧粉色 N 图标，以发光经纬线地球、连接路由节点与中继枢纽的轨道光弧表达全球网络与转发；仓库 32–512 px PNG、文档站 favicon/导航标及仪表盘登录/顶栏内嵌标志同步更新，文档主题强调色改为与 Logo 一致的薄荷/青色。
- **版本**：`1.3.0` → `1.4.0`；`fuzz/Cargo.lock` 的 `frpx-common` 版本补齐并锁定到 `1.4.0`。

### Removed

- 移除旧品牌与历史个人署名：README 页脚的旧个人署名、个人域名、旧版权行、历史个人博客/账号链接全部清除；`NOTICE` 仅保留 FrpX 产品名、Apache-2.0 许可声明与第三方组件说明；`AUTHOR.md` 重写为 FrpX contributors 的项目归属说明，`Cargo.toml` 的 `authors` 改为 `FrpX contributors`。

## [0.7.11] - 2026-12-02

### Added

- **0.7.11 / 2026-12-02** —— 问题：「与官方 frp 行为一致」此前只靠人工比对和单方向
  interop 冒烟守，上游每发一版都可能悄悄改掉 CLI 选项、配置报错或握手字段；
  结论：新增上游差分台 `scripts/upstream_diff.py`，把 CLI / 配置语料库 / 日志事件 /
  双向 wire+数据面量化成 JSON 报告，未登记的差异直接红灯，已登记的差异逐条写理由在
  `scripts/upstream-diff-whitelist.json`；回归测试：`scripts/upstream_diff.py`（CI `e2e smoke`）。
- **0.7.11 / 2026-12-02** —— 问题：配置语料库（22 条合法/非法 TOML）对比官方 0.71.0 时
  发现**单文件内代理重名**在 `frpc verify` 阶段被放行，官方却报 `proxy name [x] is duplicated`，
  属于"校验通过但起不来"的假绿灯；结论：在 `parse_client` 阶段补上唯一性检查（代理 + 访客）；
  回归测试：语料库 `client-duplicate-name`（`scripts/upstream-corpus/`）。
- **0.7.11 / 2026-12-02** —— 问题：上游发版后没有人会主动去验兼容性；结论：新增
  `upstream-watch.yml`，每天查 fatedier/frp 最新 Release，有新版就跑差分、上传报告并开/追加
  issue，版本钉在 `scripts/upstream-version.txt`；回归测试：workflow 自身（手动 dispatch 可验）。
- **0.7.11 / 2026-12-02** —— 问题：wire 编码、PROXY protocol 解析、CIDR 匹配这三块直接读对端
  字节，单测只覆盖想得到的分支；结论：补 wire golden（字面量钉住 v1/v2 帧）、proptest 属性测试、
  Miri 门、混沌 e2e（服务端/客户端强杀重启、传输中 RST）、fuzz 新增 `cidr` / `proxy_protocol`；
  回归测试：`common/tests/wire_golden.rs`、`common/tests/proptests.rs`、`scripts/e2e_chaos.py`。
- **0.7.11 / 2026-12-02** —— 问题：发布包只有 SHA256 + cosign，缺依赖清单；打包用的
  `tarfile.open("w:gz")` 会把当前时间写进 gzip 头，同一份输入每次 sha256 都不同；结论：新增
  CycloneDX SBOM（`scripts/gen_sbom.py`，serialNumber 由内容派生）并纳入校验和/签名范围，
  打包时间戳归零（`scripts/check_reproducible.py` 双跑比对，CI 强制）；
  回归测试：`scripts/check_reproducible.py`。
- **0.7.11 / 2026-12-02** —— 问题：OpenWrt 只有目录里的示例脚本，没有可安装的包，也没有
  systemd 单元；结论：新增 `scripts/build_ipk.py`（确定性 ipk：二进制 + procd 脚本 + UCI 配置 +
  conffiles，自检包内文件与 control 字段），init 脚本支持 `/etc/config/frps|frpc`
  （`enabled` / `config` / `log_level`，无 UCI 环境时保持原行为），Linux 包内附
  `packaging/systemd/*.service`；回归测试：`build_ipk.py` 内置自检 + `scripts/e2e_openwrt.py`。
- **0.7.11 / 2026-12-02** —— 问题：二进制里 vnet / ssh_gateway / kcp / pprof 无法裁剪，
  "只要 tcp/http" 的部署也得带着这些代码；结论：四者各自成为 cargo feature，**默认全开**
  （发布产物的代码路径与 0.7.10 完全一致），关掉后配置里开启会在启动/`--check` 阶段明确报错；
  回归测试：CI `cargo check --workspace --no-default-features`。
- **0.7.11 / 2026-12-02** —— 问题：品牌名在个别资源里大小写不一致；结论：展示文案统一为 `FrpX`
  （当时只改展示文案，crate 名 `nfrp-*`、二进制名 `frps`/`frpc`、协议输出不动；完整标识迁移见 1.4.0）；
  回归测试：未标注（纯文案）。

## [Unreleased]

### Added

- **Round 29（xtcp 官方 NatHole 混合互操作 4 个阻断修复 + 1 个预检对齐）** —— 问题：用本地 STUN
  mock 跑官方 frp v0.72.1 × FrpX 的 8 组 xtcp 互操作矩阵，发现三条只在混合拓扑
  暴露的阻断：(1) FrpX frps 的官方 NatHole 控制器把 `StartWorkConn`+`NatHoleSid`
  写到工作连接后直接 drop，官方 frpc（默认 tcpMux/yamux）的 `readNatHoleSid`
  只看到 `connection reset`（FrpX frps + 官方 provider/visitor 修复前 4 次里
  首轮打洞全失败：2 次等重试 ~8s 后才成功、2 次 12s 超时）；
  (2) 客户端注册窗口 / BatchReq 里生成的 work conn 传 `p2p_route=None`，官方 frps
  登录后预取的那条 work conn 被 NatHole 选中时被当普通中继转发 SID（官方 frps +
  FrpX provider/visitor 修复前 3/3 失败）；(3) 官方 frpc xtcp visitor 把 UDP 对端
  `raddr.String()`（`"IP:port"`）当 QUIC SNI，rustls 0.23 以
  `ServerNameMustContainOneHostName` 拒绝（官方 Go TLS 接受），官方 visitor↔FrpX
  provider 的 NNO/ONO QUIC 握手全部失败；(4) 同两组 KCP 在 Windows 上也会
  因向已关闭候选端口 `send_to` 触发 ICMP，随后 `recv_from` 返回
  WSAECONNRESET(10054) 被 `kcp_accept` 当致命错误（官方 KCP visitor 会先关
  listenConn 再 DialUDP）。结论：`server/src/nathole_official.rs` 写完 SID 后
  `shutdown_with_timeout`（flush + FIN）；`client/src/session.rs` 的注册窗口
  `ReqWorkConn` / `BatchReq` 透传 `p2p_route`；`third_party/rustls`（0.23.46
  单 hunk，`[patch.crates-io]`）把 Invalid SNI 按无 SNI 处理；`client/src/p2p.rs`
  的 `kcp_accept` 忽略 UDP 瞬时 `recv_from` 错误继续等首包。修复后 QUIC 与 KCP
  各 8 组 OOO/NOO/ONN/NNN/NNO/OON/ONO/NON 全部直连成功（数据面 0ms 往返）；
  另：FrpX 的 visitors 表混合了 stcp/sudp/xtcp，官方 NatHoleController 只为
  xtcp 注册；对 stcp/sudp 名字的 precheck 原先会回成功再空等 10s，现与官方
  一样直接回 `xtcp server for [..] doesn't exist`。
  回归测试：`nat_hole_sid_work_conn_is_shutdown_gracefully`、
  `nat_hole_sid_over_yamux_is_readable_then_clean_eof`、
  `req_work_conn_during_registration_keeps_p2p_route_for_nathole`、
  `kcp_accept_tolerates_udp_icmp_recv_error`、
  `nathole_precheck_rejects_non_xtcp_visitor_entries`、`client/tests/nathole_sni.rs`；
  `cargo vet --locked` 通过。

- **Round 29（官方 STCP VirtualNet 线协议互通）** —— 问题：FrpX 的 VirtualNet 是
  独立 `vnet_port` 控制面，官方 v0.72.1 是 STCP `virtual_net` 插件 + 本机 TUN
  controller（此前 README 明确写「不互通」）。结论：客户端新增 `virtualNet.mode =
  "official"`（默认仍为 native），复刻官方 `pkg/vnet/controller.go` 的源 IP 学习 /
  visitor `/32`、`/128` 主机路由 / 10s、60–300s 退避；帧仍为 `[u32 LE len][IP packet]`。
  frps 无需改动：官方 frps 与未配 `vnet_port` 的 FrpX frps 都只转发普通 STCP。
  WSL2 实测官方 frpc v0.72.1 与 FrpX 双向、FrpX↔FrpX、TLS/yamux 默认与关闭、IPv4
  与 IPv6 的 ping + HTTP 全部通过；集成测试 `client/src/vnet_wire.rs`（路由替换/旧
  连接清理/退避）与 `common/tests/vnet_ipv6_config.rs`（mode 校验与 strict 解析）。

- **Round 26（Windows HTTP.sys offload，默认开启）** —— 问题：Windows 上 frps 的
  vhost HTTP/HTTPS 与升级传输全在用户态 Tokio 里逐字节解析/拷贝，无法利用内核
  HTTP.sys 的连接管理、TLS 终止与 HTTP/2；结论：新增 `[httpSys]` 配置（Windows
  默认 `enable = true`，`false` 关闭，非 Windows 静默忽略），把 vhost HTTP/HTTPS、
  WebSocket/WSS 与 `http-upgrade`/`http-upgrade-tls` 交给 HTTP.sys；URL ACL / 证书
  绑定失败只打 warning 并对该端口回退 raw listener。HTTPS 需预先把证书导入
  `LocalMachine\My` 并用 `netsh http add sslcert` 绑定（不写 Root store）。已知
  限制：`103` 等非 100/101 interim 响应会被丢弃；HTTP/2 WebSocket(RFC 8441) 不支持。
  回归测试：`server/src/serve/http_sys.rs` 单测、`server/tests/e2e.rs::http_sys_*`、
  `server/tests/httpsys_ffi.rs`（真实 HTTP.sys 请求队列/101 OPAQUE/SSL URL 绑定）。
- **Round 26（webServer / metricsServer 纯 HTTP offload）** —— 同一 `[httpSys]` 开关下，
  纯 HTTP 的 `webServer` 与 `metricsServer` 也由 HTTP.sys 接管（ACL / 并发闸门 / CSRF /
  Host 回环闸门 / absolute-form 归一化保留；端口冲突或 TLS 配置时回退 raw rustls）；
  回归测试：`server/tests/http_sys_admin_offload.rs`。
- **Round 26（HTTP.sys 桥并发与边界修复）** —— 修复慢上传把 Tokio blocking pool
  (512 线程) 耗尽导致全部 HTTP.sys 流量饿死（改独立 OS 线程 + 并发闸门）、HTTP/2 流式
  请求体被 FILL_BUFFER 缓冲到 64 KiB/END_STREAM、上游截断 Content-Length 时 keep-alive
  客户端挂住、Connection 点名的逐跳头泄漏、`Content-Length: 0` 丢失、WS/升级路径带
  query 误吞普通 vhost 请求、无 Upgrade 的 101 单向隧道、响应头 256 上限；回归测试：
  `server/tests/e2e.rs::http_sys_*`（含 280 慢上传并发、截断响应、300 响应头、query/CL0/
  hop-by-hop 等）。
- **Round 26（HTTP Upgrade 传输）** —— 新增 `transport.protocol = "http-upgrade"` /
  `"http-upgrade-tls"`：HTTP `101` 之后直接发送裸二进制流，无 WebSocket 帧；`Upgrade`
  可发 `frp` 或伪装 `websocket`，自定义路径由 `[transport.httpUpgrade] path` 配置；
  明文/HTTPS 均可（`tls.enable` 或 `http-upgrade-tls` 强制）。回归测试：
  `common/src/http_upgrade.rs` 单测、`common/tests/http_upgrade_config.rs`、
  `server/tests/http_upgrade_e2e.rs`、`client/tests/http_upgrade_e2e.rs`、
  `server/tests/e2e.rs::http_sys_offload_http_upgrade_transport_frp_and_ws_tokens`。
- **Round 27（HTTP.sys 二轮加固与性能）** —— HTTP.sys 管理监听纳入 `[acl]`、配置
  `metricsServer` ACL（raw + HTTP.sys）、`webServer`/`metricsServer` 官方 SDK 写请求
  CSRF 兼容、v1 JSON 控制字符修复、HTTP.sys 响应 framing/逐跳头/407 修复、CONNECT
  origin-form 明确回 501、正常 Ctrl+C 对在途请求最多 drain 5 秒、自动 HTTPS 需要
  SSL 绑定覆盖全部前缀 host、每绑定可复用 OS worker 池替代 per-request 线程；回归：
  `http_sys_drain`、`http_sys_admin_offload`、`httpsys_ffi`、`e2e::http_sys_*`。
- **Round 27（官方 v0.72.1 行为 parity）** —— vhost 支持 absolute-form 目标（authority
  路由、Host 改写、`Proxy-Authorization`/407、缺失 Host 400）与官方错误码（超时 504、
  上游失败 404）；`remote_addr` 按官方 `":port"`/`CanonicalAddr` 格式；修复 WebSocket
  默认 TLS 顺序（WS→TLS 与官方互通）、QUIC `keepalivePeriod`/`maxIdleTimeout`/
  `maxIncomingStreams`（默认 30s/100000 流）、KCP kcp-go FEC(10+3) 互通、proxyURL
  解析/本地绑定/环境变量回落、负 keepalive、`natHoleStunServer` 默认值；回归：
  `vhost_absolute_form`、`websocket_tls_order`、`websocket_tls_interop`、
  `quic_stream_limit`、`quic_transport_options`、`kcp_fec`、`proxy_env_default`。
- **Round 27（配置/CLI/安全/生命周期）** —— 客户端 root `-c` 对 verify/status/stop
  生效；`--strict-config=false` 对所有含 `deny_unknown_fields` 的结构生效且 reload
  保持 strict；相对 `includes` 按 cwd、相对 `store.path` 按配置目录解析；`httpSys`
  嵌套键大小写折叠；`completion --no-descriptions` 生效。修复 OIDC 系统信任库与
  JWKS 自动刷新/并发刷新竞态、空 server token 仍校验、audit 轮转丢记录、healthCheck
  路径 CRLF 注入、插件 HEAD/Expect/Pong/SOCKS 语义、reload 证书内容刷新与状态错误、
  CLI dashboard/log 覆盖在 reload 后保留、启动失败同步清理监听、pre-login gate
  与 yamux 控制会话关闭、SSH authorized_keys 重载与官方参数、客户端 31 项 Go 运行时
  指标。回归：`cli_strict_config`、`oidc_trust_parity`、`oidc_jwks_refresh`、
  `reload_cert_refresh`、`audit::tests`、`serve::tests`、`ssh_gateway::tests` 等。
- **Round 27（质量门）** —— 修复 docs 测试计数（2395→2531）、补齐 `cargo vet`
  `clap_complete`/`if-addrs` exemption（368 条，`cargo vet --locked` 通过）、
  `cargo audit` 依赖数更新；同步 README/站点 HTTP.sys/HTTP Upgrade/官方 0.72.1
  说明、安全文档链接与 fuzz/musl/NLink 计数。
- **Round 28（HTTP.sys + 原始数据面正确性）** —— 修复普通 POST/PUT/chunked 请求
  被误判 early-response 强制 `Connection: close`；WS/http-upgrade offload 的
  work-conn 池生命周期（StartWorkConn 写已 Completed visitor 导致数据面不通）；
  HTTP.sys 响应头线格式与 1xx/101 framing 校验；无显式端口 `httpSys` 前缀预检；
  worker 池 spawn 失败丢任务；HTTP.sys 接入 AutoBox 规避与请求头 prefill
  （分配 55KB→11KB/GET 的原型已合入）。新增 POST keep-alive、WS/HTTP Upgrade
  数据面与 malformed response 回归。
- **Round 28（官方 parity 扩展）** —— raw vhost 支持明文 **h2c**（prior-knowledge；
  250 流/64KiB 头/10s 握手，HTTP.sys 仍仅 TLS HTTP/2）；HTTP/2 插件
  `https2http`/`https2https`（ALPN、`enableHTTP2`、421、流控/ trailers/1xx）与
  `static_file` 官方语义；vhost 转发头、`OPTIONS *`、401/407、gzip、响应版本与
  CL+TE 语义；客户端 `/api/status` 官方形状、`--api-timeout`、stop/reload CSRF
  兼容、官方 store JSON 双向读写与 visitors、assetsDir/pprof 对齐；服务端 admin
  字段/时间/零序列/查询与路径编码；KCP 默认 TLS 与 `tls.enable=false` QUIC 对齐；
  OIDC 官方 frpc 线上名、Windows CurrentUser+LocalMachine ROOT；VirtualNet IPv6
  与 Wintun 唯一名；有符号/整型浮点配置、CLI 退出码、raw 5s 有界 drain。
- **Round 28（质量门）** —— 测试总数 2531→2717，新增 h2c/h2 插件/关闭 drain/
  KCP TLS/admin API 等回归；`cargo vet --locked` 371 条 exemption（新增
  atomic-waker/fnv/h2/http）；修正 pprof cmdline 在单 argv 测试进程下的断言；
  文档同步 h2c、HTTP.sys、pprof/assets、store、OIDC、VNet IPv6 等说明。
- **Round 29（TLS 尾部丢失 + pprof 真实可用的合成 trace）** —— 修复 `tcpMux=false`
  原始 TLS work-conn 在 `relay_between` 只写不 flush 导致 1MiB 响应末尾 12–64KiB
  永久滞留（HTTP.sys/raw 超时）的严重 bug：`RelayPhase::Flushing` 每块写后强制
  `poll_flush`；pprof `trace` 不再 501，返回 `go tool trace` 可解析的 Go 1.26
  trace v2（明确标注 synthetic，含真实过程内存/线程数）；pprof 防止
  `seconds=i64::MAX` 与匿名长等待占满 128 连接（300s 上限/溢出即返/取消感知/
  独立 16 槽 503）；修复百分号编码 DELETE 的 CSRF 绕过、HEAD API 405 等。
- **Round 29（官方 parity 进一步收紧）** —— raw vhost 请求 CL+TE/重复相同 CL 归一化、
  非 chunked TE 501、malformed chunk 404、Date、Content-Type 嗅探、HTTP/1.0
  响应行为、gzip/Expect 边界；h2c RST-after-1xx 取消、无 `:authority` 时 Host
  回退、提前 413 宽限；static_file 官方 gzip 语义、multi-range、If-Range/校验器、
  Date、index 符号链接逃逸限制；http_proxy auth/CONNECT/1xx/gzip/CL/缓冲、
  `requestHeaders`/`responseHeaders` 落到普通 HTTP 代理、SOCKS5 错误回复与真实
  BND；任意 scheme 绝对 URI 的 421/Host 与重复 Host 400；admin 未知 v2 纯文本 404、
  `Restricted` realm、healthz/favicon；legacy INI includes/格式、localIP/localPort
  默认、proxyProtocolVersion 精确集合、allowPorts 语义、`-c ""`。
- **Round 29（OIDC / NLink / VirtualNet / xtcp / tcpmux / I/O）** —— OIDC 未知
  `kid` 首次验签同步单飞刷新（10s 超时/限速/旧 keys 回退）、issuer/alg/nbf/jsonTime/
  aud/空 kid 等 go-oidc 语义；NLink 批量条数 TLV 协商、内置 knock 发送、
  `features=[]` 不再隐式 trace、临时回退；VirtualNet 新增 opt-in
  `virtualNet.mode="official"`（client-only，STCP 线协议，与官方 frpc 双向互通）；
  xtcp/stcp/sudp 官方混用修复（NatHoleSid shutdown、注册窗口 p2p_route、非法
  QUIC SNI 容忍的最小 vendored rustls patch、KCP 瞬时错误、非 xtcp NatHoleVisitor
  报错）；tcpmux Basic 空密码/authority/obs-fold/CL-TE/407/custom404Page 修复；
  io_uring CI 特性门与 `--no-tls` 基准，实测无吞吐增益，维持 opt-in/off；
  Windows IOCP 仍为 Tokio/mio readiness（不宣称自有 IOCP）。
- **Round 29（质量门）** —— 测试总数 2717→2809；`cargo vet --locked` 370 条
  exemption（vendored rustls 作为 path crate，无新增策略）；docs 全量清除
  trace-501/旧 admin/plugin 说明并修正配置示例与 nlink 片段。

### Fixed

- **Round 32（Windows 服务管理 / SCM + NETWORK SERVICE + 客户端网络重试）** ——
  新增仅 Windows 编译的原生 SCM 接入（`frpx-server` / `frpx-client` 的
  `service install|uninstall|start|stop|pause|continue|status|run`；非 Windows
  不构建该模块/子命令）。`install` 必须显式给出 `--name` 与 `-c/--config`，
  以 `NT AUTHORITY\NetworkService`（低权限、密码 NULL）运行；服务控制处理器
  接受 STOP / SHUTDOWN / PAUSE / CONTINUE / INTERROGATE / PARAMCHANGE，
  STOP/SHUTDOWN 接入既有优雅关闭路径（OS 关机宽限 4 秒、普通 stop 10 秒）。
  安装前只读扫描配置/可执行文件及祖先 DACL：仅追加 `*S-1-5-20` 的 config `(R)`
  与 exe `(RX)`；若存在阻断性/继承/组 DENY 或 ACL 不确定，**明确取消 install 且
  不改任何 ACL**（不删 DENY、不改继承/父目录；预检 SCM 管理员权限在改 ACL 前）。
  暂停语义：server 仅门闩主端口/QUIC/KCP accept（已有隧道继续）；client 断开
  控制会话并等待 continue（已建立的游离 relay/visitor 连接继续到关闭）。
  客户端网络原因首次登录失败保持进程并按 1/2/4/8/10s（上限 10s）重试；修复
  no-op reload 重置退避计时的 bug（改用绝对 `retry_at`/`sleep_until`）；
  `loginFailExit=true` 的显式服务端拒绝仍退出。新增/扩展测试 105 条
  （common 服务/ACL 26、server/client 服务 CLI 各 18、server 暂停 1、client
  网络重试 9，以及 common/client/server 单测增量），总计 2970；同时修复 DNS
  mock 测试在 Windows 排除端口段下轮询临时端口偶发 10013 的 flake。
  **环境限制**：本轮会话非管理员且未弹 UAC，真实 SCM install/start/stop/
  pause/uninstall 的成功路径仅经静态审查+harness/非管理员失败路径验证，未实机
  跑过提升后的完整生命周期。

- **Round 31（终端消息不再夹 Markdown 记号 + HTTP.sys offload 成功通知）** ——
  运行期告警/错误原本把 README 风格的 `**粗体**`、反引号代码原样打到终端；
  现直接改消息字面量去掉记号（仍由 WARN/ERROR 级别着色），不再引入渲染器。
  新增启动期 `HTTP.sys offload 已成功启用：N 个 URL 组由内核接管（...）` 汇总
  通知（在此前逐组 `已启用/已接管` 日志之外），并保持 Windows 默认启用。
  同时收紧 Round 30 的 `Connection` 保留逻辑：只有 `Connection` 真点名
  host/content-length 时才克隆对应值，避免普通请求每请求两个多余 String 分配。

- **Round 30（R30-07：VirtualNet 热重载回成功却沿用旧 TUN）** —— 问题：`client/src/reload.rs`
  只拒绝 native ↔ official 的 `mode` 切换；official 模式改 `virtualNet.address` / `mtu`
  后 reload 回成功，但启动时创建的 TUN / 路由 / 线协议运行时不变（停用再启用也复用旧
  运行时）。结论：把 `[virtualNet]` 任一运行时字段（`mode` / `address` / `mtu` /
  `autoAssign` / `network` / `gateway` / `subnet` / `serverPort`）变化，或启动时已启用
  却要停用，统一判为“需要重启”并以 400 拒绝、列出变化字段；proxies / visitors 仍正常
  热重载。回归测试：`client/src/reload.rs::reload_rejects_official_virtual_net_address_mtu_changes_until_restart`、
  `virtual_net_restart_fields_compare_all_runtime_fields`、
  `virtual_net_restart_message_covers_change_and_disable`。
- **Round 30（NatHole mode-4 0/3 → 22/22 + 官方 `httpPlugins`/PROXY 协议）** ——
  修复官方 frpc 作为 mode-4 receiver 时因 FrpX server 缺少 sender 侧 1s
  `NatHoleResp` 延迟而丢结果（真实网络 NS+官方 visitor 0/3 → 22/22 mode-4 通过）；
  补齐 15ms/IP 随机端口后台节流、257×5×2ms 接收节奏、Windows `timeBeginPeriod(1)`、
  `recv_from` 瞬时错误容忍。httpPlugins 改为仅 200、跟随 301/302/303/307/308、
  query 顺序/`client_spec`/CloseProxy 断线通知/系统根证书；PROXY protocol 服务端
  `dst_addr` 填 `LocalAddr`（TCP/HTTPS/tcpmux/visitor）；UDP 实现 PROXY v2 DGRAM
  (0x12/0x22) 首包、读写双向重置 30s 会话超时、SUDP provider Ping 转发、严格
  v2 codec/编码校验。
- **Round 30（vhost/plugin/admin/pprof + 安全）** —— `Connection: content-length /
  transfer-encoding / host` 不再误删请求 framing/Host（Go `req.ContentLength`/
  `Host` 独立字段语义）；h2c 固定长度响应首字节即发（不再等 64KiB）、103→200
  回归与 GOAWAY 在途完成验证；客户端 static_file Go `parseRange` 全语义
  （sum>size→200、空项、suffix 0、If-Match/If-None-Match `*` token、目录 IMS）、
  auto-gzip CL0/204/304 不再误解码、http_proxy 2KiB 阈值后流式 chunked/解压、
  任意 scheme/HTTPS 绝对 URI 与 `OPTIONS *`；admin v2 method 405 空 body、
  clean-path 301、pprof Go 1.26 溢出/并发/半关闭语义、metrics nosniff；
  CIDR `::ffff:` 映射网段、run_id `unicode.IsPrint`、mapped IPv6 loopback 修复。
- **Round 30（配置/OIDC/SSH/VNet/性能/跨平台）** —— `maxPoolCount` 0→5 运行时、
  `maxDays` 0→3、`sshTunnelGateway.bindPort` i64、legacy includes 同名 last-wins、
  legacy 未知 plugin/`virtual_net` verify 对齐；OIDC 冷启动同步刷新后重新检查
  discovery alg allowlist；SSH key-auth 忽略错误 `--token`（AlwaysAuthPass）、
  `--help` 干净退出、成功 banner；官方 VNet 模式 reload 校验全部运行时字段。
  HTTP.sys 小 GET c1 与 raw 持平（~1.04×；c8/c32 仍需安静主机复测）；`resp_body`
  栈固定消除 ~43.8KB/request 分配；1MiB tcpMux=false 尾部丢失修复后上传错误归零。
  WSL2 全量测试 2723 通过/3 失败（其中 2 为环境/并行 flake，1 在修后通过），
  io_uring 30/30、`--no-default-features` 与 release build 通过；fuzz/Cargo.lock
  刷新并新增 CI lockfile 同步门。

### Docs

- **Unreleased · 2026-11-21** —— 问题：README 里 pprof 被写成「Unix 有，Windows 501」，
  且 SSH 网关 e2e 的覆盖情况描述过期；结论：改为「仅 64 位 Unix 支持，Windows / Android /
  32 位 ARM / MIPS 一律 501」，并写明 tcpmux / stcp 数据面 e2e 自 0.7.8 起已覆盖；
  回归测试：未标注（纯文档）。提交 `3893553`。
- **Unreleased · 2026-11-21** —— 问题：README 暗示 0.7.8 / 0.7.10 已发布到 crates.io；
  结论：如实写明 crates.io 仍停在 0.7.7，0.7.8 与 0.7.10 只有 GitHub Release 包；
  回归测试：未标注（纯文档）。提交 `c2ee48e`。
- **Unreleased · 2026-11-21** —— 问题：OpenWrt 交付报告里「ring 不支持 MIPS」的旧结论
  仍然留着；结论：更正为 ring 不是阻塞、0.7.10 起正式出包；
  回归测试：未标注（报告文档 `run/OPENWRT-REPORT.md`）。提交 `44ca7af`。

## [0.7.10] - 2026-11-21

### Added

- **0.7.10 / 2026-11-21** —— 问题：Android 包一直靠本机手工打（`README-ANDROID.md`
  只躺在仓库外，CI 上 `pack_android.py` 直接 raise），且该文件内容还停在 0.5.5；
  结论：把 README 收进 `assets/`，给 `pack_android.py` 加 `--out` / `--no-sync-release`，
  由 `release.yml` 的 `build-android` 在 ubuntu-latest 上编 aarch64 与 x86_64 并产出
  `frpx-android.zip`，checksums 与 cosign 自动覆盖；
  回归测试：未标注（CI 工作流）。提交 `1169cc0`。

### Changed

- **0.7.10 / 2026-11-21** —— 问题：32 位 MIPS 此前只验过 `-v`，属于「实验性 best effort」，
  不能算可交付；结论：在 qemu 里对 mipsel_24kc / mips_24kc 各跑一遍 frpx-server +
  frpx-client（token + `transport.tls.enable`），把本地 HTTP 经 remotePort 穿透并校验内容，
  MIPS 由此转为正式出包；CI cross-build 的 artifact 名也与 Release 包名对齐；
  回归测试：未标注（qemu 手工端到端穿透）。提交 `763a520`。
- **0.7.10 / 2026-11-21** —— 问题：`make_src_tarball.py` 只排除 `target`，交叉编译产生的
  `target-linux` / `target-cross` 会被打进源码包（曾到 209 MB）；
  结论：排除所有 `target*` 同级目录；
  回归测试：未标注。提交 `763a520`。

### Fixed

- **0.7.10 / 2026-11-21** —— 问题：CI 的 MIPS 断言要求静态链接，但 OpenWrt SDK 的 gcc
  默认产出 PIE 动态链接（interpreter 为 `/lib/ld-musl-<arch>-sf.so.1`），
  被误判成 ring 不支持；结论：断言放宽为「必须是 32 位 MIPS ELF，且静态或 interpreter
  指向 ld-musl」，并补 `STAGING_DIR`；
  回归测试：未标注（CI 断言）。提交 `525ba2b`。
- **0.7.10 / 2026-11-21** —— 问题：rootfs smoke 的两项 `frpc init` / `frps init` 恒报
  「缺少 respawn / stdout=logd / stderr=logd」，实际是 mock 环境没放 `/usr/bin/frpc|frps`，
  `start_service()` 在 `[ -x "$BIN" ]` 的第一道门就 return；结论：mock 前先放占位可执行文件；
  回归测试：`scripts/e2e_openwrt.py` 的 `frpc init: respawn/logd/reload`、
  `frps init: respawn/logd/reload`（解析逻辑由 `scripts/test_e2e_openwrt.py` 的
  `TestProcdLog` 覆盖）。提交 `2f0aa0f`。
- **0.7.10 / 2026-11-21** —— 问题：openwrt rootfs smoke 的 `run:` 续行 `\` 被 YAML 折叠成
  「转义空格」，argv 出现带前导空格的参数，argparse 报 `required: --bin-dir`；
  结论：两处改成 `|` 块标量；
  回归测试：未标注（CI 工作流）。提交 `b5a4fd6`。

### Removed

- **0.7.10 / 2026-11-21** —— 问题：误加的 `release-ghcr.yml` 与 `release.yml` 重复，
  打 tag 时会重复构建；结论：删除该工作流（362 行）；
  回归测试：未标注。提交 `e463dc1`。

# nfrp-client

> NFrp 客户端可执行文件 —— 等价官方 `frpc`。
> 用 `cargo install nfrp-client` 安装，或从
> [Releases](https://github.com/Nu0vo1212/Rust-Frp/releases) 下载预编译包。

[![crates.io](https://img.shields.io/crates/v/nfrp-client.svg)](https://crates.io/crates/nfrp-client)
[![license](https://img.shields.io/badge/license-Apache--2.0-green)](https://github.com/Nu0vo1212/Rust-Frp/blob/main/LICENSE)

## 这是什么

[NFrp](https://github.com/Nu0vo1212/Rust-Frp) 是 [fatedier/frp](https://github.com/fatedier/frp)
的 Rust 重实现，**完整兼容官方 wire protocol v1 与 v2**。

本 crate 提供客户端二进制 `nfrp-client`：

* **可连官方 `frps`**（frp 0.72.1 实测）—— 服务端不用改任何配置
* **可直接替换官方 `frpc`** —— 配置键名镜像 frp，`frpc.toml` 基本可直接用
* 单文件部署，无运行时依赖

| crate | 用途 |
|---|---|
| [nfrp-common](https://crates.io/crates/nfrp-common) | 协议 / 配置 / 加密库（可单独当库用） |
| [nfrp-server](https://crates.io/crates/nfrp-server) | 服务端可执行文件（等价 `frps`） |
| **nfrp-client**（本 crate） | 客户端可执行文件（等价 `frpc`） |

## 安装

```bash
cargo install nfrp-client
```

或者直接下预编译二进制（Windows / Linux amd64 / arm64 / Android）：
<https://github.com/Nu0vo1212/Rust-Frp/releases>

## 快速开始

```bash
cat > frpc.toml <<'EOF'
server_addr = "你的服务器地址"
server_port = 7000

[auth]
token = "与服务端一致的口令"

# 把内网的 22 端口映射到服务端的 6000
[[proxies]]
name = "ssh"
type = "tcp"
local_ip = "127.0.0.1"
local_port = 22
remote_port = 6000
EOF

nfrp-client -c frpc.toml
```

## 主要能力

| 能力 | 说明 |
|---|---|
| 代理类型 | `tcp` / `udp` / `http` / `https` / `tcpmux` / `stcp` / `sudp` / `xtcp` |
| 传输层 | TCP / KCP / QUIC / WebSocket / HTTP Upgrade，外加 TLS 封装（HTTP Upgrade 为 NFrp 专属） |
| **插件** | `http2http` · `http2https` · `https2http` · `https2https` · `tls2raw` · `static_file` · `unix_domain_socket` |
| **本地界面** | `[webServer]` 浏览器里动态增删隧道（带 CSRF 防护） |
| **动态隧道** | `[store]` 落盘，重启自动恢复 |
| 鉴权 | token（v1/v2）· **OIDC**（支持自动刷新） |
| xtcp | UDP 打洞 + QUIC/KCP 直连，打不通自动回退中继 |

## 命令行

```bash
nfrp-client -c frpc.toml        # 启动
nfrp-client verify -c frpc.toml # 只校验配置
nfrp-client reload              # 让运行中的实例重载配置
nfrp-client status              # 查状态
nfrp-client stop                # 停掉运行中的实例
```

## Windows 服务（SCM）

这是 NFrp 的扩展（官方 frp v0.72.1 没有内置服务安装器）：Windows 构建内置
`nfrp-client service` 子命令，可直接注册为 Windows 服务；Linux / macOS 构建
不含该子命令，也没有内置服务安装器。

安装、卸载与 SCM 控制需要在**提升权限的 PowerShell** 中执行；`status` 是只读
查询。安装后的服务以 **`NT AUTHORITY\NETWORK SERVICE`** 低权限账户运行，不能
自行提权；不要改成 LocalSystem。

```powershell
# 管理员 PowerShell
nfrp-client service install --name nfrp-client -c C:\ProgramData\nfrp\frpc.toml
nfrp-client service status
Get-Service nfrp-client
sc.exe query nfrp-client

nfrp-client service start
nfrp-client service pause
nfrp-client service continue
nfrp-client service stop
nfrp-client service uninstall
```

- `install` 必须显式给出 `--name` 与 `-c/--config`（无默认值）；还支持
  `--display-name`、`--description`、`--start-type auto|demand|disabled`
  （默认 `auto`，别名 `automatic` / `manual` / `disable`）。其它动作接受
  `--name`（默认 `nfrp-client`）。
- `service run` 由 SCM 按 `"<exe>" service run --name "<name>" --config "<abs config>"`
  拉起，一般不用手动执行；它会把工作目录切到配置文件所在目录，因此相对路径
  （证书、`[log] to`、`[store] path` 等）都相对该目录。
- `service start` 在 SCM 报告 `RUNNING` 且 300 ms 稳定复核通过后返回；服务在
  解析配置之前就上报 `RUNNING`，所以配置错误可能紧接着表现为 `STOPPED` 和非零
  退出码——查看 `service status`。`service stop` 会中止控制会话；普通停止时 SCM
  包装层最多等 10 秒让应用结束，系统关机（`SERVICE_CONTROL_SHUTDOWN`）只用 4 秒
  宽限期（`WaitToKillServiceTimeout` 常见 5 秒）。仍未结束就 abort 应用 future
  并以服务特定退出码 3 上报 `STOPPED`。
- **暂停语义**：`service pause` 会让客户端**中止当前控制会话**，并在 `continue`
  前不再重连、不消耗退避。已建立的工作连接 relay 与已经打开的 visitor 连接是
  独立任务，会继续运行到连接关闭；新的 visitor 连接会等待下一次控制会话（`continue`
  后重连产生的会话）。暂停会话的 P2P tunnel-manager 缓存会被清除，在途 P2P 任务
  不会被中止。`service continue` 立即重连（无需等完退避）。暂停期间 `service stop`
  / 关机仍然生效。`service status` 的状态名是小写（`running` / `paused` /
  `stopped` 等）。

**启动重试。** 客户端服务若在网络就绪前启动，连接失败（网络 / 代理 / KCP 未就绪）
不会退出：首次登录按 1、2、4、8、10、10… 秒退避重试（上限 10 秒）。服务端明确
拒绝登录时，`loginFailExit = true`（默认）仍会退出，`loginFailExit = false` 则继续
重试。无变化的 reload 不再重置剩余退避时间。

### 权限

安装器先确认管理员权限，再以只读方式检查配置、可执行文件及祖先目录的 DACL
（含继承 ACE）：发现可能阻止 NETWORK SERVICE 的 deny ACE，或 ACL 不可读 / ACE
类型未知，会直接取消安装、不修改 ACL；否则只为 NETWORK SERVICE 追加配置文件
`(R)` 与可执行文件 `(RX)` 的安全 allow ACE（仅当 NETWORK SERVICE 自身尚无覆盖
所需权限的 allow ACE 时才追加），不改父目录 / 继承、
不删 deny、不授予写权限。祖先目录穿越依赖 NETWORK SERVICE 默认的“绕过遍历
检查”特权。

**可执行文件及其目录应由管理员控制。** 安装器只授予 NETWORK SERVICE 读 / 执行
权限，不检查谁可以写它；能替换可执行文件的本地非管理员用户就能以 NETWORK
SERVICE 身份执行代码。请放在管理员控制的目录（如 `C:\Program Files\NFrp` 或
写入受限的 `C:\ProgramData\nfrp`），并确保配置、证书 / 密钥、`tokenSource`
输入、`[store]` 与 include 不能被其它本地用户写入。

其它被引用的文件（TLS 证书 / 密钥 / CA、`tokenSource`、include 等）需自行授予
读权限；`[log] to` 必须写到文件（服务没有控制台，stdout 日志会丢失）；使用
`[store]` 时，其路径及所在目录需要写权限。建议放在 `C:\ProgramData\nfrp` 并
显式授权仅需要的权限：

```powershell
icacls "C:\ProgramData\nfrp" /grant "*S-1-5-20:(OI)(CI)(RX)"
icacls "C:\ProgramData\nfrp\logs" /grant "*S-1-5-20:(OI)(CI)(M)"
# 使用 [store] 时：
icacls "C:\ProgramData\nfrp\store" /grant "*S-1-5-20:(OI)(CI)(M)"
```

`*S-1-5-20` 是 Network Service 的知名 SID，兼容非英文 Windows。

Windows 上客户端通常只需主动外连；若开启远程面板端口，Windows 防火墙不会为
服务弹出“允许访问”提示，请预先创建入站规则。

升级 / 重装、服务“标记为删除”、`sc.exe` 用法与完整暂停语义见根
[README.zh-CN.md 的 Windows 服务（SCM）章节](../README.zh-CN.md#windows-service-scm)。

## 安全说明

* 客户端连服务端的 TLS **默认不校验服务端证书** —— 与官方 frpc 一致
  （否则官方 frps 全连不上）。要校验请配 `transport.tls.verifyServerCert = true`
  并给出 `trustedCaFile`，或配 0.72 的 `transport.tls.useSystemCa = true`。
* 服务端通过面板下发的"新增代理"**会被强制校验**：不允许任何 `plugin*` 字段，
  且 `local_addr` 必须是回环地址 —— 防止服务端把客户端变成开放代理。

细节见 [SECURITY-ALL-FIXES.md](../SECURITY-ALL-FIXES.md)（第一 ~ 第十七轮，覆盖 v0.5.5 ~ v0.6.6）；
之后的修复记在 [CHANGELOG.md](../CHANGELOG.md)。

## 兼容性

* 官方 frp **0.72.1** 实测互通
* `nfrp-client -v` 输出裸 `0.72.1`；`-V` 输出 `nfrp-client 0.7.11`
* 支持老式 `frpc.ini`（自动识别）
* `transport.protocol = "http-upgrade"` / `[transport.httpUpgrade]` 与 `[httpSys]` 是 NFrp 专属扩展，官方 frp 0.72.1 会拒绝这些字段/协议

## Round 28 官方对齐要点

- **管理 API / CLI**：`GET /api/status` 默认返回官方 `{proxyType: [...]}` map，NFrp 富状态用 `?format=nfrp`；浏览器来源写操作要求回环 `Origin` + `X-Nfrp-Client: 1`，无浏览器头的 Basic Auth 官方 CLI/SDK 可省略。`--api-timeout` 接受 Go duration；用法错误退出 1，`--help`/`-v` 退出 0，`nathole` 打印 help 并退出 0。本地 Web 限制 128 并发连接、整请求读取 10 秒。
- **Store**：`[store]` 文件为官方 frpc JSON（`proxies` + `visitors`，camelCase `localIP`/`localPort`），迁移/重写前生成 `.bak`；支持 `/api/store/proxies*` 与 `/api/store/visitors*`。`assetsDir` 使用官方 `/static/` 布局（`/` 301 `/static/`），仅 GET（HEAD 405）；`/debug/pprof/profile` 默认 30 秒，300 秒等待上限、溢出立即返回、16 槽 503 闸门，Windows 返回合法合成 pprof（200），`trace` 返回合法合成 Go 1.26 trace v2（200）。
- **配置 / OIDC / VNet**：Go `int64` 字段接受负数，整值 float（`7000.0`/`1e3`）接受；`serverPort` 为 `int64`（`-1`/越界值 verify 通过、dial 时报错），`remotePort` 仍提前校验。Windows OIDC 信任同时读取 CurrentUser ROOT 与 LocalMachine ROOT；官方 OIDC 客户端保留自身 wire 名（无 subject 前缀）。VirtualNet 支持 IPv4/IPv6，`virtual_net` visitor 经 `vnet_port` 由原生 VirtualNet 承载（NFrp 控制面与官方不互通）。
- **插件 / 传输**：`https2http`/`https2https` 默认入站 ALPN `h2` + `http/1.1`（`enableHTTP2=false` 仅 `http/1.1`），SNI/Host 不一致回 421；`static_file` 对齐官方前缀/仅 GET、Range/IMS/404；`http_proxy` 为 HTTP/1.1。KCP 使用 kcp-go 10+3 FEC 与默认 TLS（`tls.enable=true` + `0x17`）；QUIC `tls.enable=false` 忽略 CA/证书并 insecure-skip-verify（仍加密）。

## Round 29 官方对齐要点

- **插件**：`static_file` 对齐 `MakeHTTPGzipHandler` 怪癖、multi-range、`If-Range`、条件校验与 index symlink confinement；`http_proxy` 对齐认证、CONNECT、gzip、CL/缓冲与重复 Host 400；桥接 SNI/Host 421 支持任意 scheme 的绝对 URI authority，SOCKS5 失败回 REP 5/4、成功回真实 BND。
- **配置 / OIDC**：legacy INI include 不再要求 `[common]`，`localIP` 缺省 127.0.0.1，`localPort` 缺省/空为 0；`proxyProtocolVersion` 精确匹配并位于 `[proxies.transport]`；`-c ""` 等同未指定配置。OIDC 客户端增加同步 JWKS 刷新、issuer/alg 校验，并在官方 frps 上回退到配置 `user` 作为 wire 名。
- **NLink / VNet**：`features=[]` 不发 preamble；`batch_work_conn` 双方协商并以服务端为上限；`knock_secret` 启用内置 knocker（仅显式 TCP `remotePort`，需与访客同源 IP）。`virtualNet.mode = "official"` 仅在 NFrp 客户端启用，使用官方 STCP `virtual_net` wire，支持 IPv4/IPv6 互通；整个 `[virtualNet]` 运行参数（mode/address/mtu 等）启动期固化，reload 修改会 400 提示重启。

## 许可

Apache-2.0

## 链接

* 仓库：<https://github.com/Nu0vo1212/Rust-Frp>
* 问题反馈：<https://github.com/Nu0vo1212/Rust-Frp/issues>

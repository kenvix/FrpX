# FrpX

FrpX 是用 Rust 编写的反向代理工具，支持 frp v1 和 v2 协议。服务端接收外部连接，客户端从内网主动连接服务端，再将流量转发到本地应用。

[服务端](server/README.md) · [客户端](client/README.md) · [公共库](common/README.md) · [English](README.md)

## 安装

使用 Rust 1.89 或更高版本，在仓库根目录执行以下命令。

```text
cargo build --release --locked -p frpx-server -p frpx-client
```

将 `target/release` 下的 `frpx-server` 放到服务器，将 `frpx-client` 放到内网主机。以下示例假设程序已加入 PATH。发行包内以兼容上游的 `frps` 和 `frpc` 提供；使用发行包时请相应替换命令名。

使用发行包时，执行 `frps -V` 或 `frpc -V` 查看 FrpX 版本。`-v`、`--version` 和 `--frp-version` 显示兼容的上游 frp 版本。已有安装请参阅[升级与回退](docs/operations.md)，其中包括 Docker Compose、systemd 和 Windows 服务的操作步骤。

## 构建档位

x86、x64 和 ARM 默认以全局 O3 编译。Linux x64 和 ARM 的 `performance` 包与默认包使用同一份程序。ARM 另有 `min-size` 版，MIPS 保留原有构建选项。KCP 纠错可在运行时自动选择 AVX-512BW、AVX2、SSSE3 或 ARM64 NEON。仅支持 SSE2 的 x64 处理器会使用通用实现。详见[构建配置](docs/build-profiles.md)。

## 转发一个 TCP 端口

假设内网应用监听 `127.0.0.1:8080`，用户通过服务器的 `18080` 端口访问它。服务器还需开放 TCP 端口 `7000`，供客户端建立连接。请限制两个端口的访问来源，并为应用设置访问权限。

### 1. 配置服务端

在服务器上创建 `frps.toml`。将示例令牌替换为随机生成的密钥，两端使用相同的值。

```toml
bindPort = 7000
allow_ports = [{ single = 18080 }]

[auth]
method = "token"
token = "REPLACE_WITH_SHARED_TOKEN"
```

检查配置并启动程序。

```text
frpx-server verify -c frps.toml
frpx-server -c frps.toml
```

### 2. 配置客户端

在内网主机上创建 `frpc.toml`。填写服务器地址和与服务端相同的令牌。

```toml
serverAddr = "frps.example.com"
serverPort = 7000

[auth]
method = "token"
token = "REPLACE_WITH_SHARED_TOKEN"

[[proxies]]
name = "app"
type = "tcp"
localIP = "127.0.0.1"
localPort = 8080
remotePort = 18080
```

检查配置并启动程序。

```text
frpx-client verify -c frpc.toml
frpx-client -c frpc.toml
```

### 3. 验证转发

如果应用使用 HTTP，先在内网主机访问 `http://127.0.0.1:8080/`，再从允许访问的外部主机请求 `http://frps.example.com:18080/`。两次请求应到达同一个应用。TCP 转发不会为应用添加 HTTPS。

| 现象 | 检查项 |
| --- | --- |
| 客户端连接超时 | 确认服务器地址、控制端口和防火墙规则 |
| 身份验证失败 | 核对两端的认证方式、令牌和系统时间 |
| 代理注册失败 | 检查远程端口是否已被占用，是否在服务端允许的范围内 |
| 代理已注册但应用没有响应 | 从客户端所在的网络环境访问本地应用。容器内的回环地址指向容器自身 |

## 选择代理类型

| 需求 | 类型 | 工作方式 |
| --- | --- | --- |
| 转发单个端口 | `tcp`、`udp` | 在服务端监听远程端口 |
| 按域名转发网站 | `http`、`https` | 根据 Host 或 TLS SNI 选择应用。HTTPS 证书由内网应用提供 |
| 共用 CONNECT 端口 | `tcpmux` | 根据 CONNECT 请求的目标地址选择服务 |
| 限定访问者 | `stcp`、`sudp` | 访问者运行客户端并提供共享密钥 |
| 点对点连接 | `xtcp` | 服务端协调双方尝试建立直连 |

详细配置见 [frps.toml](assets/frps.toml) 和 [frpc.toml](assets/frpc.toml)。与官方 frp 混用时，请先用双方均支持的配置验证连接。HTTP Upgrade 和 [NLink](docs/nlink.md) 等扩展需要双方支持。

## Windows 服务

在管理员终端执行以下命令。服务账户需要读取程序和配置文件的权限。请限制普通用户对程序、配置和上级目录的写入权限。

```powershell
frpx-server service install --name frpx-server -c C:\ProgramData\frpx\frps.toml
frpx-server service start
frpx-server service status
```

维护时可执行 `service pause` 和 `service continue`。卸载前先执行 `service stop`，再执行 `service uninstall`。

客户端使用 `frpx-client` 和 `frpc.toml`。

## Docker

官方多架构镜像（`linux/amd64`、`linux/arm64`）发布在 Docker Hub：

- [`kenvix/frpx-server`](https://hub.docker.com/r/kenvix/frpx-server)：`frps` 与服务端示例配置，入口 `frps`。
- [`kenvix/frpx-client`](https://hub.docker.com/r/kenvix/frpx-client)：`frpc` 与客户端示例配置，入口 `frpc`；示例默认启用了 SSH 代理，请先修改配置再运行。

每次发版都会发布不可变的 `:vX.Y.Z` 标签；`:latest` 始终指向最新的稳定语义化版本，重跑旧版本发布不会把 `latest` 回退。生产环境建议固定版本标签。镜像以非 root 用户 `nobody` 运行并包含 CA 证书。以下 PowerShell 示例使用上文的端口与挂载配置：

```powershell
docker run --rm -p 7000:7000 -p 18080:18080 --mount "type=bind,source=$PWD/frps.toml,target=/etc/frpx/frps.toml,readonly" kenvix/frpx-server:latest
docker run --rm --mount "type=bind,source=$PWD/frpc.toml,target=/etc/frpx/frpc.toml,readonly" kenvix/frpx-client:latest
```

本地程序可通过 frpc [查询真实来源并上报封禁](docs/ban-reports.md)。如需与 Nginx 共用 IP 封禁名单，请参阅[共享封禁表配置](server/README.md#与-nginx-honeypot-共享封禁名单)。

## 许可证

[Apache License 2.0](LICENSE)

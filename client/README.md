# FrpX 客户端

`frpx-client` 运行在能访问内网应用的主机上。它是源码构建的程序名；发行包内以兼容上游的 `frpc` 提供。以下命令使用 `frpx-client`，使用发行包时请替换为 `frpc`。

使用 `frpc -V` 核对 FrpX 版本。更新已有服务时，请参阅[升级与回退](../docs/operations.md)。

## 配置与运行

以下示例将服务器的 TCP 端口 18080 转发到内网主机的 8080 端口。启动前，请确认服务端允许申请端口 18080，且客户端能访问本地应用。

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

添加其他代理时，为每个代理创建一个 `[[proxies]]` 表，并使用不同的名称。若使用 `local_addr = "127.0.0.1:8080"` 指定本地地址，请移除同一代理的 `localIP` 和 `localPort`。

## 连接与传输

客户端直连服务端时会尝试 DNS 返回的候选地址。如果第一个地址尚未返回结果，250 毫秒后尝试下一个地址。如果连接立即失败，就直接尝试下一个。所有地址共用一次连接的超时时间，任一连接成功后取消其余尝试。

使用 WebSocket 时，在客户端配置中添加以下设置。已有 `[transport]` 时，将选项合并到该表。

```toml
[transport]
protocol = "wss"
tcpMux = true
tcpMuxKeepaliveInterval = 30
```

- `wss` 先建立 TLS 连接，再执行 WebSocket 升级。使用 HTTPS 反向代理时，入口需要转发 WebSocket 升级请求，默认路径为 `/~!frp`。
- `websocket` 先执行 HTTP 升级。开启 `transport.tls.enable` 时，再在升级后的字节流上建立 TLS 连接。
- `tcpMuxKeepaliveInterval` 的单位为秒，默认值为 30。设为 0 时，客户端停止检查多路复用会话的接收超时。服务端仍按自己的配置检查。

这些选项控制 frpc 与 frps 之间的传输。对外提供网站时，仍需在 `[[proxies]]` 中选择代理类型。若在 Nginx 上终止网站的 TLS 连接，请参阅[向 Nginx 发布网站](../server/README.md#向-nginx-发布网站)。

### 访问者与断线重连

客户端重新连接 frps 期间，STCP 和 XTCP 访问者收到新的本地连接后，最多等待 15 秒。超过这个时间仍未恢复控制会话，客户端会关闭这条本地连接，应用可以稍后再试。

SUDP 访问者保持本地 UDP 端口，等控制会话恢复后重新建立工作连接。客户端停止时，正在等待会话的任务会随之退出。

## 本地管理

在 `frpc.toml` 中添加以下配置，重新启动客户端后访问 <http://127.0.0.1:7400/>。

```toml
[webServer]
addr = "127.0.0.1"
port = 7400
user = "admin"
password = "REPLACE_WITH_ADMIN_PASSWORD"
```

| 命令 | 用途 |
| --- | --- |
| `frpx-client status -c frpc.toml` | 查看代理状态 |
| `frpx-client reload -c frpc.toml` | 重新读取配置 |
| `frpx-client stop -c frpc.toml` | 停止客户端 |

## Windows 服务

在管理员终端执行以下命令。服务账户需要读取程序和配置文件的权限。请限制普通用户对程序、配置和上级目录的写入权限。

```powershell
frpx-client service install --name frpx-client -c C:\ProgramData\frpx\frpc.toml
frpx-client service start
frpx-client service status
```

维护时可执行 `service pause` 和 `service continue`。卸载前先执行 `service stop`，再执行 `service uninstall`。

[客户端配置示例](../assets/frpc.toml) · [服务端配置](../server/README.md) · [许可证](../LICENSE)

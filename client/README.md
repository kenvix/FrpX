# FrpX 客户端

`frpx-client` 运行在能访问内网应用的主机上。它是源码构建的程序名；发行包内以兼容上游的 `frpc` 提供。以下命令使用 `frpx-client`，使用发行包时请替换为 `frpc`。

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

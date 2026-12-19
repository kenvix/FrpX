# FrpX 服务端

`nfrp-server` 接收客户端的控制连接，并按代理配置将请求转发给对应的客户端。发行包中的程序名为 `frps`。

## 配置与运行

以下示例仅允许客户端申请 TCP 或 UDP 端口 18080。请在防火墙中限制控制端口 7000 和代理端口 18080 的访问来源。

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
nfrp-server verify -c frps.toml
nfrp-server -c frps.toml
```

## 管理面板

将以下配置追加到 `frps.toml`。启动后，在服务器上访问 <http://127.0.0.1:7500/>。如需远程管理，可通过 SSH 转发端口。

```toml
[webServer]
addr = "127.0.0.1"
port = 7500
user = "admin"
password = "REPLACE_WITH_ADMIN_PASSWORD"
```

请单独设置管理密码。使用 `/api/status` 查看客户端和代理状态。如需 Prometheus 指标，请在首个 TOML 表头之前设置 `enablePrometheus = true`，然后访问 `/metrics`。

## 向 Nginx 发布网站

在 Linux 上预先创建仅供 frps 和 Nginx 使用的目录，在服务端 TOML 文件的首个表头之前设置以下选项。

```toml
nginxBridge = "/run/frpx"
```

frps 在目录内创建域名索引 `routes`、HTTP 套接字 `http.sock` 和控制套接字 `watch.sock`。目录由 frps 用户管理，Nginx 工作进程需要读取索引和连接两个套接字的权限。两个容器应共享整个目录。

在 Nginx 中加载 FrpX 模块并配置 `frpx_routes /run/frpx/routes;`。在默认虚拟主机上终止 TLS，将已注册域名的请求转发到 `http.sock`。客户端使用 `type = "http"` 注册域名。已有虚拟主机仍由 Nginx 优先匹配。添加网站后，无需重新加载 Nginx。

如需在 frps 重启后自动恢复，请确保 frpc 持续运行并重新连接。共享目录配置与 HoneyPot 封禁设置相互独立。

## 与 Nginx HoneyPot 共享封禁名单

在服务端 TOML 文件的首个表头之前添加以下配置。

```toml
honeypotEnabled = true
honeypotTable = "/run/honeypot/table"
```

默认关闭。省略路径时使用上面的默认值。修改开关或路径后须重启服务端。启用前先启动 honeypotd，确保服务账户能读取共享表。若文件无法打开、版本或布局不匹配，服务端会拒绝启动。

服务端通过只读内存映射查询 HoneyPot v6 表（Linux x86-64 布局）。在 Docker Compose 中可将宿主机的共享表单独挂载到 frps 容器。

```yaml
volumes:
  - /home/config/nad-state/table:/run/honeypot/table:ro
```

每次执行 IP 访问检查时，服务端先检查本地 ACL，再用连接对端的 IP 查询共享表。控制连接、代理端口、虚拟主机和管理面板均受限制。若前方有反向代理，请确认服务端看到的对端地址。自动封禁、手动封禁、解封和过期均在下次检查时生效。白名单仍须通过本地 ACL。已建立的 TCP 连接继续运行。连续八次读取均遇到写入冲突时，本次只执行本地 ACL。

请仅挂载可信的共享表。运行期间不得截断文件。重建或替换共享表时，先停止 frps，待新表就绪后重新启动。按文件挂载的容器需要重新创建，以便挂载新文件。

## Windows 服务

在管理员终端执行以下命令。服务账户需要读取程序和配置文件的权限。请限制普通用户对程序、配置和上级目录的写入权限。

```powershell
nfrp-server service install --name nfrp-server -c C:\ProgramData\nfrp\frps.toml
nfrp-server service start
nfrp-server service status
```

维护时可执行 `service pause` 和 `service continue`。卸载前先执行 `service stop`，再执行 `service uninstall`。

[服务端配置示例](../assets/frps.toml) · [客户端配置](../client/README.md) · [许可证](../LICENSE)

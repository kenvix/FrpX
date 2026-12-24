# FrpX 服务端

`frpx-server` 接收客户端的控制连接，并按代理配置将请求转发给对应的客户端。它是源码构建的程序名；发行包内以兼容上游的 `frps` 提供。以下命令使用 `frpx-server`，使用发行包时请替换为 `frps`。

使用 `frps -V` 核对 FrpX 版本。更新已有服务时，请参阅[升级与回退](../docs/operations.md)。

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
frpx-server verify -c frps.toml
frpx-server -c frps.toml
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

打开控制台，输入 `webServer.password` 设置的密码。会话有效期为八小时。退出登录、重启服务端或重新加载修改后的管理凭据，相关会话就会失效。远程访问请使用 HTTPS 或 SSH 端口转发。

控制台每十秒刷新一次。运行概览显示连接数、上下行速率、代理类型和流量排行。客户端页面可查看来源地址、协议和代理列表，也可断开客户端。对允许远程管理的客户端，管理员可以添加或移除代理。点击表头排序，使用表格底部的页码跳转。导出 CSV 时只包含筛选后的记录。

要显示客户端地区，在启动 frps 前将环境变量 `FRPX_GEOIP_DB` 设为 GeoIP2 或 GeoLite2 City 数据库的本地路径。容器内请将数据库以只读方式挂载到该路径。frps 通过内存映射读取数据库。更新时请将新文件重命名到原路径，然后重新创建容器，切勿原地改写或截断已映射的文件。地图在本地绘制，可用滚轮缩放、拖动平移。没有定位数据的地址仍显示在列表里。

### 管理 API

向 `/api/session/login` 发送 POST 请求，请求体为包含 password 字段的 JSON 对象。登录和退出请求都需要 `X-Frpx-Csrf: 1`。登录成功后保留响应中的会话 Cookie，并在后续请求中发送。退出时向 `/api/session/logout` 发送 POST 请求。浏览器发起的写请求也需要上述请求头。

服务端管理接口不再接受 HTTP Basic 认证。采集受保护的 `/metrics` 时也需要有效会话。健康检查可继续使用 `/api/healthz`。

## TCP 多路复用

`transport.tcpMux` 开启后，控制连接和工作连接可以共用同一条 TCP 连接。服务端和客户端各自读取 `transport.tcpMuxKeepaliveInterval`，默认值为 30 秒。任意入站数据都能刷新接收时间，包括业务数据和 yamux 控制帧。

默认设置下，服务端连续 40 秒没有收到数据时，会在下一次检查时关闭会话。自定义间隔时，超时阈值为该间隔加 10 秒，最短 30 秒。将间隔设为 0 可关闭本端的接收超时检查。服务端仍会定期检查没有活跃流的会话，在距上次开流至少 30 秒后回收它们。

## 向 Nginx 发布网站

在 Linux 上预先创建仅供 frps 和 Nginx 使用的目录，在服务端 TOML 文件的首个表头之前设置以下选项。

```toml
nginxBridge = "/run/frpx"
```

frps 在目录内创建域名索引 `routes`、HTTP 套接字 `http.sock` 和控制套接字 `watch.sock`。目录由 frps 用户管理，Nginx 工作进程需要读取索引和连接两个套接字的权限。两个容器应共享整个目录。

在 Nginx 中加载 FrpX 模块并配置 `frpx_routes /run/frpx/routes;`。在默认虚拟主机上终止 TLS，将已注册域名的请求转发到 `http.sock`。客户端使用 `type = "http"` 注册域名。已有虚拟主机仍由 Nginx 优先匹配。添加网站后，无需重新加载 Nginx。

如需在 frps 重启后自动恢复，请确保 frpc 持续运行并重新连接。共享目录配置与 HoneyPot 封禁设置相互独立。

## 与 Nginx HoneyPot 共享封禁名单

如需从 frpc 接收封禁报告，请参阅[第三方封禁上报](../docs/ban-reports.md)。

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
frpx-server service install --name frpx-server -c C:\ProgramData\frpx\frps.toml
frpx-server service start
frpx-server service status
```

维护时可执行 `service pause` 和 `service continue`。卸载前先执行 `service stop`，再执行 `service uninstall`。

[服务端配置示例](../assets/frps.toml) · [客户端配置](../client/README.md) · [许可证](../LICENSE)

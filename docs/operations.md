# FrpX 升级与回退

升级前先确认服务实际使用的程序、配置文件、运行账户和工作目录。重启 frps 会中断这台服务器上的隧道。若管理连接也经过同一条隧道，先准备一条独立的管理通道。

## 选择安装包

从 [GitHub Releases](https://github.com/kenvix/FrpX/releases) 选择与操作系统和处理器架构匹配的安装包。发行包中的服务端和客户端分别名为 `frps` 和 `frpc`。用 Cargo 构建时，程序名分别为 `frpx-server` 和 `frpx-client`。

| 需要确认的内容 | 服务端 | 客户端 |
| --- | --- | --- |
| 当前程序的 FrpX 发行版本 | `frps -V` | `frpc -V` |
| 兼容的上游 frp 版本 | `frps -v` | `frpc -v` |
| 新程序能否解析现有配置 | `frps verify -c frps.toml` | `frpc verify -c frpc.toml` |

`--version` 和 `--frp-version` 与小写的 `-v` 相同。即使 FrpX 已经升级，兼容版本也可能保持不变。系统中装有多份程序时，使用绝对路径执行 `-V`。

Linux x64 和 ARM 的默认包与 `performance` 包使用相同的 O3 构建。Windows x64 默认也使用 O3。KCP 纠错会在运行时选择指令集，只有 SSE2 的 x64 处理器也可使用同一份程序。ARM 的小体积版本和 MIPS 的构建选项见[构建配置](build-profiles.md)。

## 升级前准备

1. 保留可用的旧程序或旧镜像标签，备份配置、服务定义、环境文件及动态代理存储。记录升级前已注册的代理名称、端口和域名，便于重启后逐项核对。
2. 将新版程序解压到单独的目录。用服务运行账户和原有环境运行新版程序的 `verify`。如果配置使用相对路径、环境变量或额外配置目录，请沿用服务启动时的工作目录和参数。
3. 先选择一个实例升级。待客户端重新登录、代理注册成功并能访问实际应用后，再更新其余实例。配置检查本身不会建立隧道。

## Docker Compose

下面以服务名 `frps` 和官方镜像 `kenvix/frpx-server` 为例。先在原 Compose 项目目录确认服务名和当前版本。

```text
docker compose config --services
docker compose ps
docker compose exec -T frps /usr/local/bin/frps -V
```

使用版本标签时，先将 Compose 中的镜像改为目标版本。使用 `latest` 时，记录当前的 FrpX 版本，便于回退。以下命令采用官方镜像的默认入口和配置路径。自定义了入口、配置挂载或服务名时，按实际情况替换。

```text
docker compose pull frps
docker compose run --rm --no-deps frps -V
docker compose run --rm --no-deps frps verify -c /etc/frpx/frps.toml
```

确认版本和配置正确后，单独更新该服务。

```text
docker compose up -d --no-deps frps
docker compose exec -T frps /usr/local/bin/frps -V
docker compose ps frps
docker compose logs --since 5m --tail 100 frps
```

客户端镜像为 `kenvix/frpx-client`，程序路径为 `/usr/local/bin/frpc`，默认配置路径为 `/etc/frpx/frpc.toml`。官方镜像以 `nobody` 用户运行，挂载的配置和证书须可读。

## Linux systemd

仓库提供 [frpx-client.service](../packaging/systemd/frpx-client.service) 和 [frpx-server.service](../packaging/systemd/frpx-server.service)。已有安装可能沿用 `frpc.service` 或其他名称。以下示例使用仓库中的客户端服务定义。

```text
systemctl show frpx-client.service -p FragmentPath -p User -p WorkingDirectory -p ExecStart
/usr/local/bin/frpc -V
/opt/frpx/new/frpc -V
/opt/frpx/new/frpc verify -c /etc/frpx/frpc.toml
```

将 `/opt/frpx/new/frpc` 换成新程序的实际路径。若由软件包管理器安装，沿用原有升级方式。手工安装时，在目标目录准备新文件，核对其所有者、执行权限和所需的文件能力，再通过重命名替换程序。仅当服务定义也有变化时，才需要先执行 `systemctl daemon-reload`。

```text
systemctl restart frpx-client.service
systemctl show frpx-client.service -p ActiveState -p SubState -p MainPID
journalctl -u frpx-client.service --since "5 minutes ago" -n 100 --no-pager
```

若 `MainPID` 为 `1234` 且主进程就是 frpc，执行 `/proc/1234/exe -V` 可以核对运行中进程所用的程序文件。若主进程是启动器，使用实际 frpc 进程的 PID。服务端示例使用 `frpx-server.service`、`/usr/local/bin/frps` 和 `/etc/frpx/frps.toml`。

## Windows 服务

在管理员 PowerShell 中查看服务注册信息。使用服务包装程序时，还须在包装程序的配置中确认实际可执行文件和启动参数。

```powershell
Get-CimInstance -ClassName Win32_Service -Filter "Name='frpx-client'" |
    Select-Object Name, State, StartName, PathName, ProcessId
& 'C:\FrpX\new\frpc.exe' -V
& 'C:\FrpX\new\frpc.exe' verify -c 'C:\ProgramData\frpx\frpc.toml'
```

用实际服务名和路径替换示例值。确认配置检查成功后，执行 `Stop-Service -Name frpx-client`。服务停止后保留旧程序，按原文件名放入新程序，保留原有的访问权限、服务账户和启动参数。无需重新注册服务。

```powershell
Start-Service -Name frpx-client
Get-Service -Name frpx-client
Get-Process -Name frpc | Select-Object Id, Path, StartTime
& 'C:\FrpX\frpc.exe' -V
```

如果客户端由任务计划程序启动，请在原任务里核对程序路径，再通过该任务停止和启动客户端。避免同时启动第二份使用相同配置的客户端。

## 重启后检查

先看 frps 日志，确认客户端重新登录且代理注册成功。已启用客户端 [本地管理接口](../client/README.md#本地管理) 时，可执行 `frpc status -c frpc.toml` 查看各代理状态。最后通过实际入口访问应用，例如用原域名访问网站，核对证书、HTTP 状态和页面内容。

| 现象 | 检查方法 |
| --- | --- |
| 服务运行正常，代理没有恢复 | 检查 frpc 能否连接控制端口，再检查两端的认证方式和代理注册日志。核对服务使用的配置路径和环境。 |
| 代理已注册，应用没有响应 | 从 frpc 所在的网络环境访问后端。容器中的 `127.0.0.1` 指向容器自身。 |
| Nginx 返回 502 或没有匹配到网站 | 检查客户端是否用 `type = "http"` 注册域名，以及 frps 和 Nginx 是否共享整个 `nginxBridge` 目录。Nginx 工作进程须能读取 `routes` 并连接 `http.sock` 和 `watch.sock`。在 Nginx 上终止 TLS 时，检查是否已有同名虚拟主机优先匹配。 |
| 开启 HoneyPot 后 frps 无法启动 | 先启动 honeypotd，检查共享表的路径、布局和读取权限。重建共享表前先停止 frps。若按单个文件挂载，替换文件后须重新创建容器。 |
| frpc 回复 `QUEUED`，控制台中没有封禁记录 | 该回复只表示本机已排队。先检查 frps 的报告验证日志，再核对两端时钟以及 `FRPX_HP_SOCKET` 与 `HP_REPORT_SOCKET` 指向的共享套接字。 |
| 控制台没有显示地区 | 检查 frps 是否能读取 `FRPX_GEOIP_DB` 指向的 City 数据库。更新时使用新文件替换原文件，重新启动进程或重新创建容器，避免截断正在映射的文件。 |

[网站转发](../server/README.md#向-nginx-发布网站)、[共享封禁表](../server/README.md#与-nginx-honeypot-共享封禁名单)和[第三方封禁上报](ban-reports.md)可分别配置。frps 独立维护的内存封禁记录在重启后清空，持久化的共享记录由 honeypotd 管理。

## 回退

若新版本无法恢复业务，暂停其余实例的升级，保留当前日志和配置副本。

- **Docker Compose**　将镜像改回升级前的版本标签，用相应版本检查配置后，执行 `docker compose up -d --no-deps frps`。已更新的 `latest` 标签仍会指向新镜像。
- **systemd 或 Windows 服务**　停止受影响的服务，恢复旧程序。如配置格式或动态代理存储发生变化，恢复与该版本匹配的副本。用旧程序执行 `verify` 后，再启动原服务。

再次核对 `-V` 输出、代理注册状态和实际应用响应。

# 第三方封禁上报

frpc 在本机接收来源地址查询和封禁请求，通过已建立的控制连接向 frps 上报。frps 校验上报密钥、当前会话、时间戳和随机数。持有上报密钥的客户端可以请求封禁任意单播来源地址，无须目标此前访问过该服务器。请仅向受信任的客户端分发上报密钥。回环、未指定和多播地址不予封禁。

## 配置

准备两把独立的随机密钥，每把包含 32 至 128 个非空白可打印 ASCII 字符，文件末尾可以包含一个换行符。将文件读权限限制在对应服务账户。为各进程设置环境变量，重启后生效。

| 进程 | 环境变量 | 示例 |
| --- | --- | --- |
| frps | `FRPX_REPORT_KEY_FILE` | `/etc/frp/report.key` |
| frpc | `FRPX_REPORT_KEY_FILE` | `/etc/frp/report.key` |
| frpc | `FRPX_LOCAL_KEY_FILE` | `/etc/frp/local.key` |
| frpc | `FRPX_BAN_SOCKET` | `/run/frpc/report.sock` 或 `\\.\pipe\MoeNetFrp` |

frps 未配置上报密钥时忽略报告。frpc 未配置端点时不启动本机服务。Unix 套接字的父目录必须已存在，且组和其他用户均无写权限。套接字权限为 0660。Windows 命名管道仅接受本机连接，访问权限限于所有者、SYSTEM 和管理员。

[MoeNetSSH](https://github.com/kenvix/openssh-frpc) 使用以下 sshd_config 指令。FrpcKeyFile 与 frpc 的 local.key 内容一致。请为该监听端口配置单独的 sshd 实例。

```text
ListenAddress 127.0.0.1
Port 22222
FrpcSocket /run/frpc/report.sock
FrpcKeyFile /etc/moenetssh/frpc.key
```

## 独立封禁和共享封禁

默认由 frps 在内存中维护最多 65536 个封禁地址。封禁一小时，容量耗尽时淘汰最早的记录。服务重启后清空。封禁对新连接生效，已建立的 TCP 连接继续运行。

若希望与 Nginx 共用封禁名单，按[共享封禁表配置](../server/README.md#与-nginx-honeypot-共享封禁名单)启用只读映射。为 frps 设置 `FRPX_HP_SOCKET=/run/frpx-reports/ban.sock`，为 honeypotd 设置 `HP_REPORT_SOCKET=/run/frpx-reports/ban.sock`。将同一目录挂载到两个服务，目录由 honeypotd 所有，权限为 0750，frps 须能写入套接字。honeypotd 负责自动封禁和持久化，保留有效白名单。数据报发送失败时，frps 在本机执行封禁。

## 本机协议

每条连接处理一次请求。所有签名均为 32 字节的原始 HMAC-SHA256 值，使用本机密钥。命令和回复采用 ASCII 编码，均以单个 LF 结束，签名覆盖末尾的 LF。

1. 程序连接 frpc，读取 32 字节随机数 C。
2. 程序发送签名 A，随后发送命令。A 的输入依次是 C 和命令。
3. 程序读取 32 字节签名 B，随后读取一行回复。B 的输入依次是 C、A 和回复。验证成功后才能使用回复。

`LOOKUP 127.0.0.1 51832 127.0.0.1 22222` 中的两对地址和端口依次为后端服务看到的 TCP 对端和本地端点。返回 `OK 203.0.113.9 43500` 或 `UNKNOWN`。仅可查询仍在转发的普通 TCP 连接。

`BAN 203.0.113.9` 请求封禁一个 IPv4 或 IPv6 地址。回复 `QUEUED` 表示已进入 frpc 的发送队列，服务端仍须验证报告。控制连接不可用或队列已满时返回 `UNAVAILABLE`，格式错误返回 `INVALID`。鉴权失败时关闭本机连接。请保持客户端和服务端时钟同步，允许的偏差为 30 秒。

/* ===========================================================================
   FrpX 文档 · 中文内容页
   ---------------------------------------------------------------------------
   与 pages.en.js 一一对应（同样的 16 个键）。
   app.js 按当前语言把 PAGES_I18N[lang] 注入 #dynamicPages。
   这里的技术数据全部来自真实源码与审计记录。
   =========================================================================== */

const PAGES_ZH = {};

/* ======================== 服务端配置 ======================== */
PAGES_ZH['config-server'] = `
<h1>服务端配置</h1>
<p class="lead">frps 的 <code>frps.toml</code> 全部配置项。键名镜像官方 frp，官方配置基本可直接用。</p>

<h2>最小可用配置</h2>
<pre><code>bind_addr = "0.0.0.0"
bind_port = 7000

[auth]
token = "至少 16 位的随机口令"</code></pre>

<h2>核心项</h2>
<div class="table-wrap">
<table>
<thead><tr><th>配置项</th><th>类型</th><th>默认</th><th>说明</th></tr></thead>
<tbody>
<tr><td><code>bind_addr</code></td><td>string</td><td><code>0.0.0.0</code></td><td>控制连接监听地址</td></tr>
<tr><td><code>bind_port</code></td><td>u16</td><td><code>7000</code></td><td>控制连接端口，工作连接复用它</td></tr>
<tr><td><code>log_level</code></td><td>string</td><td><code>info</code></td><td>trace / debug / info / warn / error</td></tr>
<tr><td><code>log_to</code></td><td>string</td><td>空</td><td>日志目录，留空走控制台；按天轮转</td></tr>
<tr><td><code>log_max_days</code></td><td>u32</td><td><code>3</code></td><td>日志保留天数</td></tr>
<tr><td><code>allow_insecure_no_auth</code></td><td>bool</td><td><code>false</code></td><td>无 token 加绑对外地址时必须显式置 true，否则拒绝启动</td></tr>
</tbody>
</table>
</div>

<h2>认证</h2>
<pre><code>[auth]
method = "token"          # token | oidc
token = "共享口令"

# OIDC 模式下：
# issuer = "https://idp.example.com"
# audience = "frpx"
# additionalScopes = ["groups"]</code></pre>

<div class="callout">
<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><path d="M12 16v-4M12 8h.01"/></svg>
<div>
<strong>OIDC 信任与线上名兼容</strong>
<p>Windows 上 OIDC 与 <code>useSystemCa</code> 同时读取 CurrentUser ROOT 和 LocalMachine ROOT。OIDC 下 <code>trustedCaFile</code> 会替换系统根（官方语义）；未配置时使用系统根。未知 <code>kid</code> 或 JWKS 过期会触发单飞、限速（10 秒）、上限 10 秒的同步刷新并重试一次；刷新失败可回退旧 keys。discovery 的 <code>issuer</code> 必须精确匹配，<code>id_token_signing_alg_values_supported</code> 限制可接受算法；缺失/null/空 <code>sub</code> 是合法且绑定到会话的 subject。FrpX OIDC 客户端连官方 frps（没有 <code>LoginResp.user</code> / <code>_frpx</code> 回显）时，代理线上名回退到配置的 <code>user</code>；连 FrpX frps 仍使用 OIDC subject 命名空间。</p>
</div>
</div>

<div class="callout">
<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><path d="M12 16v-4M12 8h.01"/></svg>
<div>
<strong>token 的唯一真源是 <code>effective_auth()</code></strong>
<p>新写法 <code>[auth] token</code> 优先，回落到旧式顶层 <code>token</code>。全代码只有这一处判定，避免历史上"两处各判一次、判反了"的问题。</p>
</div>
</div>

<h2>管理面板</h2>
<pre><code>[webServer]
addr = "127.0.0.1"   # 只让本机访问
port = 7500
user = "admin"
password = "换成强口令"</code></pre>

<div class="callout warn">
<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M10.29 3.86 1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/><path d="M12 9v4M12 17h.01"/></svg>
<div>
<strong>面板绑非回环地址时必须有账号密码</strong>
<p><code>webServer.user</code> 与 <code>webServer.password</code> <strong>都非空</strong>才算"有凭据"。任何一个为空，绑对外地址会被拒绝启动。</p>
</div>
</div>

<p>打开 <code>/</code> 访问管理面板。<code>/api/status</code> 返回运行状态，<code>/api/v2/</code> 下提供管理接口。启用 <code>enablePrometheus</code> 后，可从 <code>/metrics</code> 读取指标。健康检查接口 <code>/healthz</code> 返回空响应，<code>/api/healthz</code> 返回 <code>ok</code>。</p>

<h2>共享 Nginx HoneyPot 封禁名单</h2>
<p>在服务端 TOML 文件的首个表头之前添加以下配置。此功能默认关闭。</p>
<pre><code>honeypotEnabled = true
honeypotTable = "/run/honeypot/table"</code></pre>
<p>启动服务端之前，请确认服务账户能读取 HoneyPot v6 共享表。每次检查对端 IP 时，服务端先检查本地 ACL，再查询共享表。封禁、解封和过期会在下次检查时生效。修改路径或开关后需要重启服务端。运行期间不得截断共享表。</p>

<h2>HTTP.sys offload（Windows，FrpX 专属）</h2>
<p>Windows 上 <code>[httpSys]</code> 默认开启，把 vhost HTTP/HTTPS、HTTP.sys URL 前缀上的 WebSocket/HTTP Upgrade，以及纯 HTTP 的 <code>webServer</code>/<code>metricsServer</code> 交给内核 HTTP.sys。官方 frp v0.72.1 会把这段当作未知字段拒绝。</p>
<pre><code>[httpSys]
enable = true                          # false 回到 raw listener
httpUrlPrefixes = ["http://+:80/"]     # 省略时从 vhostHTTPPort 推导
httpsUrlPrefixes = ["https://+:443/"]  # 需要已有 HTTP.sys SSL 绑定</code></pre>
<p>省略前缀时从 <code>proxyBindAddr</code>（未设为 <code>bindAddr</code>）推导。HTTPS 需要 <code>LocalMachine\\My</code> 中的证书并用 <code>netsh http add sslcert</code> 绑定；非管理员使用通配符 <code>+</code> 前缀需要 URL ACL。自动 HTTPS 要求 SSL 绑定覆盖所有推导前缀 host。失败会打 warning，且只有该端口存在 raw listener 时才回退。<code>https://</code> 前缀只匹配 <code>wss</code> / <code>http-upgrade-tls</code>；明文 <code>websocket</code> / <code>http-upgrade</code> 匹配 <code>http://</code> 前缀。完整读完的定长与 chunked POST/PUT 保持 keep-alive；非法上游响应头 fail closed；无 body 且无 <code>Content-Length</code> 的 POST 仍由 HTTP.sys 回 411。已知限制：除 100/101 外的 interim 响应会被丢弃、vhost <code>CONNECT</code> 被拒、请求 trailers 不转发、HTTP.sys 接管的 <code>vhostHTTPSPort</code> 上的 <code>https</code> SNI 透传失效。详见 README。</p>
<p>仅当确实可能存在 HTTPS 时才运行 <code>netsh http show sslcert</code>（纯 HTTP 约节省 300 ms）；WebSocket/HTTP Upgrade offload 保留原始 <code>Transfer-Encoding</code> 值，因此非 chunked TE 仍与 raw 路径一样按 Go 口径回 501。</p>

<h2>metricsServer（v0.72）</h2>
<pre><code>[metricsServer]
addr = "127.0.0.1"
port = 7501
# user = "monitor"
# password = "a-strong-password"</code></pre>
<p>frps 与 frpc 的独立健康/指标/pprof 监听器；<code>port</code> 为 0 或未设时关闭。<code>[metricsServer.tls]</code> 支持证书/私钥，仍走 raw rustls listener，不交给 HTTP.sys。</p>

<h2>明文 HTTP/2（h2c）</h2>
<p>raw vhost listener（以及 raw 主端口的 HTTP vhost mux）在 HTTP/1.1 之外也接受 prior-knowledge <code>PRI * HTTP/2.0...</code>。限制沿用 Go HTTP/2 默认值：250 条并发流、64 KiB 头部列表、10 秒握手。<code>Upgrade: h2c</code> 未实现（与官方一致）；h2 <code>CONNECT</code> 与 RFC 8441 WebSocket 是 FrpX 超集（官方 frps 分别回 500 / PROTOCOL_ERROR）。HTTP.sys 只支持 TLS 上的 HTTP/2，且 Windows 默认接管 <code>vhostHTTPPort</code>；需要 h2c 请设 <code>[httpSys] enable = false</code> 或使用 raw 端口。</p>
<p>使用 h2c 时，1xx 之后的 <code>RST_STREAM</code> 会取消 handler；缺少 <code>:authority</code> 时回退到 <code>Host</code>；早期 413 响应有有界宽限期；Content-Length 不匹配会重置残余流。</p>

<h2>HTTP 虚拟主机</h2>
<p>转发头遵循 Go ReverseProxy：<code>X-Forwarded-For</code> 追加对端地址；<code>X-Forwarded-Host</code> / <code>X-Forwarded-Proto</code> 用原始 Host/scheme 覆盖；删除 <code>Forwarded</code>；<code>X-Real-IP</code> 仅在客户端自带时转发。<code>hostHeaderRewrite</code> 在取完 <code>X-Forwarded-Host</code> 后才改 <code>Host</code>。<code>OPTIONS *</code> 在路由/鉴权之前回 200；401/407 使用 realm <code>Restricted</code>、与 Go 一致的文本 body 并保持 keep-alive。自动 gzip 协商/解压遵循 Go（HEAD/Range 不自动加 <code>Accept-Encoding</code>）；响应状态行版本归一到请求的 HTTP/1.0 或 1.1。请求 CL+TE 与相同重复 CL 会被接受并归一（以 TE 为准并删 CL / 重复 CL 合并）；非 chunked 的 TE 回 501；畸形 chunked body 回 404。Date、Content-Type 嗅探、HTTP/1.0 keep-alive/framing 与转发 <code>Expect</code> 遵循 Go；响应 CL+TE 接受、相同重复 CL 合并、204/304 抑制 CL。</p>

<h2>pprof、静态资源与关闭</h2>
<p>开启 <code>pprofEnable = true</code> 后，<code>/debug/pprof/profile</code> 默认 30 秒；正数等待上限 300 秒，Go <code>int64</code> duration 溢出立即结束（raw 零字节断开；HTTP.sys 返回 200 空 body）；长等待共用独立的 16 槽闸门，满时回 503。<code>profile</code> 在 64 位 Unix x86_64/aarch64 原生采样，其他平台（含 Windows）返回合法合成 pprof（200）。<code>trace</code> 返回结构合法的合成 Go 1.26 execution trace v2（200，<code>go tool trace</code> 可打开）；heap/allocs/goroutine/block/mutex/threadcreate 返回合法合成 pprof。<code>webServer</code> 的 pprof 匿名，<code>metricsServer</code> 的 pprof 需 Basic Auth。<code>assetsDir</code> 使用官方 <code>/static/</code> 布局（<code>/</code> → 301 <code>/static/</code>），仅 GET（HEAD 405），并防目录穿越。Ctrl+C 对在途 raw TCP/vhost 与 HTTP.sys 请求最多排空 5 秒（best-effort；官方 frp 不排空）；yamux 的关闭竞态仍未解决。</p>

<h2>访问控制（ACL）</h2>
<pre><code>[acl]
allow = ["10.0.0.0/8", "192.168.0.0/16", "2001:db8::/32"]
deny  = ["10.1.2.3"]</code></pre>
<p>在<strong>认证之前</strong>执行，被拒的连接连 token 都不用发。deny 优先于 allow。详见 <a href="#/acl-and-rbac">ACL 与 RBAC</a>。</p>

<h2>角色与权限（RBAC）</h2>
<pre><code>defaultRole = "guest"
denyUnknown = true

[[roles]]
name = "operator"
users = ["alice"]
allowManage = true          # 允许被面板管理（增删代理、踢出）
allowProxyTypes = ["tcp", "http", "https"]
portRange = "20000-30000"
maxProxies = 50</code></pre>
<p>按<strong>顺序</strong>匹配，先命中先用，所以最具体的角色写在前面。</p>

<h2>审计日志</h2>
<pre><code>[audit]
enable = true
path = "/var/log/frpx/audit.jsonl"
maxEntries = 1000
maxFileMB = 64</code></pre>
<p>默认<strong>关闭</strong>。开启后记录登录、代理注册、管理操作（增 / 删 / 踢）、配置重载、VNet 事件。详见 <a href="#/audit-log">审计日志</a>。</p>

<h2>传输层</h2>
<pre><code># 额外监听端口是顶层服务端字段，不在 [transport] 里。
kcpBindPort = 7000      # KCP（UDP）
quicBindPort = 7001     # QUIC
vhostHTTPSPort = 443    # https 代理入口

[transport]
# TLS 封装
tls.force = true
tls.certFile = "/etc/frpx/server.crt"
tls.keyFile  = "/etc/frpx/server.key"</code></pre>

<h2>资源上限</h2>
<p><strong>数值与命令行参数</strong> Go <code>int64</code> 字段在解析/verify 时接受负数，并保留官方运行期语义（QUIC 字段同理）；<code>7000.0</code> / <code>1e3</code> 等整值浮点数可接受，<code>7000.5</code> 仍拒绝。<code>serverPort</code> 为 <code>int64</code>：<code>-1</code> / <code>65536</code> 通过 verify、拨号时报错；<code>0</code> 折算成 7000。<code>remotePort</code> 仍是提前校验的 <code>u16</code>。<code>frpx-server verify</code> 不带 <code>-c</code> 时打印 “the configuration file is not specified” 并退出 0；用法错误退出 1，<code>--help</code> / <code>-v</code> 退出 0。</p>
<p><strong>配置兼容性</strong> legacy INI 的 <code>includes</code> 即使没有 <code>[common]</code> 也按 INI 解析（glob、后者覆盖前者）；TOML include 仍是严格 TOML。省略 <code>localIP</code> 默认 <code>127.0.0.1</code>，省略/空 <code>localPort</code> 保持 0。<code>proxyProtocolVersion</code> 只接受精确的 <code>""</code> / <code>"v1"</code> / <code>"v2"</code>，应放在 <code>[proxies.transport]</code>（旧代理顶层写法仍接受）。<code>allowPorts</code> 按 Go 零值语义：<code>single &gt; 0</code> 优先，反区间 / 缺 end / 空对象不放行任何端口。<code>-c ""</code> 等同未指定配置：<code>verify</code> 打印 not-specified 并退出 0，服务端走 flags-only，客户端在空路径报错。</p>
<div class="table-wrap">
<table>
<thead><tr><th>配置项</th><th>说明</th></tr></thead>
<tbody>
<tr><td><code>max_clients</code></td><td>同时在线客户端上限</td></tr>
<tr><td><code>max_total_conns</code></td><td>全局用户连接上限</td></tr>
<tr><td><code>max_conns_per_client</code></td><td>单客户端连接上限</td></tr>
<tr><td><code>max_proxies_per_client</code></td><td>单客户端代理数上限</td></tr>
<tr><td><code>allow_ports</code></td><td>允许申请的远端端口范围，如 <code>["20000-30000"]</code></td></tr>
<tr><td><code>kcp_max_sessions</code></td><td>KCP 会话表上限，默认 1024（约 15 MB 峰值）</td></tr>
</tbody>
</table>
</div>

<h2>group 负载均衡策略</h2>
<p>同 <code>group</code> 的多个代理共享一个公网端口，用户连接在它们之间分摊。策略由 <code>lb_policy</code> 决定：</p>
<pre><code>lb_policy = "roundrobin"   # 默认</code></pre>
<div class="table-wrap">
<table>
<thead><tr><th>值</th><th>行为</th></tr></thead>
<tbody>
<tr><td><code>roundrobin</code>（默认）</td><td>严格 1/N 轮询，<strong>与官方 frp 一致</strong></td></tr>
<tr><td><code>leastconn</code></td><td>优先给在途连接最少的后端，能力不均时更优</td></tr>
</tbody>
</table>
</div>
<div class="callout">
<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><path d="M12 16v-4M12 8h.01"/></svg>
<div>
<strong>为什么默认是轮询</strong>
<p>官方 <code>server/group/*.go</code> 用 channel fan-out 实现：真实监听器把连接丢进共享 <code>acceptCh</code>，哪个代理先 <code>Accept()</code> 谁拿到，效果就是无状态轮询。它行为可预测，把"谁不健康"交给健康检查去处理，而不是让调度器猜。</p>
<p><code>leastconn</code> 是本项目的超集能力，调度完全发生在服务端内部，开它不影响与官方客户端的互通。</p>
</div>
</div>

<h2>KCP 会话上限</h2>
<pre><code>kcp_max_sessions = 1024   # 默认</code></pre>
<p>KCP 是"每个 UDP 源端口一个会话"的模型，每会话约占 15.3 KB。<strong>这个值直接决定内存上界</strong>：值 × 15.3 KB。</p>
<div class="table-wrap">
<table>
<thead><tr><th>值</th><th>峰值内存</th><th>适用</th></tr></thead>
<tbody>
<tr><td>1024（默认）</td><td>≈ 15 MB</td><td>绝大多数部署</td></tr>
<tr><td>4096</td><td>≈ 62 MB</td><td>数千客户端的单实例</td></tr>
<tr><td>16384</td><td>≈ 250 MB</td><td>需确认内存充足</td></tr>
</tbody>
</table>
</div>
<div class="callout warn">
<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M10.29 3.86 1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/><path d="M12 9v4M12 17h.01"/></svg>
<div>
<strong>超大规模不要靠调大这个值</strong>
<p>正确做法是：① 用 TCP 或 QUIC 承载控制连接（KCP 只在两者都走不通时才需要）；② 或在前面挂负载均衡，把客户端拆到多个 frps 实例上。</p>
<p>低于 64 会被自动抬到安全下限 —— 配成 0 等于关掉 KCP，那属于静默失效，比拒绝启动更难排查。</p>
</div>
</div>

<h2>VirtualNet 与 xtcp</h2>
<pre><code>p2p_port = 7002          # xtcp 牵线用 UDP 端口；不配则 xtcp 退化为中继

vnet_port = 7003
[vnet]
subnet = "100.64.0.0/24"   # 地址池；启用 vnet_port 时必填
network = "default"        # 虚拟网络名；同名客户端互通</code></pre>
<p>VirtualNet 同时支持 IPv4 与 IPv6：客户端使用 <code>virtualNet.address = "fd00::2/64"</code>，服务端使用 <code>[vnet] subnet = "fd00::/64"</code>（<code>network</code> 是虚拟网络名，不是 CIDR）。IPv6 低地址优先分配、网关 <code>::1</code>、应答 ICMPv6 echo 与 Neighbor Discovery；Windows Wintun 网卡名唯一，格式 <code>frpx-&lt;pid&gt;-&lt;seq&gt;-&lt;rand&gt;</code>。默认情况下 <code>virtual_net</code> 访客插件由原生 VirtualNet 经 <code>vnet_port</code> 承载，不是 stcp；FrpX 的 VirtualNet 控制面与官方 frp <strong>不互通</strong>（帧格式相同、控制通道不同），两端必须都是 FrpX。Round 29 增加可选官方线协议模式：只在 FrpX 客户端设 <code>virtualNet.mode = "official"</code>，其余保持官方标准 <code>virtual_net</code> proxy/visitor 配置；必须显式填写 <code>virtualNet.address</code>，不使用 <code>autoAssign</code> / <code>serverPort</code> / <code>gateway</code> / <code>subnet</code> / <code>network</code>，启动时固化；官方 frpc 不认它（<code>unknown field "mode"</code>）。</p>
`;

/* ======================== 客户端配置 ======================== */
PAGES_ZH['config-client'] = `
<h1>客户端配置</h1>
<p class="lead">frpc 的 <code>frpc.toml</code>。与官方 frp 键名一致，也支持老式 <code>frpc.ini</code>。</p>

<h2>最小可用配置</h2>
<pre><code>server_addr = "服务器地址"
server_port = 7000

[auth]
token = "与服务端一致"

[[proxies]]
name = "ssh"
type = "tcp"
local_ip = "127.0.0.1"
local_port = 22
remote_port = 6000</code></pre>

<h2>核心项</h2>
<div class="table-wrap">
<table>
<thead><tr><th>配置项</th><th>默认</th><th>说明</th></tr></thead>
<tbody>
<tr><td><code>server_addr</code></td><td>必填</td><td>服务端地址</td></tr>
<tr><td><code>server_port</code></td><td><code>7000</code></td><td>服务端控制端口</td></tr>
<tr><td><code>user</code></td><td>空</td><td>租户名。代理对外用 <code>{user}.{name}</code> 做命名空间隔离</td></tr>
<tr><td><code>login_fail_exit</code></td><td><code>true</code></td><td>首次登录被服务端明确拒绝时是否退出；连不上（网络/代理/KCP 未就绪）会退避重试</td></tr>
<tr><td><code>dial_server_timeout</code></td><td><code>10</code></td><td>拨号超时（秒）</td></tr>
<tr><td><code>dial_server_keepalive</code></td><td><code>0</code></td><td>TCP keepalive 空闲秒数，0 表示不开</td></tr>
</tbody>
</table>
</div>

<h2>传输层</h2>
<pre><code>[transport]
protocol = "tcp"           # tcp | kcp | quic | websocket | wss | http-upgrade | http-upgrade-tls

[transport.tls]
enable = true
# verifyServerCert = true  # 默认 false，与官方 frpc 一致
# trustedCaFile = "/etc/frpx/ca.crt"
# useSystemCa = true       # v0.72：用系统根证书校验（trustedCaFile 会追加）

[transport.httpUpgrade]    # FrpX 专属 HTTP Upgrade 传输
path = "/~!frp-upgrade"    # 必须与服务端一致
upgrade = "frp"            # 或 "websocket"</code></pre>

<div class="callout warn">
<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M10.29 3.86 1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/><path d="M12 9v4M12 17h.01"/></svg>
<div>
<strong>客户端默认不校验服务端证书</strong>
<p>这是与官方 frpc 对齐的行为（官方就是 <code>InsecureSkipVerify</code>）。否则官方 frps 全连不上。<br>
<strong>自有服务端建议开校验</strong>：置 <code>verifyServerCert = true</code> 并给出 <code>trustedCaFile</code>。注意开了校验后官方 frpc 默认连不上，属于"自有客户端 + 自有服务端"场景。</p>
</div>
</div>

<div class="callout">
<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><path d="M12 16v-4M12 8h.01"/></svg>
<div>
<strong>HTTP Upgrade 与系统 CA 校验</strong>
<p><code>http-upgrade</code> / <code>http-upgrade-tls</code> 与 <code>[transport.httpUpgrade]</code> 是 FrpX 专属，官方 frp v0.72.1 会拒绝，两端都必须是 FrpX。默认 <code>tls.enable = true</code> 对 <code>http-upgrade</code> 仍生效；要在 <code>http://</code> 前缀上跑明文，请设 <code>[transport.tls] enable = false</code>。校验方面，<code>useSystemCa = true</code> 使用系统根证书；与 <code>trustedCaFile</code> 同时设置时，后者追加到系统根。</p>
</div>
</div>

<h2>代理定义</h2>
<pre><code>[[proxies]]
name = "web"
type = "http"
local_port = 8080
custom_domains = ["app.example.com"]
# locations = ["/api"]
# http_user = "u"
# http_pwd  = "p"

[[proxies]]
name = "dns"
type = "udp"
local_ip = "127.0.0.1"
local_port = 53
remote_port = 6053</code></pre>
<p>八种类型的完整字段见 <a href="#/proxy-types">代理类型</a>。</p>

<p><strong>数值范围</strong> Go <code>int64</code> 字段在解析/verify 时接受负数；<code>7000.0</code> / <code>1e3</code> 等整值浮点数可接受。<code>serverPort</code> 为 <code>int64</code>（<code>-1</code> / 越界值通过 verify、拨号时报错；<code>0</code> 折算成 7000），<code>remotePort</code> 仍为提前校验的 <code>u16</code>。省略 <code>localIP</code> 默认 <code>127.0.0.1</code>；省略或空 <code>localPort</code> 保持 0。legacy INI 的 <code>includes</code> 即使没有 <code>[common]</code> 也按 INI 解析；TOML include 仍为严格 TOML。</p>

<h2>metricsServer（v0.72）</h2>
<pre><code>[metricsServer]
addr = "127.0.0.1"
port = 7401</code></pre>
<p>frpc 可选的独立运行时指标/健康监听器；<code>port</code> 为 0 或未设时关闭。认证、TLS 与 pprof 选项与服务端 <code>[metricsServer]</code> 对应。</p>

<h2>本地管理界面</h2>
<pre><code>[webServer]
addr = "127.0.0.1"
port = 7400
user = "admin"
password = "强口令"</code></pre>
<p>浏览器打开 <code>http://127.0.0.1:7400</code>，可动态增删隧道。浏览器来源的写请求需要本机回环 <code>Origin</code> 和 <code>X-Frpx-Client: 1</code>；无浏览器头的 Basic Auth 官方 CLI/SDK 可以省略该头。本地监听限制 128 并发连接，整请求读取超时 10 秒。<code>assetsDir</code> 使用官方 <code>/static/</code> 布局（<code>/</code> → 301 <code>/static/</code>，仅 GET，HEAD 405）；<code>pprofEnable</code> 提供与服务端 <code>webServer</code> 相同的匿名 Go 兼容 pprof 端点。</p>

<h3>面板诊断信息</h3>
<p>面板顶部会显示「最近错误」横幅，记录最近一次登录失败或控制连接断开的原始原因；代理列表每条都带注册结果（<code>registered</code> / <code>register_error</code>），服务端拒绝时直接给出原因，例如端口被占用、名字冲突或 ACL 拒绝。列表为空时，面板会说明当前处于哪一步：未登录成功、已登录但没有定义任何代理，或代理注册失败。</p>

<div class="callout warn">
<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M10.29 3.86 1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/><path d="M12 9v4M12 17h.01"/></svg>
<div>
<strong>空列表不等于故障</strong>
<p>代理列表为空的最常见原因是配置里一条 <code>[[proxies]]</code> 都没有（交付模板默认全部注释），其次是 <code>server_addr</code> / <code>token</code> 仍是占位值。先看面板横幅，再看代理注册列，最后看日志。</p>
</div>
</div>

<div class="callout">
<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><path d="M12 16v-4M12 8h.01"/></svg>
<div>
<strong>开机自启的日志落在 frpc.log</strong>
<p><code>assets/frpc-autostart.vbs</code> 以隐藏窗口启动，因此把标准输出与标准错误都追加到同目录的 <code>frpc.log</code>（超过 5 MB 自动清空）。排查开机后「进程在、隧道没起来」时，这个文件是第一手证据。</p>
</div>
</div>

<div class="callout warn">
<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M10.29 3.86 1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/><path d="M12 9v4M12 17h.01"/></svg>
<div>
<strong>本地界面绑非回环地址必须设密码</strong>
<p>与面板同理，<code>addr</code> 不是回环且没配密码会被拒绝启动。</p>
</div>
</div>

<h2>动态隧道持久化</h2>
<pre><code>[store]
path = "/var/lib/frpx/proxies.json"</code></pre>
<p>本地界面加的隧道会落盘，重启自动恢复。文件为官方 frpc JSON（<code>proxies</code> + <code>visitors</code>，camelCase <code>localIP</code> / <code>localPort</code>），迁移或重写前生成 <code>.bak</code>；官方 frpc 可读，FrpX 也可读官方 store。<strong>路径来自配置文件，不可被服务端远程控制</strong>。管理 API 支持 <code>/api/store/proxies*</code> 与 <code>/api/store/visitors*</code>；恢复时会校验危险字段（插件参数、本机资源路径等），危险条目直接丢弃。</p>

<h2>命令行</h2>
<div class="table-wrap">
<table>
<thead><tr><th>命令</th><th>作用</th></tr></thead>
<tbody>
<tr><td><code>frpx-client -c frpc.toml</code></td><td>启动</td></tr>
<tr><td><code>frpx-client verify -c frpc.toml</code></td><td>只校验配置，不启动</td></tr>
<tr><td><code>frpx-client reload</code></td><td>让运行中的实例重载配置</td></tr>
<tr><td><code>frpx-client status</code></td><td>查运行状态</td></tr>
<tr><td><code>frpx-client stop</code></td><td>停掉运行中的实例</td></tr>
<tr><td><code>frpx-client nathole</code></td><td>打印 nathole help 并退出 0</td></tr>
</tbody>
</table>
</div>
<p><code>status</code> / <code>stop</code> / <code>reload</code> 的 <code>--api-timeout</code> 接受 Go duration（例如 <code>5s</code>）。用法错误退出 1，<code>--help</code> 与 <code>-v</code> 退出 0。<code>-c ""</code> 等同未指定配置：<code>verify -c ""</code> 打印 not-specified 并退出 0，而 <code>-c ""</code> 启动会在空路径报错。</p>
`;

/* ======================== 代理类型 ======================== */
PAGES_ZH['proxies'] = `
<h1>代理类型</h1>
<p class="lead">八种，与官方 frp 的类型清单完全一致。每种的数据流向不同。</p>

<h2>一览</h2>
<div class="table-wrap">
<table>
<thead><tr><th>类型</th><th>占用公网端口</th><th>数据经服务端</th><th>典型用途</th></tr></thead>
<tbody>
<tr><td><code>tcp</code></td><td>是</td><td>是</td><td>SSH、数据库、任意 TCP 服务</td></tr>
<tr><td><code>udp</code></td><td>是</td><td>是</td><td>DNS、游戏、任意 UDP 服务</td></tr>
<tr><td><code>http</code></td><td>共用 vhost 端口</td><td>是</td><td>按域名路由的网站</td></tr>
<tr><td><code>https</code></td><td>共用 vhost 端口</td><td>是</td><td>只嗅探 SNI 路由，不终止 TLS</td></tr>
<tr><td><code>tcpmux</code></td><td>共用 vhost 端口</td><td>是</td><td>HTTP CONNECT 复用，多代理共用端口</td></tr>
<tr><td><code>stcp</code></td><td>否</td><td>是（加密中继）</td><td>私密服务，不暴露公网端口</td></tr>
<tr><td><code>sudp</code></td><td>否</td><td>是（加密中继）</td><td>私密 UDP 服务</td></tr>
<tr><td><code>xtcp</code></td><td>否</td><td><strong>否</strong>（打洞直连）</td><td>点对点大流量，不经服务端</td></tr>
</tbody>
</table>
</div>

<h2>tcp</h2>
<pre><code>[[proxies]]
name = "ssh"
type = "tcp"
local_ip = "127.0.0.1"
local_port = 22
remote_port = 6000</code></pre>
<p>最简单的一种。服务端在 <code>0.0.0.0:6000</code> 开监听，访客连上来后服务端向客户端索要一条工作连接，两端对接。</p>

<h2>udp</h2>
<pre><code>[[proxies]]
name = "dns"
type = "udp"
local_ip = "127.0.0.1"
local_port = 53
remote_port = 6053</code></pre>
<p>一个 udp 代理只占<strong>一条</strong>工作连接，靠访客地址区分会话。</p>

<div class="callout">
<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><path d="M12 16v-4M12 8h.01"/></svg>
<div>
<strong>udp 也受 ACL 约束</strong>
<p>v0.5.9 之前 <code>[acl]</code> 不覆盖 UDP 数据面，任何人发来的 UDP 包都会转给内网服务。第九轮审计修复，现在每个数据报都过 ACL。</p>
</div>
</div>

<h2>http</h2>
<pre><code>[[proxies]]
name = "website"
type = "http"
local_port = 8080
custom_domains = ["app.example.com"]
locations = ["/api", "/static"]
http_user = "visitor"
http_pwd  = "secret"
host_header_rewrite = "127.0.0.1:8080"
request_headers.set = { X-From = "frpx" }
response_headers.set = { X-Frame-Options = "DENY" }</code></pre>
<p>按域名的 <code>Host</code> 头路由。同一个域名下可以用 <code>locations</code> 做前缀分流。</p>

<h3>HTTP 虚拟主机</h3>
<p><code>X-Forwarded-For</code> 追加对端地址；<code>X-Forwarded-Host</code> / <code>X-Forwarded-Proto</code> 用原始 Host/scheme 覆盖；删除 <code>Forwarded</code>；<code>X-Real-IP</code> 仅在客户端自带时转发。<code>hostHeaderRewrite</code> 在取完 <code>X-Forwarded-Host</code> 后才修改 <code>Host</code>。<code>OPTIONS *</code> 在路由/鉴权前回 200；401/407 保持 realm <code>Restricted</code>、Go 同款文本 body 与 keep-alive。自动 gzip 协商/解压、响应版本归一、响应 CL+TE、相同重复 CL 与 204/304 framing 对齐 Go。Round 29 起请求 CL+TE 与相同重复 CL 被接受并归一；非 chunked TE 回 501，畸形 chunk 回 404，Date / Content-Type 嗅探 / HTTP/1.0 framing / 转发 <code>Expect</code> 均对齐 Go。</p>

<h2>https</h2>
<pre><code>[[proxies]]
name = "secure-site"
type = "https"
local_port = 8443
custom_domains = ["secure.example.com"]</code></pre>
<p><strong>只读取 ClientHello 里的 SNI 做路由，不终止 TLS</strong>，证书仍然由内网服务自己提供，服务端全程看不到明文。</p>

<h2>tcpmux</h2>
<pre><code>[[proxies]]
name = "web-tunnel"
type = "tcpmux"
multiplexer = "httpconnect"
custom_domains = ["mux.example.com"]
route_by_http_user = "alice"
local_port = 8080</code></pre>
<p>用 HTTP CONNECT 把多条代理复用到同一个服务端端口上。<code>route_by_http_user</code> 做二级路由（先看域名、再看 <code>Proxy-Authorization</code> 里的用户名）。</p>
<p>tcpmux 使用官方 404 body 并尊重 <code>custom404Page</code>；CONNECT 解析、Host 回退、userinfo、framing 与 407/200 行为对齐官方。</p>

<h2>stcp</h2>
<p>私密隧道，服务端<strong>不开任何公网端口</strong>。需要两个客户端配合：provider（在内网提供服务）和 visitor（在外部发起访问）。</p>
<pre><code># provider 侧
[[proxies]]
name = "secret-ssh"
type = "stcp"
secret_key = "长随机串"
allow_users = ["alice"]
local_port = 22

# visitor 侧（另一台机器）
[[visitors]]
name = "visit-secret-ssh"
type = "stcp"
server_name = "secret-ssh"
secret_key = "长随机串"
bind_addr = "127.0.0.1"
bind_port = 6000</code></pre>

<h2>sudp</h2>
<p>与 stcp 同一套鉴权（<code>secret_key</code> + <code>allow_users</code>），数据面换成 UDP。</p>

<h2>xtcp</h2>
<p>先通过服务端交换公网地址（牵线路由），然后两端<strong>直接 UDP 打洞</strong>，数据用 QUIC 或 KCP 直连，<strong>不再经过服务端</strong>。打不通会自动回退成中继。</p>
<pre><code># provider 侧
[[proxies]]
name = "p2p-files"
type = "xtcp"
secret_key = "长随机串"
local_port = 445

# visitor 侧
[[visitors]]
name = "visit-p2p-files"
type = "xtcp"
server_name = "p2p-files"
secret_key = "长随机串"
bind_addr = "127.0.0.1"
bind_port = 4450</code></pre>

<div class="callout">
<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><path d="M12 16v-4M12 8h.01"/></svg>
<div>
<strong>xtcp 需要服务端配 <code>p2p_port</code></strong>
<p>不配就退化成一律走中继（功能正常，只是不经直连）。牵线用的 UDP 端口也要在防火墙上放行。</p>
</div>
</div>

<p>QUIC 服务端容忍官方 frpc 的 <code>IP:port</code> SNI；NatHole 信令流优雅关闭，官方 yamux 客户端可完整读取；注册窗口内创建的工作连接保留 p2p route；Windows KCP 打洞期间的瞬态 recv 错误被忽略；非 xtcp 的 NatHoleVisitor 请求按官方规则拒绝。</p>
`;

/* ======================== 插件 ======================== */
PAGES_ZH['plugins'] = `
<h1>插件</h1>
<p class="lead">插件让 frpc 本身变成一个 HTTP 转发器或 TLS 终止点，不需要在内网再跑一个完整服务。</p>

<h2>清单</h2>
<div class="table-wrap">
<table>
<thead><tr><th>插件</th><th>入站</th><th>出站</th><th>说明</th></tr></thead>
<tbody>
<tr><td><code>http_proxy</code></td><td>明文</td><td>目标 URL</td><td>HTTP/1.1 正向代理，支持 CONNECT；<code>httpUser</code> / <code>httpPassword</code> 任一非空即要求鉴权</td></tr>
<tr><td><code>http2http</code></td><td>明文</td><td>明文</td><td>纯 HTTP/1.1 转发；删除 <code>X-Forwarded-*</code></td></tr>
<tr><td><code>http2https</code></td><td>明文</td><td>TLS</td><td>内网服务是 HTTPS 时用</td></tr>
<tr><td><code>https2http</code></td><td><strong>TLS</strong></td><td>明文</td><td>frpc 自己当 TLS 服务端，需要证书</td></tr>
<tr><td><code>https2https</code></td><td><strong>TLS</strong></td><td>TLS</td><td>两端都加密</td></tr>
<tr><td><code>tls2raw</code></td><td><strong>TLS</strong></td><td>裸字节</td><td>握手完直接对拷，不解析 HTTP</td></tr>
<tr><td><code>static_file</code></td><td>明文</td><td>本地文件</td><td>官方路径前缀与仅 GET 语义；Range、If-Modified-Since、404</td></tr>
<tr><td><code>unix_domain_socket</code></td><td>明文</td><td>UDS</td><td>转发到 Unix socket（Linux）</td></tr>
<tr><td><code>socks5</code></td><td>明文</td><td>SOCKS5</td><td>走上游 SOCKS5 代理</td></tr>
<tr><td><code>virtual_net</code></td><td>明文</td><td>VirtualNet</td><td>由原生 VirtualNet 经 <code>vnet_port</code> 承载，不是 stcp</td></tr>
</tbody>
</table>
</div>

<h2>HTTP/2 转发</h2>
<ul>
<li><code>https2http</code> 与 <code>https2https</code> 默认提供入站 ALPN <code>h2</code> + <code>http/1.1</code>；<code>enableHTTP2 = false</code> 只提供 <code>http/1.1</code>。TLS SNI 与 <code>Host</code> 规范化后不一致时回 <code>421 Misdirected Request</code>。</li>
<li><code>http_proxy</code> 使用 HTTP/1.1 并支持 CONNECT。<code>http2http</code> 删除入站 <code>X-Forwarded-*</code>（与 Go Rewrite 一致）；<code>http2https</code> 原样透传客户端这些头；<code>https2*</code> 用服务端下发的真实访客地址补写。</li>
</ul>

<h2>插件行为</h2>
<ul>
<li><code>static_file</code> 对齐官方 <code>MakeHTTPGzipHandler</code> 的怪癖（大小写敏感的 <code>gzip</code> 子串；200/301/304/412/206/错误响应各不相同）、multi-range、<code>If-Range</code>、条件校验头（<code>If-Match</code>、<code>If-None-Match</code>、日期校验；FileServer 不生成 ETag）、<code>Date</code> 与 index 符号链接 confinement；mux 级 404 等不经过该 handler 的响应不带 <code>Content-Encoding: gzip</code>，也与官方一致。</li>
<li><code>http_proxy</code> 对齐认证（任意 scheme 只要 base64 凭据正确；user/password 任一非空即要求认证）、CONNECT 状态/关闭、自动 gzip 协商与透明解压、Content-Length/缓冲行为及重复 Host 400。</li>
<li>HTTPS 桥接的 SNI/Host <code>421</code> 对任意合法 scheme（<code>ws://</code>、<code>ftp://</code> 等）的绝对 URI authority 生效，而不仅是 <code>http://</code>；重复 <code>Host</code> 按 Go 回 400。SOCKS5 连接失败回 REP 5/4，成功回真实 BND 地址/端口。</li>
</ul>

<h2>配置示例</h2>
<pre><code>[[proxies]]
name = "my-site"
type = "tcp"
remote_port = 8080
plugin = "https2http"
plugin_local_addr = "127.0.0.1:8080"
plugin_crt_path = "/etc/frpx/site.crt"
plugin_key_path = "/etc/frpx/site.key"
plugin_host_header_rewrite = "127.0.0.1:8080"</code></pre>

<h2>安全约束</h2>
<div class="callout danger">
<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><path d="M15 9l-6 6M9 9l6 6"/></svg>
<div>
<strong>服务端下发的代理不允许带插件</strong>
<p>面板（或任何服务端）远程给客户端新增代理时，<code>validate_remote_proxy</code> 会<strong>拒绝任何 <code>plugin*</code> 字段</strong>，并把 <code>local_addr</code> 强制限制为回环地址。<br>
为什么：插件加任意 <code>local_addr</code> 等于让服务端把客户端变成一个通用正向代理，那是第四轮审计的 F1（高危）。</p>
</div>
</div>

<h2>TLS 插件的已知行为</h2>
<ul>
<li><code>https2http</code> / <code>https2https</code> / <code>tls2raw</code> 是 <strong>frpc 自己当 TLS 服务端</strong>。若 <code>plugin_crt_path</code> 与 <code>plugin_key_path</code> 都为空、或只配了一个，frpc 会自动生成自签证书；两个都配置才使用 PEM 文件。</li>
<li>收尾会显式发 <code>close_notify</code>，避免对端把截断当成正常结束。</li>
<li>已测过 11 种畸形 ClientHello（截断头、非法 content-type、SSLv2 风格、超长 SNI 等），全部干净拒绝，不会让客户端进程崩掉。</li>
</ul>
`;

/* ======================== 传输层 ======================== */
PAGES_ZH['transports'] = `
<h1>传输层</h1>
<p class="lead">控制连接可以用五种方式承载。选哪种取决于你的网络环境，不取决于功能。</p>

<h2>对比</h2>
<div class="table-wrap">
<table>
<thead><tr><th>传输</th><th>协议</th><th>适合</th><th>代价</th></tr></thead>
<tbody>
<tr><td><code>tcp</code></td><td>TCP</td><td>默认，最稳</td><td>握手特征明显</td></tr>
<tr><td><code>kcp</code></td><td>UDP</td><td>弱网、高丢包</td><td>费流量，有放大风险（见下）</td></tr>
<tr><td><code>quic</code></td><td>UDP + TLS1.3</td><td>移动网络、频繁切换</td><td>需要 UDP 放行</td></tr>
<tr><td><code>websocket</code></td><td>TCP + HTTP/1.1 升级</td><td>过 HTTP 代理 / CDN</td><td>多一层封装</td></tr>
<tr><td><code>http-upgrade</code></td><td>TCP + HTTP/1.1 Upgrade（101）</td><td>过不承载 WebSocket 的 HTTP 代理/CDN；101 后是裸字节</td><td>FrpX 专属；遵守 TLS 默认值</td></tr>
</tbody>
</table>
</div>

<h2>配置</h2>
<pre><code># 客户端
[transport]
protocol = "kcp"

# 服务端要开对应端口
kcpBindPort = 7000
quicBindPort = 7001</code></pre>

<h2>TLS 封装</h2>
<p>TLS 是叠在上面的可选层，五种传输都可以套：</p>
<pre><code>[transport.tls]
enable = true
# 服务端还要：certFile / keyFile
# 客户端校验：verifyServerCert = true + trustedCaFile</code></pre>

<div class="callout">
<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><path d="M12 16v-4M12 8h.01"/></svg>
<div>
<strong>HTTP Upgrade 是 FrpX 专属传输</strong>
<p>设置 <code>transport.protocol = "http-upgrade"</code>（或 <code>http-upgrade-tls</code>），可选 <code>[transport.httpUpgrade] path/upgrade</code>。官方 frp v0.72.1 会拒绝它们。<code>http-upgrade</code> 默认仍遵守 <code>transport.tls.enable = true</code>：要在 <code>http://</code> 前缀上跑明文请设 <code>enable = false</code>，或改用 <code>http-upgrade-tls</code> 配 <code>https://</code> 前缀。</p>
</div>
</div>

<h2>KCP / QUIC TLS 与 vhost h2c</h2>
<p>KCP 发送 kcp-go 的 10 数据 + 3 校验 Reed-Solomon FEC 帧，并跟随 <code>transport.tls.enable</code>（默认 <code>true</code>，含 <code>0x17</code> 自定义首字节），可与官方对端互通。QUIC 在 <code>tls.enable = false</code> 时忽略 CA / 证书 / <code>useSystemCa</code>，使用 insecure-skip-verify 且不带客户端证书（QUIC 本身仍加密）。另外，raw vhost 监听器支持 prior-knowledge 明文 HTTP/2（h2c）：250 并发流、64 KiB 头部列表、10 秒握手；h2 CONNECT 与 RFC 8441 WebSocket 是 FrpX 超集。HTTP.sys 的 HTTP/2 仅 TLS，因此 Windows 上使用 h2c 需设 <code>[httpSys] enable = false</code> 或使用 raw 端口。</p>

<div class="callout warn">
<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M10.29 3.86 1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/><path d="M12 9v4M12 17h.01"/></svg>
<div>
<strong>KCP 端口有内存放大的风险</strong>
<p>KCP 是"每个 UDP 源端口一个会话"的模型。第九轮审计发现：<strong>一个 25 字节的包能占 15 KB 内存，放大 312 倍</strong>；3.5 秒发 1.5 万个包就能把内存推到 233 MB。</p>
<p>v0.5.9 已加 <code>MAX_KCP_SESSIONS = 1024</code> 的上限，超出直接丢弃新会话。但<strong>仍然建议不要直接把 KCP 端口敞开在公网</strong>，或者配合 <code>[acl]</code> 限源。</p>
</div>
</div>

<h2>PROXY Protocol</h2>
<p>需要保留真实访客 IP 时，可以在 vhost 入口前挂一层四层负载均衡，并开启 PROXY protocol：</p>
<pre><code>[[proxies]]
name = "website"
type = "http"
localPort = 8080
customDomains = ["app.example.com"]

[proxies.transport]
proxyProtocolVersion = "v2"   # 精确值："v1" 或 "v2"；空串禁用</code></pre>
<p>v1 是文本头，v2 是二进制头，两者都已实现并测过。</p>
<p>老式/Toml 的代理顶层 <code>proxyProtocolVersion</code> 也仍可识别，但官方配置写法是 <code>[proxies.transport]</code>，<strong>不应</strong>放进客户端顶层 <code>[transport]</code>。取值大小写和空白都必须精确：<code>"V2"</code> 或 <code>" v1 "</code> 过不了 verify。</p>
`;

/* ======================== 线协议总览 ======================== */
PAGES_ZH['protocol'] = `
<h1>线协议总览</h1>
<p class="lead">FrpX 与官方 frp 说同一种语言。这一节讲清它在线上到底发什么、怎么识别版本。</p>

<h2>两条通道</h2>
<div class="cards">
<div class="card">
<div class="card-icon"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M5 12h14M12 5l7 7-7 7"/></svg></div>
<h4>控制连接</h4>
<p>客户端登录后长期保持。承载登录、代理注册、心跳、牵线指令。一条客户端一条。</p>
</div>
<div class="card">
<div class="card-icon"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M8 3v18M16 3v18M3 8h18M3 16h18"/></svg></div>
<h4>工作连接</h4>
<p>访客来了才建，按需索取。承载真正的业务字节。TCP 类代理每个访客一条；UDP 代理复用一条。</p>
</div>
</div>

<h2>版本识别：看首字节</h2>
<p>服务端<strong>不需要预先知道</strong>对端是 v1 还是 v2，它靠首字节自动识别：</p>
<div class="table-wrap">
<table>
<thead><tr><th>首字节</th><th>判定</th><th>后续</th></tr></thead>
<tbody>
<tr><td><code>0x17</code></td><td><strong>v2</strong></td><td>紧接着的魔术字是 <code>FRP\\x00\\x02\\r\\n</code></td></tr>
<tr><td><code>0x12</code></td><td><strong>v1 + TLS</strong></td><td>TLS 握手的第一字节（ClientHello）</td></tr>
<tr><td>其它</td><td><strong>v1 明文</strong></td><td>直接当 <code>[1 字节类型][8 字节大端长度][JSON]</code> 解析</td></tr>
</tbody>
</table>
</div>

<h2>v2 魔术字</h2>
<pre><code>FRP\\x00\\x02\\r\\n</code></pre>
<p>这 8 个字节既能被 v1 实现安全忽略（不会误判成合法长度），也便于抓包快速识别。</p>

<h2>帧格式</h2>
<h3>v1</h3>
<pre><code>[1 字节 type][8 字节 big-endian 长度][payload]
                                   payload 在 v1 是 JSON，或加密载荷</code></pre>

<h3>v2</h3>
<pre><code>[u16 type][u32 big-endian 长度][payload]
           单帧载荷上限 64 KiB，与官方 DefaultMaxFramePayloadSize 一致</code></pre>

<h2>一次典型交互</h2>
<pre><code>客户端                                  服务端
  |--- TCP 连接 ----------------------->|
  |                                     | ACL 判定（认证之前）
  |--- [Login: token + 时间戳] -------->| 验凭证 + 时间窗口
  |&lt;-- [LoginResp: run_id] --------------|
  |--- [NewProxy: 我要 6000 端口] ------>| 开监听
  |&lt;-- [NewProxyResp: ok] ---------------|
  |                                     |
  |        （访客连上 6000）             |
  |&lt;-- [ReqWorkConn] --------------------|
  |--- 新建连接 ------------------------>|
  |--- [NewWorkConn: run_id + 凭证] ---->| 核对来源
  |                                     |
  |&lt;========= 业务字节双向对拷 =========&gt;|
  |                                     |
  |--- [Ping] -------------------------->|
  |&lt;-- [Pong] ---------------------------|</code></pre>

<h2>超时与心跳</h2>
<div class="table-wrap">
<table>
<thead><tr><th>项</th><th>值</th><th>作用</th></tr></thead>
<tbody>
<tr><td>握手超时</td><td>30 秒</td><td>连接建立后必须在 30 秒内完成登录，否则断开</td></tr>
<tr><td>心跳</td><td>30 秒</td><td>控制连接保活</td></tr>
<tr><td>凭证时间窗口</td><td>60 秒</td><td>登录凭证里时间戳允许的偏差，防重放</td></tr>
</tbody>
</table>
</div>

<div class="callout">
<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><path d="M12 16v-4M12 8h.01"/></svg>
<div>
<strong>30 秒握手超时是对抗资源耗尽的第一道防线</strong>
<p>实测灌 10000 条未认证连接时，服务端句柄稳定在约 1.8k，因为超过 30 秒的会被超时清掉，攻击者无法靠"慢慢攒"把连接堆起来。</p>
</div>
</div>
`;

/* ======================== v1 ======================== */
PAGES_ZH['protocol-v1'] = `
<h1>v1 协议与加密</h1>
<p class="lead">FrpX 默认使用 frp v1 协议。</p>

<h2>登录凭证：MD5(token + timestamp)</h2>
<p>客户端不发送明文 token，而是发送：</p>
<pre><code>privilege_key = base64( MD5(token + timestamp_as_u64_le) )</code></pre>
<p>服务端用自己知道的 token 算一遍，再<strong>常量时间比较</strong>。</p>

<div class="callout warn">
<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M10.29 3.86 1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/><path d="M12 9v4M12 17h.01"/></svg>
<div>
<strong>MD5 不是我们能选的</strong>
<p>这是 frp 的<strong>线路格式</strong>。改成更强的摘要，官方 frpc 立刻连不上。风险由"时间窗口 + 来源 IP 绑定"来缓解，不是靠换摘要算法。</p>
</div>
</div>

<h2>控制通道加密：PBKDF2 + AES-128-CFB</h2>
<p>密钥派生完全照官方 <code>golib v0.8.2</code>：</p>
<pre><code>pbkdf2.Key(token, []byte("frp"), 64, 16, sha1.New)</code></pre>
<div class="table-wrap">
<table>
<thead><tr><th>参数</th><th>值</th><th>说明</th></tr></thead>
<tbody>
<tr><td>KDF</td><td>PBKDF2-HMAC-SHA1</td><td>无</td></tr>
<tr><td>盐</td><td><code>"frp"</code></td><td><strong>必须是 frp</strong>，见下</td></tr>
<tr><td>迭代</td><td><code>64</code></td><td>官方固定值</td></tr>
<tr><td>派生长度</td><td><code>16</code> 字节</td><td>等于 AES-128 密钥</td></tr>
<tr><td>密码</td><td>AES-128-CFB128</td><td>流密码，无 AEAD</td></tr>
<tr><td>IV</td><td>16 字节 <code>OsRng</code></td><td>每次连接独立随机</td></tr>
</tbody>
</table>
</div>

<div class="callout danger">
<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><path d="M15 9l-6 6M9 9l6 6"/></svg>
<div>
<strong>盐写成 <code>"crypto"</code> 会得到一个"自洽但跟官方不通"的实现</strong>
<p>官方 <code>golib</code> 的 <strong>master 分支</strong>把盐改成了 <code>crypto</code>，但 frp 0.72.1 锁的 <code>golib v0.8.2</code> 用的还是 <code>frp</code>。照 master 写，自己的客户端和服务端能通，但和官方不通，而且很难查。</p>
</div>
</div>

<h2>CFB 实现的一个坑</h2>
<p>加密和解密时，反馈寄存器<strong>都必须填密文</strong>。如果写成"就地翻转、反馈填输出"，解密时会把<strong>明文</strong>喂回寄存器：</p>
<ul>
<li>前 16 字节完全正常（第一个密钥流块来自 IV）</li>
<li>从第 17 字节起整段乱掉</li>
</ul>
<p>症状极像"网络问题"，实际是密码学实现错了。FrpX 的实现有跨块边界的分段向量测试盯着这一点。</p>

<h2>IV 的安全性</h2>
<p>IV 用 <code>OsRng</code> 生成，每次连接独立，<strong>不存在密钥流复用</strong>。</p>
<p>但 CFB 只提供机密性，<strong>不提供完整性</strong>。所以上层还需要时间戳窗口防重放（见 <a href="#/wire-protocol">线协议总览</a>）。</p>

<h2>什么时候该用 v2</h2>
<p>如果两端都是 FrpX（或者都支持 v2），<strong>用 v2</strong>。v1 的存在意义是与官方 frp 互通，不是因为它安全。</p>
`;

/* ======================== v2 ======================== */
PAGES_ZH['protocol-v2'] = `
<h1>v2 协议与 AEAD</h1>
<p class="lead">v2 是官方 frp 新增的加密协议。这一层没有历史包袱，用的是现代密码学。</p>

<h2>握手：魔术字 + Hello 交换</h2>
<pre><code>客户端 --- FRP\\x00\\x02\\r\\n ---------------&gt; 服务端
       --- [u16=1 ClientHello] -------------&gt;   算法列表、32 字节随机数
       &lt;-- [u16=2 ServerHello] -------------   选定算法
       &lt;-- [u16=16 Message...] -------------   加密的消息流</code></pre>

<h2>密钥派生</h2>
<pre><code>HKDF-SHA256(
    ikm  = token,
    salt = transcript_hash,
    info = "frp wire v2 crypto transcript"
)</code></pre>
<p><code>transcript_hash</code> 是<strong>之前所有密文的 SHA-256 链</strong>：握手内容被绑进密钥，篡改任何一帧都会导致后续密钥不对。</p>

<h2>帧加密</h2>
<pre><code>stream_nonce (12 字节明文)
  || 每帧：[u32 BE 密文长度][AES-256-GCM 密文 + 16 字节 tag]</code></pre>
<div class="table-wrap">
<table>
<thead><tr><th>项</th><th>值</th></tr></thead>
<tbody>
<tr><td>AEAD</td><td>AES-256-GCM（官方还支持 XChaCha20-Poly1305）</td></tr>
<tr><td>nonce</td><td>12 字节，每帧按大端 +1</td></tr>
<tr><td>AAD</td><td><code>stream_nonce || 长度头</code>，长度字段也被认证</td></tr>
<tr><td>完整性</td><td>每帧 16 字节 tag</td></tr>
</tbody>
</table>
</div>

<h2>相比 v1 好在哪</h2>
<div class="cards">
<div class="card"><div class="card-icon"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M20 6L9 17l-5-5"/></svg></div><h4>真的有完整性</h4><p>AEAD 意味着密文被改一个比特就对不上 tag，不用靠上层猜。</p></div>
<div class="card"><div class="card-icon"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M20 6L9 17l-5-5"/></svg></div><h4>密钥绑定握手</h4><p>transcript 链让中间人改一帧就前功尽弃。</p></div>
<div class="card"><div class="card-icon"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M20 6L9 17l-5-5"/></svg></div><h4>没有弱 KDF</h4><p>HKDF-SHA256，不是 64 轮 PBKDF2-HMAC-SHA1。</p></div>
<div class="card"><div class="card-icon"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M20 6L9 17l-5-5"/></svg></div><h4>帧长有上限</h4><p>单帧 64 KiB，与官方 <code>DefaultMaxFramePayloadSize</code> 一致，避免超大帧撑内存。</p></div>
</div>

<h2>怎么选版本</h2>
<p>服务端<strong>不需要配</strong>版本，靠首字节自动识别，同一端口可以同时接 v1 和 v2 客户端。客户端侧由 <code>[transport]</code> 与实现能力决定，默认走 v1 以兼容官方。</p>
`;

/* ======================== 消息类型 ======================== */
PAGES_ZH['messages'] = `
<h1>消息类型</h1>
<p class="lead">控制通道上跑的全部消息。类型号与官方 frp 一致。</p>

<h2>登录与代理</h2>
<div class="table-wrap">
<table>
<thead><tr><th>值</th><th>名称</th><th>方向</th><th>说明</th></tr></thead>
<tbody>
<tr><td>1</td><td><code>TYPE_LOGIN</code></td><td>C → S</td><td>登录。含 user、privilege_key、timestamp、run_id</td></tr>
<tr><td>2</td><td><code>TYPE_LOGIN_RESP</code></td><td>S → C</td><td>含服务端签发的 run_id、可用能力</td></tr>
<tr><td>3</td><td><code>TYPE_NEW_PROXY</code></td><td>C → S</td><td>注册一个代理</td></tr>
<tr><td>4</td><td><code>TYPE_NEW_PROXY_RESP</code></td><td>S → C</td><td>注册结果（成功给 remote_addr，失败给原因）</td></tr>
<tr><td>5</td><td><code>TYPE_CLOSE_PROXY</code></td><td>C → S</td><td>关闭代理，收回端口</td></tr>
</tbody>
</table>
</div>

<h2>工作连接</h2>
<div class="table-wrap">
<table>
<thead><tr><th>值</th><th>名称</th><th>方向</th><th>说明</th></tr></thead>
<tbody>
<tr><td>6</td><td><code>TYPE_NEW_WORK_CONN</code></td><td>C → S</td><td>工作连接建立后先发这条，带 run_id 与凭证</td></tr>
<tr><td>7</td><td><code>TYPE_REQ_WORK_CONN</code></td><td>S → C</td><td>请求客户端为某个代理开一条工作连接</td></tr>
<tr><td>8</td><td><code>TYPE_START_WORK_CONN</code></td><td>C → S</td><td>这条工作连接开始工作</td></tr>
</tbody>
</table>
</div>

<h2>访客（stcp / sudp / xtcp）</h2>
<div class="table-wrap">
<table>
<thead><tr><th>值</th><th>名称</th><th>说明</th></tr></thead>
<tbody>
<tr><td>9</td><td><code>TYPE_NEW_VISITOR_CONN</code></td><td>visitor 请求连到某个 provider 代理</td></tr>
<tr><td>10</td><td><code>TYPE_NEW_VISITOR_CONN_RESP</code></td><td>服务端回应；拒绝时通常不区分"没这个代理"和"secret_key 错"</td></tr>
</tbody>
</table>
</div>

<h2>心跳与 UDP</h2>
<div class="table-wrap">
<table>
<thead><tr><th>值</th><th>名称</th><th>说明</th></tr></thead>
<tbody>
<tr><td>11</td><td><code>TYPE_PING</code></td><td>心跳，同时触发服务端复核凭证新鲜性</td></tr>
<tr><td>12</td><td><code>TYPE_PONG</code></td><td>心跳回应</td></tr>
<tr><td>13</td><td><code>TYPE_UDP_PACKET</code></td><td>UDP 报文（JSON 编码）</td></tr>
<tr><td>19</td><td><code>TYPE_UDP_PACKET_BINARY</code></td><td>UDP 报文（二进制编码，省带宽）</td></tr>
</tbody>
</table>
</div>

<h2>xtcp 打洞</h2>
<div class="table-wrap">
<table>
<thead><tr><th>值</th><th>名称</th><th>说明</th></tr></thead>
<tbody>
<tr><td>14</td><td><code>TYPE_NAT_HOLE_VISITOR</code></td><td>visitor 请求打洞</td></tr>
<tr><td>15</td><td><code>TYPE_NAT_HOLE_CLIENT</code></td><td>通知 provider 准备打洞</td></tr>
<tr><td>16</td><td><code>TYPE_NAT_HOLE_RESP</code></td><td>打洞结果</td></tr>
<tr><td>17</td><td><code>TYPE_NAT_HOLE_SID</code></td><td>下发会话 id</td></tr>
<tr><td>18</td><td><code>TYPE_NAT_HOLE_REPORT</code></td><td>上报观察到的地址</td></tr>
</tbody>
</table>
</div>

<h2>私有扩展</h2>
<div class="table-wrap">
<table>
<thead><tr><th>值</th><th>名称</th><th>说明</th></tr></thead>
<tbody>
<tr><td>100</td><td><code>TYPE_SERVER_CMD</code></td><td>服务端下发的管理命令（增 / 删代理）。<strong>只有客户端在 LoginResp 里声明能力后才发</strong></td></tr>
<tr><td>101</td><td><code>TYPE_SERVER_CMD_RESP</code></td><td>命令回执</td></tr>
</tbody>
</table>
</div>

<div class="callout">
<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><path d="M12 16v-4M12 8h.01"/></svg>
<div>
<strong>100 / 101 是 FrpX 私有能力</strong>
<p>官方 frp 没有这两个类型。连着官方 frpc 时这个能力不开启，面板会直接回一句人话错误，而不是干等到超时。</p>
</div>
</div>
`;

/* ======================== 安全模型 ======================== */
PAGES_ZH['security'] = `
<h1>安全模型</h1>
<p class="lead">谁信任谁、在哪一层强制、哪些路径不经认证。这一节是理解其余安全配置的前提。</p>

<h2>五个面</h2>
<div class="table-wrap">
<table>
<thead><tr><th>面</th><th>信任什么</th><th>强制在哪</th><th>未认证路径</th></tr></thead>
<tbody>
<tr><td>控制连接</td><td><code>client_id</code> / <code>user</code> 由客户端自报</td><td>ACL（认证前）+ token / OIDC</td><td>无 token 模式下任何客户端都能登录</td></tr>
<tr><td>工作连接</td><td><code>run_id</code> + 凭证 / 来源 IP</td><td>会话声明的 <code>work_conn_cred</code> 能力 + 来源 IP</td><td>见下</td></tr>
<tr><td>管理面板</td><td>Basic 账号密码</td><td>ACL + 常量时间比较 + 200ms 失败延迟</td><td><code>/api/healthz</code> 按设计免鉴权</td></tr>
<tr><td>xtcp P2P</td><td>visitor 的 secret_key</td><td>派生应答口令 + 来源 IP 绑定</td><td>空 <code>secret_key</code> 直接拒绝</td></tr>
<tr><td>VirtualNet</td><td>客户端名</td><td>注册 token + ACL</td><td>无 token 模式下例外</td></tr>
</tbody>
</table>
</div>

<h2>执行顺序</h2>
<pre><code>ACL  ---&gt;  TLS / v1-v2 握手  ---&gt;  token / OIDC 校验（+ 新鲜性）
  ---&gt;  注册  ---&gt;  按代理的 ACL / RBAC  ---&gt;  数据</code></pre>
<p><strong>ACL 在最前面</strong>，被拒的 IP 连握手都不用花。</p>

<h2>ACL 覆盖的全部数据面入口</h2>
<p>这是十七轮审计（截至 v0.6.6）里反复出问题的地方。当前状态：</p>
<div class="table-wrap">
<table>
<thead><tr><th>入口</th><th>ACL</th><th>何时补的</th></tr></thead>
<tbody>
<tr><td>控制连接</td><td>是</td><td>原始</td></tr>
<tr><td>VNet 注册</td><td>是</td><td>原始</td></tr>
<tr><td>TCP 代理端口</td><td>是</td><td>第七轮（F7-1）</td></tr>
<tr><td>vhost（HTTP / HTTPS / tcpmux）</td><td>是</td><td>第七轮（F7-1）</td></tr>
<tr><td><strong>UDP 代理端口</strong></td><td>是</td><td><strong>第九轮（E9-0，中危）</strong></td></tr>
<tr><td><strong>xtcp 牵线 UDP</strong></td><td>是</td><td><strong>第九轮（E9-1）</strong></td></tr>
<tr><td><strong>管理面板</strong></td><td>是</td><td><strong>第九轮（E9-2）</strong></td></tr>
</tbody>
</table>
</div>
<p>并且有一条<strong>结构不变量测试</strong>守着这件事：<code>server/src</code> 下每个接收外部连接的文件都必须出现真的在调用的 <code>check_ip</code>。将来新增数据面文件却忘了加 ACL，这条测试会直接变红。</p>

<h2>工作连接的凭证</h2>
<p>工作连接每一条都必须证明自己属于某个已登录会话。服务端检查：</p>
<ol>
<li>会话<strong>自己声明过</strong> <code>work_conn_cred</code> 能力，则必须带凭证，<strong>空凭证也拒</strong>。这个声明是客户端登录时写的，攻击者改不了。</li>
<li>没声明能力的旧客户端，退化为"来源 IP 必须等于控制连接的 IP"。</li>
<li>凭证本身还要过时间窗口（60 秒）防重放。</li>
</ol>

<h2>xtcp 打洞的两层校验</h2>
<ol>
<li><strong>派生应答口令</strong>：provider 不用固定的 <code>RTNL-OK</code>，而是从 sid 派生的 64 字节 token。</li>
<li><strong>来源 IP 绑定</strong>：服务端把牵线 HELLO 的来源 IP 与该角色控制连接的 IP 比对，不同就拒绝。</li>
</ol>
<p>这两层是第八轮审计 B-1（高危：牵线劫持）的修复。</p>

<h2>已知的边界（诚实说明）</h2>
<div class="callout warn">
<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M10.29 3.86 1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/><path d="M12 9v4M12 17h.01"/></svg>
<div>
<strong>为对齐官方 frp 而保留的设计</strong>
<p>下面这些不是"没修"，是<strong>改了就不通</strong>：</p>
<ul>
<li>v1 用 MD5 做登录凭证，frp 的线路格式</li>
<li>v1 用 64 轮 PBKDF2-HMAC-SHA1 + AES-128-CFB，官方 <code>golib v0.8.2</code> 固定值</li>
<li>客户端 TLS 默认不校验服务端证书，官方 frpc 就是 <code>InsecureSkipVerify</code></li>
<li>xtcp 混合版本时回退到 stcp 中继</li>
</ul>
</div>
</div>
`;

/* ======================== ACL 与 RBAC ======================== */
PAGES_ZH['acl-rbac'] = `
<h1>ACL 与 RBAC</h1>
<p class="lead">ACL 管"谁能连上来"，RBAC 管"连上来的人能做什么"。两者是串行的。</p>

<h2>ACL：IP 白黑名单</h2>
<pre><code>[acl]
allow = ["10.0.0.0/8", "192.168.0.0/16", "2001:db8::/32"]
deny  = ["10.1.2.3"]</code></pre>
<div class="table-wrap">
<table>
<thead><tr><th>规则</th><th>行为</th></tr></thead>
<tbody>
<tr><td>只配 <code>allow</code></td><td>白名单：不在名单里的一律拒</td></tr>
<tr><td>只配 <code>deny</code></td><td>黑名单：名单里的拒，其它放行</td></tr>
<tr><td>两边都配</td><td><strong>deny 优先</strong></td></tr>
<tr><td>都不配</td><td>不限制</td></tr>
</tbody>
</table>
</div>
<p>支持单个 IP 与 CIDR，IPv4 / IPv6 都可以。<strong>在认证之前执行</strong>。</p>

<div class="callout">
<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><path d="M12 16v-4M12 8h.01"/></svg>
<div>
<strong>ACL 覆盖全部数据面，不只是控制面</strong>
<p>第九轮审计之前，<code>[acl]</code> 只保护控制连接、TCP 代理和 vhost，<strong>UDP 代理端口、xtcp 牵线、管理面板都不在内</strong>。也就是说配了 ACL 以为限制了来源，那三个入口其实一直敞开。</p>
<p>现在七个入口全部覆盖，并由一条结构不变量测试守着。</p>
</div>
</div>

<h2>RBAC：角色与权限</h2>
<pre><code>defaultRole = "guest"     # 没有角色匹配时套用
denyUnknown = true        # 或者：直接拒绝

[[roles]]
name = "operator"
users = ["alice", "bob"]
allowManage = true        # 允许被面板管理（增删代理、踢出）
allowVisitors = true      # 允许访问 stcp/xtcp 的 visitor
allowProxyTypes = ["tcp", "http", "https"]
portRange = "20000-30000"
maxProxies = 50</code></pre>

<div class="table-wrap">
<table>
<thead><tr><th>字段</th><th>作用</th></tr></thead>
<tbody>
<tr><td><code>name</code></td><td>角色名</td></tr>
<tr><td><code>users</code></td><td>匹配哪些客户端（任意一个匹配即命中）</td></tr>
<tr><td><code>allowManage</code></td><td>是否允许被面板增删代理、踢出</td></tr>
<tr><td><code>allowVisitors</code></td><td>是否允许作为 visitor 访问私密隧道</td></tr>
<tr><td><code>allowProxyTypes</code></td><td>允许注册的代理类型白名单</td></tr>
<tr><td><code>portRange</code></td><td>允许申请的远端端口范围</td></tr>
<tr><td><code>maxProxies</code></td><td>最多几个代理</td></tr>
</tbody>
</table>
</div>
<p><strong>按顺序匹配，先命中先用</strong>，所以把最具体的角色写在前面。</p>

<h2>两级私密隧道白名单</h2>
<p>stcp / sudp / xtcp 除了 <code>secret_key</code>，还有一层 <code>allow_users</code>：</p>
<pre><code>[[proxies]]
name = "secret-ssh"
type = "stcp"
secret_key = "长随机串"
allow_users = ["alice"]   # 只有 alice 能作为 visitor 连</code></pre>

<h2>为什么 ACL 判定要"常量时间"</h2>
<p>面板 Basic Auth 的比较用的是常量时间比较。普通的 <code>==</code> 会在第一个不同字节处提前返回，攻击者能靠计时差异逐字节猜出密码。</p>
<p>失败时还会额外等 200ms，进一步模糊时序信号。</p>
`;

/* ======================== 审计日志 ======================== */
PAGES_ZH['audit'] = `
<h1>审计日志</h1>
<p class="lead">与普通日志是两条链。普通日志会轮转、会被删；审计是独立的 JSONL，用于事后追责。</p>

<h2>开启</h2>
<pre><code>[audit]
enable = true
path = "/var/log/frpx/audit.jsonl"
maxEntries = 1000      # 内存里保留多少条（面板可查）
maxFileMB = 64         # 文件轮转阈值，0 表示不轮转</code></pre>
<p>默认<strong>关闭</strong>。不开的时候这些代码不产生任何输出。</p>

<h2>记录哪些事件</h2>
<div class="table-wrap">
<table>
<thead><tr><th>类型</th><th>触发</th></tr></thead>
<tbody>
<tr><td><code>login</code></td><td>客户端登录成功</td></tr>
<tr><td><code>login_denied</code></td><td>登录被拒（凭证错、ACL 拒、时间戳过期、面板 ACL 拒）</td></tr>
<tr><td><code>logout</code></td><td>客户端主动退出</td></tr>
<tr><td><code>proxy_add</code></td><td>代理注册成功（含客户端自己注册的）</td></tr>
<tr><td><code>proxy_remove</code></td><td>代理移除</td></tr>
<tr><td><code>proxy_rejected</code></td><td>代理注册被拒</td></tr>
<tr><td><code>admin_action</code></td><td><strong>面板下发的增 / 删 / 踢</strong></td></tr>
<tr><td><code>config_reload</code></td><td>配置热重载</td></tr>
<tr><td><code>vnet_join</code> / <code>vnet_leave</code></td><td>VirtualNet 加入 / 离开</td></tr>
</tbody>
</table>
</div>

<h2>一条审计记录长什么样</h2>
<pre><code>{
  "ts": 1792415586,
  "kind": "admin_action",
  "ok": true,
  "client": "a1b2c3d4e5f6...",
  "user": "",
  "ip": "",
  "target": "a1b2c3d4e5f6...",
  "detail": "kick: 违规使用"
}</code></pre>

<div class="callout">
<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><path d="M12 16v-4M12 8h.01"/></svg>
<div>
<strong><code>admin_action</code> 是最近才补上的</strong>
<p>在 v0.6.1 之前，<code>admin_action</code> 这个类型常量<strong>定义了但全仓零使用</strong>：面板的增 / 删 / 踢三个操作一条审计都没记，只有普通日志。</p>
<p>踢人是<strong>不可回滚</strong>的操作（客户端所有隧道立刻失效），只留日志等于"查不到谁在什么时候踢了谁"。v0.6.1 修好了，并加了回归测试。</p>
</div>
</div>

<h2>查询</h2>
<p>面板的 v2 API 可以查：</p>
<pre><code>curl -u admin:口令 'http://127.0.0.1:7500/api/v2/audit?kind=admin_action&amp;limit=50'</code></pre>

<h2>轮转</h2>
<p>按大小轮转：超过 <code>maxFileMB</code> 就换文件，保留<strong>上一份</strong>备份（<code>&lt;path&gt;.1</code>），磁盘占用上界约 2 倍。</p>
`;

/* ======================== 安全修复史 ======================== */
PAGES_ZH['changes'] = `
<h1>安全修复史</h1>
<p class="lead">第一 ~ 第十七轮安全审计（截至 v0.6.6），每项历史修复都带回归测试与退回验证。这里按轮次列。</p>

<div class="stats">
<div class="stat"><div class="stat-value">17</div><div class="stat-label">轮审计</div></div>
<div class="stat"><div class="stat-value">140+</div><div class="stat-label">修复项</div></div>
<div class="stat"><div class="stat-value">2807</div><div class="stat-label">测试</div></div>
<div class="stat"><div class="stat-value">0</div><div class="stat-label">未修复高危</div></div>
</div>

<h2>每轮问的问题不一样</h2>
<div class="table-wrap">
<table>
<thead><tr><th>轮次</th><th>版本</th><th>这一轮在问什么</th><th>结果</th></tr></thead>
<tbody>
<tr><td>一</td><td>v0.5.2</td><td>全仓扫一遍，有没有漏洞？</td><td>17 项</td></tr>
<tr><td>二</td><td>v0.5.3</td><td><strong>上一轮新写的防线本身能不能被绕过？</strong></td><td>11 项（含 1 高危）</td></tr>
<tr><td>三</td><td>v0.5.4</td><td>引入外部独立审计报告逐项复核</td><td>24 项（5 高危）</td></tr>
<tr><td>四</td><td>v0.5.5</td><td>按漏洞类别并行深挖 + <strong>每个发现必须打出真实利用</strong></td><td>11 项</td></tr>
<tr><td>五</td><td>v0.5.6</td><td>外部审计总报告（39 条）逐项核实</td><td>39 项</td></tr>
<tr><td>六</td><td>v0.5.7</td><td>只打前五轮没碰过的面（渗透视角）</td><td>8 项（3 高危）</td></tr>
<tr><td>七</td><td>v0.5.8</td><td>HTTP 响应侧 / VNet 键 / 空闲池 / 日志放大 / ACL 覆盖面</td><td>13 项（2 高危）</td></tr>
<tr><td>八</td><td>v0.5.8</td><td>收尾第七轮遗留：xtcp 牵线 / 面板鉴权 / TLS 入站插件</td><td>5 项（1 高危）</td></tr>
<tr><td>九</td><td>v0.5.9</td><td><strong>拿上一版自己写的"未覆盖面"当任务书</strong></td><td>9 项（4 中危）+ 1 加固</td></tr>
<tr><td>十</td><td>v0.5.10</td><td>对已发布产物做全量复扫</td><td>0 新漏洞 / 8 处测试缺陷</td></tr>
<tr><td>十一</td><td>v0.6.0</td><td>引入 Shannon 自主渗透测试器做外部复核</td><td>3 项（其余为对齐官方而保留）</td></tr>
<tr><td>十二</td><td>v0.6.1</td><td>补齐面板管理操作的审计链</td><td>3 项</td></tr>
<tr><td>十三</td><td>v0.6.4</td><td><strong>负载均衡 / KCP / 健康检查与官方 frp 对齐</strong></td><td>特性对齐 + 1 处调度缺陷</td></tr>
<tr><td>十四</td><td>v0.6.4</td><td>外部渗透测试复核：HTTP 语义与安全响应头</td><td>3 项 + 1 处测试 flake</td></tr>
<tr><td>十五</td><td>v0.6.5</td><td>补齐未实现的配置项</td><td>修掉 OIDC ES256 验签格式 bug；新增 9 条真实 IdP e2e</td></tr>
<tr><td>十六</td><td>v0.6.6</td><td>官方 0.71 兼容收尾（NatHole/xtcp、SSH 网关、pprof、Windows VNet）</td><td>真实 e2e 通过；修掉 SSH 网关指标 bug；Windows VirtualNet 真机验证</td></tr>
<tr><td>十七</td><td>v0.6.6</td><td>本地复现报告驱动的 5 项</td><td>4 条实弹复现全修；依赖漏洞清零（330 crates）</td></tr>
</tbody>
</table>
</div>

<h2>几个值得看的</h2>
<h3>第八轮：xtcp 牵线劫持（高危）</h3>
<p>xtcp 打洞前要先通过服务端交换地址。这个过程原本可以被劫持，攻击者插进牵线流程冒充其中一方。<br>
修复是两层：provider 回<strong>派生应答口令</strong>（不再是固定的 <code>RTNL-OK</code>），服务端把 HELLO 的<strong>来源 IP 绑定到控制连接</strong>。</p>

<h3>第九轮：ACL 的三条缺口（中危）</h3>
<p>上一版的发版总结自己写着"UDP 代理端口、xtcp 牵线 UDP、管理面板不在 ACL 内"。第九轮就把这三条全修了，实测证据是"只改源地址，配置完全相同"的对照实验。</p>

<h3>第九轮：KCP 放大 312 倍（中危）</h3>
<p>代码注释原本写着"1:1 占用，非放大"。实测发现那个算法<strong>只算了会话里堆的数据，漏掉了会话本身的开销</strong>：785 KB 上行能让内存涨 238 MB。<br>
修法是给会话表加 1024 条上限。真正让它不到高危的理由是 KCP 默认不启用。</p>

<h3>第十一轮：三条真发现</h3>
<ul>
<li><strong>面板管理操作零审计</strong>：<code>admin_action</code> 常量定义了但全仓没用</li>
<li><strong><code>forget_session</code> 写好了没接上</strong>：OIDC 的 subject 绑定每个会话泄漏一条</li>
<li><strong>面板 catch 分支没转义</strong>：第五轮 H4 漏掉的路径</li>
</ul>

<h2>方法论：退回验证</h2>
<p>每条修复都做两件事：</p>
<ol>
<li><strong>元验证</strong>：退掉修复，测试必须变红</li>
<li><strong>还原核对</strong>：源码必须按字节还原（sha256 比对）</li>
</ol>
<p>这抓出了一类比"修复无效"更隐蔽的问题：<strong>测试测错了对象</strong>。比如测试丢掉了关键对象的句柄导致永远观察不到目标状态，或退掉修复后因为花括号失配编译失败而被误判成"通过"。</p>

<h2>完整记录</h2>
<p>各轮原始报告已整合进仓库根目录的 <a href="https://github.com/kenvix/FrpX/blob/main/SECURITY-ALL-FIXES.md"><code>SECURITY-ALL-FIXES.md</code></a>；仓库中不再保留独立的 <code>SECURITY-FIXES-ROUND*.md</code> 文件，之后的变更记在 <code>CHANGELOG.md</code>。</p>
<p><a href="https://github.com/kenvix/FrpX" target="_blank" rel="noopener">在 GitHub 上查看</a></p>
`;

/* ======================== HTTP API ======================== */
PAGES_ZH['api'] = `
<h1>HTTP API</h1>
<p class="lead">服务端面板与客户端本地界面各有一套 HTTP 接口。</p>

<h2>服务端面板</h2>
<p>默认端口 <code>webServer.port</code>，Basic Auth 鉴权。</p>
<div class="table-wrap">
<table>
<thead><tr><th>方法</th><th>路径</th><th>鉴权</th><th>说明</th></tr></thead>
<tbody>
<tr><td>GET</td><td><code>/</code></td><td>是</td><td>网页面板</td></tr>
<tr><td>GET</td><td><code>/api/status</code></td><td>是</td><td>完整状态（客户端、代理、访客、端口）</td></tr>
<tr><td>GET</td><td><code>/metrics</code></td><td>是</td><td>Prometheus 指标</td></tr>
<tr><td>GET</td><td><code>/api/healthz</code></td><td><strong>否</strong></td><td>健康检查接口，只回 <code>ok</code></td></tr>
<tr><td>GET</td><td><code>/healthz</code></td><td><strong>否</strong></td><td>官方健康检查接口，HTTP 200 空 body</td></tr>
<tr><td>POST</td><td><code>/api/proxies/add</code></td><td>是</td><td>给某客户端新增代理</td></tr>
<tr><td>POST</td><td><code>/api/proxies/remove</code></td><td>是</td><td>移除代理</td></tr>
<tr><td>POST</td><td><code>/api/clients/kick</code></td><td>是</td><td>踢出客户端</td></tr>
</tbody>
</table>
</div>

<h2>v2 API</h2>
<p>前缀 <code>/api/v2</code>，统一响应信封。</p>
<pre><code>curl -u admin:口令 http://127.0.0.1:7500/api/v2/status

{
  "api": "v2",
  "data": { ... }
}</code></pre>
<div class="table-wrap">
<table>
<thead><tr><th>路径</th><th>说明</th></tr></thead>
<tbody>
<tr><td><code>/api/v2/status</code></td><td>状态摘要</td></tr>
<tr><td><code>/api/v2/proxies</code></td><td>代理列表（默认官方信封；原生形状用 <code>?format=frpx&amp;all=1</code>）</td></tr>
<tr><td><code>/api/v2/audit</code></td><td>审计事件查询</td></tr>
</tbody>
</table>
</div>

<div class="callout warn">
<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M10.29 3.86 1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/><path d="M12 9v4M12 17h.01"/></svg>
<div>
<strong>列表默认官方信封，同时保留 FrpX 原生 v2 形状</strong>
<p><code>/api/v2/clients</code> 与 <code>/api/v2/proxies</code> 默认返回官方 frp v0.72.1 的 <code>{"code":200,"msg":"success","data":{"total":...,"page":1,"pageSize":50,"items":[...]}}</code> 信封，官方 SDK / dashboard 无需额外参数即可使用。其余 FrpX v2 接口仍使用 <code>{"api":"v2","data":...}</code>，失败时返回 <code>{"error":{"code","message"}}</code>。要取 FrpX 原生列表形状，请加 <code>?format=frpx</code>（或 <code>?envelope=frpx</code>）并同时带 <code>?all=1</code> 或过滤条件，或使用原生参数 <code>all</code> / <code>page_size</code> / <code>client</code>；原生全量枚举仍要求 <code>all=1</code>。</p>
</div>
</div>

<div class="callout">
<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><path d="M12 16v-4M12 8h.01"/></svg>
<div>
<strong>为什么不改成和官方一样</strong>
<p>线协议（v1 / v2 隧道）必须与官方逐字节互通，这一点有端到端用例锁死；但面板 HTTP API 不在 frp 线协议范围内，官方也没有承诺跨实现兼容。把两者混为一谈会让「兼容官方」这个说法失去边界。</p>
</div>
</div>

<div class="callout">
<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><path d="M12 16v-4M12 8h.01"/></svg>
<div>
<strong>错误信封是统一的</strong>
<p>所有错误都是 <code>{"error":{"code":"...","message":"..."}}</code>，v2 额外带 <code>"api":"v2"</code> 字段。面板页面本身也能被 ACL 拒绝，被拒时连不上，不是回 403。</p>
</div>
</div>

<h2>客户端本地界面</h2>
<p>由 <code>[webServer]</code> 开启，默认无鉴权时只能绑回环地址。</p>
<div class="table-wrap">
<table>
<thead><tr><th>方法</th><th>路径</th><th>说明</th></tr></thead>
<tbody>
<tr><td>GET</td><td><code>/</code></td><td>网页</td></tr>
<tr><td>GET</td><td><code>/api/status</code></td><td>默认返回官方 <code>{proxyType: [...]}</code> map；FrpX 富状态（含 <code>last_error</code> / 注册结果）用 <code>?format=frpx</code></td></tr>
<tr><td>GET</td><td><code>/api/proxies</code></td><td>当前隧道；每条含 <code>registered</code> / <code>register_error</code>（服务端注册结果）</td></tr>
<tr><td>POST</td><td><code>/api/proxies/add</code></td><td>新增（body 是代理 JSON）</td></tr>
<tr><td>POST</td><td><code>/api/proxies/remove</code></td><td>移除（body 是代理名）</td></tr>
<tr><td>POST</td><td><code>/api/stop</code></td><td>停掉客户端</td></tr>
<tr><td>GET/POST/PUT/DELETE</td><td><code>/api/store/proxies*</code>、<code>/api/store/visitors*</code></td><td>官方 frpc store API；文件为官方 JSON（<code>proxies</code> + <code>visitors</code>），迁移/重写前生成 <code>.bak</code></td></tr>
</tbody>
</table>
</div>

<h2>写接口的两道防 CSRF 检查</h2>
<pre><code>curl -u admin:口令 -X POST http://127.0.0.1:7400/api/proxies/add \\
  -H 'X-Frpx-Client: 1' \\
  -H 'Content-Type: application/json' \\
  -d '{"name":"web","type":"tcp","local_addr":"127.0.0.1:8080","remote_port":6000}'</code></pre>
<div class="table-wrap">
<table>
<thead><tr><th>检查</th><th>规则</th><th>为什么</th></tr></thead>
<tbody>
<tr><td><code>Origin</code></td><td>带了就必须是回环来源，<strong>检查所有同名头</strong></td><td>挡住恶意网页盲打本地接口、DNS rebinding</td></tr>
<tr><td><code>X-Frpx-Client</code></td><td>浏览器来源的写操作必须带且值为 <code>1</code>；无浏览器头的 Basic Auth 官方 CLI/SDK 可省略</td><td>自定义头触发 CORS 预检，本界面不回应预检，跨站浏览器写请求发不出来</td></tr>
</tbody>
</table>
</div>
<p>浏览器检查只作用于带有 <code>Origin</code>、<code>Referer</code> 或 <code>Sec-Fetch-Site</code> 的请求；无浏览器头的 Basic Auth 官方 frpc CLI/SDK 可省略 <code>X-Frpx-Client</code>。读接口（GET）不受这两条限制，它们没有副作用。CLI 的 <code>status</code> / <code>stop</code> / <code>reload</code> 支持 Go duration 的 <code>--api-timeout</code>；<code>frpx-client nathole</code> 打印 help 并退出 0，用法错误退出 1。percent-encoded DELETE 路径仍通过 CSRF 校验；API 的 HEAD 回 405，未知 <code>/api/v2/*</code> 回纯文本 404。</p>
`;

/* ======================== 作为库使用 ======================== */
PAGES_ZH['library'] = `
<h1>作为库使用</h1>
<p class="lead">不跑穿透服务，只用它的协议、配置或加密实现。</p>

<h2>三个 crate</h2>
<div class="table-wrap">
<table>
<thead><tr><th>crate</th><th>用途</th></tr></thead>
<tbody>
<tr><td><code>frpx-common</code></td><td><strong>协议 / 配置 / 加密 / ACL / 日志</strong>，可当库用</td></tr>
<tr><td><code>frpx-server</code></td><td>服务端可执行文件</td></tr>
<tr><td><code>frpx-client</code></td><td>客户端可执行文件</td></tr>
</tbody>
</table>
</div>

<h2>安装</h2>
<p><code>frpx-*</code> 新 crate 尚未发布到 crates.io。以下依赖写法在发布后可用；在此之前请从 <a href="https://github.com/kenvix/FrpX/releases" target="_blank" rel="noopener">Releases</a> 获取二进制。</p>
<pre><code>[dependencies]
frpx-common = "1.4"</code></pre>

<h2>模块导览</h2>
<div class="table-wrap">
<table>
<thead><tr><th>需求</th><th>模块</th></tr></thead>
<tbody>
<tr><td>读 / 写 frp 的 TOML 配置（含字段名兼容）</td><td><code>config</code> 和 <code>frp_config</code></td></tr>
<tr><td>读老式 <code>frpc.ini</code> / <code>frps.ini</code></td><td><code>frp_legacy</code></td></tr>
<tr><td>自己实现 frp 客户端或服务端</td><td><code>frp</code> 和 <code>frp::msg</code></td></tr>
<tr><td>只做加密</td><td><code>frp::crypto</code>、<code>frp::v1</code>、<code>frp::tls</code></td></tr>
<tr><td>HTTP 请求解析 / 转发（无 Web 框架）</td><td><code>http1</code> 和 <code>http_relay</code></td></tr>
<tr><td>IP 白黑名单 / RBAC / 审计</td><td><code>security</code></td></tr>
<tr><td>日志按天轮转</td><td><code>logfile</code></td></tr>
<tr><td>PROXY protocol v1/v2</td><td><code>proxy_protocol</code></td></tr>
<tr><td>KCP / QUIC / WebSocket 传输</td><td><code>frp::kcp</code>、<code>frp::quic</code>、<code>ws</code></td></tr>
<tr><td>VirtualNet（TUN 设备）</td><td><code>vnet</code></td></tr>
</tbody>
</table>
</div>

<h2>示例：解析一份 frps 配置</h2>
<pre><code>use frpx_common::config::ServerConfig;

let cfg: ServerConfig = toml::from_str(r#"
    bind_port = 7000
    [auth]
    token = "secret"
"#).unwrap();

assert_eq!(cfg.bind_port, Some(7000));   // 注意：Option&lt;u16&gt;
assert_eq!(cfg.effective_auth().token, "secret");</code></pre>

<div class="callout">
<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><path d="M12 16v-4M12 8h.01"/></svg>
<div>
<strong>字段名是 snake_case</strong>
<p><code>ServerConfig</code> 用 <code>bind_port</code>，不是原版 frp 的 <code>bindPort</code>。后者由 <code>frp_config</code> 那一层负责兼容。</p>
</div>
</div>

<h2>示例：v1 密钥派生（与官方字节级一致）</h2>
<pre><code>use frpx_common::frp::v1::derive_key;

let key = derive_key(b"my-token");
assert_eq!(key.len(), 16);   // AES-128</code></pre>

<h2>示例：ACL 判定</h2>
<pre><code>use frpx_common::security::AclConfig;

// 编译后的 ACL 判定是一次遍历
let acl = AclConfig {
    allow: vec!["10.0.0.0/8".into()],
    deny: vec![],
};
// 具体用法见 security 模块文档</code></pre>

<h2>安全说明</h2>
<p>本库忠实实现 frp 协议，因此保留了协议本身的历史设计（v1 的 MD5 凭证、64 轮 PBKDF2 等）。<strong>新代码建议走 v2</strong>。详见 <a href="#/security-model">安全模型</a>。</p>

<h2>链接</h2>
<ul>
<li><a href="https://crates.io/crates/frpx-common" target="_blank" rel="noopener">crates.io</a>（发布后可用）</li>
<li><a href="https://docs.rs/frpx-common" target="_blank" rel="noopener">docs.rs</a>，完整 API 文档（发布后可用）</li>
</ul>
`;

/* ======================== 与官方 frp 互通 ======================== */
PAGES_ZH['compat'] = `
<h1>与官方 frp 互通</h1>
<p class="lead">这是这个项目存在的意义。所有设计取舍都围绕它。</p>

<h2>实测矩阵</h2>
<div class="table-wrap">
<table>
<thead><tr><th>组合</th><th>状态</th><th>说明</th></tr></thead>
<tbody>
<tr><td>官方 frpc 连 FrpX frps</td><td>可用</td><td>默认走 v1，无需改配置</td></tr>
<tr><td>FrpX frpc 连官方 frps</td><td>可用</td><td>配置键名镜像 frp</td></tr>
<tr><td>FrpX 两端</td><td>可用</td><td>可选 v2 强加密</td></tr>
</tbody>
</table>
</div>
<p>测试基准：官方 frp <strong>0.72.1</strong>。</p>

<h2>键名映射</h2>
<p>FrpX 的 <code>ServerConfig</code> / <code>ClientConfig</code> 用 snake_case，官方用 camelCase。兼容层负责桥接：</p>
<div class="table-wrap">
<table>
<thead><tr><th>官方 frp</th><th>FrpX 原生</th></tr></thead>
<tbody>
<tr><td><code>bindPort</code></td><td><code>bind_port</code></td></tr>
<tr><td><code>serverAddr</code></td><td><code>server_addr</code></td></tr>
<tr><td><code>localIP</code></td><td><code>local_ip</code></td></tr>
<tr><td><code>customDomains</code></td><td><code>custom_domains</code></td></tr>
</tbody>
</table>
</div>
<p>用配置文件时两者都能读（<code>frp_config</code> 层），用库 API 时是 snake_case。</p>

<h2>老式 INI 配置</h2>
<p><code>frpc.ini</code> / <code>frps.ini</code> 也能直接读，由 <code>frp_legacy</code> 模块负责。</p>

<h2>为互通而保留的设计</h2>
<p>下面这些在安全审计里被反复提到，但<strong>改了就不通</strong>：</p>
<div class="table-wrap">
<table>
<thead><tr><th>项</th><th>为什么保留</th></tr></thead>
<tbody>
<tr><td>v1 用 MD5 做凭证</td><td>frp 的线路格式</td></tr>
<tr><td>v1 用 PBKDF2-HMAC-SHA1 64 轮</td><td>官方 <code>golib v0.8.2</code> 固定值；master 分支改过盐，照 master 写会和官方不通</td></tr>
<tr><td>v1 用 AES-128-CFB</td><td>同上</td></tr>
<tr><td>客户端 TLS 默认不校验证书</td><td>官方 frpc 就是 <code>InsecureSkipVerify</code></td></tr>
<tr><td><code>-v</code> 输出 <code>0.72.1</code></td><td>管理面板按版本号判断对端</td></tr>
</tbody>
</table>
</div>

<h2>版本协商</h2>
<p>服务端<strong>不需要配置版本</strong>，靠首字节自动识别 v1 / v2，同一端口同时接两种客户端。</p>

<h2>不支持 / 差异</h2>
<div class="callout warn">
<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M10.29 3.86 1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/><path d="M12 9v4M12 17h.01"/></svg>
<div>
<strong>几处诚实的差异</strong>
<ul>
<li><strong>端口敲门是 NLink 特性</strong>：FrpX 服务端与客户端均已实现（配置 <code>knock_secret</code> 后，客户端只对显式 TCP <code>remotePort</code> 周期发送 33 字节序列）；官方 frp 不认识它。</li>
<li><strong>xtcp 混合版本</strong>：两端版本不一致时自动回退成 stcp 中继（功能正常，只是不经直连）。</li>
<li><strong><code>TYPE_SERVER_CMD</code>（100 / 101）是私有扩展</strong>：连着官方 frpc 时该能力不开启，面板会直接报错而不是卡到超时。</li>
</ul>
</div>
</div>
`;

<!-- BEGIN nlink (generated from docs/nlink.md, do not edit) -->
PAGES_ZH['nlink'] = `
<h1>NLink v1：FrpX 扩展协议</h1>
<p class="lead">NLink 是 FrpX 在标准 frp 线协议之上定义的扩展层，用于承载标准协议没有位置表达的能力。它与 v1、v2 处于同一连接之上：不改变标准帧的字段、顺序与语义，也不要求对端实现它。</p>
<div class="callout">
  <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><path d="M12 16v-4M12 8h.01"/></svg>
  <div>
    <strong>状态：自 v0.7.4 起提供，默认关闭</strong>
    <p>全部能力已实现，并由 <code>server/tests/nlink_e2e.rs</code> 的 24 条端到端用例逐项覆盖。 服务端与客户端都必须显式配置 <code>[nlink] enable = true</code> 才会启用；未启用时行为与 0.6.x 一致。</p>
  </div>
</div>
<h2>适用范围</h2>
<p>NLink 只解决一类问题：需求本身成立，但标准 frp 协议里没有承载它的位置。典型例子是连接迁移——它要求传输层持有独立的连接标识，而标准 frp 在 TCP/TLS 之上叠加 yamux，这个位置并不存在。</p>
<p>因此 NLink 的边界是固定的：</p>
<ul>
<li>不修改标准帧的任何字段含义；</li>
<li>不改变标准握手的报文形状；</li>
<li>任一侧未声明能力时，自动回退到标准行为；</li>
<li>关闭时为零开销，编译产物中不包含相关代码。</li>
</ul>
<h2>版本识别</h2>
<p>WebSocket / HTTP Upgrade 的 <code>GET</code> 请求行会先由主端口嗅探。其余连接先预读并比对完整的 8 字节 NLink preamble <code>FRPXLNK1</code>；若匹配则消费这 8 字节，再按后续字节识别官方协议：</p>
<div class="table-wrap">
<table>
<thead><tr>
<th>判定依据</th>
<th>判定</th>
<th>说明</th>
</tr></thead>
<tbody>
<tr>
<td>完整 8 字节 <code>FRPXLNK1</code></td>
<td><strong>NLink preamble</strong></td>
<td>消费后继续读取并识别下面的官方握手</td>
</tr>
<tr>
<td><code>0x46</code>（<code>F</code>）</td>
<td><strong>v2</strong></td>
<td>魔术字 <code>FRP\\x00\\x02\\r\\n</code></td>
</tr>
<tr>
<td><code>0x16</code></td>
<td><strong>v1 + TLS</strong></td>
<td>TLS ClientHello 的首字节</td>
</tr>
<tr>
<td>其它</td>
<td><strong>v1 明文</strong></td>
<td>按 <code>[1 字节类型][8 字节大端长度][JSON]</code> 解析</td>
</tr>
</tbody>
</table>
</div>
<p>NLink 的 8 字节 preamble 不与标准 frp 的任何握手前缀冲突；在它之后，官方 v1/v2 仍按上表的首字节 / 魔术字区分（v1 JSON 以 <code>{</code> 开头，TLS 以 <code>0x16</code> 开头）。识别过程不包含任何启发式判断。</p>
<p>探测固定预读 <strong>8 字节</strong>（<code>max(NLink 魔术字, v2 魔术字)</code>）。早期实现按 v2 魔术字长度（7）填充后再切片到 8 字节比较，一个只发 7 字节便停止的客户端即可触发越界 panic；该问题已修复，并由回归测试 <code>首帧不足时_detect_version_报错而不是_panic</code> 覆盖。</p>
<h2>握手与能力协商</h2>
<p>能力声明附加在第一条标准消息之前，协商结果随本就存在的 <code>LoginResp</code> 返回，全程不增加往返：</p>
<pre class="code-block"><code class="language-text">frpc                                             frps
 │                                                │
 ├─ [8]  FRPXLNK1      魔术字                     │
 ├─ [1]  ver = 1       扩展版本                   │
 ├─ [8]  caps          能力位图（大端 u64）        │
 ├─ [16] session_id    进程级连接标识              │
 ├─ [8]  trace_id      端到端追踪                  │
 ├─ 标准 v1/v2 握手 ────────────────────────────▶ │
 │                                                ├─ 解析 preamble
 │                                                ├─ 协商结果 =
 │                                                │   编译期实现 ∩ 对端声明
 │                             ◀───────────────── ┤    ∩ 运行期允许
 │  LoginResp { _nlink: { caps, session, ... } }   │
 │                                                │
 ├─ 后续扩展帧（与标准消息共用同一条流与密文）      │</code></pre>
<p>协商结果是本次连接的单一定义，中途不再改变。未知能力位一律忽略，这是向前兼容的前提。</p>
<h2>扩展帧格式</h2>
<p>扩展帧使用版本化 TLV，长度自描述，不认识的内容可安全跳过：</p>
<pre class="code-block"><code class="language-text">u8   version    扩展帧版本（当前 1）
u8   kind       帧种类
u16  flags      保留，必须为 0
TLV*            每项：u16 tag + u32 len + len 字节载荷</code></pre>
<p>承载位置：</p>
<ul>
<li>v2：专用帧类型 <code>0x4E</code>；</li>
<li>v1：专用消息类型字节 <code>0x7F</code>。</li>
</ul>
<p>官方实现到 v0.72.1 为止未使用这两个值（官方 v1 的类型字节均为可打印 ASCII），不存在编号冲突。</p>
<p>对方不认识的 <code>kind</code> 或 <code>tag</code> 必须跳过而非报错。若报错，向前兼容即不成立。</p>
<h2>能力与承载方式</h2>
<div class="table-wrap">
<table>
<thead><tr>
<th>能力</th>
<th>承载</th>
<th>说明</th>
</tr></thead>
<tbody>
<tr>
<td>原生 QUIC 传输与连接迁移</td>
<td>独立 ALPN <code>frpx-nlink</code></td>
<td>与标准 frp 的 <code>frp</code> 分桶，同一 UDP 端口可并存</td>
</tr>
<tr>
<td>多路复用</td>
<td>QUIC 流</td>
<td>一条 QUIC 连接承载多条隧道，不受 TCP 队头阻塞影响</td>
</tr>
<tr>
<td>断线续传</td>
<td><code>session_id</code> + 一次性令牌 + 服务端保留表</td>
<td>保留 <code>resume_ttl</code> 秒（默认 30），恢复监听器、端口、vhost 与 visitor 本体</td>
</tr>
<tr>
<td>ResumeCommit v2 编码</td>
<td><code>TAG_COMMIT_NAMES_V2</code>，经 <code>resume-commit-v2</code> 能力位协商</td>
<td>长度前缀、无歧义；只在服务端回显该能力位时发送，旧服务端走 legacy 安全回退</td>
</tr>
<tr>
<td>续传令牌强制</td>
<td><code>TAG_RESUME_TOKEN</code> + <code>TAG_SESSION</code>，经 <code>resume-token</code> 能力位协商</td>
<td>启用 <code>resume</code> 时自动声明；协商后登录 / 续传必下发令牌且续传必须出示；冲突时服务端换发 session id 并经 <code>ResumeResp</code> 回传；旧客户端无待用令牌时保留旧式回退</td>
</tr>
<tr>
<td>零信任身份</td>
<td><code>NewWorkConn._nlink</code> 令牌</td>
<td>格式 <code>v1.&lt;exp&gt;.&lt;hmac&gt;</code>，绑定 <code>run_id + user + 过期时间</code></td>
</tr>
<tr>
<td>细粒度限流</td>
<td>桥接层令牌桶</td>
<td>按「用户 × 代理」共享令牌桶，支持突发；低速率时自动缩小中继块大小</td>
</tr>
<tr>
<td>端口敲门</td>
<td>数据面 33 字节序列</td>
<td>端口默认对外不可见，验证通过后按来源 IP 临时放行</td>
</tr>
<tr>
<td>批量工作连接</td>
<td><code>BatchReq</code> 帧</td>
<td>一条帧换取 N 条连接，省去逐条 <code>StartWorkConn</code> 的往返</td>
</tr>
<tr>
<td>端到端 trace</td>
<td><code>trace_id</code></td>
<td>控制连接与数据面共享同一个标识</td>
</tr>
</tbody>
</table>
</div>
<p>XTCP 的混合版本直连策略，以及与官方 frp 双向兼容的边界用例，也已一并落地，见下方兼容性矩阵。</p>
<h2>断线续传</h2>
<h3>会话保留</h3>
<p>续传保留的是「会话身份 + 监听器 + 端口 + vhost + visitor」，而不是一条名单。重连成功的判定依据是 <code>session_id</code> 与服务端签发的一次性令牌同时有效。</p>
<h3>代理对账</h3>
<p>客户端在断线期间可能修改配置。续传成功后，它必须上报「最终仍在的代理」，服务端据此回收未被提及的条目。该帧为 <code>ResumeCommit</code>，支持两种名单编码：</p>
<ul>
<li><strong>legacy</strong>：<code>TAG_DETAIL</code> 中以 <code>\\n</code> 分隔的名单。要求名字非空、不含 <code>\\n</code> / <code>\\r</code>、不超过单片预算，且首尾不带空白（0.7.10 旧服务端会 <code>trim</code> 每个名字）。</li>
<li><strong>v2</strong>：<code>TAG_COMMIT_NAMES_V2</code> 的长度前缀名单（魔数 <code>FRPXCMT2</code> + 条数 + 每条 <code>u32</code> 长度前缀 + 名字字节），可无损承载含换行 / 回车、首尾空白、空名或超长名字；名字可以跨帧后由服务端拼回。</li>
</ul>
<p>发送端只在服务端于 <code>LoginResp._nlink.caps</code> 中回显 <code>resume-commit-v2</code> 能力位（<code>CAP_RESUME_COMMIT_V2</code>；启用 <code>resume</code> 时自动声明，不必单独配置）时才使用 v2；普通名单无论是否协商都仍走 legacy。对端是 0.7.10 / 0.7.11 旧服务端时，它不认识新 tag，只会读 <code>TAG_DETAIL</code>，缺失时把它当作空名单并关掉该会话的全部代理。因此名单里只要有 legacy 无法安全承载的名字，未协商 v2 的客户端会<strong>整份跳过本次对账</strong>：不发送任何帧，旧服务端保守保留全部旧代理，等宽限期 / <code>resume_ttl</code> 回收，而不会误关仍在运行的代理。普通名单在旧服务端上照常走 legacy，立即对账。</p>
<p>为兼容 0.7.11 旧客户端（它还没有该能力位，但遇到特殊名字时已经会直接发 v2），当前服务端<strong>两种编码都接受</strong>，不因未协商而拒收。</p>
<h3>自动分片</h3>
<p>单帧上限为 8192 字节。代理数量较多时名单无法装入一帧，0.7.2 之前的实现只能拒绝发送并记录日志，使「删除代理立即回收」静默降级为 10 秒宽限期。</p>
<p>当前实现由客户端自动分片：每片携带 <code>TAG_CHUNK</code>（片序号）与 <code>TAG_CHUNKS</code>（总片数），服务端收齐后才结算。</p>
<ul>
<li>仅有一片时不携带分片标记，线上格式与 0.7.1 完全一致；</li>
<li>legacy 分片按代理名边界进行，不会切断单个名字；</li>
<li>v2 把整段长度前缀载荷按字节切成多片，单个名字可以跨帧，由服务端拼回后再解码；</li>
<li>乱序到达可正确重组，重复到达不重复计入，新一轮分片会重置旧状态。</li>
</ul>
<h3>上限</h3>
<div class="table-wrap">
<table>
<thead><tr>
<th>限制</th>
<th>值</th>
<th>说明</th>
</tr></thead>
<tbody>
<tr>
<td>名单总字节</td>
<td>8 MiB</td>
<td>按每个代理名 40 字节计约 20 万个，远超单机实例的实际承载量</td>
</tr>
<tr>
<td>分片数</td>
<td>由字节预算推导（约 1100 片）</td>
<td><code>TAG_CHUNKS</code> 为 u16，不会溢出</td>
</tr>
</tbody>
</table>
</div>
<p>两个上限均为防御性设计：没有它们，客户端可以持续发送分片使服务端持续分配内存，或声明一个巨大的总片数而永不发完。超出预算时服务端拒绝并记录 warn，不影响会话本身。</p>
<h2>续传的认证边界</h2>
<p>续传必须出示<strong>服务端签发的一次性令牌</strong>，仅持有 <code>session_id</code> 不足以完成续传。</p>
<p>令牌格式为 <code>r1.&lt;exp&gt;.&lt;nonce&gt;.&lt;sig&gt;</code>，使用 HMAC-SHA256，绑定 <code>session + user + client_id + 过期时间 + 随机 nonce</code>。随机 nonce 使同一会话重复签发的令牌互不相同。令牌登记在待用表中，<strong>消费即作废</strong>；校验与删除在同一步完成，避免拆成两步产生竞态。</p>
<p>令牌强制由 <code>resume-token</code> 子能力门控（启用 <code>resume</code> 时自动声明并协商）。协商了该位的客户端，续传必须携带 <code>TAG_RESUME_TOKEN</code>；即使待用表里暂时没有对应条目，也不会退回只认 <code>session_id + user + client_id</code> 的旧式校验。未声明该位的旧客户端不会收到令牌，仅在<strong>该 session 没有待用令牌</strong>时才允许旧式回退；只要该 session 仍登记有待用令牌，省略能力位 / 省略令牌一律拒绝，避免用“我像旧客户端”把新式会话降级。</p>
<p>服务端在 <code>ResumeResp</code> 里用 <code>TAG_SESSION</code> 回传本次会话实际绑定的 <code>session_id</code>。当客户端带来的 id 已被别的在线 / 暂停会话或待用令牌占用时，服务端会换发随机 id，并为新 id 单独签发令牌，绝不替别人的会话签令牌；客户端据此更新下一次 preamble 使用的 id。无令牌的续传尝试不会取走或回收仍有待用令牌的暂停会话，真正的客户端随后带令牌回来仍可续上。</p>
<p>令牌在登录成功时随 <code>ResumeResp</code> 下发。断线瞬间控制连接已不存在，无法再发送任何内容，因此必须提前给出。</p>
<p>即便如此仍有一个边界需要使用者判断：当 <code>transport.tls.force = false</code>（默认值）时，链路上的观察者可以窃取令牌并抢先消费。真实客户端随后会续传失败并告警——该行为可检测，但无法阻止。</p>
<p>处置方式：</p>
<ul>
<li>服务端启用续传但未强制 TLS 时，启动阶段输出告警；</li>
<li>本文档记录该边界；</li>
<li><strong>生产环境应开启 <code>transport.tls.force = true</code></strong>，使令牌本身处于加密通道内。</li>
</ul>
<h2>启用方式</h2>
<pre class="code-block"><code class="language-toml"># frps
[nlink]
enable = true
# features = ["quic", "resume", "trace"]   # 留空 = 没有任何启用能力（不发 preamble）
quic_listen = "0.0.0.0:7000"               # 留空 = 不监听 QUIC
resume_ttl = 30                            # 续传保留时长（秒）</code></pre>
<pre class="code-block"><code class="language-toml"># frpc
[nlink]
enable = true
resume = true      # 断线后用同一 connection id 续传
quic = true        # 经 QUIC 连接服务端（需服务端配置 quic_listen）
# batch_work_conn = 4   # 请求的批量条数；受服务端值上限约束（0 = 用服务端默认）
# knock_secret = "shared knock secret"   # 周期性向显式 TCP remotePort 敲门</code></pre>
<p><code>features = []</code> 不再隐式启用 <code>trace</code>：没有任何启用能力时客户端不发 preamble。<code>batch_work_conn</code> 仅在双方协商了 batch-work 能力时写入 preamble；最终批量 = <code>min(客户端请求, 服务端 batch_work_conn)</code>，服务端为 0 时关闭批量。配置 <code>knock_secret</code> 后，内置客户端 knocker 会周期性向所有显式配置的 TCP <code>remotePort</code> 发送 33 字节敲门序列；自动分配端口暂不支持，且访客必须与服务端看到的 frpc 源 IP 相同。</p>
<p>官方 frpc / frps 不识别 preamble，会把首字节当作 v1 消息头而报错。客户端捕获该失败后自动回退标准模式并仅重试一次，同时记录一条 warn 日志，隧道继续工作。</p>
<h2>P2P 打洞：NatHole 的六种组合</h2>
<p>服务端按官方 <code>pkg/nathole/{classify,analysis}.go</code> 实现完整的行为选择，mode 0~4 全部在列，并非只支持 EasyNAT 的 mode 0。</p>
<p>判定依据是双方 NAT 特征的三个计数：<code>easyCount</code>、<code>hardCount</code>、<code>portsChangedRegularCount</code>。</p>
<div class="table-wrap">
<table>
<thead><tr>
<th>条件</th>
<th>首选 mode</th>
<th>含义</th>
</tr></thead>
<tbody>
<tr>
<td>双方 EasyNAT</td>
<td>mode 0</td>
<td>映射稳定，直接对发</td>
</tr>
<tr>
<td>一方 HardNAT，端口规律变化</td>
<td>mode 1</td>
<td>预测端口范围并扫描</td>
</tr>
<tr>
<td>一方 HardNAT，端口不规律</td>
<td>mode 2</td>
<td>TTL 控制 + 多轮重试</td>
</tr>
<tr>
<td>双方 HardNAT，均规律</td>
<td>mode 3</td>
<td>双向预测 + 随机监听端口</td>
</tr>
<tr>
<td>双方 HardNAT，一方规律</td>
<td>mode 4</td>
<td>单侧预测 + 随机监听端口</td>
</tr>
<tr>
<td>双方 HardNAT，均不规律</td>
<td>mode 0（分数 1）</td>
<td>成功率最低，仍按 mode 0 尝试</td>
</tr>
</tbody>
</table>
</div>
<p>每张行为表按历史成功率排序：续传与重试时优先选择此前成功过的 mode 与 index，成功后分数 +2（上限 10），由客户端通过 <code>NatHoleReport</code> 回报。</p>
<p>随行为表一同下发的参数包括 <code>portsRangeNumber</code>、<code>portsRandomNumber</code>、<code>listenRandomPorts</code>、<code>ttl</code>、<code>sendDelayMs</code>、<code>readTimeoutMs</code>，以及全部 STUN 候选地址 <code>candidateAddrs</code>。</p>
<p>这些是协议层能力，能否打洞成功最终取决于两端 NAT 设备的实际行为。HardNAT 场景失败时按 <code>fallbackTo</code> 回退中继，这是设计内的降级路径，不是缺陷。</p>
<h2>与官方 frp 的兼容性矩阵</h2>
<div class="table-wrap">
<table>
<thead><tr>
<th>功能</th>
<th>FrpX × FrpX</th>
<th>FrpX × 官方 frp</th>
<th>官方 × 官方</th>
</tr></thead>
<tbody>
<tr>
<td>QUIC 传输 / 连接迁移</td>
<td>支持</td>
<td>回退 TCP</td>
<td>不支持</td>
</tr>
<tr>
<td>断线续传</td>
<td>支持</td>
<td>重连重建</td>
<td>不支持</td>
</tr>
<tr>
<td>零信任身份</td>
<td>支持</td>
<td>不启用（令牌不出现）</td>
<td>不支持</td>
</tr>
<tr>
<td>细粒度限流</td>
<td>支持</td>
<td>不启用</td>
<td>不支持</td>
</tr>
<tr>
<td>批量工作连接</td>
<td>支持</td>
<td>逐条建立</td>
<td>不支持</td>
</tr>
<tr>
<td>端口敲门</td>
<td>支持</td>
<td>不支持</td>
<td>不支持</td>
</tr>
<tr>
<td>端到端 trace</td>
<td>支持</td>
<td>不启用</td>
<td>不支持</td>
</tr>
<tr>
<td>XTCP 混合版本直连</td>
<td>支持</td>
<td>需显式策略</td>
<td>官方行为</td>
</tr>
</tbody>
</table>
</div>
<p>与官方 frp 的全部交互均落在「不启用」，不影响连通性。唯一需要特殊处理的是 preamble：官方 frps 会将其视为 v1 消息头并报错，客户端捕获后回退标准模式并重试一次。</p>
<p>与旧版 FrpX 服务端（0.7.10 / 0.7.11）混跑时：<code>resume-commit-v2</code> 不会被回显，新客户端对普通名单仍发 legacy <code>TAG_DETAIL</code>，对含 <code>\\n</code> / <code>\\r</code>、首尾空白、空名或超长名字的名单则跳过本次对账以保全旧代理，不会让旧服务端读成空名单而误关全部代理。</p>
<h2>设计约束</h2>
<p>以下五条为 NLink 的硬约束，不满足即不合入。它们是该扩展能够被安全启用的前提。</p>
<h3>1. 握手期能力协商</h3>
<p>双方都必须声明，任一侧缺失即自动回退标准 frp 行为。协商结果决定本次连接的全部行为，中途不再改变。能力以位图加版本号表示，未知位一律忽略。</p>
<h3>2. 版本化 TLV 与独立命名空间</h3>
<p>扩展帧位于独立命名空间，绝不改变标准帧语义。标准帧的字段、顺序与含义一律不动。对方不认识的 TLV 必须跳过而非报错；帧长度自描述，因此跳过是安全操作。</p>
<h3>3. 两层开关，关闭即零开销</h3>
<p>编译期 <code>nlink</code> feature（默认开启）与运行期 <code>[nlink] enable</code>（默认 false）同时存在。</p>
<p>以 <code>--no-default-features</code> 编译时，<code>LoginResp</code> 与 <code>NewWorkConn</code> 中的 <code>_nlink</code> 键<strong>不存在</strong>，报文与 0.6.x 逐字节一致。这一点经实测验证：此时 <code>cargo tree --no-default-features</code> 中不含 nlink。</p>
<h3>4. 双栈共存</h3>
<p>在同一端口上，NLink preamble、v2 魔术字与 v1 的 <code>{</code> 首字节互不重叠；WebSocket / HTTP Upgrade 的 <code>GET</code> 请求行会先由主端口嗅探。扩展握手失败时自动回退，用户无感知。</p>
<h3>5. 可测试性</h3>
<p>兼容性矩阵的每一行都有对应的端到端用例。NLink 相关用例共 24 条，覆盖续传、身份、敲门、限流、QUIC、门控与旧客户端回退。矩阵本身也有测试校验：用例名对不上即判 CI 失败。</p>
<h2>明确不做</h2>
<div class="table-wrap">
<table>
<thead><tr>
<th>设想</th>
<th>不做的原因</th>
</tr></thead>
<tbody>
<tr>
<td>修改标准帧的字段含义</td>
<td>破坏与官方实现的兼容，违反约束 2</td>
</tr>
<tr>
<td>让扩展默认开启</td>
<td>风险不可控，违反约束 3</td>
</tr>
<tr>
<td>在 yamux 之上模拟连接迁移</td>
<td>语义错误：迁移必须发生在传输层，模拟实现无法解决问题</td>
</tr>
<tr>
<td>把鉴权从连接级改为逐帧</td>
<td>对不支持的对端产生不兼容，应作为可选扩展而非默认行为</td>
</tr>
<tr>
<td>自定义压缩或加密算法</td>
<td><code>useCompression</code> 与 <code>useEncryption</code> 已与官方逐字节对齐，更换算法只会破坏互通</td>
</tr>
</tbody>
</table>
</div>
`;
<!-- END nlink -->

/* ======================== 性能与 I/O ======================== */
PAGES_ZH['performance'] = `
<h1>性能与 I/O 模型</h1>
<p class="lead">数字来自实测，并且和主机、负载、构建选项绑定。它们不是 WAN 吞吐保证，也不是 CI 门禁。</p>

<h2>内存：3.5 MB 只是空载</h2>
<p>round-11 在单台 Windows 11 + WSL2 Ubuntu 22.04 主机（AMD Ryzen 9 7945HX，32 逻辑 CPU）上用 <code>scripts/bench_mem.py</code> 对 HEAD <code>493e35d</code> 的 release 构建实测（VmRSS 中位数）：</p>
<div class="table-wrap">
<table>
<thead><tr><th>场景</th><th>frpx-server</th><th>官方 frps 0.72.1</th><th>比值</th></tr></thead>
<tbody>
<tr><td>空载（无客户端）</td><td>3,528 KiB（3.45 MiB）</td><td>18,012 KiB（17.6 MiB）</td><td>5.1×</td></tr>
<tr><td>客户端已登录，0 条隧道（32 逻辑 CPU）</td><td>4,704 KiB</td><td>19,168 KiB</td><td>4.1×</td></tr>
<tr><td>100 条隧道（32 逻辑 CPU）</td><td>11,748 KiB（11.5 MiB）</td><td>24,892 KiB（24.3 MiB）</td><td>2.1×</td></tr>
<tr><td>100 条隧道（4 CPU 固定）</td><td>7,620 KiB（7.4 MiB）</td><td>21,696 KiB（21.2 MiB）</td><td>2.8×</td></tr>
<tr><td>1000 条隧道（4 CPU 固定，单次）</td><td>8,032 KiB</td><td>33,320 KiB（32.5 MiB）</td><td>4.1×</td></tr>
</tbody>
</table>
</div>
<p>官方对照臂是官方 <code>frps 0.72.1</code> + <code>frpx-client</code>；该脚本探测完端口即关闭连接，所以这些数不含正在传输的连接。10→100 条持续活跃的 TCP 转发会让 FrpX 服务端每连接增加 224–244 KiB RSS（官方 206–219 KiB）。旧文案里的 28.8–31.8 MB 更接近官方在 1000 条隧道时的 32.5 MiB；同机实测差距是 2.1–5.1 倍，不是数量级。round-12 在更新构建（WSL2）上复跑同一脚本：空载 3,504 KiB、100 条隧道 11,176 KiB（32 逻辑 CPU）/7,132 KiB（4 CPU）、0 隧道 4,752 / 4,300 KiB，与前表同量级（比值 2.3–5.2 倍；N=1000 与活跃转发未重跑）。</p>

<h2>吞吐：回环基线</h2>
<p><code>scripts/bench_relay.py</code> 测一条 TCP 代理的端到端 goodput（Python 对端 / 后端、回环、计时只含传输阶段）。round-11 的 4 CPU WSL2 审计：默认 tcpMux、256 MiB 下 FrpX 中位数 87.8 MiB/s，官方 0.72.1 85.3 MiB/s（各 3 次）；round-12 没有重跑这一格。这只是同机基线。</p>
<p>Windows 11 本机（32 逻辑 CPU、128 MiB、单流、MiB/s）上，round-11 单批中位数是 tcpMux 开 59.2 / 54.8 / 69.8 / 69.2、关 46.0 / 54.2 / 63.5 / 62.7（z / 包级 3 / 全局 3 / 官方）。round-12 用同一批二进制复跑，并加了 4 轮交错（每轮轮换 profile 顺序）；把 round-11 + 复跑 + 交错合并，每格 10 个样本（官方 6 个）。合并中位数：</p>
<div class="table-wrap">
<table>
<thead><tr><th>模式</th><th>z+LTO</th><th>包级 3</th><th>全局 3</th><th>官方 0.72.1*</th></tr></thead>
<tbody>
<tr><td>加密，tcpMux 开</td><td>56.37</td><td>54.88</td><td>61.34</td><td>69.09</td></tr>
<tr><td>加密，tcpMux 关</td><td>54.64</td><td>53.47</td><td>63.72</td><td>68.51</td></tr>
</tbody>
</table>
</div>
<p>* 官方列是两批共 n=6 的合并中位数（round-11 的 69.15 / 62.72、round-12 的 56.10 / 72.94）；同轮 <code>--official-bin-dir</code> 的 FrpX 臂是包级 3（合并 57.23 / 55.89）。官方臂波动很大：仅跨一批 tcpMux 开 69.2→56.1、关 62.7→72.9；明文更甚（官方明文 tcpMux 开：round-11 60.9–115.9、round-12 54.0–128.2）。不要把单个官方点当精确基线。</p>
<p>按 10 样本合并中位数，<strong>包级 3 相对 z 是 −2.6%（tcpMux 开）/ −2.2%（关）</strong> —— 在 v1 加密端到端上属噪声内（round-12 单批复跑：关 52.7 vs 55.6、开 58.5 vs 56.6；4 轮交错：开 +3.2% / 关 −3.6%）。<strong>全局 3 相对 z 是 +8.8% / +16.6%</strong>（单批复跑：开 +8.9% / 关 +27.3%）—— 方向稳定为正，但不是 round-11 单批的 18–38%。相对 <code>493e35d</code> 的全新重建基线（49.7 / 38.0 MiB/s），当前 z 合并中位数 56.4 / 54.6 是 +13.4% / +43.9%；单个 59.2 / 46.0 批次噪声大。同机官方加密仍快于 FrpX（合并 69.09 / 68.51 vs 包级 3 的 57.23 / 55.89，约 +21–23%），但不再是 2 倍。</p>
<p>round-11 明文批次的 44.6 与 70.9 也要按原始数据读：<code>pkg3-plain-mux</code> 那批三个样本是 [44.63, 40.46, 73.83]（中位数 44.63，三取二低于 45），不是「偶尔一次」；70.9 是另一个 <code>official-plain-mux</code> 批里 <em>FrpX 臂</em>的值（FrpX 70.89，官方 94.19），44.6 那批没有同轮官方值。round-12 复测 <code>pkg3-plain-mux</code> 中位数 82.35（80.5–97.5），44.6 不具代表性。明文单批波动极大（<code>z</code> 明文 tcpMux 开 28.5–75.5；官方明文 tcpMux 开 54.0–128.2，跨度 137%）：单批中位数不能支持 &lt;20% 的 profile 差异判断，要看合并/交错样本与 min–max。</p>

<h2>release profile：默认 z，热点 crate 用 3</h2>
<p>全局 <code>opt-level=3</code> 让 frpx-server / frpx-client 分别增大 60.0% / 47.9%（5,770,752→9,232,384 B、4,595,200→6,797,312 B）。round-12 用同一批 probe 二进制顺序复测两轮（round-11 之后）：包级 3 稳定可复现的收益在 AES-GCM，不是 v1 E2E。<code>AeadWriter::seal</code> 236→596–621 MiB/s（约 2.5–2.6×），raw AES-256-GCM 273→393–409 MiB/s（+47%）；包级 3 的 v1 CFB 为 529–532 MiB/s，z 为 480–507（约 +6%），所以 round-11 的「CFB 低于 z」是单次噪声。<code>ProxyStream</code> 的包级 +10% 没有复现：复测写 +3–7%、读反而略低于 z（474.6–485.9 vs 491.8–493.2）。全局 3 的 raw AES-256-GCM 为 2020–2024 MiB/s、<code>AeadWriter::seal</code> 768–838、v1 CFB 671–676 MiB/s（约 z 的 1.3–1.4×）。</p>
<p>端到端脚本只跑 v1（CFB）：<code>scripts/bench_relay.py</code> 没有 <code>--protocol v2</code>，AES-GCM 路径从未做过端到端测量。v1 E2E 上包级 3 与 z 在噪声内（合并 −2.6% / −2.2%，见上），全局 3 为 +8.8% / +16.6%。<code>Cargo.toml</code> 保留 <code>opt-level="z"</code> 为默认，只对 <code>frpx-common</code> + 加密依赖提级（体积 +9.5% / +11.6%），依据是 AEAD 微基准；更看重加密吞吐时可把默认改成 3：v1 加密回环相对 z 约 +9–17%（合并；单批复测 +8.9% / +27.3%）、raw GCM 约 7.3–7.5×，代价是 +48–60% 体积。</p>

<h2>I/O 模型</h2>
<ul>
<li><strong>Linux socket（默认）</strong>：Tokio → mio epoll；没有 tokio_unstable，也没启用 Tokio 自带的 io-uring feature。</li>
<li><strong>Windows socket</strong>：Tokio → mio 的 IOCP-backed readiness，不是项目自有 IOCP，也没有 overlapped <code>WSARecv</code>/<code>WSASend</code>。</li>
<li><strong>可选 Linux io_uring 裸 TCP 后端（默认关）</strong>：<code>common/src/io_uring_relay.rs</code>（round-12，<code>71f4061</code>）用 <code>io-uring 0.7.17</code> 的低层 ring、预注册固定缓冲、<code>IORING_OP_READ_FIXED</code>/<code>WRITE_FIXED</code> 与 eventfd。只对两端都是裸 <code>TcpStream</code> 的连接生效（允许已消费前缀的 <code>PrefixedStream</code>/<code>BoxStream</code>）。用 <code>--features frpx-common/io-uring</code> 编译并设置 <code>FRPX_IO_URING=auto</code>（或 <code>require</code>）才启用；不设置 / <code>off</code> 保持 epoll。TLS / yamux / 加密 / 压缩 / 限流仍走 epoll。<code>auto</code> 仅在 ring 安装失败时回退 epoll；设置 <code>FRPX_IO_URING_SPLICE=1</code> 可启用可选 splice 路径（否则固定缓冲 READ/WRITE）。WSL2 6.18 上验证了端到端，WSL1 4.4 上验证了回退。Round 29（3e15eae）复测：默认 <code>tls_enable=true</code> + <code>tcp_mux=true</code> 会包住工作流，默认配置下 io_uring 不可达；两端需同时关闭二者。WSL2 中位数 epoll 21.0 vs uring-fixed 17.9 vs uring-splice 21.3 MiB/s（没有收益）；release 仍不编译 feature，CI 现在编译并测试该可选路径。</li>
<li><strong>Linux TUN</strong>：<code>AsyncFd</code> + 每包一次 read/write（没有 io_uring、没有批量）；<strong>Windows Wintun</strong>：阻塞 <code>WaitForMultipleObjectsEx</code> 线程 + 有界 <code>mpsc</code> 通道，不是 IOCP。</li>
<li><strong>relay</strong>：默认 <code>copy_bidirectional_with_sizes</code>，每条活跃连接 2 × 128 KiB 堆缓冲；io_uring 固定缓冲后端只在上面那个可选的裸 TCP 场景使用。</li>
</ul>
<p>更细的数字、波动与复现命令见仓库 <code>QUALITY.md</code> 的「性能基准与 I/O 模型」。</p>

<h2>复现</h2>
<pre><code>python3 scripts/bench_mem.py --frpx-bin-dir target/release --tunnels 0,100 --repeat 3
python3 scripts/bench_relay.py --frpx-bin-dir target/release
python3 scripts/bench_relay.py --frpx-bin-dir target/release --official-bin-dir /path/to/frp_0.72.1
python3 scripts/bench_relay.py --frpx-bin-dir target/release --encrypt --no-tls --no-tcp-mux --mib 128 --repeat 3
# 可选 Linux io_uring 裸 TCP 后端（默认关）
cargo build --release -p frpx-server -p frpx-client --features frpx-common/io-uring
FRPX_IO_URING=auto ./target/release/frpx-server -c frps.toml
cargo run --release -p frpx-common --example io_uring_relay_bench --features io-uring -- --mib=256 --runs=5 --slots=2 --buf=131072</code></pre>
`;

/* ======================== Windows 服务（SCM） ======================== */
PAGES_ZH['windows-service'] = `
<h1>Windows 服务（SCM）</h1>
<p class="lead"><code>frpx-server</code> 与 <code>frpx-client</code> 可以把自己注册到 Windows 服务控制管理器（SCM）。这是 FrpX 的扩展（官方 frp v0.72.1 没有内置服务安装器），是内置的、仅 Windows 可用的能力：Linux / macOS 构建不含 SCM 代码，也不识别 <code>service</code>。</p>

<div class="callout warn">
<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M10.29 3.86 1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/><path d="M12 9v4M12 17h.01"/></svg>
<div>
<strong>安装和控制服务需要管理员权限，运行服务本身不需要。</strong>
<p>请在提升权限的 PowerShell（接受 UAC 提示）中执行 <code>install</code>、<code>uninstall</code>、<code>start</code>、<code>stop</code>、<code>pause</code>、<code>continue</code>。命令不会自行提权。安装后的服务以 <code>NT AUTHORITY\\NETWORK SERVICE</code> 身份运行：没有管理员令牌，不能自行提权，也不是你的交互用户。除非确实需要，不要改成 LocalSystem。</p>
</div>
</div>

<h2>安装、查看与控制</h2>
<pre><code># 管理员 PowerShell（“以管理员身份运行”）。
frpx-server service install --name frpx-server -c C:\\ProgramData\\frpx\\frps.toml
frpx-client service install --name frpx-client -c C:\\ProgramData\\frpx\\frpc.toml

frpx-server service status
Get-Service frpx-server
sc.exe query frpx-server          # STATE : 4 RUNNING / 7 PAUSED
sc.exe qc frpx-server             # 二进制路径、启动类型、运行账户

frpx-server service start
frpx-server service pause
frpx-server service continue
frpx-server service stop

frpx-server service uninstall</code></pre>

<p><code>service install</code> 必须同时给出 <code>--name</code> 与 <code>-c/--config</code>；<code>install</code> 没有默认服务名，也不回落默认配置。其它动作接受 <code>--name</code>，默认 <code>frpx-server</code> / <code>frpx-client</code>。目前 <code>status</code> 是只读查询；其余 SCM 控制动作默认需要管理员权限。</p>

<div class="callout">
<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><path d="M12 16v-4M12 8h.01"/></svg>
<div>
<strong>PowerShell 里的 <code>sc</code> 不是 SCM 工具</strong>
<p>PowerShell 中直接写 <code>sc</code> 是 <code>Set-Content</code> 的别名。请写 <code>sc.exe</code>（或在 <code>cmd.exe</code> 里用 <code>sc</code>）。<code>Get-Service</code> 与 <code>sc.exe query</code> 不需要提权。</p>
</div>
</div>

<h2>动作与选项</h2>
<div class="table-wrap">
<table>
<thead><tr><th>动作</th><th>说明</th></tr></thead>
<tbody>
<tr><td><code>service install --name NAME -c PATH</code></td><td>创建服务。<code>--name</code> 与 <code>-c/--config</code> 必填，<code>-c</code> 必须指向已存在的文件。需要管理员。</td></tr>
<tr><td><code>service uninstall [--name NAME]</code></td><td>删除服务注册。需要管理员。</td></tr>
<tr><td><code>service start</code> / <code>service stop</code></td><td>通过 SCM 启动 / 停止。停止时服务端最多排空 5 秒（best effort），客户端直接中止控制会话；普通停止时 SCM 包装层最多等 10 秒，系统关机（<code>SERVICE_CONTROL_SHUTDOWN</code>）时只等 4 秒（<code>WaitToKillServiceTimeout</code> 常见 5 秒），然后 abort 应用 future。需要管理员。</td></tr>
<tr><td><code>service pause</code> / <code>service continue</code></td><td>通过 SCM 暂停 / 继续。并非全局冻结流量，见下文。需要管理员。</td></tr>
<tr><td><code>service status</code></td><td>打印 SCM 状态、PID，以及非零时的退出码。只读。</td></tr>
<tr><td><code>service run [--name NAME] [-c PATH]</code></td><td>由 SCM 拉起的服务主体。手动调试时默认 <code>frpx-server</code> / <code>frpx-client</code> 与 <code>server.toml</code> / <code>client.toml</code>。</td></tr>
</tbody>
</table>
</div>

<p><code>install</code> 还接受 <code>--display-name TEXT</code>、<code>--description TEXT</code> 与 <code>--start-type auto|demand|disabled</code>（默认 <code>auto</code>；别名 <code>automatic</code>、<code>manual</code>、<code>disable</code>）。默认显示名是 <code>FrpX Server</code> / <code>FrpX Client</code>。自动启动在开机时启动；<code>demand</code> 需要开机后显式 <code>start</code>；<code>disabled</code> 在改回其它类型之前禁止启动。要禁用一个已安装的服务，可运行 <code>Set-Service &lt;name&gt; -StartupType Disabled</code> 或 <code>sc.exe config &lt;name&gt; start= disabled</code>（<code>start=</code> 后要有空格）。服务名长度为 1–256 个字符，不能包含 <code>/</code>、<code>\\</code>、<code>&quot;</code>、控制字符，首尾不能有空白。</p>

<h2>SCM 实际执行的命令</h2>
<pre><code>"C:\\path\\to\\frpx-server.exe" service run --name "frpx-server" --config "C:\\ProgramData\\frpx\\frps.toml"</code></pre>
<p>安装器会记录带引号的可执行文件路径与带引号的配置绝对路径；配置路径会被规范化（Windows 上通常带 <code>\\\\?\\</code> 前缀），<code>sc.exe qc</code> 里也会这样显示。<code>service run</code> 会把工作目录切到配置文件所在目录，然后执行与控制台二进制相同的循环，因此相对的证书、日志、store 与 include 路径都相对该目录，而不是 <code>C:\\Windows\\System32</code>。</p>
<p><code>service start</code> 在 SCM 报告 <code>RUNNING</code> 且短暂的（300 ms）稳定复核没有发现服务退出时才会成功返回。服务在解析配置、绑定监听器之前就会上报 <code>RUNNING</code>，因此配置 / 绑定错误仍可能紧跟着表现为 <code>STOPPED</code> 和非零退出码——若服务没有保持运行，请查看 <code>service status</code>。</p>
<p>服务接受 SCM 的 <code>STOP</code>、<code>SHUTDOWN</code>、<code>PAUSE</code> / <code>CONTINUE</code> 与 <code>INTERROGATE</code>（<code>sc.exe interrogate frpx-server</code>）；<code>PARAMCHANGE</code> 会被确认但不会重载配置。</p>

<h2>暂停与继续：到底停什么</h2>
<p>暂停是按服务自定义的，<strong>不是</strong>全局冻结。服务端与客户端的行为不同：</p>
<div class="table-wrap">
<table>
<thead><tr><th></th><th><code>frpx-server service pause</code></th><th><code>frpx-client service pause</code></th></tr></thead>
<tbody>
<tr><td><strong>已有隧道</strong></td><td>继续转发；已建立的控制 / 工作连接、QUIC / KCP 会话与 relay 任务不会打断。</td><td>控制会话会被中止，但已建立的工作连接 relay 与已打开的 visitor 连接会继续运行到它们关闭。暂停会话的 P2P tunnel-manager 缓存会被清除；在途 P2P 任务不会被中止。</td></tr>
<tr><td><strong>新的主协议连接</strong></td><td>等待：TCP 主端口 accept 循环以及 QUIC、KCP 监听器都被暂停，新登录以及 <code>tcpMux = false</code> 时新拨的 TCP 工作连接要等 <code>continue</code> 后才分发。刚完成 TCP 握手或刚到达监听器的连接会先保留，恢复后再分发。</td><td>新的 visitor 连接会等待下一次控制会话；在 <code>continue</code> 前不会新建控制会话或工作连接。</td></tr>
<tr><td><strong>其它监听器</strong></td><td>独立的 vhost HTTP/HTTPS、面板 / metrics、SSH 网关以及 P2P / VNet 监听器继续接受连接。</td><td>visitor 监听保持绑定；新的本地连接等待 <code>continue</code>。</td></tr>
<tr><td><strong><code>continue</code></strong></td><td>重新打开主端口 accept 闸门。</td><td>清除暂停并立即重连，跳过剩余的重连退避。</td></tr>
<tr><td><strong>暂停期间</strong></td><td><code>stop</code> / 关机仍然生效。</td><td><code>stop</code> / 关机仍然生效；已有 relay 继续运行；暂停期间不重连，也不消耗退避。</td></tr>
</tbody>
</table>
</div>
<p>所以被暂停的服务端仍会服务独立的 vhost 等主协议入口之外的监听器——要完全安静请用 <code>service stop</code>。默认 <code>tcpMux = true</code> 时，新的工作流会复用已有控制连接上的 yamux 流，不会被主端口闸门延迟。对客户端而言，暂停不是对已打开 relay 的流量冻结：它们可以继续运行到连接关闭，而新的 visitor 连接会等待下一次会话。<code>service pause</code> 在 SCM 报告 <code>PAUSED</code> 后返回；<code>sc.exe query</code> 显示 <code>STATE : 7 PAUSED</code>，<code>service status</code> 以小写状态名显示（例如 <code>服务「frpx-server」状态：paused</code>）。</p>
<p><strong>客户端启动重试。</strong> 若客户端服务在网络就绪前启动，连接失败（网络 / 代理 / KCP 未就绪）不会退出，首次登录会按 1、2、4、8、10、10… 秒退避重试（上限 10 秒）。服务端明确拒绝登录时，<code>loginFailExit = true</code>（默认）仍会退出，<code>loginFailExit = false</code> 则继续重试。无变化的 reload 不再重置剩余退避时间。</p>

<h2>服务账户与权限</h2>
<p>服务以 <code>NT AUTHORITY\\NETWORK SERVICE</code>（SCM 账户名 <code>NT AUTHORITY\\NetworkService</code>，SID <code>S-1-5-20</code>）身份运行，使用自己的用户配置（<code>C:\\Windows\\ServiceProfiles\\NetworkService</code>），不是你的用户配置，也不共享你的用户证书存储。</p>

<p><strong>可执行文件及其目录应由管理员控制。</strong> <code>install</code> 只授予 NETWORK SERVICE 对可执行文件的读 / 执行，并不检查谁可以写它；能替换该文件的本地非管理员用户就能以 NETWORK SERVICE 身份执行代码。请把二进制放在管理员控制的目录（例如 <code>C:\\Program Files\\FrpX</code>，或写入权限受限的 <code>C:\\ProgramData\\frpx</code>），并确保配置、证书 / 密钥、<code>tokenSource</code> 输入、include 与插件数据不能被其它本地用户写入——<code>tokenSource</code> 命令与插件会以 NETWORK SERVICE 身份运行。</p>

<p>在管理员预检（以创建服务权限打开 SCM；非管理员在这一步失败，不会改动任何 ACL）通过后，<code>install</code> 会以只读方式检查配置文件、可执行文件及二者所有祖先目录（含可执行文件的符号链接目标）的 DACL（含继承 ACE）。如果发现与 NETWORK SERVICE 所需访问重叠的 deny ACE——受托方为 NETWORK SERVICE 本身或 Everyone、Authenticated Users、Users、SERVICE——或者 ACL 无法读取、ACE 类型不受支持，安装会取消，并给出路径、SID、访问掩码和手工处理建议：移除或调整列出的 DENY ACE（继承的 DENY 需在来源祖先上处理，仅对子对象执行 <code>/remove:d</code> 往往无效；显式 ACE 可用 <code>icacls &lt;路径&gt; /remove:d "&lt;SID&gt;"</code> 移除）；这种情况下不修改任何内容。否则它只为 NETWORK SERVICE 添加安全的 allow ACE：配置文件读（<code>R</code>）、可执行文件读 / 执行（<code>RX</code>）；仅当 NETWORK SERVICE 自身尚无覆盖所需权限的 allow ACE 时才追加，写入后会重新读取 DACL 复核。它<strong>不会</strong>修改祖先目录 ACL 或继承关系，不会移除 deny ACE，也不授予任何写权限。</p>

<p>祖先目录的穿越依赖 NETWORK SERVICE 默认启用的“绕过遍历检查”特权（只允许穿越，不允许列目录）；如果本地策略移除了该特权，安装器无法修复。不支持的 ACE 类型（例如条件 / 回调 ACE）会保守地取消安装；完整性标签不评估，EFS 加密不检查——这些情况仍可能在运行时访问失败。若添加 ACE 之后安装失败（例如 <code>CreateService</code> 失败），已添加的 allow ACE 会保留；它们是安全且幂等的。</p>

<p>配置引用的其它文件不会自动处理：TLS 证书、密钥与 CA 文件、<code>tokenSource</code> 输入、include、自定义错误页、插件数据必须本来就能被 NETWORK SERVICE 读取，或由你授予读权限。日志与持久化路径同样需要显式写权限；<code>(M)</code> 只授予服务真正写入的位置：</p>

<ul>
<li><code>[log] to</code>（文件路径，例如 <code>C:/ProgramData/frpx/logs/frps.log</code>）及其目录。不配时输出写 stdout——服务没有控制台，日志会丢失；服务也不会自动写 Windows 事件日志。</li>
<li>服务端的 <code>[audit] path</code>（如果开启）。</li>
<li>客户端的 <code>[store] path</code>（及其目录，如果使用动态代理 / visitor 落盘）。</li>
<li>其它配置的输出路径（例如插件的状态目录）。</li>
</ul>

<pre><code># 配置与证书：只给读 + 执行；之后放入的文件会继承。
icacls "C:\\ProgramData\\frpx" /grant "*S-1-5-20:(OI)(CI)(RX)"

# 配置文件本身由安装器授读；其它只读输入（TLS 证书/密钥/CA、tokenSource、
# include、自定义错误页）需要你自己授权：
icacls "C:\\ProgramData\\frpx\\certs" /grant "*S-1-5-20:(OI)(CI)(RX)"

# 日志（以及审计）：只对需要的目录授予写权限。
New-Item -ItemType Directory -Force C:\\ProgramData\\frpx\\logs | Out-Null
icacls "C:\\ProgramData\\frpx\\logs" /grant "*S-1-5-20:(OI)(CI)(M)"

# 仅当客户端使用 [store]。
New-Item -ItemType Directory -Force C:\\ProgramData\\frpx\\store | Out-Null
icacls "C:\\ProgramData\\frpx\\store" /grant "*S-1-5-20:(OI)(CI)(M)"</code></pre>

<p><code>*S-1-5-20</code> 是 Network Service 账户的知名 SID，因此这些 <code>icacls</code> 示例也适用于非英文 Windows。<code>(OI)(CI)</code> 让 ACE 继承到文件和子目录；<code>(RX)</code> 是读 / 执行，<code>(M)</code> 是修改。建议放在 <code>C:\\ProgramData</code> 下的显式目录，而不是默认的 <code>ProgramData</code> ACL（它不会让 NETWORK SERVICE 可写），也不是 <code>C:\\Users\\&lt;你&gt;</code> 里。放在用户配置下可借助“绕过遍历检查”工作，但该配置或其任一祖先上阻断所需访问的 deny ACE 会让安装取消。用“删除再新建”替换配置文件会丢掉显式 ACE；请先 <code>service uninstall</code> 再 <code>service install</code>（install 会在改动 ACL 前拒绝已存在的服务），或保留目录上的可继承读 ACE / 手动授读。组 / 继承的 deny ACE 与所需访问重叠时会让安装取消，不会自动移除；EFS 加密不检查——服务报拒绝访问时用 <code>icacls &lt;路径&gt;</code> 检查。</p>

<h3>网络与 HTTP.sys</h3>
<ul>
<li><strong>Windows 防火墙</strong>无法向服务弹出“允许访问”的提示。请自行创建服务端对外端口（以及任何远程管理端口）的入站规则；只主动外连的客户端通常不需要。</li>
<li><strong>Windows 上默认开启 <code>[httpSys]</code>。</strong> 通配 <code>+</code> 前缀需要非管理员 Network Service 账户的 URL ACL；否则 HTTP.sys 记录警告，并在该端口有 raw listener 时回退到 raw 监听。请在启动服务前以管理员授予（非英文 Windows 使用本地化账户名）：<code>netsh http add urlacl url=http://+:80/ user="NT AUTHORITY\\NETWORK SERVICE"</code>。HTTPS 前缀还需要在 <code>LocalMachine\\My</code> 中做机器级证书绑定。</li>
<li><strong>Windows VirtualNet</strong> 会创建 Wintun 网卡，需要管理员权限，而默认 NETWORK SERVICE 账户没有；依赖它时请单独提权配置，或更改服务账户。</li>
</ul>

<h2>卸载、重装与升级</h2>
<ul>
<li>同名服务已存在时 <code>install</code> 会失败。请先 <code>service stop</code> 再 <code>service uninstall</code>，或换一个 <code>--name</code>。</li>
<li>升级时停止服务并替换可执行文件；如果可执行文件或配置移动过，请卸载后重装，以更新记录的路径。</li>
<li><code>uninstall</code> 只删除注册——不删配置、日志、证书或可执行文件，也不删除安装时加到配置 / 可执行文件上的 allow ACE。它会先请求停止运行中的服务并最多轮询 30 秒等待 STOPPED、删除注册并最多等 5 秒确认其消失；若还有其它句柄打开，它会在等待后返回成功，服务可能仍处于标记为删除状态，直到其它句柄关闭。</li>
<li>如果还有别的句柄打开（服务管理器、<code>sc.exe</code> 窗口），Windows 可能把已删除的服务保持在<strong>标记为删除</strong>状态；同名重装会报 <code>ERROR_SERVICE_MARKED_FOR_DELETE</code>（1072）。关掉这些窗口后重试；仍然不行就重启。</li>
<li>SCM 只按名字识别服务：<code>uninstall --name X</code> 会停止并删除注册在 <code>X</code> 下的任何服务，不会校验它由哪个二进制安装。请使用唯一的名字；不确定时先 <code>sc.exe qc X</code>。</li>
<li>编辑配置文件不是 SCM 事件：请使用二进制自身的热重载（例如 <code>frpx-client reload</code> 或面板，若已启用），或 <code>service stop</code> 后再 <code>service start</code>。SCM 的 <code>PARAMCHANGE</code> 只会被确认，不会重载配置；更改注册的配置路径需要卸载后重装。</li>
</ul>

<h2>不是 Linux 式的服务管理器</h2>
<p>Linux / macOS 没有内置安装器，也不识别 <code>service</code>；Linux 可手动使用仓库里的示例 systemd 单元 <code>packaging/systemd/</code>。Windows 上 SCM 集成内建于二进制，不需要包装器、<code>nssm</code> 或第三方服务管理器。</p>
`;

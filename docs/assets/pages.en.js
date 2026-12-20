/* ===========================================================================
   FrpX Docs · Content pages
   ---------------------------------------------------------------------------
   Injected as HTML by app.js instead of being inlined in index.html,
   so index.html stays readable.

   All figures here come from the actual source and audit records,
   not from guesswork.
   =========================================================================== */

const PAGES_EN = {};

/* ======================== Server configuration ======================== */
PAGES_EN['config-server'] = `
<h1>Server configuration</h1>
<p class="lead">Every field in the frps <code>frps.toml</code>. Key names mirror the official frp, so an official config usually works as-is.</p>

<h2>Minimal working config</h2>
<pre><code>bind_addr = "0.0.0.0"
bind_port = 7000

[auth]
token = "at least 16 random characters"</code></pre>

<h2>Core fields</h2>
<div class="table-wrap">
<table>
<thead><tr><th>Field</th><th>Type</th><th>Default</th><th>Notes</th></tr></thead>
<tbody>
<tr><td><code>bind_addr</code></td><td>string</td><td><code>0.0.0.0</code></td><td>Control connection listen address</td></tr>
<tr><td><code>bind_port</code></td><td>u16</td><td><code>7000</code></td><td>Control port; work connections reuse it</td></tr>
<tr><td><code>log_level</code></td><td>string</td><td><code>info</code></td><td>trace, debug, info, warn, error</td></tr>
<tr><td><code>log_to</code></td><td>string</td><td>empty</td><td>Log directory; empty means stdout. Rotates daily</td></tr>
<tr><td><code>log_max_days</code></td><td>u32</td><td><code>3</code></td><td>Days to keep logs</td></tr>
<tr><td><code>allow_insecure_no_auth</code></td><td>bool</td><td><code>false</code></td><td>Must be set explicitly to allow no token on a public bind address</td></tr>
</tbody>
</table>
</div>

<h2>Authentication</h2>
<pre><code>[auth]
method = "token"          # token | oidc
token = "shared secret"

# In OIDC mode:
# issuer = "https://idp.example.com"
# audience = "frpx"
# additionalScopes = ["groups"]</code></pre>

<div class="callout">
<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><path d="M12 16v-4M12 8h.01"/></svg>
<div>
<strong>OIDC trust and wire-name compatibility</strong>
<p>On Windows, OIDC and <code>useSystemCa</code> load both CurrentUser ROOT and LocalMachine ROOT certificates. For OIDC, <code>trustedCaFile</code> replaces the system roots (official semantics); without it the OS roots are used. Unknown <code>kid</code> or stale JWKS triggers a singleflight, rate-limited (10 s), 10 s-bounded synchronous refresh with one retry; older cached keys may be used if the refresh fails. Discovery <code>issuer</code> must match exactly and <code>id_token_signing_alg_values_supported</code> restricts accepted algorithms; missing/null/empty <code>sub</code> is a valid bound subject. When an FrpX OIDC client connects to an official frps (no <code>LoginResp.user</code> / <code>_frpx</code>), proxy wire names fall back to the configured <code>user</code>; against FrpX frps the subject namespace remains.</p>
</div>
</div>

<div class="callout">
<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><path d="M12 16v-4M12 8h.01"/></svg>
<div>
<strong>The single source of truth for the token is <code>effective_auth()</code></strong>
<p>The modern <code>[auth] token</code> wins, falling back to the legacy top-level <code>token</code>. Only one place in the code decides this, which avoids the historical bug of two places disagreeing.</p>
</div>
</div>

<h2>Admin dashboard</h2>
<pre><code>[webServer]
addr = "127.0.0.1"   # loopback only
port = 7500
user = "admin"
password = "use-a-strong-password"</code></pre>

<div class="callout warn">
<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M10.29 3.86 1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/><path d="M12 9v4M12 17h.01"/></svg>
<div>
<strong>A non-loopback dashboard requires credentials</strong>
<p>Both <code>webServer.user</code> and <code>webServer.password</code> must be non-empty to count as having credentials. If either is empty and the bind address is public, the server refuses to start.</p>
</div>
</div>

<p>The dashboard exposes <code>/</code> for the web UI, <code>/api/status</code>, <code>/metrics</code> for Prometheus, <code>/api/healthz</code> as an unauthenticated probe, and <code>/api/v2/*</code> for management. Round 29 admin parity: <code>/healthz</code> returns 200 with an empty body (the FrpX extension <code>/api/healthz</code> still returns <code>ok</code>); the default favicon is 200; HEAD on API routes is 405; unknown <code>/api/v2/*</code> paths return plain-text 404; Basic Auth uses realm <code>Restricted</code>; percent-encoded DELETE paths still pass through the CSRF check.</p>

<h2>HTTP.sys offload (Windows, FrpX-only)</h2>
<p>On Windows, <code>[httpSys]</code> is enabled by default and hands vhost HTTP/HTTPS, WebSocket/HTTP Upgrade on HTTP.sys URL prefixes, and plain-HTTP <code>webServer</code>/<code>metricsServer</code> to the kernel HTTP.sys. Official frp v0.72.1 rejects this section as an unknown field.</p>
<pre><code>[httpSys]
enable = true                          # false keeps the raw listeners
httpUrlPrefixes = ["http://+:80/"]     # omitted: derived from vhostHTTPPort
httpsUrlPrefixes = ["https://+:443/"]  # needs an existing HTTP.sys SSL binding</code></pre>
<p>When prefixes are omitted they derive from <code>proxyBindAddr</code> (or <code>bindAddr</code>). HTTPS needs a certificate in <code>LocalMachine\\My</code> bound with <code>netsh http add sslcert</code>; a wildcard <code>+</code> prefix without admin needs a URL ACL. Auto-HTTPS requires the SSL binding to cover every derived prefix host. Failure warns and falls back to a raw listener only if that port has one. <code>https://</code> prefixes match only <code>wss</code> / <code>http-upgrade-tls</code>; plaintext <code>websocket</code> / <code>http-upgrade</code> match <code>http://</code> prefixes. Completed fixed and chunked POST/PUT bodies keep keep-alive; malformed upstream response heads fail closed; a bodyless POST without <code>Content-Length</code> still gets HTTP.sys's 411. Known limits: interim responses other than 100/101 are dropped, vhost <code>CONNECT</code> is rejected, request trailers are dropped, and <code>https</code> SNI-passthrough no longer works on an HTTP.sys-handled <code>vhostHTTPSPort</code>. See the README for details.</p>
<p>Round 29: startup only probes <code>netsh http show sslcert</code> when HTTPS is actually possible (about 300 ms saved for pure HTTP), and WebSocket/HTTP Upgrade offload preserves raw <code>Transfer-Encoding</code> values so non-chunked TE keeps the same Go 501 result as the raw path.</p>

<h2>metricsServer (v0.72)</h2>
<pre><code>[metricsServer]
addr = "127.0.0.1"
port = 7501
# user = "monitor"
# password = "a-strong-password"</code></pre>
<p>Separate health/metrics/pprof listener on frps and frpc; disabled when <code>port</code> is 0 or unset. <code>[metricsServer.tls]</code> supports cert/key and stays on the raw rustls listener rather than HTTP.sys.</p>

<h2>Cleartext HTTP/2 (h2c)</h2>
<p>Raw vhost listeners (and the raw main-port HTTP-vhost mux) accept prior-knowledge <code>PRI * HTTP/2.0...</code> alongside HTTP/1.1. Limits follow Go's HTTP/2 defaults: 250 concurrent streams, a 64 KiB header list, and a 10 s handshake. <code>Upgrade: h2c</code> is not implemented (same as official). h2 <code>CONNECT</code> and RFC 8441 WebSocket are FrpX supersets (official frps answers 500 / PROTOCOL_ERROR). HTTP.sys supports HTTP/2 only over TLS and takes over <code>vhostHTTPPort</code> on Windows by default; set <code>[httpSys] enable = false</code> or use a raw port for h2c.</p>
<p>Round 29 h2c fixes: <code>RST_STREAM</code> after a 1xx response cancels the handler, a missing <code>:authority</code> falls back to <code>Host</code>, early 413 responses get a bounded grace period, and a Content-Length mismatch resets the residual stream.</p>

<h2>HTTP vhost parity</h2>
<p>Forwarded headers follow Go's ReverseProxy: <code>X-Forwarded-For</code> appends the peer, <code>X-Forwarded-Host</code> and <code>X-Forwarded-Proto</code> are overwritten from the original Host/scheme, <code>Forwarded</code> is removed, and <code>X-Real-IP</code> is only forwarded when the client sent it. <code>hostHeaderRewrite</code> changes <code>Host</code> after <code>X-Forwarded-Host</code> is captured. <code>OPTIONS *</code> returns 200 before routing/auth; 401/407 use realm <code>Restricted</code>, Go-identical bodies and keep-alive. Automatic gzip negotiation/decompression follows Go (HEAD/Range do not add <code>Accept-Encoding</code>); response versions normalize to the request's HTTP/1.0 or 1.1. Request CL+TE and duplicate equal CL are accepted and normalized (TE wins, CL removed / duplicate CL collapsed); non-chunked TE returns 501; malformed chunked bodies return 404. Date, Content-Type sniffing, HTTP/1.0 keep-alive/framing and forwarded <code>Expect</code> follow Go; response CL+TE is accepted, equal duplicate CLs collapse and 204/304 suppress CL.</p>

<h2>Profiling, assets and shutdown</h2>
<p>With <code>pprofEnable = true</code>, <code>/debug/pprof/profile</code> defaults to 30 s. Positive waits are capped at 300 s while Go <code>int64</code> Go 1.26 duration overflow ends immediately (raw listeners close with zero bytes; HTTP.sys returns 200 empty); long waits share a separate 16-slot gate and get 503 when full. <code>profile</code> samples natively on 64-bit Unix x86_64/aarch64 and returns valid synthetic pprof (200) elsewhere including Windows. <code>trace</code> returns a valid synthetic Go 1.26 execution trace v2 (200; opens in <code>go tool trace</code>); heap/allocs/goroutine/block/mutex/threadcreate return valid synthetic pprof. <code>webServer</code> pprof is anonymous; <code>metricsServer</code> pprof needs its Basic Auth. <code>assetsDir</code> uses the official <code>/static/</code> layout (<code>/</code> → 301 <code>/static/</code>), is GET-only (HEAD 405), and blocks traversal. Ctrl+C drains in-flight raw TCP/vhost and HTTP.sys requests for up to 5 s (best-effort; official frp does not drain); a yamux shutdown race remains pending.</p>

<h2>Access control (ACL)</h2>
<pre><code>[acl]
allow = ["10.0.0.0/8", "192.168.0.0/16", "2001:db8::/32"]
deny  = ["10.1.2.3"]</code></pre>
<p>Evaluated <strong>before authentication</strong>, so a denied address never even sends a token. deny beats allow. See <a href="#/acl-and-rbac">ACL and RBAC</a>.</p>

<h2>Roles and permissions (RBAC)</h2>
<pre><code>defaultRole = "guest"
denyUnknown = true

[[roles]]
name = "operator"
users = ["alice"]
allowManage = true          # may be managed from the dashboard
allowProxyTypes = ["tcp", "http", "https"]
portRange = "20000-30000"
maxProxies = 50</code></pre>
<p>Roles match <strong>in order</strong>, first hit wins, so put the most specific role first.</p>

<h2>Audit log</h2>
<pre><code>[audit]
enable = true
path = "/var/log/frpx/audit.jsonl"
maxEntries = 1000
maxFileMB = 64</code></pre>
<p>Off by default. When enabled it records logins, proxy registration, admin actions (add, remove, kick), config reloads and VNet events. See <a href="#/audit-log">Audit log</a>.</p>

<h2>Transports</h2>
<pre><code># Additional listeners are top-level server fields, not inside [transport].
kcpBindPort = 7000      # KCP over UDP
quicBindPort = 7001     # QUIC
vhostHTTPSPort = 443    # https proxy entry

[transport]
# TLS wrapper
tls.force = true
tls.certFile = "/etc/frpx/server.crt"
tls.keyFile  = "/etc/frpx/server.key"</code></pre>

<h2>Resource limits</h2>
<p><strong>Numeric and CLI parity (Round 28):</strong> Go <code>int64</code> fields accept negative values at parse/verify and keep upstream runtime semantics (including QUIC fields); integral floats such as <code>7000.0</code> / <code>1e3</code> are accepted while <code>7000.5</code> is rejected. <code>serverPort</code> is an <code>int64</code>: <code>-1</code> / <code>65536</code> pass verify and fail at dial time; <code>0</code> becomes 7000. <code>remotePort</code> remains an early-validated <code>u16</code>. <code>frpx-server verify</code> without <code>-c</code> prints “the configuration file is not specified” and exits 0; usage errors exit 1 while <code>--help</code> / <code>-v</code> exit 0.</p>
<p><strong>Round 29 config parity:</strong> legacy INI <code>includes</code> parse as INI even without <code>[common]</code> (glob, last one wins); TOML includes remain strict TOML. Omitted <code>localIP</code> defaults to <code>127.0.0.1</code> and omitted/empty <code>localPort</code> stays 0. <code>proxyProtocolVersion</code> accepts exactly <code>""</code> / <code>"v1"</code> / <code>"v2"</code> and belongs in <code>[proxies.transport]</code> (legacy proxy-top-level form still accepted). <code>allowPorts</code> follows Go zero-value semantics: <code>single &gt; 0</code> wins, reversed ranges / missing end / empty objects allow nothing. <code>-c ""</code> means no config file: <code>verify</code> prints not-specified and exits 0, the server runs flags-only, and the client fails on the empty path.</p>
<div class="table-wrap">
<table>
<thead><tr><th>Field</th><th>Notes</th></tr></thead>
<tbody>
<tr><td><code>max_clients</code></td><td>Maximum concurrent clients</td></tr>
<tr><td><code>max_total_conns</code></td><td>Global user connection cap</td></tr>
<tr><td><code>max_conns_per_client</code></td><td>Per-client connection cap</td></tr>
<tr><td><code>max_proxies_per_client</code></td><td>Per-client proxy cap</td></tr>
<tr><td><code>allow_ports</code></td><td>Allowed remote port ranges, e.g. <code>["20000-30000"]</code></td></tr>
<tr><td><code>kcp_max_sessions</code></td><td>KCP session table cap, default 1024 (about 15 MB peak)</td></tr>
</tbody>
</table>
</div>

<h2>Group load balancing</h2>
<p>Proxies sharing a <code>group</code> share one public port, and visitor connections are spread across them. The strategy is chosen by <code>lb_policy</code>:</p>
<pre><code>lb_policy = "roundrobin"   # default</code></pre>
<div class="table-wrap">
<table>
<thead><tr><th>Value</th><th>Behaviour</th></tr></thead>
<tbody>
<tr><td><code>roundrobin</code> (default)</td><td>Strict 1/N rotation, <strong>identical to the official frp</strong></td></tr>
<tr><td><code>leastconn</code></td><td>Prefers the backend with the fewest in-flight connections; better when capacities differ</td></tr>
</tbody>
</table>
</div>
<div class="callout">
<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><path d="M12 16v-4M12 8h.01"/></svg>
<div>
<strong>Why round robin is the default</strong>
<p>The official <code>server/group/*.go</code> uses channel fan-out: the real listener pushes connections into a shared <code>acceptCh</code>, and whichever proxy calls <code>Accept()</code> first gets it. That is stateless round robin. It is predictable, and it leaves "who is unhealthy" to the health check instead of guessing inside a scheduler.</p>
<p><code>leastconn</code> is a superset capability of this project. Scheduling happens entirely inside the server, so enabling it does not affect interoperability with official clients.</p>
</div>
</div>

<h2>KCP session cap</h2>
<pre><code>kcp_max_sessions = 1024   # default</code></pre>
<p>KCP keeps one session per UDP source port, and each session costs roughly 15.3 KB. <strong>This value is the memory ceiling</strong>: value times 15.3 KB.</p>
<div class="table-wrap">
<table>
<thead><tr><th>Value</th><th>Peak memory</th><th>Suited to</th></tr></thead>
<tbody>
<tr><td>1024 (default)</td><td>about 15 MB</td><td>Almost every deployment</td></tr>
<tr><td>4096</td><td>about 62 MB</td><td>A single instance with thousands of clients</td></tr>
<tr><td>16384</td><td>about 250 MB</td><td>Only with memory to spare</td></tr>
</tbody>
</table>
</div>
<div class="callout warn">
<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M10.29 3.86 1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/><path d="M12 9v4M12 17h.01"/></svg>
<div>
<strong>Do not solve very large deployments by raising this</strong>
<p>The right answers are: carry the control connection over TCP or QUIC, since KCP is only needed when neither of those works; or put a load balancer in front and spread clients across several frps instances.</p>
<p>Values below 64 are raised to a safe floor automatically. Setting 0 would switch KCP off while the process keeps reporting itself healthy, which is far harder to diagnose than a refusal to start.</p>
</div>
</div>

<h2>VirtualNet and xtcp</h2>
<pre><code>p2p_port = 7002          # UDP port for xtcp rendezvous; omit to force relay

vnet_port = 7003
[vnet]
subnet = "100.64.0.0/24"   # address pool; required when vnet_port is enabled
network = "default"        # virtual-network name; same name = same network</code></pre>
<p>VirtualNet supports IPv4 and IPv6: use <code>virtualNet.address = "fd00::2/64"</code> on the client and <code>[vnet] subnet = "fd00::/64"</code> on the server (<code>network</code> is the virtual-network name, not a CIDR). IPv6 uses low-to-high allocation, gateway <code>::1</code>, ICMPv6 echo and Neighbor Discovery; Windows Wintun adapters get unique <code>frpx-&lt;pid&gt;-&lt;seq&gt;-&lt;rand&gt;</code> names. By default the <code>virtual_net</code> visitor plugin is handled by native VirtualNet over <code>vnet_port</code>, not stcp, and FrpX's native control plane is <strong>not wire-compatible with official frp</strong> (same frame format, different control channel): both ends must be FrpX. Round 29 adds opt-in official-wire mode: set <code>virtualNet.mode = "official"</code> only on the FrpX client, with the standard upstream <code>virtual_net</code> proxy/visitor config. It requires an explicit <code>virtualNet.address</code>, ignores <code>autoAssign</code> / <code>serverPort</code> / <code>gateway</code> / <code>subnet</code> / <code>network</code>, is fixed at startup, and is not understood by official frpc (<code>unknown field "mode"</code>).</p>
`;

/* ======================== Client configuration ======================== */
PAGES_EN['config-client'] = `
<h1>Client configuration</h1>
<p class="lead">The frpc <code>frpc.toml</code>. Key names match the official frp, and the legacy <code>frpc.ini</code> is also accepted.</p>

<h2>Minimal working config</h2>
<pre><code>server_addr = "server-address"
server_port = 7000

[auth]
token = "same as the server"

[[proxies]]
name = "ssh"
type = "tcp"
local_ip = "127.0.0.1"
local_port = 22
remote_port = 6000</code></pre>

<h2>Core fields</h2>
<div class="table-wrap">
<table>
<thead><tr><th>Field</th><th>Default</th><th>Notes</th></tr></thead>
<tbody>
<tr><td><code>server_addr</code></td><td>required</td><td>Server address</td></tr>
<tr><td><code>server_port</code></td><td><code>7000</code></td><td>Server control port</td></tr>
<tr><td><code>user</code></td><td>empty</td><td>Tenant name. Proxies are namespaced as <code>{user}.{name}</code></td></tr>
<tr><td><code>login_fail_exit</code></td><td><code>true</code></td><td>Exit when the server explicitly rejects the first login; connect failures (network/proxy/KCP not ready) retry with backoff</td></tr>
<tr><td><code>dial_server_timeout</code></td><td><code>10</code></td><td>Dial timeout in seconds</td></tr>
<tr><td><code>dial_server_keepalive</code></td><td><code>0</code></td><td>TCP keepalive idle seconds; 0 disables</td></tr>
</tbody>
</table>
</div>

<h2>Transports</h2>
<pre><code>[transport]
protocol = "tcp"           # tcp | kcp | quic | websocket | wss | http-upgrade | http-upgrade-tls

[transport.tls]
enable = true
# verifyServerCert = true  # defaults to false, same as the official frpc
# trustedCaFile = "/etc/frpx/ca.crt"
# useSystemCa = true       # v0.72: verify against OS roots (trustedCaFile is appended)

[transport.httpUpgrade]    # FrpX-only HTTP Upgrade transport
path = "/~!frp-upgrade"    # must match the server
upgrade = "frp"            # or "websocket"</code></pre>

<div class="callout warn">
<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M10.29 3.86 1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/><path d="M12 9v4M12 17h.01"/></svg>
<div>
<strong>The client does not verify the server certificate by default</strong>
<p>This matches the official frpc, which is <code>InsecureSkipVerify</code>. Verifying by default would break every official frps.<br>
<strong>For your own server, turn verification on</strong>: set <code>verifyServerCert = true</code> and provide <code>trustedCaFile</code>. Note that an official frpc cannot connect once verification is on, which is why this is a self-client plus self-server scenario.</p>
</div>
</div>

<div class="callout">
<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><path d="M12 16v-4M12 8h.01"/></svg>
<div>
<strong>HTTP Upgrade and system-CA verification</strong>
<p><code>http-upgrade</code> / <code>http-upgrade-tls</code> and <code>[transport.httpUpgrade]</code> are FrpX-only; official frp v0.72.1 rejects them, so both ends must be FrpX. <code>http-upgrade</code> still follows the default <code>tls.enable = true</code>; for plaintext on an <code>http://</code> prefix set <code>[transport.tls] enable = false</code>. For verification, <code>useSystemCa = true</code> uses OS roots; when combined with <code>trustedCaFile</code>, the file is appended to those roots.</p>
</div>
</div>

<h2>Proxy definitions</h2>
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
<p>Full field list for all eight types: <a href="#/proxy-types">Proxy types</a>.</p>

<p><strong>Numeric parity:</strong> Go <code>int64</code> fields accept negative values at parse/verify; integral floats such as <code>7000.0</code> / <code>1e3</code> are accepted. <code>serverPort</code> is an <code>int64</code> (<code>-1</code> / out-of-range values pass verify and fail at dial time; <code>0</code> becomes 7000), while <code>remotePort</code> remains an early-validated <code>u16</code>. Omitted <code>localIP</code> defaults to <code>127.0.0.1</code>; omitted or empty <code>localPort</code> stays 0. Legacy INI <code>includes</code> parse as INI even without <code>[common]</code>; TOML includes remain strict TOML.</p>

<h2>metricsServer (v0.72)</h2>
<pre><code>[metricsServer]
addr = "127.0.0.1"
port = 7401</code></pre>
<p>Optional separate runtime-metrics and health listener for frpc, disabled when <code>port</code> is 0 or unset. Authentication, TLS and pprof options mirror the server-side <code>[metricsServer]</code>.</p>

<h2>Local admin UI</h2>
<pre><code>[webServer]
addr = "127.0.0.1"
port = 7400
user = "admin"
password = "strong password"</code></pre>
<p>Open <code>http://127.0.0.1:7400</code> to add and remove tunnels at runtime. Browser-originated writes require a loopback <code>Origin</code> and <code>X-Frpx-Client: 1</code>; non-browser Basic-auth CLI/SDK requests may omit the header. The local listener allows 128 concurrent connections with a 10 s whole-request read timeout. <code>assetsDir</code> uses the official <code>/static/</code> layout (<code>/</code> → 301 <code>/static/</code>, GET-only with HEAD 405); <code>pprofEnable</code> exposes the same anonymous Go-compatible pprof endpoints as the server <code>webServer</code>.</p>

<h3>Diagnostics in the UI</h3>
<p>A "last error" banner at the top records the raw reason for the most recent failed login or dropped control connection. Every proxy entry carries its registration result (<code>registered</code> / <code>register_error</code>), so a server refusal shows its cause directly - port already taken, duplicate name, or ACL denial. When the list is empty, the UI states which step you are at: not logged in, logged in with no proxies defined, or proxies defined but rejected.</p>

<div class="callout warn">
<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M10.29 3.86 1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/><path d="M12 9v4M12 17h.01"/></svg>
<div>
<strong>An empty list is not necessarily a failure</strong>
<p>The most common cause is that the config contains no <code>[[proxies]]</code> at all (the shipped template comments all of them out), followed by a placeholder <code>server_addr</code> / <code>token</code>. Read the banner first, then the registration column, then the log.</p>
</div>
</div>

<div class="callout">
<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><path d="M12 16v-4M12 8h.01"/></svg>
<div>
<strong>Autostart logs land in frpc.log</strong>
<p><code>assets/frpc-autostart.vbs</code> starts the client in a hidden window, so stdout and stderr are appended to <code>frpc.log</code> in the same directory (truncated above 5 MB). When the process survives boot but no tunnel appears, that file is the first piece of evidence.</p>
</div>
</div>

<div class="callout warn">
<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M10.29 3.86 1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/><path d="M12 9v4M12 17h.01"/></svg>
<div>
<strong>A non-loopback local UI requires a password</strong>
<p>Same rule as the dashboard: if <code>addr</code> is not loopback and no password is set, the client refuses to start.</p>
</div>
</div>

<h2>Persisting dynamic tunnels</h2>
<pre><code>[store]
path = "/var/lib/frpx/proxies.json"</code></pre>
<p>Tunnels added from the local UI are stored on disk and restored on restart. The file is official frpc JSON (<code>proxies</code> + <code>visitors</code> with camelCase <code>localIP</code> / <code>localPort</code>), with <code>.bak</code> backups before migration or rewrite; official frpc can read it and FrpX can read official stores. <strong>The path comes from the config file and cannot be set remotely by the server</strong>. The admin API supports <code>/api/store/proxies*</code> and <code>/api/store/visitors*</code>; on restore, dangerous fields (plugin arguments, local resource paths) are validated and offending entries are dropped.</p>

<h2>Command line</h2>
<div class="table-wrap">
<table>
<thead><tr><th>Command</th><th>Effect</th></tr></thead>
<tbody>
<tr><td><code>frpx-client -c frpc.toml</code></td><td>Start</td></tr>
<tr><td><code>frpx-client verify -c frpc.toml</code></td><td>Validate the config without starting</td></tr>
<tr><td><code>frpx-client reload</code></td><td>Reload config in a running instance</td></tr>
<tr><td><code>frpx-client status</code></td><td>Query runtime status</td></tr>
<tr><td><code>frpx-client stop</code></td><td>Stop the running instance</td></tr>
<tr><td><code>frpx-client nathole</code></td><td>Print nathole help and exit 0</td></tr>
</tbody>
</table>
</div>
<p><code>status</code> / <code>stop</code> / <code>reload</code> accept a Go duration via <code>--api-timeout</code> (for example <code>5s</code>). Usage errors exit 1; <code>--help</code> and <code>-v</code> exit 0. <code>-c ""</code> equals no config file: <code>verify -c ""</code> prints not-specified and exits 0, while starting with <code>-c ""</code> fails on the empty path.</p>
`;

/* ======================== Proxy types ======================== */
PAGES_EN['proxies'] = `
<h1>Proxy types</h1>
<p class="lead">Eight of them, matching the official frp list exactly. Each moves data differently.</p>

<h2>At a glance</h2>
<div class="table-wrap">
<table>
<thead><tr><th>Type</th><th>Public port</th><th>Traffic via server</th><th>Typical use</th></tr></thead>
<tbody>
<tr><td><code>tcp</code></td><td>yes</td><td>yes</td><td>SSH, databases, any TCP service</td></tr>
<tr><td><code>udp</code></td><td>yes</td><td>yes</td><td>DNS, games, any UDP service</td></tr>
<tr><td><code>http</code></td><td>shared vhost port</td><td>yes</td><td>Websites routed by domain</td></tr>
<tr><td><code>https</code></td><td>shared vhost port</td><td>yes</td><td>Routes on SNI without terminating TLS</td></tr>
<tr><td><code>tcpmux</code></td><td>shared vhost port</td><td>yes</td><td>HTTP CONNECT multiplexing, many proxies, one port</td></tr>
<tr><td><code>stcp</code></td><td>no</td><td>yes (encrypted relay)</td><td>Private services with no public port</td></tr>
<tr><td><code>sudp</code></td><td>no</td><td>yes (encrypted relay)</td><td>Private UDP services</td></tr>
<tr><td><code>xtcp</code></td><td>no</td><td><strong>no</strong> (hole punched)</td><td>Peer-to-peer bulk traffic</td></tr>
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
<p>The simplest one. The server listens on <code>0.0.0.0:6000</code>; when a visitor connects it asks the client for a work connection and splices the two together.</p>

<h2>udp</h2>
<pre><code>[[proxies]]
name = "dns"
type = "udp"
local_ip = "127.0.0.1"
local_port = 53
remote_port = 6053</code></pre>
<p>A udp proxy uses exactly <strong>one</strong> work connection and separates sessions by visitor address.</p>

<div class="callout">
<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><path d="M12 16v-4M12 8h.01"/></svg>
<div>
<strong>udp is subject to ACL too</strong>
<p>Before v0.5.9 the <code>[acl]</code> block did not cover the UDP data plane, so UDP packets from anyone were forwarded to the internal service. Fixed in round nine; every datagram now passes the ACL check.</p>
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
<p>Routes on the <code>Host</code> header. Under one domain, <code>locations</code> splits traffic by prefix.</p>

<h3>Vhost HTTP parity (Rounds 28–29)</h3>
<p><code>X-Forwarded-For</code> appends the peer; <code>X-Forwarded-Host</code> and <code>X-Forwarded-Proto</code> are overwritten from the original Host/scheme; <code>Forwarded</code> is removed; <code>X-Real-IP</code> is forwarded only if the client sent it. <code>hostHeaderRewrite</code> changes <code>Host</code> after <code>X-Forwarded-Host</code> is captured. <code>OPTIONS *</code> returns 200 before routing/auth. 401/407 keep realm <code>Restricted</code>, Go-identical text bodies and keep-alive. Automatic gzip negotiation/decompression, response version normalization, response CL+TE, equal duplicate CLs and 204/304 framing follow Go. Round 29 accepts and normalizes request CL+TE and duplicate equal CL; non-chunked TE returns 501, malformed chunks return 404, and Date / Content-Type sniffing / HTTP/1.0 framing / forwarded <code>Expect</code> follow Go.</p>

<h2>https</h2>
<pre><code>[[proxies]]
name = "secure-site"
type = "https"
local_port = 8443
custom_domains = ["secure.example.com"]</code></pre>
<p><strong>Only reads the SNI from ClientHello to route; TLS is never terminated</strong>, so the internal service keeps serving its own certificate and the server never sees plaintext.</p>

<h2>tcpmux</h2>
<pre><code>[[proxies]]
name = "web-tunnel"
type = "tcpmux"
multiplexer = "httpconnect"
custom_domains = ["mux.example.com"]
route_by_http_user = "alice"
local_port = 8080</code></pre>
<p>Multiplexes several proxies onto a single server port using HTTP CONNECT. <code>route_by_http_user</code> adds a second routing level based on the username in <code>Proxy-Authorization</code>.</p>
<p>Round 29: tcpmux uses the official not-found body and honours <code>custom404Page</code>; CONNECT parsing, Host fallback, userinfo, framing and 407/200 behaviour are aligned with official.</p>

<h2>stcp</h2>
<p>A private tunnel: the server <strong>opens no public port</strong>. Two clients cooperate, a provider inside the network and a visitor outside.</p>
<pre><code># provider side
[[proxies]]
name = "secret-ssh"
type = "stcp"
secret_key = "long random string"
allow_users = ["alice"]
local_port = 22

# visitor side (another machine)
[[visitors]]
name = "visit-secret-ssh"
type = "stcp"
server_name = "secret-ssh"
secret_key = "long random string"
bind_addr = "127.0.0.1"
bind_port = 6000</code></pre>

<h2>sudp</h2>
<p>Same authentication as stcp (<code>secret_key</code> plus <code>allow_users</code>), with UDP on the data plane.</p>

<h2>xtcp</h2>
<p>Both sides first exchange public addresses through the server (rendezvous), then <strong>punch a UDP hole directly</strong> and carry data over QUIC or KCP <strong>without touching the server</strong>. If punching fails it falls back to a relay automatically.</p>
<pre><code># provider side
[[proxies]]
name = "p2p-files"
type = "xtcp"
secret_key = "long random string"
local_port = 445

# visitor side
[[visitors]]
name = "visit-p2p-files"
type = "xtcp"
server_name = "p2p-files"
secret_key = "long random string"
bind_addr = "127.0.0.1"
bind_port = 4450</code></pre>

<div class="callout">
<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><path d="M12 16v-4M12 8h.01"/></svg>
<div>
<strong>xtcp needs <code>p2p_port</code> on the server</strong>
<p>Without it, xtcp silently degrades to pure relay. The feature works, it just never goes direct. Open that UDP port in your firewall as well.</p>
</div>
</div>

<p>Round 29 mixed-interop fixes: the QUIC server tolerates official frpc's <code>IP:port</code> SNI; NatHole signalling streams are gracefully shut down so official yamux clients read them; work connections created during registration retain the p2p route; transient Windows KCP receive errors during punching are ignored; non-xtcp NatHoleVisitor requests are rejected like official.</p>
`;

/* ======================== Plugins ======================== */
PAGES_EN['plugins'] = `
<h1>Plugins</h1>
<p class="lead">Plugins turn frpc itself into an HTTP forwarder or a TLS terminator, so you do not need another full service inside the network.</p>

<h2>Available plugins</h2>
<div class="table-wrap">
<table>
<thead><tr><th>Plugin</th><th>Inbound</th><th>Outbound</th><th>Notes</th></tr></thead>
<tbody>
<tr><td><code>http_proxy</code></td><td>plain</td><td>target URL</td><td>HTTP/1.1 forward proxy, supports CONNECT; <code>httpUser</code> / <code>httpPassword</code> require auth if either is set</td></tr>
<tr><td><code>http2http</code></td><td>plain</td><td>plain</td><td>Plain HTTP/1.1 forwarding; strips <code>X-Forwarded-*</code></td></tr>
<tr><td><code>http2https</code></td><td>plain</td><td>TLS</td><td>For internal services served over HTTPS</td></tr>
<tr><td><code>https2http</code></td><td><strong>TLS</strong></td><td>plain</td><td>frpc is the TLS server; needs a certificate</td></tr>
<tr><td><code>https2https</code></td><td><strong>TLS</strong></td><td>TLS</td><td>Encrypted on both sides</td></tr>
<tr><td><code>tls2raw</code></td><td><strong>TLS</strong></td><td>raw bytes</td><td>Copies bytes after the handshake, no HTTP parsing</td></tr>
<tr><td><code>static_file</code></td><td>plain</td><td>local file</td><td>Official path-prefix and GET-only semantics; Range, If-Modified-Since, 404</td></tr>
<tr><td><code>unix_domain_socket</code></td><td>plain</td><td>UDS</td><td>Forwards to a Unix socket (Linux)</td></tr>
<tr><td><code>socks5</code></td><td>plain</td><td>SOCKS5</td><td>Goes out through an upstream SOCKS5 proxy</td></tr>
<tr><td><code>virtual_net</code></td><td>plain</td><td>VirtualNet</td><td>Routed by native VirtualNet over <code>vnet_port</code>, not stcp</td></tr>
</tbody>
</table>
</div>

<h2>HTTP/2 and forwarding parity</h2>
<ul>
<li><code>https2http</code> and <code>https2https</code> offer inbound ALPN <code>h2</code> + <code>http/1.1</code> by default; <code>enableHTTP2 = false</code> limits ALPN to <code>http/1.1</code>. If TLS SNI and <code>Host</code> differ after normalization, the bridge returns <code>421 Misdirected Request</code>.</li>
<li><code>http_proxy</code> serves HTTP/1.1 and supports CONNECT. <code>http2http</code> removes incoming <code>X-Forwarded-*</code> (matching Go Rewrite), <code>http2https</code> passes the client's <code>X-Forwarded-*</code> through unchanged, and <code>https2*</code> append the real visitor address from the server-issued work-connection metadata.</li>
</ul>

<h2>Round 29 plugin parity</h2>
<ul>
<li><code>static_file</code> matches official <code>MakeHTTPGzipHandler</code> quirks (a case-sensitive substring <code>gzip</code>; distinct 200/301/304/412/206/error responses), multi-range, <code>If-Range</code>, conditional validators (<code>If-Match</code>, <code>If-None-Match</code>, date validators; FileServer does not generate ETags), <code>Date</code>, and index symlink confinement. <code>static_file</code> does not send <code>Content-Encoding: gzip</code> for responses outside that handler's path (for example mux-level 404s), matching official.</li>
<li><code>http_proxy</code> aligns auth (any scheme carrying valid base64 credentials; either non-empty user or password requires auth), CONNECT status/close, automatic gzip negotiation and transparent decoding, Content-Length/buffering behaviour and duplicate-Host 400.</li>
<li>The HTTPS bridge's SNI/Host <code>421</code> uses the absolute-URI authority for any valid scheme (<code>ws://</code>, <code>ftp://</code>, ...), not only <code>http://</code>; duplicate <code>Host</code> gets Go's 400. SOCKS5 returns REP 5/4 on connect failure and the real BND address/port on success.</li>
</ul>

<h2>Example</h2>
<pre><code>[[proxies]]
name = "my-site"
type = "tcp"
remote_port = 8080
plugin = "https2http"
plugin_local_addr = "127.0.0.1:8080"
plugin_crt_path = "/etc/frpx/site.crt"
plugin_key_path = "/etc/frpx/site.key"
plugin_host_header_rewrite = "127.0.0.1:8080"</code></pre>

<h2>Security constraint</h2>
<div class="callout danger">
<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><path d="M15 9l-6 6M9 9l6 6"/></svg>
<div>
<strong>Server-issued proxies may not carry plugins</strong>
<p>When the dashboard, or any server, adds a proxy to a client remotely, <code>validate_remote_proxy</code> <strong>rejects every <code>plugin*</code> field</strong> and forces <code>local_addr</code> to loopback.<br>
Why: plugin plus an arbitrary <code>local_addr</code> turns the client into a general-purpose forward proxy controlled by the server. That was finding F1 in round four, rated high.</p>
</div>
</div>

<h2>Known TLS plugin behaviour</h2>
<ul>
<li><code>https2http</code>, <code>https2https</code> and <code>tls2raw</code> make <strong>frpc the TLS server</strong> itself. If <code>plugin_crt_path</code> and <code>plugin_key_path</code> are both empty, or only one is set, frpc generates a self-signed certificate; both must be set to use PEM files.</li>
<li>A <code>close_notify</code> is sent explicitly on teardown so the peer does not mistake a truncation for a clean end.</li>
<li>Eleven malformed ClientHello variants (truncated header, bad content type, SSLv2 style, oversized SNI and others) have been tested; all are rejected cleanly without crashing the client.</li>
</ul>
`;

/* ======================== Transports ======================== */
PAGES_EN['transports'] = `
<h1>Transports</h1>
<p class="lead">The control connection can ride on five transports. Which one you pick depends on your network, not on features.</p>

<h2>Comparison</h2>
<div class="table-wrap">
<table>
<thead><tr><th>Transport</th><th>Protocol</th><th>Suited to</th><th>Cost</th></tr></thead>
<tbody>
<tr><td><code>tcp</code></td><td>TCP</td><td>Default, most reliable</td><td>Recognisable handshake</td></tr>
<tr><td><code>kcp</code></td><td>UDP</td><td>Lossy links, high packet loss</td><td>Bandwidth heavy, amplification risk (see below)</td></tr>
<tr><td><code>quic</code></td><td>UDP plus TLS 1.3</td><td>Mobile networks, frequent switching</td><td>Needs UDP open</td></tr>
<tr><td><code>websocket</code></td><td>TCP plus HTTP/1.1 upgrade</td><td>Through HTTP proxies or CDNs</td><td>One more layer</td></tr>
<tr><td><code>http-upgrade</code></td><td>TCP plus HTTP/1.1 Upgrade (101)</td><td>Through HTTP proxies/CDNs that do not carry WebSocket; raw bytes after 101</td><td>FrpX-only; follows the TLS default</td></tr>
</tbody>
</table>
</div>

<h2>Configuration</h2>
<pre><code># client
[transport]
protocol = "kcp"

# server must listen too
kcpBindPort = 7000
quicBindPort = 7001</code></pre>

<h2>TLS wrapper</h2>
<p>TLS is an optional layer on top and works with all five transports:</p>
<pre><code>[transport.tls]
enable = true
# server also needs certFile / keyFile
# client verification: verifyServerCert = true plus trustedCaFile</code></pre>

<div class="callout">
<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><path d="M12 16v-4M12 8h.01"/></svg>
<div>
<strong>HTTP Upgrade is an FrpX-only transport</strong>
<p>Set <code>transport.protocol = "http-upgrade"</code> (or <code>http-upgrade-tls</code>) and optionally <code>[transport.httpUpgrade] path/upgrade</code>. Official frp v0.72.1 rejects both. <code>http-upgrade</code> still honors <code>transport.tls.enable = true</code> by default: set <code>enable = false</code> for plaintext on an <code>http://</code> prefix, or use <code>http-upgrade-tls</code> with an <code>https://</code> prefix.</p>
</div>
</div>

<h2>KCP / QUIC TLS and vhost h2c</h2>
<p>KCP emits kcp-go's 10 data + 3 parity Reed-Solomon FEC frames and follows <code>transport.tls.enable</code> (default <code>true</code>), including the <code>0x17</code> custom first byte, so it interoperates with official peers. QUIC with <code>tls.enable = false</code> ignores CA / certificate / <code>useSystemCa</code> options and uses insecure-skip-verify with no client certificate (QUIC remains encrypted). Separately, raw vhost listeners accept prior-knowledge cleartext HTTP/2 (h2c): 250 concurrent streams, 64 KiB header list, 10 s handshake; h2 CONNECT and RFC 8441 WebSocket are FrpX supersets. HTTP.sys only does HTTP/2 over TLS, so h2c on Windows needs <code>[httpSys] enable = false</code> or a raw port.</p>

<div class="callout warn">
<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M10.29 3.86 1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/><path d="M12 9v4M12 17h.01"/></svg>
<div>
<strong>The KCP port carries memory amplification risk</strong>
<p>KCP keeps one session per UDP source port. Round nine measured that <strong>a 25 byte packet can hold 15 KB of memory, a 312x amplification</strong>; 15,000 packets in 3.5 seconds pushed memory to 233 MB.</p>
<p>v0.5.9 added <code>MAX_KCP_SESSIONS = 1024</code>, dropping new sessions beyond that. Even so, <strong>do not expose the KCP port directly to the internet</strong> without something in front of it or an <code>[acl]</code> rule.</p>
</div>
</div>

<h2>PROXY protocol</h2>
<p>When you need the real visitor IP behind a layer-4 load balancer, enable PROXY protocol on the vhost entry:</p>
<pre><code>[[proxies]]
name = "website"
type = "http"
localPort = 8080
customDomains = ["app.example.com"]

[proxies.transport]
proxyProtocolVersion = "v2"   # exact value: "v1" or "v2"; empty disables</code></pre>
<p>v1 is the text header, v2 the binary one. Both are implemented and tested.</p>
<p>The legacy top-level <code>proxyProtocolVersion</code> on a proxy is also accepted, but official configs use <code>[proxies.transport]</code>; it does <strong>not</strong> belong in the client's top-level <code>[transport]</code>. Values are case- and whitespace-exact: <code>"V2"</code> or <code>" v1 "</code> fail verify.</p>
`;

/* ======================== Wire protocol ======================== */
PAGES_EN['protocol'] = `
<h1>Wire protocol</h1>
<p class="lead">FrpX speaks the same language as the official frp. This section covers exactly what goes on the wire and how versions are detected.</p>

<h2>Two kinds of connection</h2>
<div class="cards">
<div class="card">
<div class="card-icon"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M5 12h14M12 5l7 7-7 7"/></svg></div>
<h4>Control connection</h4>
<p>Long lived, opened after login. Carries login, proxy registration, heartbeats and rendezvous commands. One per client.</p>
</div>
<div class="card">
<div class="card-icon"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M8 3v18M16 3v18M3 8h18M3 16h18"/></svg></div>
<h4>Work connection</h4>
<p>Created on demand when a visitor arrives. Carries the actual payload. One per visitor for TCP proxies, reused for UDP.</p>
</div>
</div>

<h2>Version detection: look at the first byte</h2>
<p>The server <strong>does not need to know in advance</strong> whether the peer speaks v1 or v2. It decides from the first byte:</p>
<div class="table-wrap">
<table>
<thead><tr><th>First byte</th><th>Verdict</th><th>What follows</th></tr></thead>
<tbody>
<tr><td><code>0x17</code></td><td><strong>v2</strong></td><td>The magic string <code>FRP\\x00\\x02\\r\\n</code></td></tr>
<tr><td><code>0x12</code></td><td><strong>v1 with TLS</strong></td><td>First byte of a TLS ClientHello</td></tr>
<tr><td>anything else</td><td><strong>v1 plaintext</strong></td><td>Parsed as <code>[1 byte type][8 byte big-endian length][JSON]</code></td></tr>
</tbody>
</table>
</div>

<h2>The v2 magic string</h2>
<pre><code>FRP\\x00\\x02\\r\\n</code></pre>
<p>Those eight bytes are chosen so that a v1 implementation ignores them safely rather than mistaking them for a length, and so packet captures are easy to recognise.</p>

<h2>Frame format</h2>
<h3>v1</h3>
<pre><code>[1 byte type][8 byte big-endian length][payload]
                                   the payload is JSON in v1, or an encrypted blob</code></pre>

<h3>v2</h3>
<pre><code>[u16 type][u32 big-endian length][payload]
           payload capped at 64 KiB per frame, matching DefaultMaxFramePayloadSize</code></pre>

<h2>A typical exchange</h2>
<pre><code>client                                  server
  |--- TCP connect --------------------->|
  |                                      | ACL check (before auth)
  |--- [Login: token + timestamp] ------>| verify credential + time window
  |&lt;-- [LoginResp: run_id] --------------|
  |--- [NewProxy: I want port 6000] ---->| open listener
  |&lt;-- [NewProxyResp: ok] ---------------|
  |                                      |
  |        (a visitor connects to 6000)   |
  |&lt;-- [ReqWorkConn] --------------------|
  |--- new connection ------------------>|
  |--- [NewWorkConn: run_id + cred] ---->| verify source
  |                                      |
  |&lt;========= payload copied both ways ==>|
  |                                      |
  |--- [Ping] -------------------------->|
  |&lt;-- [Pong] ---------------------------|</code></pre>

<h2>Timeouts and heartbeats</h2>
<div class="table-wrap">
<table>
<thead><tr><th>Item</th><th>Value</th><th>Purpose</th></tr></thead>
<tbody>
<tr><td>Handshake timeout</td><td>30 s</td><td>Login must complete within 30 seconds of connecting, otherwise the socket is dropped</td></tr>
<tr><td>Heartbeat</td><td>30 s</td><td>Keeps the control connection alive</td></tr>
<tr><td>Credential window</td><td>60 s</td><td>Allowed clock skew on the login timestamp, prevents replay</td></tr>
</tbody>
</table>
</div>

<div class="callout">
<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><path d="M12 16v-4M12 8h.01"/></svg>
<div>
<strong>The 30 second handshake timeout is the first line of defence against resource exhaustion</strong>
<p>With 10,000 unauthenticated connections poured in, the server held steady at roughly 1,800 handles, because anything older than 30 seconds is reaped. An attacker cannot simply accumulate connections over time.</p>
</div>
</div>
`;

/* ======================== v1 ======================== */
PAGES_EN['protocol-v1'] = `
<h1>v1 protocol and crypto</h1>
<p class="lead">v1 is the official frp default. FrpX implements it completely, including the crypto that must match byte for byte.</p>

<h2>Login credential: MD5(token + timestamp)</h2>
<p>The client never sends the raw token. It sends:</p>
<pre><code>privilege_key = base64( MD5(token + timestamp_as_u64_le) )</code></pre>
<p>The server recomputes it from its own token and compares in <strong>constant time</strong>.</p>

<div class="callout warn">
<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M10.29 3.86 1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/><path d="M12 9v4M12 17h.01"/></svg>
<div>
<strong>MD5 is not our choice</strong>
<p>It is the frp <strong>wire format</strong>. Swapping in a stronger digest immediately breaks every official frpc. The risk is mitigated by the time window and source address binding, not by changing the digest.</p>
</div>
</div>

<h2>Control channel crypto: PBKDF2 with AES-128-CFB</h2>
<p>Key derivation follows official <code>golib v0.8.2</code> exactly:</p>
<pre><code>pbkdf2.Key(token, []byte("frp"), 64, 16, sha1.New)</code></pre>
<div class="table-wrap">
<table>
<thead><tr><th>Parameter</th><th>Value</th><th>Notes</th></tr></thead>
<tbody>
<tr><td>KDF</td><td>PBKDF2-HMAC-SHA1</td><td>None</td></tr>
<tr><td>Salt</td><td><code>"frp"</code></td><td><strong>Must be frp</strong>, see below</td></tr>
<tr><td>Iterations</td><td><code>64</code></td><td>Fixed by the official implementation</td></tr>
<tr><td>Derived length</td><td><code>16</code> bytes</td><td>An AES-128 key</td></tr>
<tr><td>Cipher</td><td>AES-128-CFB128</td><td>Stream mode, no AEAD</td></tr>
<tr><td>IV</td><td>16 bytes from <code>OsRng</code></td><td>Fresh per connection</td></tr>
</tbody>
</table>
</div>

<div class="callout danger">
<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><path d="M15 9l-6 6M9 9l6 6"/></svg>
<div>
<strong>Using the salt <code>"crypto"</code> produces a self-consistent implementation that cannot talk to the official one</strong>
<p>The <strong>master branch</strong> of the official <code>golib</code> changed the salt to <code>crypto</code>, but frp 0.72.1 pins <code>golib v0.8.2</code>, which still uses <code>frp</code>. Following master gives you a client and server that talk to each other but never to the official frp, and the failure is very hard to diagnose.</p>
</div>
</div>

<h2>A trap in the CFB implementation</h2>
<p>Both encryption and decryption must feed <strong>ciphertext</strong> into the feedback register. If you write it as an in-place flip and feed the output back, decryption feeds <strong>plaintext</strong> into the register and:</p>
<ul>
<li>the first 16 bytes are perfectly correct, since the first keystream block comes from the IV;</li>
<li>everything from byte 17 onward is garbage.</li>
</ul>
<p>The symptom looks exactly like a network problem, but the bug is in the crypto. Nrp's implementation has segment vectors that cross block boundaries specifically to catch this.</p>

<h2>IV safety</h2>
<p>The IV comes from <code>OsRng</code> and is unique per connection, so <strong>keystream reuse does not occur</strong>.</p>
<p>CFB provides confidentiality only, <strong>not integrity</strong>. Anti-replay therefore relies on the timestamp window at the layer above, see <a href="#/wire-protocol">Wire protocol</a>.</p>

<h2>When to prefer v2</h2>
<p>If both ends are FrpX, or both support v2, <strong>use v2</strong>. v1 exists for interoperability with the official frp, not because it is secure.</p>
`;

/* ======================== v2 ======================== */
PAGES_EN['protocol-v2'] = `
<h1>v2 protocol and AEAD</h1>
<p class="lead">v2 is the newer encrypted protocol from the official frp. This layer has no legacy baggage and uses modern cryptography.</p>

<h2>Handshake: magic string then hello exchange</h2>
<pre><code>client --- FRP\\x00\\x02\\r\\n ----------------> server
       --- [u16=1 ClientHello] -------------->   algorithm list, 32 random bytes
       &lt;-- [u16=2 ServerHello] --------------   chosen algorithm
       &lt;-- [u16=16 Message...] --------------   encrypted message stream</code></pre>

<h2>Key derivation</h2>
<pre><code>HKDF-SHA256(
    ikm  = token,
    salt = transcript_hash,
    info = "frp wire v2 crypto transcript"
)</code></pre>
<p><code>transcript_hash</code> is the <strong>SHA-256 chain over all preceding ciphertext</strong>, which binds the handshake into the key. Tampering with any frame makes every subsequent key wrong.</p>

<h2>Frame encryption</h2>
<pre><code>stream_nonce (12 bytes, plaintext)
  || per frame: [u32 BE ciphertext length][AES-256-GCM ciphertext + 16 byte tag]</code></pre>
<div class="table-wrap">
<table>
<thead><tr><th>Item</th><th>Value</th></tr></thead>
<tbody>
<tr><td>AEAD</td><td>AES-256-GCM (the official one also supports XChaCha20-Poly1305)</td></tr>
<tr><td>nonce</td><td>12 bytes, incremented big-endian per frame</td></tr>
<tr><td>AAD</td><td><code>stream_nonce || length header</code>, so the length field is authenticated too</td></tr>
<tr><td>Integrity</td><td>16 byte tag per frame</td></tr>
</tbody>
</table>
</div>

<h2>How it improves on v1</h2>
<div class="cards">
<div class="card"><div class="card-icon"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M20 6L9 17l-5-5"/></svg></div><h4>Real integrity</h4><p>With AEAD, flipping one bit of ciphertext breaks the tag. No guessing at the layer above.</p></div>
<div class="card"><div class="card-icon"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M20 6L9 17l-5-5"/></svg></div><h4>Keys bound to the handshake</h4><p>The transcript chain means one modified frame invalidates everything after it.</p></div>
<div class="card"><div class="card-icon"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M20 6L9 17l-5-5"/></svg></div><h4>No weak KDF</h4><p>HKDF-SHA256 instead of 64 rounds of PBKDF2-HMAC-SHA1.</p></div>
<div class="card"><div class="card-icon"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M20 6L9 17l-5-5"/></svg></div><h4>Bounded frames</h4><p>64 KiB per frame, matching DefaultMaxFramePayloadSize, so an oversized frame cannot balloon memory.</p></div>
</div>

<h2>Choosing a version</h2>
<p>The server needs <strong>no configuration</strong>. It detects v1 or v2 from the first byte and can serve both on the same port. Client behaviour follows <code>[transport]</code> and implementation capabilities; the default is v1 for official compatibility.</p>
`;

/* ======================== Message types ======================== */
PAGES_EN['messages'] = `
<h1>Message types</h1>
<p class="lead">Every message on the control channel. Type numbers match the official frp.</p>

<h2>Login and proxies</h2>
<div class="table-wrap">
<table>
<thead><tr><th>Value</th><th>Name</th><th>Direction</th><th>Notes</th></tr></thead>
<tbody>
<tr><td>1</td><td><code>TYPE_LOGIN</code></td><td>C to S</td><td>Login with user, privilege_key, timestamp and run_id</td></tr>
<tr><td>2</td><td><code>TYPE_LOGIN_RESP</code></td><td>S to C</td><td>Server issued run_id and available capabilities</td></tr>
<tr><td>3</td><td><code>TYPE_NEW_PROXY</code></td><td>C to S</td><td>Register a proxy</td></tr>
<tr><td>4</td><td><code>TYPE_NEW_PROXY_RESP</code></td><td>S to C</td><td>Result, either remote_addr or a reason</td></tr>
<tr><td>5</td><td><code>TYPE_CLOSE_PROXY</code></td><td>C to S</td><td>Close a proxy and release the port</td></tr>
</tbody>
</table>
</div>

<h2>Work connections</h2>
<div class="table-wrap">
<table>
<thead><tr><th>Value</th><th>Name</th><th>Direction</th><th>Notes</th></tr></thead>
<tbody>
<tr><td>6</td><td><code>TYPE_NEW_WORK_CONN</code></td><td>C to S</td><td>First message on a work connection, carries run_id and credential</td></tr>
<tr><td>7</td><td><code>TYPE_REQ_WORK_CONN</code></td><td>S to C</td><td>Asks the client to open a work connection for a proxy</td></tr>
<tr><td>8</td><td><code>TYPE_START_WORK_CONN</code></td><td>C to S</td><td>The work connection starts carrying traffic</td></tr>
</tbody>
</table>
</div>

<h2>Visitors (stcp, sudp, xtcp)</h2>
<div class="table-wrap">
<table>
<thead><tr><th>Value</th><th>Name</th><th>Notes</th></tr></thead>
<tbody>
<tr><td>9</td><td><code>TYPE_NEW_VISITOR_CONN</code></td><td>A visitor asks to reach a provider proxy</td></tr>
<tr><td>10</td><td><code>TYPE_NEW_VISITOR_CONN_RESP</code></td><td>Server response; refusals do not distinguish missing proxy from wrong secret_key</td></tr>
</tbody>
</table>
</div>

<h2>Heartbeat and UDP</h2>
<div class="table-wrap">
<table>
<thead><tr><th>Value</th><th>Name</th><th>Notes</th></tr></thead>
<tbody>
<tr><td>11</td><td><code>TYPE_PING</code></td><td>Heartbeat, also triggers a credential freshness check</td></tr>
<tr><td>12</td><td><code>TYPE_PONG</code></td><td>Heartbeat reply</td></tr>
<tr><td>13</td><td><code>TYPE_UDP_PACKET</code></td><td>UDP datagram, JSON encoded</td></tr>
<tr><td>19</td><td><code>TYPE_UDP_PACKET_BINARY</code></td><td>UDP datagram, binary encoded to save bandwidth</td></tr>
</tbody>
</table>
</div>

<h2>xtcp hole punching</h2>
<div class="table-wrap">
<table>
<thead><tr><th>Value</th><th>Name</th><th>Notes</th></tr></thead>
<tbody>
<tr><td>14</td><td><code>TYPE_NAT_HOLE_VISITOR</code></td><td>Visitor requests hole punching</td></tr>
<tr><td>15</td><td><code>TYPE_NAT_HOLE_CLIENT</code></td><td>Provider is told to get ready</td></tr>
<tr><td>16</td><td><code>TYPE_NAT_HOLE_RESP</code></td><td>Punching result</td></tr>
<tr><td>17</td><td><code>TYPE_NAT_HOLE_SID</code></td><td>Session id assignment</td></tr>
<tr><td>18</td><td><code>TYPE_NAT_HOLE_REPORT</code></td><td>Reports the observed address</td></tr>
</tbody>
</table>
</div>

<h2>Private extensions</h2>
<div class="table-wrap">
<table>
<thead><tr><th>Value</th><th>Name</th><th>Notes</th></tr></thead>
<tbody>
<tr><td>100</td><td><code>TYPE_SERVER_CMD</code></td><td>Admin command from the server (add or remove a proxy). <strong>Only sent when the client advertised the capability in LoginResp</strong></td></tr>
<tr><td>101</td><td><code>TYPE_SERVER_CMD_RESP</code></td><td>Command acknowledgement</td></tr>
</tbody>
</table>
</div>

<div class="callout">
<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><path d="M12 16v-4M12 8h.01"/></svg>
<div>
<strong>100 and 101 are FrpX-private</strong>
<p>The official frp has no such types. When connected to an official frpc the capability stays off, and the dashboard returns a plain error instead of hanging until timeout.</p>
</div>
</div>
`;

/* ======================== Security model ======================== */
PAGES_EN['security'] = `
<h1>Security model</h1>
<p class="lead">Who trusts whom, where enforcement happens, and which paths skip authentication. This section is the prerequisite for every other security setting.</p>

<h2>The five surfaces</h2>
<div class="table-wrap">
<table>
<thead><tr><th>Surface</th><th>What is trusted</th><th>Enforced at</th><th>Unauthenticated path</th></tr></thead>
<tbody>
<tr><td>Control connection</td><td><code>client_id</code> and <code>user</code>, self asserted</td><td>ACL (pre-auth) plus token or OIDC</td><td>In no-token mode any client can log in</td></tr>
<tr><td>Work connections</td><td><code>run_id</code> plus credential or source IP</td><td>The <code>work_conn_cred</code> capability declared by the session, plus source IP</td><td>See below</td></tr>
<tr><td>Admin dashboard</td><td>HTTP Basic credentials</td><td>ACL, constant-time compare, 200 ms failure delay</td><td><code>/api/healthz</code> is unauthenticated by design</td></tr>
<tr><td>xtcp P2P</td><td>Visitor secret_key</td><td>Derived response token plus source IP binding</td><td>An empty <code>secret_key</code> is rejected</td></tr>
<tr><td>VirtualNet</td><td>Client name</td><td>Registration token plus ACL</td><td>Except in no-token mode</td></tr>
</tbody>
</table>
</div>

<h2>Enforcement order</h2>
<pre><code>ACL  ---->  TLS / v1-v2 handshake  ---->  token / OIDC check (+ freshness)
  ---->  registration  ---->  per-proxy ACL / RBAC  ---->  data</code></pre>
<p><strong>ACL comes first</strong>, so a denied address never spends a handshake.</p>

<h2>Every data-plane entry covered by ACL</h2>
<p>This is where seventeen rounds of auditing (through v0.6.6) kept finding problems. Current state:</p>
<div class="table-wrap">
<table>
<thead><tr><th>Entry point</th><th>ACL</th><th>When added</th></tr></thead>
<tbody>
<tr><td>Control connection</td><td>yes</td><td>original</td></tr>
<tr><td>VNet registration</td><td>yes</td><td>original</td></tr>
<tr><td>TCP proxy ports</td><td>yes</td><td>round seven (F7-1)</td></tr>
<tr><td>vhost (HTTP, HTTPS, tcpmux)</td><td>yes</td><td>round seven (F7-1)</td></tr>
<tr><td><strong>UDP proxy ports</strong></td><td>yes</td><td><strong>round nine (E9-0, medium)</strong></td></tr>
<tr><td><strong>xtcp rendezvous UDP</strong></td><td>yes</td><td><strong>round nine (E9-1)</strong></td></tr>
<tr><td><strong>Admin dashboard</strong></td><td>yes</td><td><strong>round nine (E9-2)</strong></td></tr>
</tbody>
</table>
</div>
<p>A <strong>structural invariant test</strong> guards this: every file under <code>server/src</code> that accepts external connections must contain an actual call to <code>check_ip</code>. If someone adds a data-plane file without ACL later, that test turns red immediately.</p>

<h2>Work connection credentials</h2>
<p>Every work connection must prove it belongs to a logged-in session. The server checks:</p>
<ol>
<li>If the session <strong>itself declared</strong> the <code>work_conn_cred</code> capability, a credential is mandatory and <strong>an empty one is rejected</strong>. That declaration was written at login and cannot be altered by an attacker.</li>
<li>Older clients without the capability fall back to requiring the source IP to equal the control connection IP.</li>
<li>The credential itself must also pass the 60 second time window, preventing replay.</li>
</ol>

<h2>Two layers of xtcp verification</h2>
<ol>
<li><strong>Derived response token</strong>: the provider does not answer with the fixed <code>RTNL-OK</code> but with a 64 byte token derived from the session id.</li>
<li><strong>Source IP binding</strong>: the server compares the rendezvous HELLO source IP against that role's control connection IP and refuses on mismatch.</li>
</ol>
<p>These two layers are the fix for round eight finding B-1, high severity rendezvous hijacking.</p>

<h2>Known boundaries, stated honestly</h2>
<div class="callout warn">
<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M10.29 3.86 1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/><path d="M12 9v4M12 17h.01"/></svg>
<div>
<strong>Designs kept for official frp compatibility</strong>
<p>These are not unfixed bugs. Changing them breaks interoperability:</p>
<ul>
<li>v1 uses MD5 for the login credential, which is the frp wire format</li>
<li>v1 uses 64 rounds of PBKDF2-HMAC-SHA1 with AES-128-CFB, fixed by <code>golib v0.8.2</code></li>
<li>The client does not verify the server certificate by default, matching the official frpc</li>
<li>Mixed xtcp versions fall back to stcp relay</li>
</ul>
</div>
</div>
`;

/* ======================== ACL and RBAC ======================== */
PAGES_EN['acl-rbac'] = `
<h1>ACL and RBAC</h1>
<p class="lead">ACL governs who may connect. RBAC governs what a connected client may do. They run in sequence.</p>

<h2>ACL: IP allow and deny lists</h2>
<pre><code>[acl]
allow = ["10.0.0.0/8", "192.168.0.0/16", "2001:db8::/32"]
deny  = ["10.1.2.3"]</code></pre>
<div class="table-wrap">
<table>
<thead><tr><th>Configuration</th><th>Behaviour</th></tr></thead>
<tbody>
<tr><td>Only <code>allow</code></td><td>Allow list: anything not listed is refused</td></tr>
<tr><td>Only <code>deny</code></td><td>Deny list: listed addresses refused, others allowed</td></tr>
<tr><td>Both</td><td><strong>deny wins</strong></td></tr>
<tr><td>Neither</td><td>No restriction</td></tr>
</tbody>
</table>
</div>
<p>Single addresses and CIDR ranges are supported, for IPv4 and IPv6. <strong>Evaluated before authentication.</strong></p>

<div class="callout">
<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><path d="M12 16v-4M12 8h.01"/></svg>
<div>
<strong>ACL covers the whole data plane, not just the control plane</strong>
<p>Before round nine, <code>[acl]</code> only protected the control connection, TCP proxies and vhost, while <strong>UDP proxy ports, xtcp rendezvous and the admin dashboard were outside it</strong>. Operators configured ACL believing they had restricted access, when those three entry points were wide open the whole time.</p>
<p>All seven entries are covered now, and a structural invariant test keeps it that way.</p>
</div>
</div>

<h2>RBAC: roles and permissions</h2>
<pre><code>defaultRole = "guest"     # applied when no role matches
denyUnknown = true        # or reject outright

[[roles]]
name = "operator"
users = ["alice", "bob"]
allowManage = true        # may be managed from the dashboard
allowVisitors = true      # may act as a visitor for stcp and xtcp
allowProxyTypes = ["tcp", "http", "https"]
portRange = "20000-30000"
maxProxies = 50</code></pre>

<div class="table-wrap">
<table>
<thead><tr><th>Field</th><th>Purpose</th></tr></thead>
<tbody>
<tr><td><code>name</code></td><td>Role name</td></tr>
<tr><td><code>users</code></td><td>Which clients match; any single match is enough</td></tr>
<tr><td><code>allowManage</code></td><td>Whether the dashboard may add, remove proxies or kick this client</td></tr>
<tr><td><code>allowVisitors</code></td><td>Whether the client may act as a visitor on private tunnels</td></tr>
<tr><td><code>allowProxyTypes</code></td><td>Allow list of proxy types the client may register</td></tr>
<tr><td><code>portRange</code></td><td>Allowed remote port range</td></tr>
<tr><td><code>maxProxies</code></td><td>Maximum number of proxies</td></tr>
</tbody>
</table>
</div>
<p><strong>Roles match in order, first hit wins</strong>, so list the most specific role first.</p>

<h2>Two-level allow list for private tunnels</h2>
<p>stcp, sudp and xtcp have <code>allow_users</code> on top of <code>secret_key</code>:</p>
<pre><code>[[proxies]]
name = "secret-ssh"
type = "stcp"
secret_key = "long random string"
allow_users = ["alice"]   # only alice may connect as a visitor</code></pre>

<h2>Why ACL comparisons are constant time</h2>
<p>Dashboard Basic Auth uses a constant-time comparison. A plain <code>==</code> returns early at the first differing byte, letting an attacker recover the password byte by byte from timing differences.</p>
<p>On failure the handler also waits an additional 200 ms, further blurring the timing signal.</p>
`;

/* ======================== Audit log ======================== */
PAGES_EN['audit'] = `
<h1>Audit log</h1>
<p class="lead">Separate from normal logging. Normal logs rotate and get deleted; the audit trail is an independent JSONL stream for accountability.</p>

<h2>Enabling it</h2>
<pre><code>[audit]
enable = true
path = "/var/log/frpx/audit.jsonl"
maxEntries = 1000      # entries kept in memory for dashboard queries
maxFileMB = 64         # rotation threshold, 0 disables</code></pre>
<p>Off by default. When it is off, none of this code produces any output.</p>

<h2>What gets recorded</h2>
<div class="table-wrap">
<table>
<thead><tr><th>Kind</th><th>Trigger</th></tr></thead>
<tbody>
<tr><td><code>login</code></td><td>A client logged in successfully</td></tr>
<tr><td><code>login_denied</code></td><td>Login refused: bad credential, ACL, stale timestamp, dashboard ACL</td></tr>
<tr><td><code>logout</code></td><td>Client disconnected itself</td></tr>
<tr><td><code>proxy_add</code></td><td>Proxy registered, including client-initiated ones</td></tr>
<tr><td><code>proxy_remove</code></td><td>Proxy removed</td></tr>
<tr><td><code>proxy_rejected</code></td><td>Proxy registration refused</td></tr>
<tr><td><code>admin_action</code></td><td><strong>Dashboard add, remove and kick</strong></td></tr>
<tr><td><code>config_reload</code></td><td>Configuration hot reload</td></tr>
<tr><td><code>vnet_join</code> / <code>vnet_leave</code></td><td>VirtualNet join and leave</td></tr>
</tbody>
</table>
</div>

<h2>What a record looks like</h2>
<pre><code>{
  "ts": 1792415586,
  "kind": "admin_action",
  "ok": true,
  "client": "a1b2c3d4e5f6...",
  "user": "",
  "ip": "",
  "target": "a1b2c3d4e5f6...",
  "detail": "kick: policy violation"
}</code></pre>

<div class="callout">
<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><path d="M12 16v-4M12 8h.01"/></svg>
<div>
<strong><code>admin_action</code> is a recent addition</strong>
<p>Before v0.6.1 the <code>admin_action</code> kind constant <strong>existed but was used nowhere in the codebase</strong>. Dashboard add, remove and kick recorded nothing in the audit trail at all, only ordinary logs.</p>
<p>Kicking is <strong>irreversible</strong>, it instantly kills every tunnel the client owns, so leaving only a log entry means you cannot answer who kicked whom and when. Fixed in v0.6.1, with a regression test.</p>
</div>
</div>

<h2>Querying</h2>
<p>The dashboard v2 API can query it:</p>
<pre><code>curl -u admin:password 'http://127.0.0.1:7500/api/v2/audit?kind=admin_action&amp;limit=50'</code></pre>

<h2>Rotation</h2>
<p>Size based: once <code>maxFileMB</code> is exceeded the file is rolled, keeping <strong>one</strong> previous copy (<code>&lt;path&gt;.1</code>), so disk usage is bounded at roughly twice the threshold.</p>
`;

/* ======================== Security history ======================== */
PAGES_EN['changes'] = `
<h1>Security history</h1>
<p class="lead">Seventeen rounds of auditing through v0.6.6, with regression tests and revert checks. Listed by round.</p>

<div class="stats">
<div class="stat"><div class="stat-value">17</div><div class="stat-label">Audit rounds</div></div>
<div class="stat"><div class="stat-value">140+</div><div class="stat-label">Fixes</div></div>
<div class="stat"><div class="stat-value">2807</div><div class="stat-label">Tests</div></div>
<div class="stat"><div class="stat-value">0</div><div class="stat-label">Open high severity</div></div>
</div>

<h2>Each round asked a different question</h2>
<div class="table-wrap">
<table>
<thead><tr><th>Round</th><th>Version</th><th>The question it asked</th><th>Result</th></tr></thead>
<tbody>
<tr><td>1</td><td>v0.5.2</td><td>Sweep the repo, are there vulnerabilities?</td><td>17 items</td></tr>
<tr><td>2</td><td>v0.5.3</td><td><strong>Can the defences written in the previous round be bypassed?</strong></td><td>11 items (1 high)</td></tr>
<tr><td>3</td><td>v0.5.4</td><td>Verify an external audit report item by item</td><td>24 items (5 high)</td></tr>
<tr><td>4</td><td>v0.5.5</td><td>Parallel deep dives by vulnerability class, <strong>every finding needed a real exploit</strong></td><td>11 items</td></tr>
<tr><td>5</td><td>v0.5.6</td><td>Reconcile an external summary of 39 findings</td><td>39 items</td></tr>
<tr><td>6</td><td>v0.5.7</td><td>Only attack surfaces untouched by rounds one to five</td><td>8 items (3 high)</td></tr>
<tr><td>7</td><td>v0.5.8</td><td>HTTP response side, VNet keys, idle pool, log amplification, ACL coverage</td><td>13 items (2 high)</td></tr>
<tr><td>8</td><td>v0.5.8</td><td>Close out round seven leftovers: xtcp rendezvous, dashboard auth, TLS inbound plugins</td><td>5 items (1 high)</td></tr>
<tr><td>9</td><td>v0.5.9</td><td><strong>Treat the previous version's own uncovered-areas list as the task sheet</strong></td><td>9 items (4 medium) plus 1 hardening</td></tr>
<tr><td>10</td><td>v0.5.10</td><td>Full rescan of the shipped artifacts</td><td>0 new vulnerabilities, 8 test defects</td></tr>
<tr><td>11</td><td>v0.6.0</td><td>External review with the Shannon autonomous pentester</td><td>3 items (the rest kept for compatibility)</td></tr>
<tr><td>12</td><td>v0.6.1</td><td>Audit trail for dashboard admin actions</td><td>3 items</td></tr>
<tr><td>13</td><td>v0.6.4</td><td><strong>Load balancing, KCP and health checks aligned with the official frp</strong></td><td>Alignment plus one scheduler defect</td></tr>
<tr><td>14</td><td>v0.6.4</td><td>Third-party penetration review: HTTP semantics and security headers</td><td>3 items plus one test flake</td></tr>
<tr><td>15</td><td>v0.6.5</td><td>Fill gaps in unimplemented configuration options</td><td>Fixed an OIDC ES256 verification-format bug; added 9 real-IdP e2e cases</td></tr>
<tr><td>16</td><td>v0.6.6</td><td>Official 0.71 compatibility closeout (NatHole/xtcp, SSH gateway, pprof, Windows VNet)</td><td>Real e2e passed; fixed SSH gateway metrics bug; Windows VirtualNet verified</td></tr>
<tr><td>17</td><td>v0.6.6</td><td>Follow-up from local reproduction reports</td><td>5 items: 4 reproduced and fixed; dependency advisories cleared (330 crates)</td></tr>
</tbody>
</table>
</div>

<h2>A few worth reading</h2>
<h3>Round 8: xtcp rendezvous hijacking (high)</h3>
<p>Before punching a hole, xtcp exchanges addresses through the server. That exchange could be hijacked, letting an attacker insert themselves and impersonate one side.<br>
The fix has two layers: the provider answers with a <strong>derived response token</strong> instead of the fixed <code>RTNL-OK</code>, and the server <strong>binds the HELLO source IP to the control connection</strong>.</p>

<h3>Round 9: three ACL gaps (medium)</h3>
<p>The previous release notes admitted that UDP proxy ports, xtcp rendezvous UDP and the admin dashboard sat outside ACL. Round nine fixed all three, with evidence from a controlled experiment holding the config identical and changing only the source address.</p>

<h3>Round 9: KCP amplification of 312x (medium)</h3>
<p>A code comment claimed one-to-one memory use and no amplification. Measurement showed the calculation <strong>counted only data queued inside a session and missed the session overhead itself</strong>: 785 KB of upstream traffic grew memory by 238 MB.<br>
The fix caps the session table at 1024 entries. What kept this from being high severity is that KCP is not enabled by default.</p>

<h3>Round 11: three genuine findings</h3>
<ul>
<li><strong>Zero audit coverage for admin actions</strong>: the <code>admin_action</code> kind existed but was never used</li>
<li><strong><code>forget_session</code> implemented but never wired up</strong>: OIDC subject bindings leaked one entry per session</li>
<li><strong>Unescaped dashboard catch branch</strong>: a path round five's H4 fix missed</li>
</ul>

<h2>Methodology: revert verification</h2>
<p>Every fix does two things:</p>
<ol>
<li><strong>Meta-verification</strong>: remove the fix, the test must turn red</li>
<li><strong>Restore check</strong>: the source must come back byte for byte (sha256 compared)</li>
</ol>
<p>This caught a class of problem more insidious than an ineffective fix: <strong>a test that measures the wrong thing</strong>. For example a test dropping the handle of the very object it needed to observe, or a revert that failed to compile due to a brace mismatch and was misread as a pass.</p>

<h2>Full records</h2>
<p>The per-round reports are consolidated in <a href="https://github.com/kenvix/FrpX/blob/main/SECURITY-ALL-FIXES.md"><code>SECURITY-ALL-FIXES.md</code></a> in the repository root. No separate <code>SECURITY-FIXES-ROUND*.md</code> files remain; later changes are recorded in <code>CHANGELOG.md</code>.</p>
<p><a href="https://github.com/kenvix/FrpX" target="_blank" rel="noopener">View on GitHub</a></p>
`;

/* ======================== HTTP API ======================== */
PAGES_EN['api'] = `
<h1>HTTP API</h1>
<p class="lead">The server dashboard and the client local UI each expose their own HTTP surface.</p>

<h2>Server dashboard</h2>
<p>Listens on <code>webServer.port</code>, uses HTTP Basic auth.</p>
<div class="table-wrap">
<table>
<thead><tr><th>Method</th><th>Path</th><th>Auth</th><th>Notes</th></tr></thead>
<tbody>
<tr><td>GET</td><td><code>/</code></td><td>yes</td><td>Web dashboard</td></tr>
<tr><td>GET</td><td><code>/api/status</code></td><td>yes</td><td>Full state: clients, proxies, visitors, ports</td></tr>
<tr><td>GET</td><td><code>/metrics</code></td><td>yes</td><td>Prometheus metrics</td></tr>
<tr><td>GET</td><td><code>/api/healthz</code></td><td><strong>no</strong></td><td>Probe, returns <code>ok</code></td></tr>
<tr><td>GET</td><td><code>/healthz</code></td><td><strong>no</strong></td><td>Official probe, HTTP 200 with empty body</td></tr>
<tr><td>POST</td><td><code>/api/proxies/add</code></td><td>yes</td><td>Add a proxy to a client</td></tr>
<tr><td>POST</td><td><code>/api/proxies/remove</code></td><td>yes</td><td>Remove a proxy</td></tr>
<tr><td>POST</td><td><code>/api/clients/kick</code></td><td>yes</td><td>Kick a client</td></tr>
</tbody>
</table>
</div>

<h2>v2 API</h2>
<p>Prefixed with <code>/api/v2</code>, with a uniform response envelope.</p>
<pre><code>curl -u admin:password http://127.0.0.1:7500/api/v2/status

{
  "api": "v2",
  "data": { ... }
}</code></pre>
<div class="table-wrap">
<table>
<thead><tr><th>Path</th><th>Notes</th></tr></thead>
<tbody>
<tr><td><code>/api/v2/status</code></td><td>State summary</td></tr>
<tr><td><code>/api/v2/proxies</code></td><td>Proxy listing (official envelope by default; native shape via <code>?format=frpx&amp;all=1</code>)</td></tr>
<tr><td><code>/api/v2/audit</code></td><td>Audit event queries</td></tr>
</tbody>
</table>
</div>

<div class="callout warn">
<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M10.29 3.86 1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/><path d="M12 9v4M12 17h.01"/></svg>
<div>
<strong>Official-compatible list envelopes, with the native v2 shape still available</strong>
<p><code>/api/v2/clients</code> and <code>/api/v2/proxies</code> default to the official frps v0.72.1 <code>{"code":200,"msg":"success","data":{"total":...,"page":1,"pageSize":50,"items":[...]}}</code> envelope, so official SDKs and dashboards work without extra parameters. Other FrpX v2 endpoints keep <code>{"api":"v2","data":...}</code> and report failures as <code>{"error":{"code","message"}}</code>. To request the native FrpX list shape instead, add <code>?format=frpx</code> (or <code>?envelope=frpx</code>) together with <code>?all=1</code> or a filter, or use a native-only parameter such as <code>all</code>, <code>page_size</code>, or <code>client</code>. Native full enumeration still requires <code>all=1</code>.</p>
</div>
</div>

<div class="callout">
<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><path d="M12 16v-4M12 8h.01"/></svg>
<div>
<strong>Why not match official</strong>
<p>The wire protocol (v1 / v2 tunnels) must interoperate byte for byte with official frp, and end-to-end cases lock that down. The dashboard HTTP API is not part of the frp wire protocol, and official implementations never promised cross-implementation compatibility. Conflating the two would make the phrase "compatible with official" meaningless.</p>
</div>
</div>

<div class="callout">
<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><path d="M12 16v-4M12 8h.01"/></svg>
<div>
<strong>Errors share one envelope</strong>
<p>Every error is <code>{"error":{"code":"...","message":"..."}}</code>, with v2 adding an <code>"api":"v2"</code> field. The dashboard itself is also subject to ACL: a denied address cannot connect at all rather than receiving a 403.</p>
</div>
</div>

<h2>Client local UI</h2>
<p>Enabled by <code>[webServer]</code>. Without a password it can only bind to loopback.</p>
<div class="table-wrap">
<table>
<thead><tr><th>Method</th><th>Path</th><th>Notes</th></tr></thead>
<tbody>
<tr><td>GET</td><td><code>/</code></td><td>Web page</td></tr>
<tr><td>GET</td><td><code>/api/status</code></td><td>Official <code>{proxyType: [...]}</code> map; FrpX rich state with <code>last_error</code> / registration state via <code>?format=frpx</code></td></tr>
<tr><td>GET</td><td><code>/api/proxies</code></td><td>Current tunnels; each entry carries <code>registered</code> / <code>register_error</code> (server-side registration result)</td></tr>
<tr><td>POST</td><td><code>/api/proxies/add</code></td><td>Add, body is the proxy JSON</td></tr>
<tr><td>POST</td><td><code>/api/proxies/remove</code></td><td>Remove, body is the proxy name</td></tr>
<tr><td>POST</td><td><code>/api/stop</code></td><td>Stop the client</td></tr>
<tr><td>GET/POST/PUT/DELETE</td><td><code>/api/store/proxies*</code>, <code>/api/store/visitors*</code></td><td>Official frpc store API; the file uses official JSON (<code>proxies</code> + <code>visitors</code>) with <code>.bak</code> backups</td></tr>
</tbody>
</table>
</div>

<h2>Two CSRF checks on write endpoints</h2>
<pre><code>curl -u admin:password -X POST http://127.0.0.1:7400/api/proxies/add \\
  -H 'X-Frpx-Client: 1' \\
  -H 'Content-Type: application/json' \\
  -d '{"name":"web","type":"tcp","local_addr":"127.0.0.1:8080","remote_port":6000}'</code></pre>
<div class="table-wrap">
<table>
<thead><tr><th>Check</th><th>Rule</th><th>Why</th></tr></thead>
<tbody>
<tr><td><code>Origin</code></td><td>If present it must be a loopback origin; <strong>all headers of that name are inspected</strong></td><td>Blocks a malicious page blind-firing the local API, and DNS rebinding</td></tr>
<tr><td><code>X-Frpx-Client</code></td><td>Required for browser-shaped writes (must be <code>1</code>); non-browser Basic-auth CLI/SDK writes may omit it</td><td>A custom header forces a CORS preflight, which this UI never answers, so cross-site browser writes cannot be sent</td></tr>
</tbody>
</table>
</div>
<p>The browser checks apply only to browser-shaped requests (presence of <code>Origin</code>, <code>Referer</code> or <code>Sec-Fetch-Site</code>). Non-browser Basic-auth official frpc CLI/SDK requests may omit <code>X-Frpx-Client</code>. Read endpoints are not subject to these checks, since they have no side effects. CLI <code>status</code>/<code>stop</code>/<code>reload</code> accept a Go duration via <code>--api-timeout</code>; <code>frpx-client nathole</code> prints help and exits 0, while usage errors exit 1. Percent-encoded DELETE paths still pass the CSRF check; HEAD on API routes returns 405 and an unknown <code>/api/v2/*</code> path returns plain-text 404.</p>
`;

/* ======================== Library ======================== */
PAGES_EN['library'] = `
<h1>Use as a library</h1>
<p class="lead">Skip the tunnel service and use only the protocol, config or crypto implementation.</p>

<h2>The three crates</h2>
<div class="table-wrap">
<table>
<thead><tr><th>crate</th><th>Purpose</th></tr></thead>
<tbody>
<tr><td><code>frpx-common</code></td><td><strong>Protocol, config, crypto, ACL, logging</strong>, usable as a library</td></tr>
<tr><td><code>frpx-server</code></td><td>Server executable</td></tr>
<tr><td><code>frpx-client</code></td><td>Client executable</td></tr>
</tbody>
</table>
</div>

<h2>Installation</h2>
<p>The <code>frpx-*</code> crates are not yet published on crates.io. The dependency below becomes available after publication; until then, download binaries from <a href="https://github.com/kenvix/FrpX/releases" target="_blank" rel="noopener">Releases</a>.</p>
<pre><code>[dependencies]
frpx-common = "1.4"</code></pre>

<h2>Module guide</h2>
<div class="table-wrap">
<table>
<thead><tr><th>Need</th><th>Module</th></tr></thead>
<tbody>
<tr><td>Read and write frp TOML configs, including key-name compatibility</td><td><code>config</code> and <code>frp_config</code></td></tr>
<tr><td>Parse legacy <code>frpc.ini</code> and <code>frps.ini</code></td><td><code>frp_legacy</code></td></tr>
<tr><td>Build your own frp client or server</td><td><code>frp</code> and <code>frp::msg</code></td></tr>
<tr><td>Crypto only</td><td><code>frp::crypto</code>, <code>frp::v1</code>, <code>frp::tls</code></td></tr>
<tr><td>HTTP request parsing and forwarding, no web framework</td><td><code>http1</code> and <code>http_relay</code></td></tr>
<tr><td>IP allow and deny lists, RBAC, audit</td><td><code>security</code></td></tr>
<tr><td>Daily rotating logs</td><td><code>logfile</code></td></tr>
<tr><td>PROXY protocol v1 and v2</td><td><code>proxy_protocol</code></td></tr>
<tr><td>KCP, QUIC and WebSocket transports</td><td><code>frp::kcp</code>, <code>frp::quic</code>, <code>ws</code></td></tr>
<tr><td>VirtualNet (TUN device)</td><td><code>vnet</code></td></tr>
</tbody>
</table>
</div>

<h2>Example: parse an frps config</h2>
<pre><code>use frpx_common::config::ServerConfig;

let cfg: ServerConfig = toml::from_str(r#"
    bind_port = 7000
    [auth]
    token = "secret"
"#).unwrap();

assert_eq!(cfg.bind_port, Some(7000));   // note: Option&lt;u16&gt;
assert_eq!(cfg.effective_auth().token, "secret");</code></pre>

<div class="callout">
<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><path d="M12 16v-4M12 8h.01"/></svg>
<div>
<strong>Field names are snake_case</strong>
<p><code>ServerConfig</code> uses <code>bind_port</code>, not the official <code>bindPort</code>. The latter is handled by the <code>frp_config</code> compatibility layer.</p>
</div>
</div>

<h2>Example: v1 key derivation, byte-identical to the official one</h2>
<pre><code>use frpx_common::frp::v1::derive_key;

let key = derive_key(b"my-token");
assert_eq!(key.len(), 16);   // AES-128</code></pre>

<h2>Example: ACL evaluation</h2>
<pre><code>use frpx_common::security::AclConfig;

// A compiled ACL evaluates in a single pass
let acl = AclConfig {
    allow: vec!["10.0.0.0/8".into()],
    deny: vec![],
};
// see the security module docs for the full API</code></pre>

<h2>Security note</h2>
<p>This library faithfully implements the frp protocol and therefore preserves its historical designs, such as the v1 MD5 credential and 64 round PBKDF2. <strong>Prefer v2 for new code.</strong> See <a href="#/security-model">Security model</a>.</p>

<h2>Links</h2>
<ul>
<li><a href="https://crates.io/crates/frpx-common" target="_blank" rel="noopener">crates.io</a> (available after publication)</li>
<li><a href="https://docs.rs/frpx-common" target="_blank" rel="noopener">docs.rs</a> for the full API reference (available after publication)</li>
</ul>
`;

/* ======================== frp interoperability ======================== */
PAGES_EN['compat'] = `
<h1>frp interoperability</h1>
<p class="lead">This is the reason the project exists. Every design trade-off orbits it.</p>

<h2>Tested matrix</h2>
<div class="table-wrap">
<table>
<thead><tr><th>Combination</th><th>Status</th><th>Notes</th></tr></thead>
<tbody>
<tr><td>Official frpc to FrpX frps</td><td>works</td><td>v1 by default, no config change needed</td></tr>
<tr><td>FrpX frpc to official frps</td><td>works</td><td>Key names mirror frp</td></tr>
<tr><td>FrpX on both ends</td><td>works</td><td>Optionally v2 with strong encryption</td></tr>
</tbody>
</table>
</div>
<p>Baseline: official frp <strong>0.72.1</strong>.</p>

<h2>Key name mapping</h2>
<p>FrpX's <code>ServerConfig</code> and <code>ClientConfig</code> use snake_case while the official configs use camelCase. A compatibility layer bridges the two:</p>
<div class="table-wrap">
<table>
<thead><tr><th>Official frp</th><th>FrpX native</th></tr></thead>
<tbody>
<tr><td><code>bindPort</code></td><td><code>bind_port</code></td></tr>
<tr><td><code>serverAddr</code></td><td><code>server_addr</code></td></tr>
<tr><td><code>localIP</code></td><td><code>local_ip</code></td></tr>
<tr><td><code>customDomains</code></td><td><code>custom_domains</code></td></tr>
</tbody>
</table>
</div>
<p>Config files accept both spellings through the <code>frp_config</code> layer; the library API is snake_case only.</p>

<h2>Legacy INI configs</h2>
<p><code>frpc.ini</code> and <code>frps.ini</code> are read directly by the <code>frp_legacy</code> module.</p>

<h2>Designs kept for interoperability</h2>
<p>These come up repeatedly during security audits but <strong>cannot change without breaking compatibility</strong>:</p>
<div class="table-wrap">
<table>
<thead><tr><th>Item</th><th>Why it stays</th></tr></thead>
<tbody>
<tr><td>v1 uses MD5 for the credential</td><td>It is the frp wire format</td></tr>
<tr><td>v1 uses 64 round PBKDF2-HMAC-SHA1</td><td>Fixed by official <code>golib v0.8.2</code>; the master branch changed the salt, and following master breaks official compatibility</td></tr>
<tr><td>v1 uses AES-128-CFB</td><td>Same reason</td></tr>
<tr><td>Client does not verify the server certificate by default</td><td>The official frpc is <code>InsecureSkipVerify</code></td></tr>
<tr><td><code>-v</code> prints <code>0.72.1</code></td><td>Admin panels judge the peer by version string</td></tr>
</tbody>
</table>
</div>

<h2>Version negotiation</h2>
<p>The server needs <strong>no version configuration</strong>. It detects v1 or v2 from the first byte and serves both on the same port.</p>

<h2>Not supported, and known differences</h2>
<div class="callout warn">
<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M10.29 3.86 1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/><path d="M12 9v4M12 17h.01"/></svg>
<div>
<strong>Honest differences</strong>
<ul>
<li><strong>Port knocking is an NLink feature.</strong> FrpX servers and clients implement it (the client sends the 33-byte sequence periodically when <code>knock_secret</code> is set, for explicit TCP <code>remotePort</code> only); official frp does not understand it.</li>
<li><strong>Mixed xtcp versions</strong> fall back to stcp relay automatically. It works, it just never goes direct.</li>
<li><strong><code>TYPE_SERVER_CMD</code> (100 and 101) is a private extension.</strong> With an official frpc the capability stays off, and the dashboard reports an error rather than hanging until timeout.</li>
</ul>
</div>
</div>
`;

<!-- BEGIN nlink (generated from docs/nlink.en.md, do not edit) -->
PAGES_EN['nlink'] = `
<h1>NLink v1: the FrpX extension protocol</h1>
<p class="lead">NLink is an extension layer that FrpX defines on top of the standard frp wire protocol. It carries capabilities that the standard protocol has no place to express. It shares the same connection as v1 and v2: it does not change the fields, ordering, or semantics of standard frames, and it does not require the peer to implement it.</p>
<div class="callout">
  <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><path d="M12 16v-4M12 8h.01"/></svg>
  <div>
    <strong>Status: available since v0.7.4, disabled by default</strong>
    <p>Every capability is implemented and covered by the 24 end-to-end cases in <code>server/tests/nlink_e2e.rs</code>. Both the server and the client must set <code>[nlink] enable = true</code> explicitly. When disabled, behaviour is identical to 0.6.x.</p>
  </div>
</div>
<h2>Scope</h2>
<p>NLink addresses one class of problem only: the requirement is legitimate, but the standard frp protocol has no place to carry it. The clearest example is connection migration, which requires a connection identifier at the transport layer. Standard frp stacks yamux over TCP/TLS, so that position does not exist.</p>
<p>The boundary is therefore fixed:</p>
<ul>
<li>no standard frame field changes meaning;</li>
<li>the standard handshake keeps its exact shape;</li>
<li>if either side does not advertise a capability, behaviour falls back to the standard protocol;</li>
<li>when disabled, the cost is zero and the code is not compiled in.</li>
</ul>
<h2>Version detection</h2>
<p>WebSocket / HTTP Upgrade <code>GET</code> request lines are sniffed first on the main port. Other connections first compare the full 8-byte NLink preamble <code>FRPXLNK1</code>; when it matches, those 8 bytes are consumed and the following bytes identify the official protocol:</p>
<div class="table-wrap">
<table>
<thead><tr>
<th>Test</th>
<th>Verdict</th>
<th>Notes</th>
</tr></thead>
<tbody>
<tr>
<td>full 8-byte <code>FRPXLNK1</code></td>
<td><strong>NLink preamble</strong></td>
<td>consumed before identifying the official handshake below</td>
</tr>
<tr>
<td><code>0x46</code> (<code>F</code>)</td>
<td><strong>v2</strong></td>
<td>magic <code>FRP\\0\\x02\\r\\n</code></td>
</tr>
<tr>
<td><code>0x16</code></td>
<td><strong>v1 over TLS</strong></td>
<td>first byte of a TLS ClientHello</td>
</tr>
<tr>
<td>anything else</td>
<td><strong>v1 plaintext</strong></td>
<td>parsed as <code>[1 byte type][8 byte big-endian length][JSON]</code></td>
</tr>
</tbody>
</table>
</div>
<p>The 8-byte NLink preamble does not collide with any standard frp handshake prefix. After it, official v1/v2 are still distinguished by the first byte / magic above (v1 JSON starts with <code>{</code>, TLS starts with <code>0x16</code>). Detection involves no heuristic.</p>
<p>The probe always reads <strong>8 bytes</strong> (<code>max(NLink magic, v2 magic)</code>). An earlier implementation filled only 7 bytes (the v2 magic length) and then sliced to 8, so a client that sent 7 bytes and stopped could trigger an out-of-bounds panic. That bug is fixed and covered by the regression test <code>首帧不足时_detect_version_报错而不是_panic</code>.</p>
<h2>Handshake and capability negotiation</h2>
<p>The capability declaration rides in front of the first standard message, and the result rides back on the <code>LoginResp</code> that would be sent anyway. No additional round trip is introduced:</p>
<pre class="code-block"><code class="language-text">frpc                                             frps
 │                                                │
 ├─ [8]  FRPXLNK1      magic                      │
 ├─ [1]  ver = 1       extension version          │
 ├─ [8]  caps          capability bitmap (u64 BE) │
 ├─ [16] session_id    process-level connection id│
 ├─ [8]  trace_id      end-to-end trace           │
 ├─ standard v1/v2 handshake ───────────────────▶ │
 │                                                ├─ parse preamble
 │                                                ├─ result =
 │                                                │    compiled ∩ peer caps
 │                             ◀───────────────── ┤    ∩ runtime allowed
 │  LoginResp { _nlink: { caps, session, ... } }   │
 │                                                │
 ├─ later extension frames (same stream, same ciphertext) │</code></pre>
<p>The negotiated result defines this connection for its whole lifetime and never changes mid-session. Unknown capability bits are ignored, which is the precondition for forward compatibility.</p>
<h2>Extension frame format</h2>
<p>Extension frames use versioned TLVs with self-describing lengths, so unknown content can be skipped safely:</p>
<pre class="code-block"><code class="language-text">u8   version    extension frame version (currently 1)
u8   kind       frame kind
u16  flags      reserved, must be 0
TLV*            each: u16 tag + u32 len + len bytes</code></pre>
<p>Carrier positions:</p>
<ul>
<li>v2: dedicated frame type <code>0x4E</code>;</li>
<li>v1: dedicated message type byte <code>0x7F</code>.</li>
</ul>
<p>Neither value is used by the official implementation up to v0.72.1 (official v1 type bytes are all printable ASCII), so no numbering conflict exists.</p>
<p>A peer that does not recognise a <code>kind</code> or <code>tag</code> must skip it rather than fail. Failing would break forward compatibility.</p>
<h2>Capabilities and carriers</h2>
<div class="table-wrap">
<table>
<thead><tr>
<th>Capability</th>
<th>Carrier</th>
<th>Notes</th>
</tr></thead>
<tbody>
<tr>
<td>Native QUIC transport and connection migration</td>
<td>separate ALPN <code>frpx-nlink</code></td>
<td>bucketed apart from standard frp <code>frp</code>; both can share one UDP port</td>
</tr>
<tr>
<td>Multiplexing</td>
<td>QUIC streams</td>
<td>one QUIC connection carries several tunnels, free of TCP head-of-line blocking</td>
</tr>
<tr>
<td>Session resume</td>
<td><code>session_id</code> + one-time token + server-side table</td>
<td>keeps entries for <code>resume_ttl</code> seconds (default 30), restoring listeners, ports, vhosts and visitors</td>
</tr>
<tr>
<td>ResumeCommit v2 encoding</td>
<td><code>TAG_COMMIT_NAMES_V2</code>, negotiated via the <code>resume-commit-v2</code> capability</td>
<td>length-prefixed and unambiguous; sent only when the server echoes the bit, with a safe legacy fallback for old servers</td>
</tr>
<tr>
<td>Enforced resume tokens</td>
<td><code>TAG_RESUME_TOKEN</code> + <code>TAG_SESSION</code>, negotiated via the <code>resume-token</code> capability</td>
<td>declared automatically with <code>resume</code>; after negotiation login / resume always issues a token and resume must present it; on a session-id conflict the server re-rolls the id and returns it in <code>ResumeResp</code>; old clients without a pending token keep the legacy fallback</td>
</tr>
<tr>
<td>Zero-trust identity</td>
<td><code>NewWorkConn._nlink</code> token</td>
<td>form <code>v1.&lt;exp&gt;.&lt;hmac&gt;</code>, bound to <code>run_id + user + expiry</code></td>
</tr>
<tr>
<td>Fine-grained rate limiting</td>
<td>bridge token bucket</td>
<td>per user × proxy, burst-friendly; relay chunks shrink automatically at low rates</td>
</tr>
<tr>
<td>Port knocking</td>
<td>33-byte data-plane sequence</td>
<td>the port stays invisible until a correct knock grants a temporary per-IP allowance</td>
</tr>
<tr>
<td>Batched work connections</td>
<td><code>BatchReq</code> frame</td>
<td>one frame obtains N connections instead of N <code>StartWorkConn</code> round trips</td>
</tr>
<tr>
<td>End-to-end trace</td>
<td><code>trace_id</code></td>
<td>shared by the control connection and the data plane</td>
</tr>
</tbody>
</table>
</div>
<p>The XTCP mixed-version direct-connect policy, together with the bidirectional compatibility boundary cases, has also landed; see the compatibility matrix below.</p>
<h2>Session resume</h2>
<h3>What is preserved</h3>
<p>Resume preserves the session identity, listeners, ports, vhosts and visitors — not merely a list of names. A reconnect succeeds only when the <code>session_id</code> and the server-issued one-time token are both valid.</p>
<h3>Proxy reconciliation</h3>
<p>A client may change its configuration while disconnected. After a successful resume it must report the proxies that still exist, and the server reclaims everything not mentioned. The frame is <code>ResumeCommit</code>, which supports two list encodings:</p>
<ul>
<li><strong>legacy</strong>: names in <code>TAG_DETAIL</code> separated by <code>\\n</code>. Names must be non-empty, contain no <code>\\n</code> / <code>\\r</code>, fit inside one chunk budget, and have no leading or trailing whitespace (0.7.10 old servers <code>trim</code> every name).</li>
<li><strong>v2</strong>: the length-prefixed list in <code>TAG_COMMIT_NAMES_V2</code> (magic <code>FRPXCMT2</code>, count, then <code>u32</code> length + bytes per name). It carries names containing newlines / carriage returns, leading or trailing whitespace, empty names, or oversized names losslessly; names may span chunks and are reassembled by the server.</li>
</ul>
<p>The sender uses v2 only when the server echoed the <code>resume-commit-v2</code> capability bit (<code>CAP_RESUME_COMMIT_V2</code>; declared automatically whenever <code>resume</code> is enabled, no separate setting needed) in <code>LoginResp._nlink.caps</code>; ordinary lists always stay on legacy regardless of negotiation. A 0.7.10 / 0.7.11 server does not know the new tag and reads only <code>TAG_DETAIL</code>; when that is missing it sees an empty list and closes every proxy in the session. Therefore, when the list contains any name legacy cannot represent safely and v2 was not negotiated, the client <strong>skips reconciliation entirely</strong>: it sends no frame, so the old server conservatively keeps all old proxies until its grace period / <code>resume_ttl</code> reclaims them instead of tearing down live proxies. Ordinary lists still reconcile immediately over legacy on old servers.</p>
<p>For compatibility with 0.7.11 clients (which do not advertise the bit yet but already send v2 for special names), the current server <strong>accepts both encodings</strong> and does not reject v2 merely because it was not negotiated.</p>
<h3>Automatic chunking</h3>
<p>A single frame is capped at 8192 bytes. With many proxies the list does not fit, so implementations before 0.7.2 could only refuse to send and log it, silently downgrading "reclaim deleted proxies immediately" to a 10-second grace period.</p>
<p>The client now chunks automatically: each chunk carries <code>TAG_CHUNK</code> (index) and <code>TAG_CHUNKS</code> (total), and the server settles only once all chunks have arrived.</p>
<ul>
<li>a single chunk carries no chunk markers, so the wire format matches 0.7.1 exactly;</li>
<li>legacy chunks are cut on proxy-name boundaries and never split a name;</li>
<li>v2 splits the length-prefixed payload on byte boundaries, so a name may span chunks and is decoded after the server reassembles them;</li>
<li>out-of-order arrival reassembles correctly, duplicates are not double-counted, and a new round resets old state.</li>
</ul>
<h3>Limits</h3>
<div class="table-wrap">
<table>
<thead><tr>
<th>Limit</th>
<th>Value</th>
<th>Notes</th>
</tr></thead>
<tbody>
<tr>
<td>Total list bytes</td>
<td>8 MiB</td>
<td>about 200,000 names at 40 bytes each, far beyond what a single node realistically serves</td>
</tr>
<tr>
<td>Chunk count</td>
<td>derived from the byte budget (about 1100)</td>
<td><code>TAG_CHUNKS</code> is u16 and cannot overflow</td>
</tr>
</tbody>
</table>
</div>
<p>Both limits are defensive: without them a client could keep sending chunks and force unbounded memory allocation, or claim a huge chunk count and never finish. Exceeding the budget is rejected with a warn log and does not affect the session itself.</p>
<h2>Authentication boundary of resume</h2>
<p>A resume must present a <strong>one-time token issued by the server</strong>; holding only the <code>session_id</code> is no longer sufficient.</p>
<p>The token has the form <code>r1.&lt;exp&gt;.&lt;nonce&gt;.&lt;sig&gt;</code>, uses HMAC-SHA256, and is bound to <code>session + user + client_id + expiry + random nonce</code>. The random nonce makes tokens issued repeatedly for the same session distinct. The token is registered in a pending table and <strong>is invalidated on first use</strong>; verification and deletion happen in one step to avoid a race.</p>
<p>Token enforcement is gated by the <code>resume-token</code> sub-capability (declared and negotiated automatically when <code>resume</code> is enabled). A client that negotiated it must present <code>TAG_RESUME_TOKEN</code> to resume; even if the pending table temporarily has no entry, the server does not fall back to identifier-only (<code>session_id + user + client_id</code>) validation. Old clients that did not advertise the bit never receive a token and may use the legacy fallback only while <strong>the session has no pending token</strong>. As soon as a pending token exists for the session, omitting the capability bit or the token is rejected, so “I look like an old client” cannot downgrade a token-protected session.</p>
<p>The server returns the session id it actually bound to in <code>ResumeResp</code> via <code>TAG_SESSION</code>. When the id supplied by the client is still held by another online / suspended session or pending token, the server re-rolls a random id and issues a token for that new id only — never for someone else's session. The client updates the id used in its next preamble accordingly. A tokenless resume attempt does not take or reclaim a suspended session that still has a pending token, so the real client can still return with its token afterwards.</p>
<p>The token is delivered in <code>ResumeResp</code> at login time. At the moment the connection drops, nothing can be sent any more, so it must be provided in advance.</p>
<p>One boundary still requires the operator's judgement: with <code>transport.tls.force = false</code> (the default), an observer on the path can steal the token and consume it first. The real client then fails to resume and raises an alert — detectable, but not preventable.</p>
<p>Mitigations:</p>
<ul>
<li>the server logs a warning at startup when resume is enabled without forced TLS;</li>
<li>this document records the boundary;</li>
<li><strong>production deployments should enable <code>transport.tls.force = true</code></strong> so the token itself travels inside the encrypted channel.</li>
</ul>
<h2>Enabling it</h2>
<pre class="code-block"><code class="language-toml"># frps
[nlink]
enable = true
# features = ["quic", "resume", "trace"]   # empty = no capability enabled (no preamble sent)
quic_listen = "0.0.0.0:7000"               # empty = no QUIC listener
resume_ttl = 30                            # resume retention in seconds</code></pre>
<pre class="code-block"><code class="language-toml"># frpc
[nlink]
enable = true
resume = true      # resume with the same connection id after a drop
quic = true        # connect to the server over QUIC (requires quic_listen)
# batch_work_conn = 4   # requested batch size; capped by the server's value (0 = server default)
# knock_secret = "shared knock secret"   # periodically knock explicit TCP remotePorts</code></pre>
<p><code>features = []</code> no longer implicitly enables <code>trace</code>: with no active capability the client sends no preamble. <code>batch_work_conn</code> is sent in the preamble only when both sides negotiate batch-work support; the effective batch is <code>min(client request, server batch_work_conn)</code>, and a server value of 0 disables batching. When <code>knock_secret</code> is set, the built-in client knocker periodically sends the 33-byte sequence to every explicitly configured TCP <code>remotePort</code>; auto-assigned ports are not supported, and the visitor must share the source IP seen by the server.</p>
<p>Official frpc / frps do not recognise the preamble and will treat the first byte as a v1 message header, then fail. The client catches that failure, falls back to standard mode, retries exactly once, logs one warning, and the tunnel keeps working.</p>
<h2>P2P hole punching: six NatHole combinations</h2>
<p>The server implements the complete behaviour selection of the official <code>pkg/nathole/{classify,analysis}.go</code>, with modes 0–4 all present rather than only EasyNAT mode 0.</p>
<p>The decision uses three counters describing both NATs: <code>easyCount</code>, <code>hardCount</code>, and <code>portsChangedRegularCount</code>.</p>
<div class="table-wrap">
<table>
<thead><tr>
<th>Condition</th>
<th>Preferred mode</th>
<th>Meaning</th>
</tr></thead>
<tbody>
<tr>
<td>both EasyNAT</td>
<td>mode 0</td>
<td>stable mapping; send directly</td>
</tr>
<tr>
<td>one HardNAT, regular port changes</td>
<td>mode 1</td>
<td>predict and scan a port range</td>
</tr>
<tr>
<td>one HardNAT, irregular ports</td>
<td>mode 2</td>
<td>TTL control plus repeated rounds</td>
</tr>
<tr>
<td>both HardNAT, both regular</td>
<td>mode 3</td>
<td>two-sided prediction plus random listening ports</td>
</tr>
<tr>
<td>both HardNAT, one regular</td>
<td>mode 4</td>
<td>one-sided prediction plus random listening ports</td>
</tr>
<tr>
<td>both HardNAT, both irregular</td>
<td>mode 0 (score 1)</td>
<td>hardest case; still attempted as mode 0</td>
</tr>
</tbody>
</table>
</div>
<p>Each behaviour table is ranked by historical success: resume and retry prefer a previously successful mode and index, a success adds 2 points (capped at 10), and the client reports results via <code>NatHoleReport</code>.</p>
<p>The tables ship with parameters <code>portsRangeNumber</code>, <code>portsRandomNumber</code>, <code>listenRandomPorts</code>, <code>ttl</code>, <code>sendDelayMs</code>, <code>readTimeoutMs</code>, and all STUN candidates in <code>candidateAddrs</code>.</p>
<p>These are protocol-level capabilities. Whether punching succeeds ultimately depends on the two NAT devices. When a HardNAT case fails, <code>fallbackTo</code> returns to relaying — a designed degradation path, not a defect.</p>
<h2>Compatibility with official frp</h2>
<div class="table-wrap">
<table>
<thead><tr>
<th>Feature</th>
<th>FrpX × FrpX</th>
<th>FrpX × official frp</th>
<th>official × official</th>
</tr></thead>
<tbody>
<tr>
<td>QUIC transport / migration</td>
<td>supported</td>
<td>falls back to TCP</td>
<td>unsupported</td>
</tr>
<tr>
<td>Session resume</td>
<td>supported</td>
<td>reconnect from scratch</td>
<td>unsupported</td>
</tr>
<tr>
<td>Zero-trust identity</td>
<td>supported</td>
<td>not enabled (token absent)</td>
<td>unsupported</td>
</tr>
<tr>
<td>Fine-grained rate limiting</td>
<td>supported</td>
<td>not enabled</td>
<td>unsupported</td>
</tr>
<tr>
<td>Batched work connections</td>
<td>supported</td>
<td>one per connection</td>
<td>unsupported</td>
</tr>
<tr>
<td>Port knocking</td>
<td>supported</td>
<td>unsupported</td>
<td>unsupported</td>
</tr>
<tr>
<td>End-to-end trace</td>
<td>supported</td>
<td>not enabled</td>
<td>unsupported</td>
</tr>
<tr>
<td>XTCP mixed-version direct</td>
<td>supported</td>
<td>requires explicit policy</td>
<td>official behaviour</td>
</tr>
</tbody>
</table>
</div>
<p>Every interaction with official frp lands on "not enabled" and does not affect connectivity. The only special case is the preamble: an official frps treats it as a v1 message header and fails, after which the client falls back to standard mode and retries once.</p>
<p>When mixed with an older FrpX server (0.7.10 / 0.7.11), the <code>resume-commit-v2</code> bit is never echoed. The new client still sends legacy <code>TAG_DETAIL</code> for ordinary lists; for lists containing <code>\\n</code> / <code>\\r</code>, leading or trailing whitespace, empty names or oversized names it skips that reconciliation, preserving the old proxies instead of letting the old server misread an empty list and close all of them.</p>
<h2>Design constraints</h2>
<p>The five rules below are hard requirements. A change that violates one is not merged; they are what makes this extension safe to enable.</p>
<h3>1. Negotiation at handshake time</h3>
<p>Both sides must advertise; if either side is missing, behaviour falls back to standard frp. The negotiated result governs the whole connection and never changes afterwards. Capabilities are expressed as a bitmap plus a version, and unknown bits are ignored.</p>
<h3>2. Versioned TLV in a separate namespace</h3>
<p>Extension frames live in their own namespace and never change standard frame semantics. Fields, ordering, and meaning stay untouched. An unrecognised TLV must be skipped rather than rejected, and self-describing lengths make skipping safe.</p>
<h3>3. Two layers of switches, zero cost when off</h3>
<p>A compile-time <code>nlink</code> feature (on by default) plus a runtime <code>[nlink] enable</code> (false by default).</p>
<p>With <code>--no-default-features</code>, the <code>_nlink</code> key is <strong>absent</strong> from <code>LoginResp</code> and <code>NewWorkConn</code>, so packets are byte-identical to 0.6.x. This was verified: such a build has no nlink in <code>cargo tree --no-default-features</code>.</p>
<h3>4. Dual-stack coexistence</h3>
<p>On the same port, the NLink preamble, the v2 magic and the v1 <code>{</code> first byte never overlap; WebSocket / HTTP Upgrade <code>GET</code> request lines are sniffed first. If the extension handshake fails, the client falls back transparently.</p>
<h3>5. Testability</h3>
<p>Every row of the compatibility matrix has a matching end-to-end case. There are 24 NLink cases covering resume, identity, knocking, rate limiting, QUIC, gating, and old-client fallback. The matrix itself is checked by a test: a case-name mismatch fails CI.</p>
<h2>Explicitly out of scope</h2>
<div class="table-wrap">
<table>
<thead><tr>
<th>Idea</th>
<th>Why it is rejected</th>
</tr></thead>
<tbody>
<tr>
<td>Change the meaning of standard frame fields</td>
<td>breaks compatibility with official implementations; violates constraint 2</td>
</tr>
<tr>
<td>Enable the extension by default</td>
<td>unacceptable risk; violates constraint 3</td>
</tr>
<tr>
<td>Emulate connection migration above yamux</td>
<td>semantically wrong: migration must happen at the transport layer, and an emulation solves nothing</td>
</tr>
<tr>
<td>Make authentication per-frame instead of per-connection</td>
<td>incompatible with peers that do not support it; belongs in an optional extension</td>
</tr>
<tr>
<td>Invent new compression or cipher algorithms</td>
<td><code>useCompression</code> and <code>useEncryption</code> already match the official implementation byte for byte; new algorithms only break interoperability</td>
</tr>
</tbody>
</table>
</div>
`;
<!-- END nlink -->

/* ======================== Performance & I/O ======================== */
PAGES_EN['performance'] = `
<h1>Performance &amp; I/O model</h1>
<p class="lead">Every number comes from a measurement and is tied to a host, a load and build options. None is a WAN guarantee or a CI gate.</p>

<h2>Memory: 3.5 MB is a bare server</h2>
<p>Round 11 measured HEAD <code>493e35d</code> release builds with <code>scripts/bench_mem.py</code> on one Windows 11 + WSL2 Ubuntu 22.04 host (AMD Ryzen 9 7945HX, 32 logical CPUs; median VmRSS):</p>
<div class="table-wrap">
<table>
<thead><tr><th>Scenario</th><th>frpx-server</th><th>official frps 0.72.1</th><th>Ratio</th></tr></thead>
<tbody>
<tr><td>Bare (no client)</td><td>3,528 KiB (3.45 MiB)</td><td>18,012 KiB (17.6 MiB)</td><td>5.1×</td></tr>
<tr><td>Client logged in, 0 tunnels (32 logical CPUs)</td><td>4,704 KiB</td><td>19,168 KiB</td><td>4.1×</td></tr>
<tr><td>100 tunnels (32 logical CPUs)</td><td>11,748 KiB (11.5 MiB)</td><td>24,892 KiB (24.3 MiB)</td><td>2.1×</td></tr>
<tr><td>100 tunnels (pinned to 4 CPUs)</td><td>7,620 KiB (7.4 MiB)</td><td>21,696 KiB (21.2 MiB)</td><td>2.8×</td></tr>
<tr><td>1000 tunnels (pinned to 4 CPUs, one sample)</td><td>8,032 KiB</td><td>33,320 KiB (32.5 MiB)</td><td>4.1×</td></tr>
</tbody>
</table>
</div>
<p>The official arm is official <code>frps 0.72.1</code> + <code>frpx-client</code>. That script closes each probe connection before reading RSS, so these numbers exclude active transfers. In a separate 10→100 active-relay test, FrpX added 224–244 KiB RSS per relay (official 206–219 KiB). The old 28.8–31.8 MB figure is close to official 0.72.1 at 1000 tunnels (32.5 MiB); on this host the gap is 2.1–5.1×, not an order of magnitude. Round 12 re-ran the same script on a newer build (WSL2): bare 3,504 KiB, 100 tunnels 11,176 KiB (32 logical CPUs) / 7,132 KiB (4 CPUs), 0 tunnels 4,752 / 4,300 KiB — same magnitudes (ratios 2.3–5.2×; N=1000 and active-relay rows were not re-run).</p>

<h2>Throughput: loopback baseline</h2>
<p><code>scripts/bench_relay.py</code> measures end-to-end goodput of one TCP proxy (Python peer/backend, loopback, timer covers the transfer only). The round-11 4-CPU WSL2 audit (default tcpMux, 256 MiB): FrpX median 87.8 MiB/s, official 0.72.1 85.3 MiB/s (3 runs each); round 12 did not re-run this cell. That is a same-host baseline only.</p>
<p>On this Windows 11 host (32 logical CPUs, 128 MiB, one stream, MiB/s), the round-11 single batch was 59.2 / 54.8 / 69.8 / 69.2 (tcpMux on) and 46.0 / 54.2 / 63.5 / 62.7 (off). Round 12 re-ran the same prebuilt binaries and added four interleaved rounds (profile order rotated); pooling round 11 + rerun + interleaved gives 10 samples per profile (6 for official). Pooled medians:</p>
<div class="table-wrap">
<table>
<thead><tr><th>Mode</th><th>z+LTO</th><th>package opt 3</th><th>global opt 3</th><th>official 0.72.1*</th></tr></thead>
<tbody>
<tr><td>Encrypted, tcpMux on</td><td>56.37</td><td>54.88</td><td>61.34</td><td>69.09</td></tr>
<tr><td>Encrypted, tcpMux off</td><td>54.64</td><td>53.47</td><td>63.72</td><td>68.51</td></tr>
</tbody>
</table>
</div>
<p>* Official column: pooled n=6 medians (round 11: 69.15 / 62.72; round 12: 56.10 / 72.94). In the same-round <code>--official-bin-dir</code> runs the FrpX arm was package 3 (pooled 57.23 / 55.89). The official arm is noisy — from one batch to the next tcpMux-on moved 69.2→56.1 and tcpMux-off 62.7→72.9; plain mode was wider still (official plain tcpMux-on: 60.9–115.9 in round 11, 54.0–128.2 in round 12). Do not quote a single official value as a precise baseline.</p>
<p>On pooled 10-sample medians, <strong>package 3 vs z is −2.6% (tcpMux on) / −2.2% (off)</strong> — within noise on v1 encrypted E2E (round-12 rerun: 52.7 vs 55.6 off and 58.5 vs 56.6 on; four interleaved rounds: +3.2% on / −3.6% off). <strong>Global 3 vs z is +8.8% / +16.6%</strong> (rerun: +8.9% on / +27.3% off) — consistently positive, but not the 18–38% quoted from the round-11 single batch. Against a fresh <code>493e35d</code> rebuild (49.7 / 38.0 MiB/s), pooled current z (56.4 / 54.6) is +13.4% / +43.9%; the literal 59.2 / 46.0 is one noisy batch. Pooled official is still faster on encrypted loopback (69.09 / 68.51 vs FrpX package 3 at 57.23 / 55.89, ~21–23%), but no longer ~2×.</p>
<p>The round-11 plain-mode numbers also need their raw data: the <code>pkg3-plain-mux</code> batch was [44.63, 40.46, 73.83] (median 44.63; two of the three samples are below 45), not a one-off outlier. The 70.9 value was the <em>FrpX</em> arm of a separate <code>official-plain-mux</code> batch (FrpX 70.89, official 94.19); the 44.6 batch had no same-round official run. Round 12 measured <code>pkg3-plain-mux</code> at a median of 82.35 (80.5–97.5), so 44.6 is not representative. Plain single-batch spreads were huge (<code>z</code> plain tcpMux-on 28.5–75.5; official plain tcpMux-on 54.0–128.2, a 137% spread): treat sub-20% differences from one batch as noise and prefer pooled/interleaved runs with min–max.</p>

<h2>Release profile: z by default, opt 3 for hot crates</h2>
<p>Global <code>opt-level=3</code> grows frpx-server / frpx-client by 60.0% / 47.9% (5,770,752→9,232,384 B, 4,595,200→6,797,312 B). Round 12 re-ran the in-memory probes (two sequential runs, same binaries) after round 11: the robust package-3 win is AES-GCM, not v1 E2E. <code>AeadWriter::seal</code> rose 236→596–621 MiB/s (~2.5–2.6×) and raw AES-256-GCM 273→393–409 MiB/s (+47%); v1 CFB on package 3 was 529–532 MiB/s vs z 480–507 (about +6%), so round 11's “CFB lower than z” was one-run noise. <code>ProxyStream</code> +10% for package 3 did not reproduce: rerun write was +3–7% and read was slightly below z (474.6–485.9 vs 491.8–493.2). Global 3 reached raw AES-256-GCM 2020–2024 MiB/s, <code>AeadWriter::seal</code> 768–838 and v1 CFB 671–676 MiB/s (~1.3–1.4× z).</p>
<p>The E2E script only runs v1 (CFB): <code>scripts/bench_relay.py</code> has no <code>--protocol v2</code> and the AES-GCM path was never measured end-to-end. On v1 E2E, package 3 is within noise of z (−2.6% / −2.2% pooled, see above) and global 3 is +8.8% / +16.6%. <code>Cargo.toml</code> keeps <code>opt-level="z"</code> as the default and overrides only <code>frpx-common</code> + the crypto dependencies (+9.5% / +11.6% size) on the strength of the AEAD microbench; if encrypted throughput matters more, switch the default to 3: v1 encrypted loopback rises ~+9–17% over z (pooled; one rerun batch +8.9% / +27.3%) and raw GCM ~7.3–7.5×, at +48–60% size.</p>

<h2>I/O model</h2>
<ul>
<li><strong>Linux sockets (default)</strong>: Tokio → mio epoll; no tokio_unstable and no Tokio io-uring feature.</li>
<li><strong>Windows sockets</strong>: Tokio → mio IOCP-backed readiness, not a project-owned IOCP and no overlapped <code>WSARecv</code>/<code>WSASend</code>.</li>
<li><strong>Optional Linux io_uring raw-TCP backend (default off)</strong>: <code>common/src/io_uring_relay.rs</code> (round 12, <code>71f4061</code>) uses <code>io-uring 0.7.17</code> with registered fixed buffers, <code>IORING_OP_READ_FIXED</code>/<code>WRITE_FIXED</code> and eventfd. It only engages when both ends are bare <code>TcpStream</code>s (consumed <code>PrefixedStream</code>/<code>BoxStream</code> wrappers allowed). Enable with <code>--features frpx-common/io-uring</code> and <code>FRPX_IO_URING=auto</code> (or <code>require</code>); unset/<code>off</code> keeps epoll. TLS/yamux/encryption/compression/throttling still use epoll. <code>auto</code> falls back to epoll only on ring setup failure; <code>FRPX_IO_URING_SPLICE=1</code> enables the optional splice path (fixed-buffer READ/WRITE otherwise). Verified end-to-end on WSL2 6.18 and fallback on WSL1 4.4. Round 29 (3e15eae) retest: default <code>tls_enable=true</code> + <code>tcp_mux=true</code> means work streams are wrapped and io_uring is unreachable in the default config; set both false on both ends to reach it. WSL2 medians: epoll 21.0 vs uring-fixed 17.9 vs uring-splice 21.3 MiB/s (no gain); release still builds without the feature, CI now compiles/tests the optional path.</li>
<li><strong>Linux TUN</strong>: <code>AsyncFd</code> with one read/write per packet (no io_uring, no batching); <strong>Windows Wintun</strong>: a blocking <code>WaitForMultipleObjectsEx</code> thread plus a bounded <code>mpsc</code> channel, not IOCP.</li>
<li><strong>Relay</strong>: default <code>copy_bidirectional_with_sizes</code> with 2 × 128 KiB heap buffers per active relay; the io_uring fixed-buffer backend is used only in the opt-in raw-TCP case above.</li>
</ul>
<p>Full numbers, variance and reproduction commands are in <code>QUALITY.md</code> (section “Performance benchmarks and I/O model”).</p>

<h2>Reproduce</h2>
<pre><code>python3 scripts/bench_mem.py --frpx-bin-dir target/release --tunnels 0,100 --repeat 3
python3 scripts/bench_relay.py --frpx-bin-dir target/release
python3 scripts/bench_relay.py --frpx-bin-dir target/release --official-bin-dir /path/to/frp_0.72.1
python3 scripts/bench_relay.py --frpx-bin-dir target/release --encrypt --no-tls --no-tcp-mux --mib 128 --repeat 3
# optional Linux io_uring raw-TCP backend (off by default)
cargo build --release -p frpx-server -p frpx-client --features frpx-common/io-uring
FRPX_IO_URING=auto ./target/release/frpx-server -c frps.toml
cargo run --release -p frpx-common --example io_uring_relay_bench --features io-uring -- --mib=256 --runs=5 --slots=2 --buf=131072</code></pre>
`;

/* ======================== Windows service (SCM) ======================== */
PAGES_EN['windows-service'] = `
<h1>Windows service (SCM)</h1>
<p class="lead"><code>frpx-server</code> and <code>frpx-client</code> can register themselves with the Windows Service Control Manager (SCM). An FrpX extension (official frp v0.72.1 has no built-in service installer), built in and Windows-only: Linux and macOS builds contain no SCM code and do not recognize <code>service</code>.</p>

<div class="callout warn">
<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M10.29 3.86 1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/><path d="M12 9v4M12 17h.01"/></svg>
<div>
<strong>Administrator rights are needed to install and control the service — but not to run it.</strong>
<p>Run <code>install</code>, <code>uninstall</code>, <code>start</code>, <code>stop</code>, <code>pause</code> and <code>continue</code> from an elevated PowerShell (accept the UAC prompt). The commands do not self-elevate. The installed service runs as <code>NT AUTHORITY\\NETWORK SERVICE</code>: no administrator token, no self-elevation, and not your interactive user. Do not switch it to LocalSystem unless you really need to.</p>
</div>
</div>

<h2>Install, inspect and control</h2>
<pre><code># Elevated PowerShell ("Run as administrator").
frpx-server service install --name frpx-server -c C:\\ProgramData\\frpx\\frps.toml
frpx-client service install --name frpx-client -c C:\\ProgramData\\frpx\\frpc.toml

frpx-server service status
Get-Service frpx-server
sc.exe query frpx-server          # STATE : 4 RUNNING / 7 PAUSED
sc.exe qc frpx-server             # binary path, start type, service account

frpx-server service start
frpx-server service pause
frpx-server service continue
frpx-server service stop

frpx-server service uninstall</code></pre>

<p><code>service install</code> requires both <code>--name</code> and <code>-c/--config</code>; there is no default name or config fallback for <code>install</code>. Every other action takes <code>--name</code>, defaulting to <code>frpx-server</code> / <code>frpx-client</code>. <code>status</code> is read-only; the other SCM actions need an elevated shell by default.</p>

<div class="callout">
<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><path d="M12 16v-4M12 8h.01"/></svg>
<div>
<strong>PowerShell's <code>sc</code> is not the SCM tool</strong>
<p>In PowerShell, plain <code>sc</code> is an alias for <code>Set-Content</code>. Use <code>sc.exe</code> (or run <code>sc</code> from <code>cmd.exe</code>). <code>Get-Service</code> and <code>sc.exe query</code> work without elevation.</p>
</div>
</div>

<h2>Actions and options</h2>
<div class="table-wrap">
<table>
<thead><tr><th>Action</th><th>Notes</th></tr></thead>
<tbody>
<tr><td><code>service install --name NAME -c PATH</code></td><td>Create the service. <code>--name</code> and <code>-c/--config</code> are required; <code>-c</code> must point to an existing file. Admin required.</td></tr>
<tr><td><code>service uninstall [--name NAME]</code></td><td>Remove the registration. Admin required.</td></tr>
<tr><td><code>service start</code> / <code>service stop</code></td><td>Start / stop through the SCM. On stop, the server drains in-flight work for up to 5 s (best effort) while the client aborts its control session; the SCM wrapper waits up to 10 s for a normal stop, but only 4 s for an OS shutdown (<code>SERVICE_CONTROL_SHUTDOWN</code>, since <code>WaitToKillServiceTimeout</code> is commonly 5 s), before aborting the app future. Admin required.</td></tr>
<tr><td><code>service pause</code> / <code>service continue</code></td><td>Pause / resume through the SCM. See below — not a full traffic freeze. Admin required.</td></tr>
<tr><td><code>service status</code></td><td>Print SCM state, PID and, when nonzero, the exit code. Read-only.</td></tr>
<tr><td><code>service run [--name NAME] [-c PATH]</code></td><td>Internal service body launched by the SCM. For manual debugging it defaults to <code>frpx-server</code>/<code>frpx-client</code> and <code>server.toml</code>/<code>client.toml</code>.</td></tr>
</tbody>
</table>
</div>

<p><code>install</code> also accepts <code>--display-name TEXT</code>, <code>--description TEXT</code> and <code>--start-type auto|demand|disabled</code> (default <code>auto</code>; aliases <code>automatic</code>, <code>manual</code>, <code>disable</code>). Default display names are <code>FrpX Server</code> / <code>FrpX Client</code>. <code>auto</code> starts at boot; <code>demand</code> needs an explicit <code>start</code>; <code>disabled</code> prevents starting until the type is changed. To disable an installed service later, use <code>Set-Service &lt;name&gt; -StartupType Disabled</code> or <code>sc.exe config &lt;name&gt; start= disabled</code> (note the space after <code>start=</code>). A service name is 1–256 characters and cannot contain <code>/</code>, <code>\\</code>, <code>&quot;</code>, control characters, or leading/trailing whitespace.</p>

<h2>What the SCM runs</h2>
<pre><code>"C:\\path\\to\\frpx-server.exe" service run --name "frpx-server" --config "C:\\ProgramData\\frpx\\frps.toml"</code></pre>
<p>The installer records the quoted executable path and quoted absolute config path; the config path is canonicalized (on Windows usually prefixed with <code>\\\\?\\</code>), so <code>sc.exe qc</code> shows it that way. <code>service run</code> changes the working directory to the config file's directory and runs the same loop as the console binary, so relative certificate, log, store and include paths resolve there — not in <code>C:\\Windows\\System32</code>.</p>
<p><code>service start</code> succeeds once the SCM reports <code>RUNNING</code> and a short (300 ms) settle re-check does not see the service exit. The service reports <code>RUNNING</code> before it has parsed the config and bound its listeners, so a config or bind error can still show up just afterwards as <code>STOPPED</code> with a nonzero exit code — check <code>service status</code> if the service does not stay up.</p>
<p>The service accepts SCM controls <code>STOP</code>, <code>SHUTDOWN</code>, <code>PAUSE</code>/<code>CONTINUE</code> and <code>INTERROGATE</code> (<code>sc.exe interrogate frpx-server</code>); <code>PARAMCHANGE</code> is acknowledged without reloading the config.</p>

<h2>Pause and continue: what actually stops</h2>
<p>Pause is defined per service and is <strong>not</strong> a global freeze. The server and the client behave differently:</p>
<div class="table-wrap">
<table>
<thead><tr><th></th><th><code>frpx-server service pause</code></th><th><code>frpx-client service pause</code></th></tr></thead>
<tbody>
<tr><td><strong>Existing tunnels</strong></td><td>Keep forwarding; established control/work connections, QUIC/KCP sessions and relay tasks are not interrupted.</td><td>The control session is aborted, but detached work-connection relays and already-open visitor connections keep running until they close. The paused session's P2P tunnel-manager cache is cleared; in-flight P2P tasks are not aborted.</td></tr>
<tr><td><strong>New main-protocol connections</strong></td><td>Wait: the TCP main-port accept loop and the QUIC and KCP listeners are gated, so new logins and (with <code>tcpMux = false</code>) new TCP work connections are dispatched only after <code>continue</code>. A connection that just completed its TCP handshake or reached the listener is held and dispatched after resume.</td><td>New visitor connections wait for the next control session. No new control session or work connections are opened until <code>continue</code>.</td></tr>
<tr><td><strong>Other listeners</strong></td><td>Standalone vhost HTTP/HTTPS, dashboard/metrics, SSH gateway and P2P/VNet listeners keep accepting.</td><td>Visitor listeners stay bound; new local connections wait for <code>continue</code>.</td></tr>
<tr><td><strong>Continue</strong></td><td>Re-opens the main-port accept gate.</td><td>Clears pause and reconnects immediately, skipping remaining reconnect backoff.</td></tr>
<tr><td><strong>During pause</strong></td><td><code>stop</code> / shutdown still works.</td><td><code>stop</code> / shutdown still works; existing relays continue; no reconnect attempts or backoff are consumed.</td></tr>
</tbody>
</table>
</div>
<p>So a paused server is still serving standalone vhosts and other listeners outside the main protocol entries — use <code>service stop</code> when you need it fully quiet. With the default <code>tcpMux = true</code>, new work streams are multiplexed over the existing control connection and are therefore not delayed by the main-port gate. On the client, pause is not a traffic stop for relays that are already open: they can keep running until their connections close, while new visitor connections wait for the next session. <code>service pause</code> returns after the SCM reports <code>PAUSED</code>; <code>sc.exe query</code> shows <code>STATE : 7 PAUSED</code>, and <code>service status</code> prints the lowercase state token (for example <code>服务「frpx-server」状态：paused</code>).</p>
<p><strong>Client startup retries.</strong> A client service that starts before the network is ready does not exit on connect failures: network, proxy or KCP-not-ready failures on the first login retry with 1, 2, 4, 8, 10, 10, … seconds of backoff (capped at 10 s). An explicit server login rejection still exits when <code>loginFailExit = true</code> (the default); with <code>loginFailExit = false</code> it keeps retrying. A no-op reload no longer resets the remaining backoff.</p>

<h2>Service account and permissions</h2>
<p>The service runs as <code>NT AUTHORITY\\NETWORK SERVICE</code> (SCM account <code>NT AUTHORITY\\NetworkService</code>, SID <code>S-1-5-20</code>). It has its own profile (<code>C:\\Windows\\ServiceProfiles\\NetworkService</code>), not yours, and does not share your user certificate store.</p>

<p><strong>Keep the executable and its directory administrator-controlled.</strong> <code>install</code> grants NETWORK SERVICE read/execute on the executable but does not check who can write it. A local non-admin user who can replace it gets code execution as NETWORK SERVICE. Put the binary in an administrator-controlled directory (for example <code>C:\\Program Files\\FrpX</code>, or a <code>C:\\ProgramData\\frpx</code> directory with restricted write access), and keep the config, certificates/keys, <code>tokenSource</code> inputs, includes and plugin data non-writable by other local users — <code>tokenSource</code> commands and plugins run as NETWORK SERVICE.</p>

<p>After the administrator check (a non-elevated install fails before touching any ACL), <code>install</code> only reads the DACLs (inherited ACEs included) of the config file, the executable and every ancestor directory of both, including the executable's symlink target. If it finds a deny ACE that overlaps the access NETWORK SERVICE needs — the account itself, or Everyone, Authenticated Users, Users or SERVICE — or an unreadable ACL or an unsupported ACE type, it cancels with the path, SID and access mask, plus instructions for fixing the ACL by hand: remove or adjust the listed DENY ACE — an inherited DENY must be changed at its source ancestor, while an explicit ACE can be removed with <code>icacls &lt;path&gt; /remove:d "&lt;SID&gt;"</code>. Nothing is modified in that case. Otherwise it adds only safe allow ACEs for NETWORK SERVICE: read (<code>R</code>) on the config file and read/execute (<code>RX</code>) on the executable, only when NETWORK SERVICE itself does not already have a covering allow ACE, then re-reads the DACL to verify. It does <strong>not</strong> change ancestor directory ACLs or inheritance, does not remove deny ACEs, and grants no write access.</p>

<p>Traversal of ancestor directories relies on NETWORK SERVICE's default <em>Bypass traverse checking</em> privilege (it allows traversal, not listing); if local policy removed that privilege, install cannot fix it. An unsupported ACE type (for example a conditional/callback ACE) cancels the install conservatively. Integrity labels are not evaluated and EFS encryption is not checked, so access can still fail at runtime in those cases. If the install fails after the allow ACEs were added (for example <code>CreateService</code> fails), the new allow ACEs remain; they are safe and idempotent.</p>

<p>Other files referenced by the config are not touched. TLS certificates, keys and CA files, <code>tokenSource</code> inputs, includes, custom error pages and plugin data must already be readable by NETWORK SERVICE or get read access from you. Likewise, logging and persistence paths need explicit write access. Grant <code>(M)</code> only where the service writes:</p>

<ul>
<li><code>[log] to</code> (a file path such as <code>C:/ProgramData/frpx/logs/frps.log</code>) and its directory. Without it, output goes to stdout — a service has no console, so those lines are lost. The service does not automatically write to the Windows event log.</li>
<li><code>[audit] path</code> on the server, if enabled.</li>
<li><code>[store] path</code> on the client (and its directory), if dynamic proxies/visitors are persisted.</li>
<li>Any other configured output path (for example a plugin's state directory).</li>
</ul>

<pre><code># Config and certs: read + execute only, inherited by later files.
icacls "C:\\ProgramData\\frpx" /grant "*S-1-5-20:(OI)(CI)(RX)"

# The config file itself is read-granted by the installer; other read-only
# inputs (TLS cert/key/CA, tokenSource, includes, custom pages) are your job:
icacls "C:\\ProgramData\\frpx\\certs" /grant "*S-1-5-20:(OI)(CI)(RX)"

# Logs (and audit): writable directory only where needed.
New-Item -ItemType Directory -Force C:\\ProgramData\\frpx\\logs | Out-Null
icacls "C:\\ProgramData\\frpx\\logs" /grant "*S-1-5-20:(OI)(CI)(M)"

# Only if the client uses [store].
New-Item -ItemType Directory -Force C:\\ProgramData\\frpx\\store | Out-Null
icacls "C:\\ProgramData\\frpx\\store" /grant "*S-1-5-20:(OI)(CI)(M)"</code></pre>

<p><code>*S-1-5-20</code> is the well-known SID of the Network Service account, so these <code>icacls</code> examples work on localized Windows too. <code>(OI)(CI)</code> makes the ACE inherit to files and subdirectories; <code>(RX)</code> is read/execute and <code>(M)</code> modify. Prefer an explicit directory under <code>C:\\ProgramData</code> over the default <code>ProgramData</code> ACL (which does not make files writable by NETWORK SERVICE) or a path in <code>C:\\Users\\&lt;you&gt;</code>. A config placed under a user profile works via bypass-traverse, but a deny ACE that blocks the needed access on the profile or any ancestor makes install cancel. Replacing a config file by deleting and recreating it can drop its explicit ACE; run <code>service uninstall</code> and then <code>service install</code> (install rejects an existing service before touching ACLs), or grant read / keep the directory's inheritable read ACE. A group or inherited deny ACE that overlaps the needed access makes install cancel; it is not removed automatically. EFS encryption is not checked — inspect with <code>icacls &lt;path&gt;</code> if the service reports access denied.</p>

<h3>Network and HTTP.sys</h3>
<ul>
<li><strong>Windows Firewall</strong> cannot show an "allow access" prompt to a service. Create inbound rules for the server's public ports (and any remote admin port) yourself; a client that only dials out normally needs none.</li>
<li><strong><code>[httpSys]</code> is on by default on Windows.</strong> Wildcard <code>+</code> prefixes need a URL ACL for the non-admin Network Service account; otherwise HTTP.sys logs a warning and falls back to the raw listener where one exists. Grant it as administrator before starting the service: <code>netsh http add urlacl url=http://+:80/ user="NT AUTHORITY\\NETWORK SERVICE"</code> (on non-English Windows use the localized account name). HTTPS prefixes also need the machine-wide certificate binding in <code>LocalMachine\\My</code>.</li>
<li><strong>Windows VirtualNet</strong> creates a Wintun adapter, which requires administrator rights that the default NETWORK SERVICE account does not have. Set it up separately with elevation, or change the service account, if you rely on it.</li>
</ul>

<h2>Uninstall, reinstall and upgrades</h2>
<ul>
<li><code>install</code> fails if a service with that name exists. Remove it first (<code>service stop</code>, then <code>service uninstall</code>) or pick another <code>--name</code>.</li>
<li>To upgrade, stop the service and replace the executable. If the executable or config moved, reinstall so the recorded paths are updated.</li>
<li><code>uninstall</code> removes only the registration — not config, logs, certificates or the executable — and leaves the allow ACEs added at install time on the config and executable in place. It requests stop from a running service and polls for up to 30 s for STOPPED, deletes the registration, and waits up to 5 s for it to disappear; if another handle is still open, it returns success after that wait and the service can remain marked for deletion until the handles close.</li>
<li>If another handle is open (Services console, <code>sc.exe</code> window), Windows can keep a deleted service <strong>marked for deletion</strong>. A same-name reinstall then fails with <code>ERROR_SERVICE_MARKED_FOR_DELETE</code> (1072). Close those windows and retry; reboot if it persists.</li>
<li>SCM identifies a service only by name: <code>uninstall --name X</code> stops and deletes whatever is registered under <code>X</code>; it does not verify which binary installed it. Use a unique name, and check <code>sc.exe qc X</code> first if unsure.</li>
<li>Editing the config file is not an SCM event: use the binary's own hot reload where enabled (for example <code>frpx-client reload</code> or the dashboard), or <code>service stop</code> followed by <code>service start</code>. SCM's <code>PARAMCHANGE</code> control is acknowledged only; changing the registered config path requires uninstall + install.</li>
</ul>

<h2>Not a Linux-style service manager</h2>
<p>There is no built-in installer on Linux or macOS, and <code>service</code> is not recognized there. On Linux, the repository ships example systemd units in <code>packaging/systemd/</code> that you install manually. On Windows, the SCM integration is built into the binaries — no wrapper, <code>nssm</code>, or third-party service manager is needed.</p>
`;

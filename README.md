<div align="center">
  <img src="assets/icons/frpx-icon-256.png" alt="FrpX Logo" width="120">
  <h1>FrpX</h1>
  <p><b>A Rust reimplementation of frp, wire-compatible with upstream</b></p>
</div>

<!-- lang-switch -->
<p align="center">
  <strong>English</strong> &nbsp;·&nbsp; <a href="README.zh-CN.md">简体中文</a> &nbsp;·&nbsp; <a href="README.ja.md">日本語</a> &nbsp;·&nbsp; <a href="README.ru.md">Русский</a>
</p>
<!-- /lang-switch -->

<p align="center">
  <img src="https://img.shields.io/badge/version-1.4.1-blue" alt="Version">
  <img src="https://img.shields.io/badge/protocol-frp%20v1%20%2F%20v2-orange" alt="Protocol">
  <img src="https://img.shields.io/badge/platform-Windows%20%7C%20Linux-lightgrey" alt="Platform">
  <img src="https://img.shields.io/badge/license-Apache--2.0-green" alt="License">
</p>

<p align="center">
  <a href="https://crates.io/crates/frpx-common"><img src="https://img.shields.io/crates/v/frpx-common.svg?label=frpx-common" alt="frpx-common"></a>
  <a href="https://crates.io/crates/frpx-server"><img src="https://img.shields.io/crates/v/frpx-server.svg?label=frpx-server" alt="frpx-server"></a>
  <a href="https://crates.io/crates/frpx-client"><img src="https://img.shields.io/crates/v/frpx-client.svg?label=frpx-client" alt="frpx-client"></a>
  <a href="https://docs.rs/frpx-common"><img src="https://docs.rs/frpx-common/badge.svg" alt="docs.rs"></a>
</p>

---

FrpX is a reverse proxy written in Rust. It supports the v1 and v2 protocols
of [fatedier/frp](https://github.com/fatedier/frp) and uses v1 by default.
When pairing FrpX with upstream frpc or frps, choose features supported by
both endpoints.

Memory footprint is small, but load-dependent: on one WSL2 benchmark host
(32 logical CPUs), a bare server with no client connected used about 3.5 MB resident
(3,528 KiB); with the frpx-client connected and 100 tunnels it used
7.4–11.5 MiB. Official frps 0.72.1 measured 17.6 MiB bare and 21.2–24.3 MiB at
100 tunnels on the same host (the official arm uses frpx-client), i.e. 2.1–5.1×
less, not an order of magnitude. These are round-11 figures measured at commit
`493e35d` and not re-run after Round 26; single binary, no runtime dependencies.
Method and caveats: [QUALITY.md](QUALITY.md).

There is also an optional extension layer, **NLink v1** (QUIC transport and
connection migration, session resumption, zero-trust identity, fine-grained
rate limiting, port knocking). It is **disabled by default**, negotiated
bilaterally, and fully reversible — zero impact on official frp. See
[NLink v1](#nlink-v1-negotiated-extension-layer-disabled-by-default).

> **Full documentation**: <https://kenvix.github.io/FrpX/>
> Covers installation, the configuration reference (including the v0.72.1
> additions), the eight proxy types, the v1/v2 wire protocols, ACL / RBAC,
> audit logging, the HTTP API, and the security fix history. Sources live in [`docs/`](docs/); preview locally with
> `python -m http.server -d docs 8899`
>
> **Quality and releases**: [QUALITY.md](QUALITY.md) — test distribution,
> CI matrix, what dependency security actually covers, release gates, and the
> manual checklist.

## Installation

### Option 1: crates.io (recommended for Rust users)

The three `frpx-*` crates use workspace version `1.4.1` and are **not yet
published on crates.io**; they will become available after the release is
published there. Until then, download the binaries from
[Releases](https://github.com/kenvix/FrpX/releases) (Option 2). Once the
crates are published, you can also depend on the protocol library alone and
**skip the tunnel server entirely**:

```bash
# Once the frpx-* crates are published on crates.io:
cargo install frpx-server frpx-client
```

```toml
# Or, after publication: use protocol / config / crypto as a library
[dependencies]
frpx-common = "1.4"
```

The crates.io and docs.rs links below go live after publication.

| crate | Purpose | Links |
|---|---|---|
| **frpx-common** | Protocol, config, crypto, ACL/RBAC, logging, transport abstractions | [crates.io](https://crates.io/crates/frpx-common) · [docs.rs](https://docs.rs/frpx-common) |
| **frpx-server** | Server executable (equivalent to official `frps`) | [crates.io](https://crates.io/crates/frpx-server) |
| **frpx-client** | Client executable (equivalent to official `frpc`) | [crates.io](https://crates.io/crates/frpx-client) |

> **Version and availability**: `frpx-*` are new crate names and are not yet
> published on crates.io; they use workspace version `1.4.1`. Releases before
> 1.4.0 used the `nfrp-*` crate names, which remain on crates.io (latest
> `0.7.11`). For reproducible artifacts, use
> [Option 2: download binaries](#option-2-download-binaries).
>
> **Historical note (pre-1.4.0)**: `nfrp-server@0.6.6` on crates.io was cut
> before the `v0.6.6` GitHub Release, so the two builds could behave
> differently. From `0.7.8` on, the release order is meant to be: publish to
> crates.io first, then package the Release from that same build. In
> practice `0.7.8` and `0.7.10` shipped as GitHub Releases only; the old
> `nfrp-*` crates later reached `0.7.11`.

Module map for `frpx-common`:

| You want to | Start from |
|---|---|
| Read/write frp TOML config (with key-name compatibility) | `config` · `frp_config` |
| Parse legacy `frpc.ini` / `frps.ini` | `frp_legacy` |
| Implement your own frp client or server | `frp` · `frp::msg` |
| Only the crypto (AEAD / v1 CFB) | `frp::crypto` · `frp::v1` · `frp::tls` |
| HTTP request parsing / relay (no web framework) | `http1` · `http_relay` |
| IP allow/deny, RBAC, audit | `security` |
| Daily log rotation | `logfile` |
| PROXY protocol v1/v2 | `proxy_protocol` |
| KCP / QUIC / WebSocket transports | `frp::kcp` · `frp::quic` · `ws` |

### Option 2: download binaries

Grab the package for your platform from
[Releases](https://github.com/kenvix/FrpX/releases)
(Windows / Linux amd64 / Linux arm64 / Android, plus a source tarball).

## Features

### Proxy types

Eight, exactly matching upstream frp's list:

| Type | Description |
|---|---|
| `tcp` | The most common port forwarding |
| `udp` | UDP forwarding; each proxy uses a single work connection, sessions are distinguished by visitor address |
| `http` | Domain-based routing with `locations` prefixes, Basic Auth, Host rewriting, custom request/response headers |
| `https` | Routes by sniffing only the SNI in ClientHello; TLS is not terminated, certificates stay on the internal service |
| `tcpmux` | HTTP CONNECT multiplexing; several proxies share one server port, with `routeByHTTPUser` for second-level routing |
| `stcp` | Private tunnel; the server opens no public port, `secret_key` plus an `allow_users` allowlist |
| `sudp` | Same auth model as stcp with a UDP data plane, also no public port |
| `xtcp` | UDP hole punching with QUIC / KCP direct connections; data bypasses the server. Falls back to relay automatically. Since v0.5.8 the P2P handshake has two extra checks: the provider returns a **derived response secret**, and the server binds the rendezvous HELLO to the control connection's source IP |

### Transports

- frp v1 / v2 dual wire protocol; v1 by default, opt into v2 with `transport.wireProtocol = "v2"`
- QUIC transport (`transport_protocol = "quic"`): 1-RTT handshake, per-stream multiplexing
- KCP for lossy networks: usable as an xtcp direct-connect channel or as a standalone transport (`kcp_bind_port`)
- yamux multiplexing (`transport.tcpMux`); control and work connections share one TCP connection
- TLS (`transport.tls`) with upstream's custom-first-byte disguise. The server auto-generates a self-signed certificate, or you can supply `certFile` / `keyFile`; `trustedCaFile` enables client certificates (mTLS). The client can present its own identity via `certFile` / `keyFile`
- WebSocket / WSS (`websocket = true`), auto-detected by path on the same port — gets through firewalls that only allow HTTP
- HTTP Upgrade transport (`transport.protocol = "http-upgrade"` / `http-upgrade-tls`): after the HTTP `101` response the connection carries a raw binary stream with no WebSocket framing; `Upgrade` is `frp` or masquerades as `websocket`, and the path/Upgrade token are configurable via `[transport.httpUpgrade]`. **FrpX-only:** official frp v0.72.1 rejects `transport.protocol = "http-upgrade"` and `[transport.httpUpgrade]`; both ends must be FrpX. `http-upgrade` still honors `transport.tls.enable` (default `true`) — set `enable = false` for plaintext, or use `http-upgrade-tls` for forced TLS.
- Proxy Protocol v1 / v2 to pass the real client IP to Nginx / HAProxy / backend apps

### Windows HTTP.sys offload

**FrpX-only extension:** official frp v0.72.1 rejects `[httpSys]` as an unknown field.
On Windows, frps uses the kernel **HTTP.sys** stack by default for the high-traffic
HTTP surfaces:

- vhost HTTP and HTTPS (`vhostHTTPPort` / `vhostHTTPSPort`; HTTP.sys terminates TLS and
  requests are routed as ordinary `http` vhosts)
- the `websocket` / `wss` and `http-upgrade` / `http-upgrade-tls` transports **when the
  client connects to an HTTP.sys URL prefix** (normally `vhostHTTPPort` /
  `vhostHTTPSPort`, or an explicit `httpUrlPrefixes` / `httpsUrlPrefixes` entry), with
  custom paths and both `Upgrade: frp` / `Upgrade: websocket` tokens. Clients pointed at
  the raw `bindPort` keep using the normal raw main listener.
  On an `https://` prefix HTTP.sys terminates TLS first, so use `wss` (or
  `http-upgrade-tls`); plaintext `websocket`/`http-upgrade` only match `http://` prefixes.
- plain-HTTP `webServer` (dashboard/API/pprof) and `metricsServer`. Admin listeners with
  `webServer.tls` / `metricsServer.tls` stay on the rustls raw listener, because HTTP.sys
  does not load `certFile` / `keyFile`.

```toml
[httpSys]
enable = true                         # default on Windows; false keeps raw listeners
httpUrlPrefixes = ["http://+:80/"]    # optional; derived from vhostHTTPPort when omitted
httpsUrlPrefixes = ["https://+:443/"] # optional; needs an existing HTTP.sys SSL binding
```

- With prefix lists omitted, prefixes are derived from `vhostHTTPPort` / `vhostHTTPSPort`
  and the effective proxy bind address (`proxyBindAddr`, falling back to `bindAddr`): a
  loopback bind stays loopback (`http://127.0.0.1:PORT/`), while `0.0.0.0` maps to `+`.
  HTTPS is auto-taken only when HTTP.sys SSL bindings cover **every** derived prefix
  host (exact IP / wildcard IP / `localhost`, matching `netsh http show sslcert`); a
  hostname-only binding for some other name keeps the raw SNI listener.
- HTTPS certificates must be imported into `LocalMachine\My` and bound through HTTP.sys.
  Bind with `netsh http add sslcert` (`hostnameport=` for a named vhost, `ipport=` for an
  address/port; supply the real SHA-1 thumbprint and a stable app GUID), and inspect
  bindings with `netsh http show sslcert`. A wildcard `+` prefix used by a non-admin
  account needs a URL ACL first (or run elevated):
  ```powershell
  netsh http add urlacl url=http://+:80/ user=DOMAIN\User
  netsh http add sslcert hostnameport=example.com:443 certhash=<SHA1-thumbprint> appid={00000000-0000-0000-0000-000000000000}
  netsh http show sslcert
  ```
  FrpX never writes Windows certificate stores or the Root store.
- Any URL-ACL, certificate or binding failure logs a warning and falls back to the raw
  listener **when that port has a raw vhost/admin listener**; a port that exists only as
  an explicit `httpUrlPrefixes` entry has no such fallback. Non-admin processes cannot
  bind wildcard `+` on Windows without a URL ACL, so explicit loopback prefixes are the
  common non-admin setup. `enable = false` disables the offload entirely; non-Windows
  platforms silently ignore the section.
- Known HTTP.sys limits: interim responses other than `100` / `101` (e.g. `103 Early Hints`)
  are dropped; HTTP/2 WebSocket (RFC 8441) is unsupported by HTTP.sys (use an HTTP/1.1 upgrade; raw h2c supports it);
  vhost HTTP `CONNECT` (authority-form) is rejected by HTTP.sys before dispatch and
  origin-form `CONNECT` reaches the handler but cannot carry a tunnel (the bridge answers
  501 — disable offload if you need raw CONNECT); chunked request trailers are not
  forwarded (response trailers are); a trailing-dot `Host` gets HTTP.sys's own 400; a
  WS/http-upgrade path on an HTTP.sys prefix shadows an `http` route with the exact same
  path (a query or non-GET stays on the vhost route). Plain admin offload returns HTTP.sys
  411 for a bodyless `POST` without `Content-Length` (send `Content-Length: 0`; official
  curl examples may omit it). Normal fixed-length and chunked `POST` / `PUT` requests
  keep the connection alive; malformed upstream response heads or framing fail closed.
  When `vhostHTTPSPort` is taken over, TLS is terminated by
  HTTP.sys, so `https` SNI-passthrough proxies on that port no longer work and the bound
  certificate must cover every vhost domain. `vhostHTTPPort == bindPort` (main-port mux)
  remains raw. Normal Ctrl+C shutdown drains in-flight raw TCP/vhost and HTTP.sys
  requests for up to 5 s before forcing shutdown (best-effort; official frp does not
  drain; early startup errors still cancel immediately). A yamux-specific shutdown race
  remains pending.

### Client plugins

All nine upstream plugins are implemented: `http_proxy` / `socks5` /
`static_file` / `unix_domain_socket` / `http2http` / `http2https` /
`https2http` / `https2https` / `tls2raw`. frpc alone can act as a forward
proxy, a static site, or a TLS terminator.

### Security and access control

- OIDC authentication (`auth.method = "oidc"`) against any standards-compliant IdP (Keycloak, Google, Azure AD, …). The client uses the Client Credentials grant; the server verifies JWKS signatures (RS256 / PS256 / ES256)
- RBAC role table (`[[roles]]`) matched in order, with `deny_unknown` / `default_role` fallbacks
- IP allow/deny lists (`[acl]`) with CIDR syntax, `deny` wins. **Since v0.5.9 they cover every data-plane entry point** (TCP / UDP proxies, vhost, VNet, xtcp rendezvous, dashboard)
- Audit log (`[audit]`): append-only JSONL plus an in-memory ring buffer; zero overhead when disabled. **Since v0.5.9, `maxFileMB` rotation** (default 64, one `.1` backup)
- Credential comparison is always constant-time; HTTP relay strips hop-by-hop headers, normalizes `Host`, and rejects CL+TE smuggling
- The dashboard and the client's local UI **refuse to start if bound to a non-loopback address without credentials** (escape hatches: `allow_insecure_dashboard` / `allowInsecureRemote`)

The security-fix history (rounds 1 through 17, through v0.6.6) is consolidated in
one document (chronological, with each round's original text preserved):

**[SECURITY-ALL-FIXES.md](SECURITY-ALL-FIXES.md)** — rounds 1 through 17, 2026-10-04 to 2026-10-26

All per-round report text is included there; no separate `SECURITY-FIXES-ROUND*.md`
files remain. Later changes are recorded in [CHANGELOG.md](CHANGELOG.md).

### Operations and scheduling

- Group load balancing: several proxies sharing a `group` and a `remote_port`, distributed by least-connections
- Health checks: `tcp` / `http` probes; failing backends are removed and re-added automatically once healthy
- Bandwidth limiting: per-proxy `bandwidth_limit` (e.g. `1MB`) enforced by a token bucket
- Resource caps on five dimensions (clients / proxies / relayed connections / pending queues), all exported as metrics
- Port allowlist: `allowPorts` + `maxPortsPerClient`
- Log rotation: `log.to` + `log.maxDays`, split and cleaned daily
- Client store persistence: dynamically added proxies survive restarts
- Windows service (SCM): built-in `service install/uninstall/start/stop/pause/continue/status` on Windows; runs as NETWORK SERVICE ([details](#windows-service-scm))
- Config hot reload: change `log_level` or the dashboard password without a restart

### Observability and management

- Built-in web dashboard plus Prometheus `/metrics` (opt-in via `enablePrometheus = true`, off by default) plus an unauthenticated health endpoint; password login with an eight-hour session cookie
- Add or remove proxies and kick clients from the dashboard, with no config edit or restart
- Dashboard API v2 (`/api/v2/*`): uniform error envelope, pagination, stable ordering; v1 endpoints behave exactly as before
- Client local web UI / API (`[webServer] port = 7400`): inspect tunnels, connections and traffic, and add or remove proxies. `GET /api/status` defaults to the official `{proxyType: [...]}` map; use `?format=frpx` for the rich FrpX state. Browser-originated writes need a loopback `Origin` and `X-Frpx-Client: 1`, while non-browser Basic-auth CLI/SDK writes may omit the header.
- CPU profiling: with `pprofEnable = true`, both the server dashboard and the client's local web UI expose the Go-compatible `/debug/pprof/*` endpoints. `profile` defaults to **30 s**; positive waits are capped at 300 s, while Go-style `int64` Go 1.26 duration overflow ends immediately (raw listeners close with zero bytes; HTTP.sys returns 200 empty). Native sampling runs on 64-bit Unix x86_64/aarch64, and a structurally valid synthetic pprof (200) is returned elsewhere including Windows. `trace` returns a valid synthetic Go 1.26 execution trace v2 (200; opens in `go tool trace`). `heap` / `allocs` / `goroutine` / `block` / `mutex` / `threadcreate` return valid synthetic pprof. Long-waiting pprof requests share a separate 16-slot gate and get 503 when full. `webServer` pprof is anonymous; `metricsServer` pprof requires its Basic Auth.
- Static assets: `assetsDir` on server and client `webServer` uses the official layout (`/` → 301 `/static/`, files under `/static/*`), is GET-only (HEAD returns 405), and blocks traversal/symlink escape; missing paths return 404.
- SSH tunnel gateway (`sshTunnelGateway`): an SSH server embedded in the server, so OpenSSH's
  `ssh -R` can register `tcp` / `http` / `https` / `tcpmux` / `stcp` proxies directly, with the
  data plane reusing ordinary work connections; when `authorizedKeysFile` is non-empty only keys from
  that file are accepted, and the key comment is the frp user name
- HTTP plugins (`httpPlugins`): the server calls out to an external HTTP service on
  `Login` / `NewProxy` / `CloseProxy` / `Ping` / `NewWorkConn` / `NewUserConn`, and can reject or
  rewrite the login content and the proxy name/metas; 10 s timeout per request

### NLink v1: negotiated extension layer (disabled by default)

The standard frp protocol fixes its transport, session, authentication, and
scheduling model. Some needs are not cases of "implemented poorly" but of
**the protocol having no place to carry the information** — for example,
connection migration needs a transport-level connection identity, and frp
layers yamux over TCP/TLS, so that slot does not exist.

NLink is a layer stacked on top of the standard frp wire protocol. Two rules
govern everything:

1. **Not a single byte of the standard frames changes** — extensions live in a
   separate namespace, so official frp never sees them;
2. **If it was not negotiated, it does not exist** — if either side lacks
   support, behaviour is identical to 0.6.x.

**Zero extra round trips.** The client piggybacks its capability declaration
ahead of the first protocol message (the `FRPXLNK1` preamble), and the server
piggybacks its confirmation onto the `LoginResp._nlink` it was sending anyway.
Detection first compares the full 8-byte `FRPXLNK1` preamble; when present it
is consumed and the following official handshake is identified normally.
`FRPXLNK1`, `FRP\0\x02\r\n`, and `{` do not collide, so there is no ambiguity.

| Capability | Description |
|---|---|
| QUIC transport and connection migration | Dedicated ALPN `frpx-nlink`, bucketed separately from standard QUIC |
| Session resumption | The process-wide `ConnectionId` stays the same; the server keeps the proxy listeners / ports / vhost routes as-is for `resume_ttl` seconds |
| Zero-trust identity | Every work connection carries a `v1.<exp>.<hmac>` token bound to `run_id + user + expiry` |
| Fine-grained rate limiting | Token buckets per user × proxy, with burst support |
| Port knocking | Ports are invisible by default; the right knock sequence opens them for that IP temporarily |
| Batched work connections | One `BatchReq` returns N connections, removing per-connection round trips |
| End-to-end trace | Control and data planes share one trace id |

**Disabled by default**; both ends must opt in:

```toml
# frps.toml
[nlink]
enable = true
quic_listen = "0.0.0.0:7000"   # leave empty to disable QUIC
resume_ttl = 30
```

```toml
# frpc.toml
[nlink]
enable = true
resume = true
quic = true
```

**Coexisting with upstream frp**: official frps does not understand the
preamble and will reject it as a v1 message header. The client catches that
failure and **automatically falls back to standard mode, retrying once**, with
a single warning in the log. Tunnels keep working.

| Combination | Behaviour |
|---|---|
| FrpX × FrpX | Enabled as negotiated |
| FrpX × official frp | Falls back to standard mode; features degrade but **connectivity is unaffected** |
| official × official | Completely unaffected |

Compiling with `--no-default-features` drops the extension fields entirely; the
wire format is then byte-for-byte identical to 0.6.x.

> For the handshake diagram, TLV framing, how each capability is carried, the
> compatibility matrix, and the design constraints, see the
> [NLink page on the docs site](https://kenvix.github.io/FrpX/#/nlink).

### Engineering quality

On Linux, 2812 automated tests passed, including real QUIC stack handshakes, end-to-end
integration, and decryption regressions against ciphertext captured from
official frpc/frps; `cargo audit` reports no vulnerabilities and one allowed
unmaintained warning (chrono 0.4.45, no fixed release; see QUALITY.md);
CI release artifacts ship with `SHA256SUMS`, a CycloneDX SBOM and per-artifact
cosign keyless `.bundle` signatures (the optional `release.py` Ed25519 signer is
the manual/legacy path). The
repository also carries six
reproducible `cargo-fuzz` targets (`config_toml`, `http_head`, `frp_v1_frame`,
`frp_v2_frame`, `cidr`, `proxy_protocol`); CI runs each for 60 seconds per build and uploads crash
artifacts on failure.

Test distribution, the CI matrix, exactly what dependency security covers, the
release gate, and the manual checklist all live in **[QUALITY.md](QUALITY.md)**.

## Quick start

### Build

```bash
cargo build --release
# Artifacts: <target_directory>/release/frpx-server (frps), <target_directory>/release/frpx-client (frpc)
# target_directory follows `cargo metadata`: if CARGO_TARGET_DIR or a local
# `.cargo/config.toml` is set, artifacts are not under ./target
```

Requires Rust 1.89+. Windows uses the MSVC toolchain.

You can also download a release package; the binaries inside are named `frps` /
`frpc`, matching upstream.

**Build profiles (five Linux/OpenWrt release targets):**

| Profile | Optimization | UPX |
|---|---|---|
| `release` (default) | global `z`; hot crates at `3` | No |
| `performance` | global `3` (O3) | No |
| `min-size` | global `s` (-Os) | Conditional |
| `min-size-oz` (MIPS / MIPSLE only) | global `z` (-Oz) | Conditional |

`release`, `performance`, and `min-size` cover all five Linux/OpenWrt targets;
`min-size-oz` is available only for MIPS and MIPSLE. Windows and Android are
outside this variant scope. `min-size` and `min-size-oz` use UPX only when
compression succeeds, `upx -t` passes, and the result is strictly smaller; the
two binaries are judged independently. UPX-compressed binaries self-extract on
every startup, adding startup CPU time and latency, and their resident memory
may rise. These profiles have no new measured performance, size, or memory
figures yet; none is guaranteed faster, smaller, or lighter than `release`. See
[docs/build-profiles.md](docs/build-profiles.md) for naming, selection
guidance, and verification boundaries.

### Server (public host)

```toml
# frps.toml
bind_addr = "0.0.0.0"
bind_port = 7000
token = "replace with a sufficiently random secret"

# Optional: rendezvous port for real P2P xtcp (open UDP for it)
p2p_port = 7002

# Optional: built-in dashboard (add enablePrometheus = true for /metrics)
dashboard_port = 7500
dashboard_user = "admin"
dashboard_pwd = "replace with a strong password"

# Windows only (FrpX-only, default on): HTTP.sys offload for vhost HTTP/HTTPS, upgrades, plain web/metrics servers.
# [httpSys]
# enable = true
# httpUrlPrefixes = ["http://+:8080/"]
# httpsUrlPrefixes = ["https://+:8443/"]
```

```bash
./frpx-server -c frps.toml
# Generate the built-in example config:
./frpx-server --gen-config frps.toml
```

### Client (internal host)

```toml
# frpc.toml
server_addr = "your.server.com"
server_port = 7000
token = "same secret as the server"

[[proxies]]
name = "ssh"
type = "tcp"
local_addr = "127.0.0.1:22"
remote_port = 6000

# Optional FrpX-only HTTP transport that carries raw bytes after a 101 response.
# Plaintext requires [transport.tls] enable = false (the default is true);
# http-upgrade-tls forces TLS. The server must also be FrpX.
# [transport]
# protocol = "http-upgrade"       # or http-upgrade-tls
# [transport.httpUpgrade]
# path = "/~!frp-upgrade"
# upgrade = "frp"                 # or "websocket" to masquerade
```

```bash
./frpx-client -c frpc.toml
```

After that, `your.server.com:6000` maps to port 22 on the internal host.

### Interoperability with official frp

FrpX runs on either side of an official frp deployment; both directions are
verified in practice:

| Server | Client | Status |
|---|---|---|
| FrpX server | official frpc (tcpMux on/off, TLS on, various proxy types) | Pass |
| official frps | FrpX client (tcp_mux on/off, TLS on, various proxy types) | Pass |
| FrpX server | official frpc (stcp provider / visitor) | Pass |

**Wire-compatibility markers must not change**: `frpx-client -v` / `frpx-server -v`
(and the packaged `frpc -v` / `frps -v`) still print a bare `0.72.1`, and the
wire magic and version string are preserved. Release archives keep the
upstream-compatible entry names `frps` / `frpc`, while Cargo builds and the
crates.io executables use `frpx-server` / `frpx-client`. Renaming the packaged
entry points would not change the wire protocol, but it would break scripts and
third-party panels that expect `frps` / `frpc`.

<a id="windows-service-scm"></a>

## Windows service (SCM)

On Windows, both binaries can register themselves with the Service Control
Manager (SCM). This is an FrpX extension (official frp v0.72.1 has no built-in
service installer) and **Windows-only, built-in functionality**: the `service`
subcommand exists only in Windows builds; Linux/macOS builds neither compile
SCM code nor recognize the subcommand. Linux has no built-in installer either —
use the example systemd units in [`packaging/systemd/`](packaging/systemd/)
(installed manually) or your distribution's service manager.

Run `install`, `uninstall`, and the SCM control actions from an **elevated
PowerShell** (open "Terminal (Admin)" and accept the UAC prompt; the commands
do not self-elevate). Without administrator rights, install fails with access
denied. `status` is read-only (like `sc.exe query` / `Get-Service`) and does
not need elevation. The installed service runs as
**`NT AUTHORITY\NETWORK SERVICE`** (SCM account `NT AUTHORITY\NetworkService`,
SID `S-1-5-20`) — a low-privilege account, not LocalSystem and not your
interactive user. It has no administrator token and cannot elevate; do not
change the account to LocalSystem unless you need to and accept the larger
blast radius.

`frpx-server service ...` and `frpx-client service ...` share the same actions.
`install` requires an explicit service name and config path; all other actions
accept `--name` (default `frpx-server` / `frpx-client`) and should use the same
name:

| Action | What it does |
|---|---|
| `service install --name NAME -c PATH` | Register the service (elevated). `--name` and `-c/--config` are required — there is no default name or config file for `install`. |
| `service uninstall [--name NAME]` | Delete the registration (elevated). |
| `service start [--name NAME]` / `service stop [--name NAME]` | Ask the SCM to start / stop the service. |
| `service pause [--name NAME]` / `service continue [--name NAME]` | Ask the SCM to pause / resume the running service (see [Pause and continue](#pause-and-continue)). |
| `service status [--name NAME]` | Print the SCM state, PID and (if nonzero) exit code; read-only. |
| `service run [--name NAME] [-c PATH]` | Internal service body launched by the SCM; not normally invoked by hand. |

`install` options: `--display-name TEXT`, `--description TEXT`, and
`--start-type auto|demand|disabled` (default `auto`; aliases `automatic`,
`manual`, `disable`). The defaults are display name `FrpX Server` / `FrpX Client` and a short matching description. `-c` / `--config` must point to an
existing file; the installer records its absolute path. `service run` keeps
defaults for manual debugging: `--name` defaults to `frpx-server` /
`frpx-client`, and the config falls back to the top-level `-c`, then
`./server.toml` / `./client.toml`.

### Install, inspect and remove

```powershell
# Elevated PowerShell (Run as administrator). Put config in a location the
# service account can read, e.g. C:\ProgramData\frpx (see permissions below).
frpx-server service install --name frpx-server -c C:\ProgramData\frpx\frps.toml
frpx-client service install --name frpx-client -c C:\ProgramData\frpx\frpc.toml

# Custom display text, description and start type:
frpx-client service install `
  --name frpx-client-lab `
  --display-name "FrpX client (lab)" `
  --description "Tunnel from the lab network" `
  --start-type demand `
  -c C:\ProgramData\frpx\frpc-lab.toml

frpx-server service status
Get-Service frpx-server
sc.exe query frpx-server
sc.exe qc frpx-server          # binary path, start type and service account

frpx-server service start
frpx-server service pause
frpx-server service continue
frpx-server service stop

frpx-server service uninstall
```

In PowerShell, plain `sc` is an alias for `Set-Content`; use `sc.exe` (or run
`sc` from `cmd.exe`). `Get-Service frpx-server` shows the state
(`Running`/`Stopped`/`Paused`); `sc.exe query frpx-server` prints `STATE : 4 RUNNING` (or `STATE : 7 PAUSED` while paused). `--start-type auto` (default)
starts the service at boot; `demand` requires an explicit `start` after boot;
`disabled` prevents starting until you change it. To disable an already
installed service, run `Set-Service <name> -StartupType Disabled` or `sc.exe config <name> start= disabled` (note the space after `start=`). `service start`
and `service stop` go through the SCM, just like `Start-Service` /
`Stop-Service` or `sc.exe start` / `sc.exe stop`. `service start` succeeds once
the SCM reports `RUNNING` and a short (300 ms) settle re-check does not see the
service exit. The service reports `RUNNING` before it has parsed the config and
bound its listeners, so a config or bind error can still show up just afterwards
as `STOPPED` with a nonzero exit code. Check `service status` if the service
does not stay up.

The service accepts SCM controls `STOP`, `SHUTDOWN`, `PAUSE`/`CONTINUE` and
`INTERROGATE` (`sc.exe interrogate frpx-server`); `PARAMCHANGE` is acknowledged
without reloading the config.

The service is launched by the SCM as

```text
"C:\path\to\frpx-server.exe" service run --name "frpx-server" --config "C:\ProgramData\frpx\frps.toml"
```

The recorded config path is the canonical absolute path (on Windows usually
with a `\\?\` prefix), so `sc.exe qc` shows it in that form.

`service run` changes the working directory to the config file's directory and
then runs the same loop as the console binary — relative certificate, log,
store and include paths are relative to that directory, not
`C:\Windows\System32`. The installer quotes the executable path and each
argument.

`service stop` triggers the same shutdown path as Ctrl+C. The server drains
in-flight raw TCP/vhost/HTTP.sys work for up to 5 seconds (best effort); the
client aborts its control session without a drain. The SCM wrapper then waits up
to 10 seconds for a normal stop; for an OS shutdown (`SERVICE_CONTROL_SHUTDOWN`)
it uses a shorter 4-second grace because `WaitToKillServiceTimeout` is commonly
5 seconds. If the app does not finish, it is aborted and the service reports
`STOPPED` with service-specific exit code 3. If the service is stopped from the
Services console or `Stop-Service`, the same path applies.

`install` fails if a service with that name already exists; remove it first
(`service stop`, then `service uninstall`) or pick another `--name`. To upgrade,
stop the service, replace the executable, then start it again; if the
executable or config moved, uninstall and reinstall so the recorded paths are
updated. `uninstall` removes only the registration — it does not delete the
config, logs, certificates or executable, and leaves the allow ACEs added to
the config/executable at install time in place. It requests stop from a running
service and polls for up to 30 seconds for `STOPPED`, then deletes the
registration and waits up to 5 seconds for it to disappear. Windows can keep a
deleted service **marked for deletion** while another handle is open (for
example the Services console or a `sc.exe` window); `uninstall` returns success
after that short wait, and the service may remain marked for deletion until the
other handles close. A reinstall with the same name fails with
`ERROR_SERVICE_MARKED_FOR_DELETE` (1072). Close those windows and retry; reboot
if it persists. `sc.exe delete` (or uninstalling while the service is in an
unexpected state) can leave it marked for deletion until its process exits.
The SCM identifies a service only by name: `uninstall --name X` stops and
deletes whatever is registered under `X`; it does not verify which binary
installed it. Use a unique name, and check `sc.exe qc X` first if you are not
sure.
Editing the config file is not an SCM event: use the binary's own hot reload
where it is enabled (for example `frpx-client reload` or the dashboard), or
`service stop` followed by `service start`. SCM's `PARAMCHANGE` control is
acknowledged only and does not reload the config; changing the registered
config path requires `service uninstall` + `service install`.

### Pause and continue

`service pause` asks the SCM to pause the running service; `service continue`
resumes it. Pause is **not** a full traffic freeze, and it means different
things on the two binaries:

| | `frpx-server service pause` | `frpx-client service pause` |
|---|---|---|
| Existing tunnels | Keep forwarding: already-established control/work connections, QUIC/KCP sessions and relay tasks are not interrupted. | The control session is aborted, but detached work-connection relays and already-open visitor connections keep running until they close. The paused session's P2P tunnel-manager cache is cleared; in-flight P2P tasks are not aborted. |
| New main-protocol connections | Wait: the TCP main-port accept loop and the QUIC and KCP listeners are gated, so new logins — and, with `tcpMux = false`, newly dialed TCP work connections — are not dispatched until `continue`. A connection that completes its TCP handshake or reaches the listener just before pause is held and dispatched after `continue`. | New visitor connections wait for the next control session. No new control session or work connections are opened until `continue`. |
| Other listeners | Standalone vhost HTTP/HTTPS ports, the dashboard/metrics servers, the SSH gateway, and P2P/VNet listeners keep accepting. | Visitor listeners stay bound; new local connections wait for `continue`. |
| `continue` | Re-opens the main-port accept gate. | Clears the pause and reconnects immediately, skipping any remaining reconnect backoff. |
| During pause | `stop` / shutdown still works. | `stop` / shutdown still works; existing relays continue; no reconnect attempts or backoff are consumed while paused. |

`service pause` returns once the SCM reports the paused state; `sc.exe query <name>` then shows `PAUSED`. `service status` prints the state as a lowercase
token (`running`, `paused`, `stopped`, …) — for example `服务「frpx-server」状态：paused`.
A server paused this way is still serving standalone vhosts and other listeners
outside the main protocol entries — use `service stop` if you need it fully
quiet. With the default `tcpMux = true`, new work streams are multiplexed over
the existing control connection and are not delayed by the main-port gate. On
the client, pause is not a traffic stop for relays that are already open: they
can keep running until their connections close, while new visitor connections
wait for the next session.

**Client startup retries.** A client service that starts before the network is
ready does not exit on connect failures: network, proxy or KCP-not-ready
failures on the first login retry with 1, 2, 4, 8, 10, 10, … seconds of backoff
(capped at 10 s). An explicit server login rejection still exits when
`loginFailExit = true` (the default); with `loginFailExit = false` it keeps
retrying. A no-op reload no longer resets the remaining backoff.

### Service account and permissions

The service runs as **`NT AUTHORITY\NETWORK SERVICE`**, with no administrator
rights. It uses its own profile (`C:\Windows\ServiceProfiles\NetworkService`),
not yours, and does not share your user certificate store.

**Keep the executable and its directory administrator-controlled.** `install`
grants NETWORK SERVICE read/execute on the executable but does not check who
can write it. A local non-admin user who can replace the executable gets code
execution as NETWORK SERVICE. Put the binary in an administrator-controlled
directory (for example `C:\Program Files\FrpX`, or a `C:\ProgramData\frpx`
directory whose write access is restricted), and keep the config, certificates
and keys, `tokenSource` inputs, includes and plugin data from being writable by
other local users — `tokenSource` commands and plugins run as NETWORK SERVICE.

After the administrator check (a non-elevated install fails before touching any
ACL), `install` pre-scans the config file, the executable and every ancestor
directory of both (the executable's symlink target included) without modifying
anything. It reads the DACLs, inherited ACEs included. If it finds a deny ACE
that overlaps the access NETWORK SERVICE needs — the account itself, or Everyone,
Authenticated Users, Users or SERVICE — or an ACL it cannot read, or an ACE
type it does not understand, it cancels with the path, SID and access mask, and
instructions for fixing the ACL by hand: remove or adjust the listed deny ACE.
An inherited deny has to be changed at its source ancestor; an explicit ACE can
be removed with `icacls <path> /remove:d "<SID>"`. Nothing
is modified in that case. Otherwise it adds only safe allow ACEs for
NETWORK SERVICE: read (`R`) on the config file and read/execute (`RX`) on the
executable, only when NETWORK SERVICE itself does not already have a covering
allow ACE, then re-reads the DACL to verify. It does **not** change ancestor
directory ACLs or inheritance, does not remove deny ACEs, and grants no write
access.

Ancestor traversal relies on NETWORK SERVICE's default *Bypass traverse
checking* privilege (traversal only, not listing); if local policy removed it,
install cannot fix that. An unsupported ACE type (for example a
conditional/callback ACE) cancels the install conservatively. Integrity labels
are not evaluated and EFS encryption is not checked, so access can still fail
at runtime in those cases. If `install` fails after the allow ACEs were added
(for example `CreateService` fails), the new allow ACEs remain; they are safe
and idempotent.

Other files referenced by the config are not modified — put them where NETWORK
SERVICE can read them, or grant read access yourself, for example:

```powershell
# Read access for files the config references (TLS cert/key/CA, tokenSource,
# includes, custom error pages, plugins): read + execute only.
icacls "C:\ProgramData\frpx\certs" /grant "*S-1-5-20:(OI)(CI)(RX)"
```

`*S-1-5-20` is the well-known SID of the Network Service account (the English
display name is `NT AUTHORITY\NETWORK SERVICE`); using the SID in `icacls`
works on localized Windows too.

The process still needs **write** access to everything it writes; grant `(M)`
only to those locations:

- `[log] to` (a file, e.g. `C:\ProgramData\frpx\logs\frps.log`) and its
  directory. Without `[log] to`, output goes to stdout — a service has no
  console, so those lines are lost. The service does not write to the Windows
  event log automatically.
- `[audit] path` on the server, if audit logging is enabled.
- `[store] path` on the client (and its directory) if dynamic proxies/visitors
  are stored.
- Any other configured output path (for example a plugin's state directory).

A typical least-privilege layout under `C:\ProgramData\frpx`:

```powershell
# Config/certs: read + execute only, inherited by files added later.
icacls "C:\ProgramData\frpx" /grant "*S-1-5-20:(OI)(CI)(RX)"

# Logs (and audit): writable directory.
New-Item -ItemType Directory -Force C:\ProgramData\frpx\logs | Out-Null
icacls "C:\ProgramData\frpx\logs" /grant "*S-1-5-20:(OI)(CI)(M)"

# Only if the client uses [store].
New-Item -ItemType Directory -Force C:\ProgramData\frpx\store | Out-Null
icacls "C:\ProgramData\frpx\store" /grant "*S-1-5-20:(OI)(CI)(M)"
```

`(OI)(CI)` makes the ACE inherit to files and subdirectories; `(RX)` is
read/execute and `(M)` is modify. Prefer an explicit directory under
`C:\ProgramData` over paths inside `C:\Users\<you>`. Bypass traverse checking
lets NETWORK SERVICE traverse the profile directory without an ACL change, but
it still cannot read the config unless the file grants read — and a deny ACE
that blocks the needed access on the profile or any ancestor makes install
cancel. Windows' default `ProgramData` ACL does not make files writable by
NETWORK SERVICE. If you replace the config file by deleting and recreating it,
its explicit ACE can be lost; run `service uninstall` and then `service install`
(install rejects an existing service before touching ACLs), or grant read /
keep an inheritable read ACE on the directory.

The service has no interactive desktop, so two Windows facilities need
attention:

- **Windows Firewall** cannot show the "allow access" prompt for a service.
  Create inbound rules for the ports the server exposes (and any remote
  dashboard/metrics port) yourself; a client that only dials out normally
  needs none.
- **[httpSys]** is enabled by default on Windows. Its wildcard `+` prefixes
  need a URL ACL for the non-admin Network Service account; otherwise HTTP.sys
  logs a warning and falls back to the raw listener where the port has one.
  Grant it as administrator before starting the service (on non-English
  Windows use the localized account name):

  ```powershell
  netsh http add urlacl url=http://+:80/ user="NT AUTHORITY\NETWORK SERVICE"
  ```

  HTTPS prefixes additionally need a machine-wide certificate binding in
  `LocalMachine\My` (`netsh http add sslcert ...`). Windows VirtualNet creates
  a Wintun adapter, which needs administrator rights that the default
  NETWORK SERVICE account does not have; use a separate elevated setup or
  change the service account if you rely on it.

Only install/uninstall and SCM control change machine state; the running
service stays under NETWORK SERVICE and cannot elevate itself. Keep the config,
certificates and any `tokenSource` inputs readable only by administrators and
NETWORK SERVICE (and the interactive user who maintains them), and keep log
and store directories writable only by the service account and administrators.

## Configuration

### Shared Nginx HoneyPot bans

Add these top-level keys before the first TOML section in the server configuration.

```toml
honeypotEnabled = true
honeypotTable = "/run/honeypot/table"
```

This feature is disabled by default. Start honeypotd first and give the server
read access to the v6 table (Linux x86-64 layout). FrpX checks the peer IP
against the local ACL and the read-only mapping. Bans, removals and expiry
take effect on the next check. Existing TCP sessions stay open. Restart FrpX
after changing either setting. Stop FrpX before replacing or resizing the file.

### Configuration files

Configuration keys align with upstream frp, so **an unmodified
`frps.toml` / `frpc.toml` works** (camelCase, the two-part `localIP` +
`localPort` form, `[metadatas]`, and so on are all accepted).

Several defaults **deliberately diverge** from upstream, and they matter:

- `local_addr` is the merged `ip:port` form (`127.0.0.1:8080`), not upstream's
  separate `localIP` + `localPort`. The two-part form is also accepted, but do
  not mix the two styles in one file.
- Log rotation happens at **UTC** midnight (upstream uses local time), because
  the log timestamps themselves are UTC.
- `udpPacketSize` defaults to **65507** (the UDP protocol ceiling), not upstream's
  1500; set `udpPacketSize = 1500` for upstream behaviour.
- Windows `[httpSys]` is an FrpX-only default-on layer (official frp has no
  HTTP.sys offload); set `enable = false` for raw listeners.

Long-form commented examples are in [`assets/frps.toml`](assets/frps.toml) and
[`assets/frpc.toml`](assets/frpc.toml); `--gen-config` emits the shorter built-in
starter template.

## Upgrade notes

**Since 0.7.11 (Round 26):**

- **Windows: HTTP.sys offload is on by default.** If HTTP.sys has an SSL binding for
  `vhostHTTPSPort`, TLS is terminated by HTTP.sys: `https` SNI-passthrough on that
  port and vhost `CONNECT` no longer work, and the bound certificate must cover every
  vhost domain. Non-admin wildcard prefixes need a URL ACL; HTTPS needs a
  `LocalMachine\My` certificate bound with `netsh http add sslcert`. Set
  `[httpSys] enable = false` to retain the old raw listeners.
- **FrpX-only HTTP extensions.** `[httpSys]`, `[transport.httpUpgrade]`, and
  `transport.protocol = "http-upgrade"` / `"http-upgrade-tls"` are rejected by
  official frp v0.72.1 as unknown fields or protocol values. `http-upgrade` needs
  FrpX on both ends; `httpSys` is an FrpX-server option.

Since 0.5.2 there are several **behaviour changes** to check before upgrading:

| Change | Impact | What to do |
|---|---|---|
| Dashboard bound to a non-loopback address without `dashboard_user` | Refuses to start | Set credentials / set `bind_addr = "127.0.0.1"` / explicitly set `allow_insecure_dashboard = true` |
| Client `[webServer]` bound to non-loopback without credentials | Refuses to start | Escape hatch: `allowInsecureRemote = true` |
| Local UI write endpoints | Browser-shaped requests require `X-Frpx-Client: 1`; non-browser Basic-auth CLI/SDK requests may omit it | Add it to browser/JS clients; official CLI/SDK calls can omit it |
| Empty token with an **explicit** external bind | Refuses to start | Set a token / bind loopback / explicitly set `allow_insecure_no_auth = true` |
| Misspelled keys in `[acl]` | Now an error (previously silently ignored) | Fix the spelling |

**Three more since 0.5.5** (all consequences of security fixes):

| Change | Impact | What to do |
|---|---|---|
| Remotely pushed proxies **may no longer carry plugins** (`plugin` / `pluginUser` / `pluginPasswd` / `pluginHostHeaderRewrite` / `pluginStripPrefix`) | Proxies pushed from the dashboard with a plugin are rejected | Plugins may only be set in the **local config file** (a plugin decides what the client *becomes*, which the server must not choose remotely). To reach internal services, use a plain tcp/http proxy |
| Remote pushes **cannot delete or override proxies defined in the config file** | Dashboard add/remove for those proxies returns an explicit error | Edit the local config; the dashboard only manages the dynamic proxies it created (and those restored from the store) |
| Work connections require credentials | **No impact on official frpc** (it sends none by default, so the server falls back to "same source IP") | Nothing. FrpX ≥ 0.5.5 clients declare and send them automatically |

**Three more since 0.5.6** (intentional behaviour changes; see round 5):

| Change | Impact | What to do |
|---|---|---|
| **INI section and key names are lowercased** | Proxy names are lowercased (`[MCCC]` → `mccc`) | **This is a fix for upstream parity** — Go's `go-ini` lowercases too, and previously the two sides produced different names. If your scripts reference proxies by an uppercase name, switch to lowercase |
| **Cross-tenant sharing of a domain + path via `routeByHTTPUser` is no longer allowed** | Cross-tenant multi-scope registrations are rejected ("path already in use") | The server cannot distinguish a legitimate multi-scope setup from parasitic hijacking, and the latter harvests Basic credentials outright, so it was tightened. **Same-tenant** multi-scope topologies (the usage in upstream's tcpmux docs) are unaffected |
| **UDP replies are limited to visitor IPs that actually sent packets** | The client cannot make the server send UDP to an IP that never communicated | Prevents frps from being used as a UDP reflector. Honest clients see zero impact; protocols that reply from a different port (like TFTP) are **unaffected** (the limit is on IP, not port) |

**Three more since 0.5.7** (see round 6):

| Change | Impact | What to do |
|---|---|---|
| **Credential freshness checks cover all six entry points** | Logins, work connections, vnet registrations, visitor signatures, and p2p hole-punch signatures whose timestamp is outside `maxClockSkewSecs` (default ±300 s) are **rejected outright** | **No impact on official frpc** (it already uses the current time; interop is verified). Only fails when the two clocks differ by more than 5 minutes — the symptom is "control port connects but login is rejected", and the error states the skew in seconds. Sync the clocks, or raise `maxClockSkewSecs` (`0` disables the check) |
| **Cross-tenant port sharing by group name is no longer allowed** | Clients under different `user` values cannot share a port even with the same group name and `groupKey` | This closes a hijack reproduced in testing (an attacker could divert half the traffic). Multiple frpc instances **under the same tenant** (reconnects, multiple instances, several `[[proxies]]` in one config) still group normally; upstream's "one operator, several redundant backends" usage is unaffected |
| **A visitor's `run_id` cannot be empty** | Visitor connections with `run_id = ""` are rejected | Official frpc visitors **always** carry their own `run_id`, so zero impact. Previously an empty value bypassed session validation (an anonymous connection was observed pushing data into someone else's tunnel) |

**Four more since 0.5.8** (rounds 7 and 8; details there):

| Change | Impact | What to do |
|---|---|---|
| **xtcp rendezvous gains two checks**: the server binds the HELLO's source IP to the session's control-connection IP, and the provider returns a **response secret derived from `secret_key` + `sid`** (replacing the fixed `"RTNL-OK"`), compared in constant time | Fixes "read the plaintext HELLO in flight (sid leaks) ⇒ impersonate the provider and hijack the P2P session" (round 8, B-1; user plaintext was recoverable in practice). **In mixed-version setups P2P direct connect fails and falls back to relay automatically** (any new↔old combination): functionality is unaffected, you just lose the direct-connect speedup | Both ends must be 0.5.8+ to establish P2P. A one-sided upgrade **will not** break the connection; after the hole-punch window (8 s) it relays. Note that behind the same NAT an observer on the same IP may still register (the second-layer secret blocks the data) |
| **Dashboard parsing hygiene and delete-by-full-name**: `Authorization` is parsed only from the request **head** (similarly shaped lines in the body no longer "leak in"); the **wire full name** (`user.proxy`) shown in the list can be used directly for "remove proxy" | ① Before the fix, a request with `Authorization: Basic ...` in the body passed dashboard auth (inconsistent with upstream proxies/WAFs — a parsing hygiene issue); ② beforehand, deleting by the full name from the list returned 502/400 **and split the two sides' state** (the server had removed it, the client reported "not present locally") | Normal usage sees no change; after ②, names copied from the list (full or short) both delete correctly |
| **`https2http` / `https2https` upstream cleanup**: when the visitor disconnects, stop waiting on the upstream and release it immediately; connect / TLS handshake get a 10 s timeout | Before the fix, an upstream that accepted and then hung left one never-released upstream connection per visit (connection → request → leave), amplifiable by any public visitor. Waiting for response headers still has **no** artificial timeout, so long polling / SSE are unaffected | Behaviour now matches official frpc (Go's `http.Server` cancels the request context on client disconnect). Genuinely slow upstreams (that do produce data) are unaffected; this was measured |
| **`[acl]` now actually applies to the data plane** (round 7, F7-1): accepts on public **TCP proxy ports** and **HTTP/HTTPS vhost** now go through the IP allow/deny lists (before, only control connections did) | Sources you had `deny`ed "had been getting through all along"; from this version they are rejected (connection closed silently + audit event). Deployments using allowlist mode (`allow`) should take particular note: previously it was a no-op for the data plane, and from this version it **tightens to the allowlist** | **UDP proxy ports and xtcp rendezvous (p2p) UDP are still outside `[acl]`** (the dashboard has its own auth) — recorded honestly in round 7. To block UDP sources, use a firewall (**since v0.5.9, UDP proxy ports / rendezvous / dashboard are also covered by ACL**, see below) |

**Six more since 0.5.9** (round 9; details there):

| Change | Impact | What to do |
|---|---|---|
| **`[acl]` coverage completed** (E9-0 / E9-1 / E9-2): **UDP proxy ports**, **xtcp rendezvous UDP**, and the **dashboard** now also go through the IP allow/deny lists | Before the fix, UDP proxy ports **completely ignored** `[acl]` (UDP packets could reach internal services without any credentials); rendezvous and the dashboard leaked similarly (the dashboard has separate session authentication, so it was a defence-in-depth gap) | Deployments in allowlist (`allow`) mode should confirm what is permitted; to block only UDP sources you can still use a firewall. Sources suddenly being blocked after the upgrade is the config working as intended (it was silently ineffective before) |
| **Time bounds on unauthenticated connections plus a global gate** (C9-3 / C9-4): 30 s TLS handshake timeout, a yamux idle-session watchdog (30 s), a global concurrency gate for unauthenticated handshakes (2048, 5 s queue), and connections that go silent after a single `0x00` / `0x16` / `0x17` byte no longer linger forever | Before the fix, sending one byte and then going silent could pin a connection indefinitely (500 `0x00` connections were measured holding 500 fds and 6.4 MB); unauthenticated stream opening could be amplified **≈800×** (12 bytes for 9.5 KB) | Normal traffic notices nothing. Under **extreme saturation** (more than 2048 concurrent unauthenticated handshakes) new connections queue for 5 s and are then rejected — existing sessions and legitimate work streams are unaffected, including legitimate clients logging back in |
| **Audit log rotation `maxFileMB`** (A9-3; default 64, `0` disables) | Before the fix the audit file could be grown arbitrarily by public traffic (~1000 entries/s, from 37 MB/h, unbounded, also evicting real events from the ring buffer) | Rotation keeps a single `<path>.1` backup, so total usage is roughly 2× the threshold; archive `.1` yourself if you need longer history. To restore the old unbounded behaviour set `maxFileMB = 0` |
| **stcp / xtcp visitor default config works again** (A9-5; regression fix for 0.5.7 / 0.5.8) | When neither side sets `user` (upstream's default semantics, `"" == ""`), 0.5.7 / 0.5.8 could "log in, pair up, but never pass data" | Deployments with `allow_users` are unchanged; if you hard-set a `user` on both sides to work around this, you can drop it from this version on |
| **KCP session table capped at 1024** (C9-1; only when `kcp_bind_port` is enabled): at most 1024 concurrent KCP sessions, new ones are dropped (no reply, **existing sessions unaffected**) | Before the fix a 25-byte UDP packet could pin ≈15 KB of memory (**312× amplification**; 757 KB of upstream traffic pushed memory to 238 MB) | Deployments without KCP are unaffected; if a single instance consistently exceeds 1024 KCP sessions, split it |
| **Client reports plugin config errors at startup** (D9-7): on Windows a bad `unix_domain_socket` config used to be a single DEBUG line, silent at default level | Small impact (a broken config was already not working); it just goes from invisible to obvious | Nothing — read the WARN and fix the config |

Other things to note:

- **OIDC deployments must use TLS.** The OIDC `privilege_key` is the raw access
  token and appears in clear text in the login message; anyone passively
  capturing on an unencrypted link can take it.
- **By default, the client's `transport.tls` encrypts but does not verify the peer
  certificate** (same as upstream frp). It protects against passive snooping,
  not man-in-the-middle. Set `transport.tls.verifyServerCert = true` with
  `trustedCaFile`, or set upstream's `transport.tls.useSystemCa = true`; when both
  are set, the CA file is appended to the system roots. Otherwise, if you need
  MITM protection on a direct public connection, wrap it in TLS **outside**.
- **v1 login credential strength depends entirely on the token.** Since v0.5.7
  the server **checks timestamp freshness** (default ±300 s window, see the
  table above), reducing the replay window from "indefinite" to "5 minutes";
  replay is still possible within that window, and **the cost of offline token
  enumeration is unrelated to the time window** ⇒ for public deployments use a
  sufficiently random token, and prefer v2 / OIDC.
- **`user` is self-reported by the client and cannot be verified by the
  server.** Without `[[roles]]` it is just a label; and **that stays true even
  with `[[roles]]` configured** — anyone holding the shared token can claim
  someone else's `user` and obtain their role. ⇒ `[[roles]]` **is not tenant
  isolation**, only a guard against mistakes (since v0.5.7 the server logs a
  startup warning about this). For real isolation use OIDC (identity comes from
  a verified `sub`), or issue a separate token per tenant and deploy separate
  instances.
- **xtcp's "data bypasses the server" does not mean "secure against the
  server"**: the server holds `secret_key` and generates `sid` itself, so in
  theory it can derive the P2P secret. It protects against **third parties
  along the path**, not against the server.
- If you would rather not expose internal details, set
  `detailed_errors_to_client = false` (default `true`, matching upstream): it
  replaces errors sent to clients with a uniform generic message, which also
  reduces the enumeration surface for stcp/xtcp tunnel names.
- **UDP proxy replies are restricted** (since v0.5.6): the server only sends
  UDP to visitor IPs that recently sent packets to that port. This prevents
  frps from being used as a UDP reflector — normal clients only ever reply to
  the address they just received from, so they **notice nothing**.
- The example configs contain **no** proxies by default; uncomment what you
  need. SSH is no longer exposed by default.

## Round 28 parity notes (official frp v0.72.1)

Round 28 closed the remaining HTTP, admin, config, OIDC, VirtualNet and plugin parity gaps. The behaviours below are covered by tests unless explicitly marked as a limitation.

- **Cleartext HTTP/2 (h2c)**: raw vhost listeners (and the raw main-port HTTP-vhost mux) accept prior-knowledge `PRI * HTTP/2.0...`; HTTP/1.1 and h2c share the port. Limits follow Go's HTTP/2 defaults: 250 concurrent streams, 64 KiB header list, 10 s handshake. `Upgrade: h2c` is not implemented (same as upstream). h2 `CONNECT` and RFC 8441 WebSocket are FrpX supersets (official frps answers 500 / PROTOCOL_ERROR). HTTP.sys supports HTTP/2 only over TLS and takes over `vhostHTTPPort` by default on Windows; for h2c set `[httpSys] enable = false` or use a raw port.
- **HTTP.sys**: an `https://` prefix terminates TLS before matching, so it accepts `wss` / `http-upgrade-tls` only; plaintext `websocket` / `http-upgrade` match `http://` prefixes. Complete fixed-length and chunked POST/PUT bodies now keep the connection alive; malformed upstream response heads/framing fail closed; a bodyless POST without `Content-Length` still gets HTTP.sys's own 411 (send `Content-Length: 0`). Auto-HTTPS takeover requires an SSL binding covering every derived prefix host. Ctrl+C drains in-flight raw TCP/vhost and HTTP.sys requests for up to 5 s (best-effort; official frp does not drain); a yamux-specific shutdown race remains pending.
- **Vhost HTTP parity**: `X-Forwarded-For` appends the peer; `X-Forwarded-Host` / `X-Forwarded-Proto` are overwritten with the original Host/scheme; `Forwarded` is removed; `X-Real-IP` is forwarded only if the client sent it (never auto-added). `hostHeaderRewrite` changes `Host` after `X-Forwarded-Host` is captured. `OPTIONS *` returns 200 before routing/auth. 401/407 use realm `Restricted`, match Go's text bodies, and keep the connection alive. Automatic gzip negotiation/decompression follows Go (HEAD/Range do not add `Accept-Encoding`). Response status-line versions are normalized to the request's HTTP version (1.0 or 1.1); CL+TE responses are accepted (TE wins, CL removed), duplicate equal CLs collapse, and 204/304 suppress CL. Round 29 also accepts and normalizes request CL+TE / duplicate equal CL while non-chunked TE returns 501.
- **Profiling and static assets**: `/debug/pprof/profile` defaults to 30 s. Positive waits are capped at 300 s and Go `int64` Go 1.26 duration overflow ends immediately (raw listeners close with zero bytes; HTTP.sys returns 200 empty); a separate 16-slot long-wait gate returns 503 when full. `profile` uses native sampling on 64-bit Unix x86_64/aarch64 and returns a valid synthetic pprof (200) elsewhere, including Windows. `trace` returns a valid synthetic Go 1.26 execution trace v2 (200; opens in `go tool trace`). `heap` / `allocs` / `goroutine` / `block` / `mutex` / `threadcreate` return valid synthetic pprof. `webServer` pprof is anonymous; `metricsServer` pprof requires its Basic Auth. On both server and client `webServer`, `assetsDir` uses the official layout (`/` → 301 `/static/`, files under `/static/*`), GET-only (HEAD = 405), with traversal/symlink protection; missing paths are 404.
- **Client admin and CLI**: `GET /api/status` defaults to the official `{proxyType: [...]}` map; FrpX rich state is available at `?format=frpx`. Browser-shaped writes still require a loopback `Origin` and `X-Frpx-Client: 1`; non-browser Basic-auth official CLI/SDK clients may omit it. `--api-timeout` accepts Go durations on `status` / `stop` / `reload`. Usage errors exit 1, `--help` / `-v` exit 0; `frpx-client nathole` prints help and exits 0. The local web server allows 128 concurrent connections with a 10 s whole-request read timeout. The `[store]` file is official frpc JSON (`proxies` + `visitors`, camelCase `localIP` / `localPort`), with `.bak` backups on migration/rewrite; `/api/store/proxies*` and `/api/store/visitors*` are supported.
- **Numeric config**: Go `int64` fields accept negatives at parse/verify and preserve upstream runtime semantics (QUIC fields follow the same rule); integral floats such as `7000.0` / `1e3` are accepted, while `7000.5` is rejected. `serverPort` is an `int64`: `-1`, `65536`, etc. pass `verify` and fail at dial time; `0` becomes 7000. `remotePort` stays an early-validated `u16` (`-1` is rejected during parsing/verify). `frpx-server verify` without `-c` prints “the configuration file is not specified” and exits 0; `verify -c` ignores extra config flags like official.
- **OIDC**: Windows trust loads both CurrentUser ROOT and LocalMachine ROOT stores; `useSystemCa` reuses the same loader. For OIDC, `trustedCaFile` replaces system roots (official semantics). Official frpc OIDC clients keep their own proxy wire names (no subject prefix); FrpX clients retain the subject namespace. Round 29 adds synchronous JWKS refresh, discovery claim checks and official-frps wire-name fallback (see below).
- **VirtualNet**: IPv4 and IPv6 are supported (`virtualNet.address = "fd00::2/64"`, `[vnet] subnet = "fd00::/64"`; `network` is the virtual-network name); IPv6 uses low-to-high allocation, gateway `::1`, ICMPv6 echo and Neighbor Discovery (no broadcast). Windows Wintun adapters get unique `frpx-<pid>-<seq>-<rand>` names. The `virtual_net` visitor plugin is routed by native VirtualNet over `vnet_port`, not an stcp tunnel. FrpX's native VirtualNet control plane is **not wire-compatible with official frp** (same frame format, different control channel); both ends must be FrpX.
- **Plugins and transports**: `https2http` / `https2https` offer inbound ALPN `h2` + `http/1.1` by default; `enableHTTP2 = false` limits ALPN to `http/1.1`; SNI/Host mismatch returns 421. `static_file` follows official prefix/GET-only semantics with Range, If-Modified-Since and 404; `http_proxy` is HTTP/1.1 with CONNECT. KCP emits kcp-go's 10+3 Reed-Solomon FEC and uses TLS with the default `tls.enable=true` plus the `0x17` first byte, matching official peers. QUIC with `tls.enable=false` ignores CA/cert/`useSystemCa` options and uses insecure-skip-verify with no client certificate (QUIC remains encrypted).

## Round 29 parity notes (official frp v0.72.1)

Round 29 closes the remaining profiler, HTTP parser, admin, plugin, config, OIDC, NLink and mixed-interoperability gaps.

- **pprof trace and wait limits**: `/debug/pprof/trace` now returns a structurally valid synthetic Go 1.26 execution trace v2 (HTTP 200; opens in `go tool trace`) instead of 501. Positive profile / trace / delta waits are capped at 300 s; Go `int64` duration overflow (for example `seconds=i64::MAX`) ends immediately (raw = zero-byte close; HTTP.sys = 200 empty), matching Go 1.26. A dedicated 16-slot long-wait gate returns 503 `pprof busy...` to excess anonymous sleeps so they cannot occupy the 128-way panel gate. `heap` / `allocs` / `goroutine` / `block` / `mutex` / `threadcreate` remain valid synthetic/metadata pprof.
- **h2c**: `RST_STREAM` after a 1xx response now cancels the handler; a missing `:authority` falls back to the `Host` header; early 413 responses get a bounded grace period before reset; a Content-Length mismatch resets the residual stream instead of leaking it.
- **HTTP.sys**: startup only runs `netsh http show sslcert` when HTTPS is possible (about 300 ms saved for pure HTTP); WebSocket/HTTP Upgrade offload preserves raw `Transfer-Encoding` values so non-chunked TE still gets the same Go 501. Early-response handling, POST keep-alive and malformed-upstream validation from Round 28 remain.
- **Vhost HTTP**: request CL+TE and duplicate equal CL are accepted and normalized (TE wins; equal duplicate CLs collapse); non-unique/non-chunked TE returns 501; malformed chunked bodies return 404. Responses now carry a Go-style `Date`; Content-Type sniffing, HTTP/1.0 response version/framing/keep-alive, gzip edge cases and `Expect: 100-continue` (answered with 100 and forwarded upstream) match Go. Round 28 forwarding/auth/gzip rules remain.
- **Admin HTTP**: HEAD on API routes is 405; unknown `/api/v2/*` paths return a plain-text 404; frps accepts a session cookie after password login; official `/healthz` is 200 with an empty body (the FrpX `/api/healthz` extension still returns `ok`); the default favicon returns 200; percent-encoded DELETE paths still pass the CSRF check.
- **Client plugins**: `static_file` now matches official `MakeHTTPGzipHandler` quirks (case-sensitive substring `gzip`; 200/301/304/412/206/error behaviour), multi-range, `If-Range`, conditional validators (`If-Match` / `If-None-Match` / date validators; FileServer does not generate ETags), `Date`, and index symlink confinement. `http_proxy` aligns auth (any scheme with valid base64; either username or password non-empty requires auth), CONNECT status/close, gzip negotiation/decompression, Content-Length/buffering and duplicate-Host 400. Bridge SNI/Host 421 uses the absolute-URI authority for any valid scheme (not only `http`) and duplicate `Host` gets Go's 400. SOCKS5 returns REP 5/4 on connect failure and the real BND address/port on success.
- **Config**: legacy INI `includes` are parsed as INI even without `[common]`, with glob and last-one-wins semantics; TOML includes remain strict TOML. Omitted `localIP` defaults to `127.0.0.1` and omitted/empty `localPort` stays 0. `proxyProtocolVersion` accepts exactly `""` / `"v1"` / `"v2"` (no case folding or trimming) and belongs in `[proxies.transport]` (the legacy proxy-top-level form is still accepted). `allowPorts` follows Go zero-value semantics (`single > 0` wins; reversed ranges / missing end / empty objects allow nothing). `-c ""` equals no config file: `verify` prints not-specified and exits 0, the server runs flags-only, and the client fails on the empty path. Library dependency examples use `frpx-common = "1.4"` (available after the crates are published on crates.io).
- **OIDC**: an unknown `kid` or stale JWKS triggers a synchronous singleflight, rate-limited (10 s), 10 s-bounded refresh and one retry; a failed refresh may fall back to older cached keys. Discovery `issuer` must match exactly and `id_token_signing_alg_values_supported` restricts accepted algorithms; missing/null/empty `sub` is a valid bound subject. When an FrpX OIDC client connects to an official frps (no `LoginResp.user` / `_frpx` echo), proxy wire names fall back to the configured `user` (official frpc semantics); against FrpX frps the OIDC subject namespace remains.
- **NLink**: `[nlink] features = []` no longer implicitly enables `trace`; with no active capability no preamble is sent. `batch_work_conn` is sent only when both sides negotiate it and is bounded by the server cap (0 disables; client 0 uses the server default). When `knock_secret` is set, the built-in client knocker periodically sends the 33-byte sequence to every explicitly configured TCP `remotePort`; auto-assigned ports are unsupported and the visitor must share the source IP seen by the server. Mixed xtcp/stcp/sudp interop fixes: official frpc's `IP:port` QUIC SNI is tolerated; NatHole signalling streams are gracefully shut down; work connections created during registration retain the p2p route; Windows KCP transient receive errors during punching are tolerated; tcpmux `custom404Page`/404 and CONNECT parsing match official.
- **VirtualNet**: see [Official-wire VirtualNet](#official-wire-virtualnet-round-29-opt-in). The default remains native `vnet_port`; `virtualNet.mode = "official"` is FrpX-client-only and interoperates with official frp for IPv4 and IPv6.
- **I/O and builds**: Linux `io_uring` remains optional and off by default, and is unreachable with the default `tls_enable=true` + `tcp_mux=true`. Round 29 WSL2 retests showed no gain (21.0 epoll vs 17.9 fixed vs 21.3 splice MiB/s); CI compiles and tests the optional path. `scripts/bench_relay.py --no-tls` reaches bare TCP / io_uring. Windows IOCP remains Tokio/mio readiness, not a project-owned IOCP.

## Quality assurance

<!-- test-ignored: windows=16 linux=13 -->
```bash
cargo fmt --all -- --check                              # formatting
cargo clippy --workspace --all-targets -- -D warnings   # static analysis, 0 warnings
cargo test --workspace                                  # 2812 passed / 0 failed / 13 ignored (Linux)
```

The ignored count differs by platform: Windows has 16 (3 Wintun device tests
that need administrator rights and `wintun.dll`, three manual microbenchmarks
`bench_vhost_lookup`, VNet frame-cursor and HTTP fixed-relay, plus 10 doc
examples marked `ignore`); Linux has 13 (the microbenchmarks plus the 10 doc
examples). None of them are broken tests.

CI runs the same three gates on every push / PR, plus the full test suite on
three operating systems, cross-builds for three musl targets, and an end-to-end
smoke test.

**Full details in [QUALITY.md](QUALITY.md)**: the per-target test table, the CI
matrix, what dependency security actually covers (`cargo audit` / `deny` /
`vet` each mean something different), release gates, and the manual checklist.

### Benchmarks and I/O model

Performance claims are measured, not assumed; the round-11 numbers and the round-12
re-validation are in [QUALITY.md](QUALITY.md).

- **Memory is load-dependent.** The 3.5 MB figure is a bare server with no client;
  with frpx-client and 100 tunnels it was 7.4–11.5 MiB on the benchmark host. Each
  active relay adds roughly 224–244 KiB of server RSS (2 × 128 KiB relay buffers).
- **I/O is stock Tokio/mio by default; Linux `io_uring` is an optional raw-TCP path.**
  Linux sockets use mio's epoll readiness; Windows sockets use mio's IOCP-backed
  readiness (Tokio's I/O driver — not a project-owned IOCP, and no overlapped
  `WSARecv`/`WSASend`). A Linux-only `io_uring` relay backend exists but is **off by
  default**: build with `--features frpx-common/io-uring` and set `FRPX_IO_URING=auto`
  (or `require`; unset/`off` keeps the epoll path). It only engages when both ends
  are bare `TcpStream`s; TLS, yamux, encryption, compression and bandwidth throttling
  still use epoll. `auto` falls back to epoll only if ring setup fails; it uses
  fixed-buffer `READ`/`WRITE`, and optionally (default off) `FRPX_IO_URING_SPLICE=1`
  enables `IORING_OP_SPLICE` pipe zero-copy with automatic in-ring fallback. Its WSL2
  loopback gain was not conclusive (see [QUALITY.md](QUALITY.md)). Note the default
  client config has `tls_enable=true` and `tcp_mux=true`, so the work streams are
  TLS/yamux-wrapped and io_uring is **not reachable in the default config**: set
  `tls_enable=false` and `tcp_mux=false` on both ends as well. Round 29 WSL2
  measurements still showed no throughput gain, so release binaries keep the feature
  off; CI compiles and tests the optional path. Linux TUN still uses `AsyncFd` with one
  read/write syscall per packet (no io_uring); Windows Wintun uses a dedicated
  blocking `WaitForMultipleObjectsEx` thread plus a byte-bounded RX queue, not IOCP.
- **Reproduce:** `python3 scripts/bench_mem.py --frpx-bin-dir target/release`
  (Linux VmRSS; add `--official-frps ...` for a comparison) and
  `python3 scripts/bench_relay.py --frpx-bin-dir target/release` (loopback TCP
  goodput; add `--official-bin-dir ...`, `--encrypt`, `--no-tls`, `--no-tcp-mux`, `--rss`;
  `--no-tls --no-tcp-mux` is required to reach bare TCP / io_uring).
  Neither is a CI gate; quote host, load and options with every number.

## Release and deployment

### Docker

Official multi-arch (`linux/amd64`, `linux/arm64`) images are published on Docker Hub:

| Image | Contents | Entrypoint |
|---|---|---|
| [`kenvix/frpx-server`](https://hub.docker.com/r/kenvix/frpx-server) | `frps` + example server config at `/etc/frpx/frps.toml` | `frps` |
| [`kenvix/frpx-client`](https://hub.docker.com/r/kenvix/frpx-client) | `frpc` + example client config at `/etc/frpx/frpc.toml` | `frpc` |

Each release publishes immutable `:vX.Y.Z` tags. `:latest` always points to the newest stable semantic version; re-running an older release publishes only its version tag and never moves `latest` backwards. Pin a release tag for reproducible deployments. Images run as `nobody` and include CA certificates.

```bash
docker run --rm -p 17000:17000 -p 17002:17002/udp \
  -v "$PWD/frps.toml:/etc/frpx/frps.toml:ro" kenvix/frpx-server:latest

# Edit frpc.toml first (the shipped sample enables an SSH proxy).
docker run --rm \
  -v "$PWD/frpc.toml:/etc/frpx/frpc.toml:ro" kenvix/frpx-client:latest
```

`docker compose` in the repository remains a source-build developer setup; production deployments can point at the two published images instead.

### Building packages yourself

The full commands for packaging, signing, cross-compilation (including the
Android NDK environment variables), and the release gate are in
**[QUALITY.md](QUALITY.md)**.

In short: `release.py pack` unpacks what it just built and compares the `frps` /
`frpc` inside against the source artifacts by sha256, exiting non-zero on any
mismatch. That step is not optional — there really have been releases where
"the package name and version were right but the binary inside was the previous
version".

## Official-wire VirtualNet (Round 29, opt-in)

FrpX's default VirtualNet remains the native `vnet_port` protocol (both ends FrpX).
For official frp v0.72.1 interoperability, set `virtualNet.mode = "official"` on the
FrpX client(s) and keep the standard upstream `virtual_net` proxy / visitor configuration:

```toml
# FrpX client (frpc.toml) — add this line alongside the usual official-style config
featureGates = { VirtualNet = true }
virtualNet.address = "100.86.0.2/24"
virtualNet.mode = "official"
```

In this mode the FrpX client speaks the official STCP `virtual_net` plugin wire
protocol. The frps is unchanged: either an official frps or an FrpX frps without
`vnet_port` relays ordinary STCP connections. Both IPv4 and IPv6 were verified
against official frpc/frps v0.72.1 (ping + HTTP; FrpX provider with official
visitor, official provider with FrpX visitor, FrpX↔FrpX, through both server
implementations, with TLS/yamux defaults and with TLS/mux disabled).

`mode` is an FrpX extension; official frpc v0.72.1 reports
`json: unknown field "mode"`, so put it only on the FrpX endpoint(s) — official
peers keep the standard upstream config. `official` mode requires an explicit
`virtualNet.address` and does not use `autoAssign` / `serverPort` / `gateway` /
`subnet` / `network`; it uses the FrpX client's own TUN (Linux `tun`; Windows
Wintun), while the official v0.72.1 client's TUN is Linux/macOS-only.

All `[virtualNet]` runtime fields (`mode`, `address`, `mtu`, and the native-only
fields `autoAssign` / `network` / `gateway` / `subnet` / `serverPort`) are fixed at
startup. A reload that changes any of them, or disables VirtualNet when it was
enabled at startup, is rejected with a restart-required 400 instead of reporting
success while the old TUN/router keeps running; proxy and visitor changes still
reload normally. Switching native ↔ official also requires a client restart. This
is stricter than official frp v0.72.1, whose reload guard only checks that the VNet
runtime was enabled at startup and can silently keep the old `address` / `mtu`.
`mode` defaults to `native`, so existing configurations are unchanged.

## Current limitations

- **VirtualNet TUN devices**: Linux uses `/dev/net/tun` (requires root or `CAP_NET_ADMIN`);
  **Windows uses Wintun** (supported since v0.6.6, requires administrator privileges and a
  `wintun.dll` you supply yourself; the repo contains `#[ignore]`d real-adapter and bidirectional
  ping data-plane tests that must be run manually with administrator rights; the error paths for a
  missing DLL and for access denied have been verified in a non-elevated session, but the real
  data plane was not re-run this round);
  macOS is not implemented and reports a clear error instead of failing silently.
  IPv4 and IPv6 are both supported (`virtualNet.address = "fd00::2/64"`,
  `[vnet] subnet = "fd00::/64"`; `network` is the virtual-network name; IPv6 gateway `::1`, ICMPv6 echo and Neighbor Discovery);
  Windows adapters get unique `frpx-<pid>-<seq>-<rand>` names. By default the `virtual_net`
  visitor plugin is handled by native VirtualNet over `vnet_port`, not stcp. FrpX's native
  VirtualNet control plane is **not wire-compatible with official frp** (same frame
  format, different control channel), so by default both ends must be FrpX; see
  [Official-wire VirtualNet](#official-wire-virtualnet-round-29-opt-in) for the opt-in
  `virtualNet.mode = "official"` interoperability path.
- Alignment with official frp **v0.72.1** configuration fields (Round 24 snapshot:
  [run/ROUND24-FEATURE-MATRIX.md](run/ROUND24-FEATURE-MATRIX.md); later changes are in
  the Round 28 notes above):

  **Notable v0.72.1 additions**: `metricsServer` on both frps and frpc,
  `transport.tls.useSystemCa` (system roots, optionally combined with
  `trustedCaFile`), `transport.wireProtocol = "v2"`, `virtualNet` plus the
  `virtual_net` visitor plugin, and `featureGates`.

  **Implemented**: the TLS certificate group (`transport.tls.certFile` / `keyFile` / `trustedCaFile`,
  including server-side mTLS and client certificates; the client additionally supports
  `verifyServerCert`, and upstream's `useSystemCa`), `auth.tokenSource` (file / external command,
  client and server), `includes` (client config includes), `quicBindPort`, `enablePrometheus`,
  `udpPacketSize` (both ends; default 65507 rather than upstream's 1500 — see below),
  client `useEncryption` / `useCompression` (implemented against the official golib's AES-128-CFB +
  snappy stream, passing unit tests and in-memory round trips on both ends; no combined e2e against
  official frpc yet), `proxyURL` (HTTP CONNECT / SOCKS5 outbound proxy),
  `dnsServer` (A/AAAA lookups over a custom UDP DNS resolver), `natHoleStunServer` (RFC 5389
  public mapping discovery), `pprofEnable` (Go-compatible pprof and synthetic Go 1.26 trace v2;
  300 s wait cap, 16-slot 503 gate; synthetic valid pprof on Windows / Android / 32-bit / MIPS),
  `assetsDir` (official `/static/` layout,
  GET-only), `natholeAnalysisDataReserveHours`
  (NatHole analysis retention, 0 = keep nothing), `httpPlugins` (server-side login / proxy /
  work-connection callbacks), `sshTunnelGateway` (OpenSSH `ssh -R` tunnel gateway).

  **Official NatHole / xtcp**: the official controller protocol is implemented and was verified with a
  real end-to-end run against official `frpc 0.72.1` (provider and visitor completed UDP hole punching
  through the `NatHoleSid` work connection, `NatHoleClient`, and `NatHoleResp`, and the connection
  succeeded).

  Following official `pkg/nathole/{classify,analysis}.go`, the **complete NAT classification and mode
  0–4 behaviour selection** is implemented: both sides EasyNAT → mode 0; one side HardNAT → mode 1 or 2
  depending on whether ports change regularly; both sides HardNAT → mode 3 or 4; neither regular → back
  to mode 0 as a best effort. Port prediction (`portsRangeNumber` / `portsRandomNumber`), random
  listening ports (`listenRandomPorts`), TTL, `sendDelayMs` / `readTimeoutMs`, and all STUN candidate
  addresses are all sent down to the client.

  > Earlier versions of this file said "only mode 0 is covered". That conclusion predates 0.7.2 and is
  > void. 0.7.4 pins the gap shut with the `mode_选择的六个分支与官方一致` test: breaking any of the
  > six branches turns it red.

  A real limitation remains: whether a hole actually opens depends on the **actual behaviour of the NAT
  devices at both ends**. In HardNAT scenarios a failure makes the client fall back to relay according
  to `fallbackTo` — that is the designed degradation path.

  **Still not done**: end-to-end OIDC interoperability against a real external IdP (Keycloak / Azure AD
  and so on) — the current suite runs against a self-hosted minimal HTTP IdP that really serves
  discovery, JWKS and `client_credentials`, but it is not an external product.
  SSH gateway data-plane e2e **is covered** since 0.7.8 (`scripts/e2e_ssh_gateway.py`, tcp / tcpmux /
  stcp through a real `ssh -R`). It was that test which exposed the 0.7.6 token bug — the gateway
  compared the raw `--token` against an `auth_key(token, ts)` derived value, so every correct token
  was rejected. Fixed by `verify_raw_token()`.

  > ~~`webServer.tls.certFile` / `webServer.tls.keyFile` (dashboard HTTPS) is not implemented~~
  > — **correction**: dashboard HTTPS has been implemented since v0.6.x, with a real HTTPS + HSTS
  > regression (`server/src/dashboard.rs::web_server_tls_真实_https_和_hsts`). The original line is kept
  > so history is not rewritten; this line is the current state.

  > The `udpPacketSize` default **deliberately differs** from upstream: upstream defaults to 1500 while
  > FrpX has always used 65507 (the UDP protocol ceiling). Switching to 1500 would **silently truncate**
  > large UDP datagrams for existing users (the packet arrives, with content missing) — far harder to
  > diagnose than an error. Deployments that want upstream behaviour can set `udpPacketSize = 1500`
  > explicitly.

## License

This project is released under the [Apache License 2.0](LICENSE).

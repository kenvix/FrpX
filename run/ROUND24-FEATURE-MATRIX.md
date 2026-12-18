# Round 24 — NFRP vs official frp v0.72.1 feature / behavior matrix

Snapshot date: 2026-12-18 (Asia/Singapore). Baseline for NFRP: `44abafe` plus the
Round 24 commits listed in the hand-off (this report's own commit is recorded at
the bottom).

## 1. Baseline, provenance, method

| Item | Value |
|---|---|
| Official source | `fatedier/frp` tag `v0.72.1`, annotated tag `24975b3ba9f8062222a778171d343c39a56392d1`, peeled commit `e5b06c767f624883bfde83313ff244100d73630b`, tree `1ecae54e808b9c225e35820ea869e52fe7102803` |
| Official source location (scratch) | `tmp/rounds/round-24/upstream/frp` (shallow clone of `v0.72.1`; `v0.71.0` fetched for the release delta) |
| Previous baseline evaluated for deltas | `v0.71.0`, commit `4a23aa181c1d7e28eecaa8216024ed753b9d27c8` |
| Official Windows binary used for probes | `frp_0.72.1_windows_amd64.zip`, SHA-256 `a84999c49c57a6a984b294b569b4432529a526d3772e213da21eb8a2802f4e25` (matches the GitHub release digest), extracted under `tmp/rounds/round-24/upstream/official/frp_0.72.1_windows_amd64/` |
| NFRP tree | `C:/Work-Station/Rust/Rust-Frp`, `CARGO_TARGET_DIR=C:/t-frp`, builds run hidden at Idle priority |
| Official CLI reports | `frps -v` / `frpc -v` = `0.72.1`; NFRP `-v` also `0.72.1` (upstream_diff CLI: pass 14 / known 14 / diff 0 / fail 0) |

What was compared:

1. **Source inventory** of every configuration struct, proxy type, visitor type,
   plugin type, admin route, metrics/health endpoint and transport/TLS/NAT
   feature in `v0.72.1`, against NFRP's corresponding structs/handlers.
2. **Release delta** `git diff v0.71.0 v0.72.1` (127 files, +10,377/-730):
   every non-test behavioral hunk was mapped to the NFRP counterpart, including
   all 13 release-note bullets of v0.72.1 and the v0.72.0 features.
3. **Live differential probes** with the official Windows binaries versus the
   NFRP debug binaries (`C:/t-frp/debug`):
   * `tmp/rounds/round-24/upstream/probe-metricsserver/` — `metricsServer`
     (health, metrics, pprof, auth, 404s) at 127.0.0.1:17611;
   * `tmp/rounds/round-24/upstream/probe-metrics/` — `webServer` (health,
     `/metrics`, API v1/v2) at 127.0.0.1:17601;
   * `tmp/rounds/round-24/upstream/probe-client-api/` — official `frpc` and
     NFRP client local admin API at 127.0.0.1:17631;
   * `tmp/rounds/round-24/upstream/probe-formats/` — config format acceptance
     (TOML / JSON / YAML, snake_case, unknown fields, malformed input);
   * `scripts/upstream_diff.py --only cli` against the v0.72.1 binary
     (`tmp/rounds/round-24/upstream/diff-cli.json`).
4. NFRP regression evidence: the commit hashes / tests cited per row. Round 24
   config validation is in `f67e51f`; this matrix's JSON/YAML work is in the
   commit that adds `common/src/config/parse.rs` format decoding and tests.

Status legend:

* **P** — parity; implemented, with a cited test or direct probe.
* **P\*** — parity established by source review only (no live probe for that
  specific edge).
* **D** — intentional / documented divergence (reason is in NFRP docs or code).
* **G** — new gap found this round and fixed here (with tests).
* **G-REPORT** — high-confidence gap that is *not* fixed in this round; exact
  evidence is given.
* **K** — known accepted-but-not-implemented field (NFRP source explicitly says
  so); listed for completeness, not a new finding.

## 2. Executive summary

* Feature coverage against v0.72.1 is broad: all **8 proxy types**, **3 visitor
  types (+ `virtual_net` visitor plugin)**, **10 proxy plugin names (9 bridge
  plugins + native VirtualNet)**, the v0.72 **`metricsServer`**, **system-CA TLS
  verification**, **v2 binary UDP codec**, **pre-login mux gate**, **xtcp
  allowUsers precheck/session check**, **HTTP vhost 404**, and **tcpmux
  password-only auth** are present.
* **High-confidence gaps found this round and their current status** (all
  originally reproduced against the official v0.72.1 binaries; post-fix probes
  and caveats in §7–§10):
  1. ~~**Official server admin API absent**~~ — **fixed** in `211a3d5`:
     `/api/serverinfo`, `/api/proxy/{type}[/{name}]`, `/api/proxies/{name}`,
     `/api/traffic/{name}`, `/api/clients[/{key}]`, `DELETE /api/proxies`, and
     `/api/v2/{users,system/info,system/prune,clients/{key},proxies/{name}[/traffic]}`
     now exist. Round 25 (`3c6e1c9`, `ebcc773`) added per-proxy traffic /
     timestamps / offline stats and made the official v2 list envelope the
     default (`?format=nfrp` or `?all=1` keeps NFRP's native shape); writes
     still require NFRP CSRF headers; see §8.1.
  2. ~~**Official client admin API absent**~~ — **fixed** in `5b24a05` +
     `02e5ae2`: `/api/reload`, `/api/config` GET/PUT,
     `/api/proxy/{name}/config`, `/api/visitor/{name}/config`, and
     `/api/store/proxies` CRUD; store visitors are GET-only (501 writes). CSRF
     headers still required; see §8.2.
  3. ~~**Prometheus `frp_server_*` series absent**~~ — **fixed** in `5e17fdb`:
     six official frps business series with official names/labels/HELP/TYPE are
     emitted alongside `nfrp_*` (bounded 8192 per-proxy series, zero-history
     retention, vhost/visitor attribution). Residual: no Go runtime/process
     metrics on NFRP server; see §7.4.
  4. ~~**`frpc` hot reload missing**~~ — **fixed** in `5b24a05`:
     `nfrp-client reload`, `GET /api/reload`, `/api/config` GET/PUT now exist.
     Caveats: proxy-set changes rebuild the control session (brief reconnect),
     strict config is always strict, unchanged `https2*` certs still use lazy
     mtime refresh, no reload-error status field; see §5 / §8.2.
  5. ~~**Visitor xtcp tuning fields ignored**~~ — **fixed** in `5b24a05`
     (`r24-xtcp-tuning`): `protocol` override, `keepTunnelOpen`, retry limiting,
     `natTraversal.disableAssistedAddrs`; see §3.4.
  6. **CLI surface**: `frps verify` **fixed** (`1a52f72`); `frpc reload`
     **fixed** (`5b24a05`). Still absent: single-proxy shortcuts
     (`tcp`/`udp`/`http`/`https`/`tcpmux`/`stcp`/`sudp`/`xtcp`), `nathole`,
     `completion`, `--config-dir`, `--strict-config`, and 24 official frps
     flags (config-file equivalents exist; upstream_diff reports known
     `cli/*-official-only-flags`).
* **New gaps fixed by this task's own commits:** (a) official v0.72.1 accepts **JSON and YAML**
  config files (`pkg/config/load.go:108-217` detected via extension/content;
  `frps verify -c frps.json|frps.yaml` exits 0). NFRP previously parsed only
  TOML (and legacy INI). Added `serde_norway`-based YAML + `serde_json` JSON
  decoding feeding the *same* normalize/strict/default pipeline, including
  `includes` files, with 5 regression tests in `common/src/config/parse.rs`
  (commit at the bottom). (b) `frps verify -c <config>` subcommand added
  (`1a52f72`), mapping to the same check-only path as `--check`, with
  `--allow-unsafe` persistent flag; test
  `official_verify_subcommand_and_check_are_equivalent`.
* **Remaining report-only gaps:** pre-login error-reply write deadline is not
  universal; client single-proxy/`nathole`/`completion` commands and
  `--config-dir`/`--strict-config` flags; no Go runtime/process metrics on the
  NFRP server `/metrics`; YAML 1.1 vs 1.2 scalar resolution is permissive; and
  the admin-API compatibility caveats in §8 (envelopes, CSRF headers, zero
  traffic/timestamps, store visitors).
* **Known/intentional differences remain** (all pre-existing, see §10):
  `webServer /healthz` returns `ok\n` instead of an empty body (metricsServer
  `/healthz` matches official); `pprof` on non-Unix returns 501 and only
  `/debug/pprof/profile` yields a CPU profile; client `metricsServer` exposes
  approximate Rust runtime gauges (`go_goroutines` etc.) rather than Go's full
  runtime metric set; client web writes require `X-Nfrp-Client: 1` and server
  dashboard writes require `X-Nfrp-Csrf: 1`; NFRP's native VirtualNet uses a
  separate `vnet_port` protocol instead of official's visitor-plugin/address-only
  model; NFRP adds NLink, `lbPolicy`, `p2p_port`, `xtcp_transport`, `[acl]`,
  `[[roles]]`, `[audit]`, `[limits]`, `nlink`, `websocket` config blocks.

## 3. Configuration surface

Official source of truth: `pkg/config/v1/{client.go,server.go,proxy.go,visitor.go,common.go,proxy_plugin.go,visitor_plugin.go,value_source.go}`;
legacy: `pkg/config/legacy/*`; formats: `pkg/config/load.go`.
NFRP: `common/src/config/{client.rs,server.rs,proxy.rs,defaults.rs,parse.rs,validate.rs}`,
`common/src/frp_config.rs`, `common/src/frp_legacy.rs`.
Round 24 config corpus: 131 cases, 120 pass / 11 whitelisted intentional
(`f67e51f`; `scripts/upstream-corpus/`).

### 3.1 Top-level client common config (`ClientCommonConfig`, v0.72.1)

| Official fields (v0.72.1) | NFRP | Status |
|---|---|---|
| `auth.method`, `auth.additionalScopes`, `auth.token`, `auth.tokenSource` (file/exec), `auth.oidc.{clientID,clientSecret,audience,scope,tokenEndpointURL,additionalEndpointParams,trustedCaFile,insecureSkipVerify,proxyURL,tokenSource}` | All parsed; OIDC client-credentials + token-source wiring; token/tokenSource mutual exclusion; scope checks | P (`f67e51f` corpus; round 23 `r23-workconn-auth`, `r23-oidc-token-source`) |
| `user`, `clientID` | parsed/used for identity and wire names | P |
| `serverAddr`, `serverPort` (0 → 7000), `natHoleStunServer` default `stun.easyvoip.com:3478`, `dnsServer` | parsed, defaulted, used; custom DNS resolver supports search/nameList | P (`r21-dns-search`, `r22-dns-namelist`) |
| `loginFailExit` (default true), `start`, per-proxy/visitor `enabled` | parsed; NFRP explicitly only exits on server rejection (connect failures retry — documented difference, safer for autostart) | D/P |
| `log.{to,level,maxDays,disablePrintColor}` + NFRP flat `log_level`/`log_to`/`max_days` | parsed; invalid level now rejected; UTC rotation (documented) | P/D |
| `webServer.{addr,port,user,password,assetsDir,pprofEnable,tls.{certFile,keyFile,trustedCaFile,serverName,useSystemCa}}` | parsed; NFRP also accepts flat `dashboard_*` legacy keys; TLS/write CSRF hardening | P |
| `metricsServer.{addr,port,user,password,pprofEnable,tls.*}` (new in 0.72) | parsed and served on both frps/frpc | P (see §7) |
| `transport.protocol` (`tcp`/`kcp`/`quic`/`websocket`/`wss`; NFRP also `frp-v1`/`frp-v2`), `wireProtocol` (`v1`/`v2` default v1), `dialServerTimeout`, `dialServerKeepalive`, `connectServerLocalIP`, `proxyURL`, `poolCount`, `tcpMux`, `tcpMuxKeepaliveInterval`, `quic.{keepalivePeriod,maxIdleTimeout,maxIncomingStreams}`, `heartbeatInterval`, `heartbeatTimeout`, `tls.{enable,disableCustomTLSFirstByte,certFile,keyFile,trustedCaFile,serverName,useSystemCa}` | all parsed/used; round 24 invalid protocol and heartbeat constraints now validated; `useSystemCa` combines system roots + `trustedCaFile` per v0.72 | P/F (`f67e51f`; §5) |
| `virtualNet.{address}` (+ NFRP extensions `gateway`, `autoAssign`, `network`, `subnet`, `mtu`, `serverPort`; top-level `vnet_port` on server) | parsed; native implementation | D (extension; see §6 VNet) |
| `featureGates` (`VirtualNet`) | parsed and gated; verify/preflight consistent | P (`f67e51f`; round 10/21) |
| `udpPacketSize`, `metadatas`, `includes` (glob), `store.path` (+ NFRP store fields) | parsed/used; includes now also parse JSON/YAML; **NFRP default 65507 vs official 1500** (D, documented) | P/D/G |
| NFRP extensions: `nlink`, `p2p_port`, `xtcp_transport`, `dashboard_*`, `websocket`, `allow_insecure_dashboard` | parsed/used | D (superset; §6 NLink/VNet) |

NFRP `ClientConfig` anchor: `common/src/config/client.rs:57`; `MetricsServerConfig`
at `:745`, `WebServerConfig` at `:817`. Official anchor: `pkg/config/v1/client.go:32-112`.

### 3.2 Top-level server config (`ServerConfig`, v0.72.1)

| Official fields (v0.72.1) | NFRP | Status |
|---|---|---|
| `auth.{method,additionalScopes,token,tokenSource,oidc.{issuer,audience,skipExpiryCheck,skipIssuerCheck}}` | parsed/validated and enforced | P (`f67e51f`; round 23) |
| `bindAddr` (default 0.0.0.0), `bindPort` (default 7000), `kcpBindPort`, `quicBindPort`, `proxyBindAddr` (defaults to bindAddr) | parsed/used; explicit-vs-default bindAddr tracked for conflict checks; listener collision preflight | P (`r17/r18/r21` port checks) |
| `vhostHTTPPort`, `vhostHTTPTimeout` (default 60), `vhostHTTPSPort`, `tcpmuxHTTPConnectPort`, `tcpmuxPassthrough`, `subDomainHost`, `custom404Page` | parsed/used; custom 404 page, CONNECT passthrough and SNI routing tested | P |
| `sshTunnelGateway.{bindPort,privateKeyFile,autoGenPrivateKeyPath,authorizedKeysFile}` | parsed/used; default auto key path; same 5 proxy types | P (see §9) |
| `webServer.*` (as client; `assetsDir`, `pprofEnable`, TLS) | parsed/used; custom assets, CSP, TLS; legacy `dashboard_*` aliases | P |
| `metricsServer.*` (new in 0.72) | parsed/served; separate auth/TLS | P (see §7) |
| `enablePrometheus` (legacy; deprecated in 0.72) | parsed; gates webServer `/metrics`; metricsServer always serves business metrics | P/D |
| `log.{to,level,maxDays,disablePrintColor}` | parsed; invalid level rejected; UTC rotation | P/D |
| `transport.{tcpMux,tcpMuxKeepaliveInterval,tcpKeepalive,maxPoolCount,heartbeatTimeout,quic.*,tls.{force,certFile,keyFile,trustedCaFile,serverName}}` | parsed/used; `useSystemCa` rejected on server per official; heartbeat=0 defaults consistent | P (`f67e51f`; `r23-reload-parity`) |
| `detailedErrorsToClient` (default true), `maxPortsPerClient`, `userConnTimeout` (default 10), `udpPacketSize` | parsed/enforced; error redaction toggled; **NFRP default 65507 vs official 1500** (D) | P/D |
| `natholeAnalysisDataReserveHours` (default 168), `allowPorts` (int ranges/string), `httpPlugins.*` (`name,addr,path,ops,tlsVerify`) | parsed; `allowPorts` checked; plugin ops enum validated; reserve hours honored | P (`f67e51f`; round 15/22/23) |
| NFRP extensions: `vnet`/`vnet_port`, `p2p_port`, `nlink`, `lbPolicy`, `[acl]`, `[[roles]]`, `[audit]`, `[limits]`, `[websocket]`, `https` (vhost HTTPS?) | parsed/used | D (superset) |

Official anchor: `pkg/config/v1/server.go:24-218`. NFRP anchor:
`common/src/config/server.rs:145`; `SshTunnelGatewayConfig` at `:108`.

### 3.3 Proxy base & per-type fields

Official base (`pkg/config/v1/proxy.go:24-136`): `name`, `type`, `enabled`,
`annotations`, `transport.{useEncryption,useCompression,bandwidthLimit,bandwidthLimitMode,proxyProtocolVersion}`,
`metadatas`, `loadBalancer.{group,groupKey}`, `healthCheck.{type,timeoutSeconds,maxFailed,intervalSeconds,path,httpHeaders}`,
`localIP`, `localPort`, `plugin.*`.
NFRP equivalents: `common/src/config/proxy.rs:44-237`, normalized from flat
official forms in `common/src/frp_config.rs`. All base fields parsed and
validated (round 24 added empty-name, health-check type/path, localPort range,
bandwidth unit/mode, proxyProtocolVersion validation — `f67e51f`). `P/F`.

| Proxy type | Official type-specific fields | NFRP status |
|---|---|---|
| `tcp` | `remotePort` | P; port 0 auto assignment + groups supported (round 21/22 tests) |
| `udp` | `remotePort` | P; UDP binary codec + `udp_large`; same 30 s visitor session timeout; server-side `udpPacketSize` |
| `http` | `customDomains`, `subdomain`, `locations`, `httpUser`, `httpPassword`, `hostHeaderRewrite`, `requestHeaders.set`, `responseHeaders.set`, `routeByHTTPUser` | P; both username or password enable Basic Auth; no-route now 404 like 0.72; custom 404 page; path traversal rejection (NFRP extra security) |
| `https` | `customDomains`, `subdomain` | P; SNI-only routing; TLS passthrough |
| `tcpmux` | `customDomains`, `subdomain`, `httpUser`, `httpPassword`, `routeByHTTPUser`, `multiplexer` (`httpconnect`) | P; HTTP CONNECT; password-only auth fixed; group auth scope requires matching user/password; passthrough |
| `stcp` | `secretKey`, `allowUsers` | P; default allow only owner; encrypted relay; round 23 visitor rekey |
| `sudp` | `secretKey`, `allowUsers` | P; UDP data plane; visitor pending cap |
| `xtcp` | `secretKey`, `allowUsers`, `natTraversal.disableAssistedAddrs` | P for key/allowUsers + QUIC/KCP; provider `disableAssistedAddrs` now controls the `NatHoleClient` assisted-address list (round 24) |
| plugin (any type) | 10 official plugin names listed in §5 | P/G; see §5 |

Official type map: `pkg/config/v1/proxy.go:255-407`. NFRP `SUPPORTED_PROXY_TYPES`
(`parse.rs:463-465`) contains exactly those 8. Unknown types are rejected at
decode time; per-type field misuse is rejected via
`validate_proxy_fields_by_type` (`parse.rs:593-596`, round 23).

### 3.4 Visitor fields

Official base (`pkg/config/v1/visitor.go:29-64`): `name`, `type`, `enabled`,
`transport.{useEncryption,useCompression}`, `secretKey`, `serverUser`,
`serverName`, `bindAddr` (default 127.0.0.1), `bindPort` (negative = no local
listener), `plugin.*`.
XTCP adds `protocol` (default quic), `keepTunnelOpen`, `maxRetriesAnHour`
(default 8), `minRetryInterval` (default 90), `fallbackTo`, `fallbackTimeoutMs`
(default 1000), `natTraversal.disableAssistedAddrs`.
Visitor plugin: `virtual_net` with `destinationIP`.

NFRP: `common/src/config/proxy.rs`; all base + fallback + tuning fields parsed.
Round 24 validation rejects bad XTCP visitor field types (`f67e51f`) and the
tuning fields are now retained by `VisitorConfig` (`r24-xtcp-tuning`).
Statuses:

| Field | NFRP |
|---|---|
| `name/type/enabled/transport/secretKey/serverUser/serverName/bindAddr/bindPort` | P |
| `fallbackTo` / `fallbackTimeoutMs` | P (round 10/21/22 tests; default 1000 ms; fallback chain cycle guard) |
| `protocol` | **P**: explicit `kcp`/`quic` overrides NFRP's top-level `xtcp_transport`; empty inherits it (both default `quic`). Sent in `NatHoleVisitor.protocol` and selects the visitor's QUIC/KCP tunnel session (`client/src/p2p.rs`). |
| `keepTunnelOpen`, `maxRetriesAnHour`, `minRetryInterval` | **P**: background keepalive starts an immediate hole punch (no local connection needed), probes every `minRetryInterval` (default 90 s), retries via a token bucket of `maxRetriesAnHour`/hour (default 8) and enforces the official 10 s minimum between makeNatHole starts; follows reconnects by P2PRoute generation. |
| `natTraversal.disableAssistedAddrs` | **P**: official NatHole `Prepare` sends local non-loopback IPv4 interfaces (same UDP port, max 10) in `AssistedAddrs` by default, or omits them when true; applies to visitor `NatHoleVisitor` and xtcp provider `NatHoleClient`. Private RTNL has no assisted-address concept. |
| `plugin.type=virtual_net` + `destinationIP` | P/D: recognized; routed through NFRP native VirtualNet rather than official stcp/visitor-plugin data plane |

### 3.5 Configuration formats and `verify`

| Format | Official v0.72.1 | NFRP before R24 | NFRP after R24 |
|---|---|---|---|
| TOML | yes (content auto-detected) | yes | yes |
| YAML (`.yaml`/`.yml`) | yes | **no** — `toml error` | **G fixed**: `serde_norway` decode → same TOML-value pipeline, client/server/includes/tests |
| JSON | yes | **no** — `toml error` | **G fixed**: `serde_json` decode → same pipeline |
| Legacy INI | yes (deprecated) | yes (`frp_legacy.rs`, case preservation) | yes |
| Includes in JSON/YAML | yes (`LoadConfigureFromFile`) | no | **G fixed** (tested `ClientConfig::load` with `.json` and `.yaml` includes) |
| Unknown fields on JSON/YAML | strict (`DisallowUnknownFields`) | n/a | strict, tested |
| Top-level `null` in JSON/YAML | Go zero-value semantics | n/a | mapping-level `null` = unset; array `null` rejected; tested |
| Env template rendering | all formats | TOML/INI | renders before format detection (same path; not separately re-tested for JSON/YAML) |

Evidence that official accepts JSON/YAML:
`frps verify -c frps.json` → `syntax is ok`; `frps verify -c frps.yaml` → `syntax is ok`;
`frpc verify -c frpc.json` → `syntax is ok`; `frpc verify -c frpc.yaml` (after
fixing the YAML 1.1 `y` name in our ad-hoc probe) accepted. NFRP before fix:
`toml error: TOML parse error at line 1, column 1` for JSON and `line 1,
column 9` for YAML. Files are retained in
`tmp/rounds/round-24/upstream/probe-formats/`.

#### 3.5.1 JSON/YAML implementation notes

* Format order mirrors official `LoadConfigure` (`pkg/config/load.go:176-217`):
  TOML first; on TOML failure, JSON if first non-whitespace char is `{`, else
  YAML. A YAML value that is not a mapping falls back to the original TOML
  error (so malformed TOML still gets its useful diagnostic).
* JSON/YAML is converted to `toml::Value` (`json_value_to_toml`) and then flows
  through the existing `normalize_*`, per-type field validation, strict
  deserialization, `complete()`, and TLS-trust checks — no second field map.
* Mapping-level `null` is dropped before TOML conversion (Go treats null as
  zero/unset); array-level `null` is a hard error. Integers outside `i64` and
  non-finite numbers are rejected.
* YAML scalar resolution is parser-specific: official uses `sigs.k8s.io/yaml`
  (YAML 1.1 bool words), `serde_norway` is YAML 1.2-style. Example observed:
  unquoted proxy `name: y` is accepted as `"y"` by NFRP but rejected by official
  `frpc verify` (`cannot unmarshal bool into ... name`); NFRP is more permissive
  here, so existing official YAML configs still work when quoted/valid.
* The fix is in this round's `fix: round 24 support official JSON/YAML config
  formats` commit; tests:
  `official_json_and_yaml_configs_parse_for_client_and_server`,
  `json_and_yaml_unknown_fields_are_rejected`,
  `json_and_yaml_include_files_are_merged`,
  `json_null_fields_fall_back_to_defaults`,
  `malformed_json_and_yaml_are_rejected`.

## 4. Proxy types, visitors and plugins — behavior matrix

### 4.1 Proxy types (official list: `pkg/config/v1/proxy.go:255-265`)

| Type | Core behavior checked | NFRP evidence / finding |
|---|---|---|
| `tcp` | remote port listen, group load balancing, auto port, PROXY protocol, encryption/compression, bandwidth | Implemented; group/auth/auto-port fixes in rounds 21–22; round 24 config validation |
| `udp` | per-proxy work conn, visitor-address sessions, UDP packet size, binary codec under v2, SUDP separate | Implemented; v2 `binary-v1` capability in `common/src/frp/wire.rs:21,69`; `udp_large` v1 extension; round 12 tests |
| `http` | domains/subdomain/locations, Basic Auth (either credential), Host rewrite, request/response headers, `routeByHTTPUser`, 404, custom 404 page | Implemented; auth condition checks `http_user || http_pwd` (`server/src/vhost/http.rs:287`); no-route returns 404/custom404 (`:264-278`); dot-segment rejection is an NFRP security addition |
| `https` | SNI-only routing without terminating TLS; domains/subdomain | Implemented; SNI parser + vhost; round 21 plugin gate |
| `tcpmux` | HTTP CONNECT mux on `tcpmuxHTTPConnectPort`; `multiplexer=httpconnect`; per-user auth/route; group; passthrough | Implemented; password-only auth (`vhost/tcpmux.rs:158`); group auth scope equality (round 21); passthrough |
| `stcp` | no public port; `secretKey`; `allowUsers` (empty = owner); encrypted relay | Implemented; round 23 visitor rekey / allowUsers fixes |
| `sudp` | secret UDP relay; `secretKey`; `allowUsers` | Implemented; pending cap round 21; dual-stack visitor round 21 |
| `xtcp` | NAT hole punch (QUIC/KCP), P2P with relay fallback; `secretKey`; `allowUsers`; exact peer IP:port for QUIC/KCP; visitor fallback | Implemented; `p2p.rs:188-201,1587-1760` exact `sameUDPAddr` semantics (round 23); allowUsers checked in precheck *and* session path (`p2p.rs:817-895`; `nathole_official.rs:1027-1035`); KCP direct path |

All 8 official proxy type names are accepted. NFRP does not accept unknown
types silently (decode-time error). `xtcp` has two paths: NFRP's private RTNL
UDP rendezvous when `p2p_port` is set, and official NatHole control-message
rendezvous when the client has `mapped_addrs`/`natHoleStunServer`; the latter
is what official `frpc` uses.

### 4.2 Visitor types and plugins

| Type / plugin | Official | NFRP |
|---|---|---|
| `stcp` visitor | local TCP listen, `secretKey`, `serverName/serverUser`, `fallbackTo` target | Implemented (round 23 visitor rekey) |
| `sudp` visitor | local UDP listen, secret UDP relay | Implemented; dual-stack test round 21 |
| `xtcp` visitor | P2P session (QUIC/KCP), STUN, fallback modes, fallbackTo | Implemented: QUIC + official NatHole QUIC/KCP, fallback, `protocol`, `keepTunnelOpen`/retry limiting, `disableAssistedAddrs` (see §3.4; round 24) |
| `virtual_net` visitor plugin (`destinationIP`) | official VNet visitor via virtual client/controller | Recognized; NFRP routes via native `[virtualNet]` + `[vnet] serverPort`; destination IP parsed/validated, native subnet routing. Documented extension (`common/src/config/proxy.rs:448-466`; `docs/assets/pages.js` VNet section) |

### 4.3 Client plugins (official names: `pkg/config/v1/proxy_plugin.go:24-43`)

| Plugin | NFRP bridge | Notes |
|---|---|---|
| `http_proxy` | yes | forward proxy; HTTP/HTTPS; auth fields |
| `socks5` | yes | SOCKS5 |
| `static_file` | yes | assets dir + prefix; HTTP auth |
| `unix_domain_socket` | yes | Unix path; Windows limitation handled (round 21 Windows probe returned explicit error); abstract `@name` on Linux |
| `http2http` | yes | Host header rewrite / headers |
| `http2https` | yes | upstream TLS verify/CA options |
| `https2http` | yes | inbound cert/key; HTTP2 flag; cert reload |
| `https2https` | yes | inbound cert/key; HTTP2 flag; cert reload |
| `tls2raw` | yes | inbound TLS termination → raw TCP; cert/key |
| `virtual_net` | yes (native path) | See visitor/VNet notes; NFRP `Plugin::VirtualNet` rejects ordinary stcp work conn and requires native VNet runtime |

All 10 official plugin names are recognized (`parse.rs:524-552`), 9 use the
HTTP/stream bridge and `virtual_net` uses native VNet. README's "nine upstream
plugins" counts the 9 bridge plugins.

### 4.4 Plugin behavior details

| Behavior | Official v0.72.1 | NFRP |
|---|---|---|
| `httpPlugins` ops: `Login`, `NewProxy`, `CloseProxy`, `Ping`, `NewWorkConn`, `NewUserConn` | server calls configured HTTP endpoint; reject / `unchange=false` content replacement | Implemented in `common/src/plugin.rs` (same response model; round 21 malformed-link handling; round 23 bridge framing) |
| `httpPlugins.tlsVerify` | verify plugin TLS cert | Implemented (`httpc`); default false; SNI/custom CA config |
| `httpPlugins` 10 s timeout | yes | yes (`common/src/plugin.rs`) |
| `https2http` / `https2https` cert/key refresh | v0.72 `frpc reload` re-reads unchanged-proxy certs; on failure keeps previous and reports status/log error | NFRP now has `nfrp-client reload` / `GET /api/reload` (`5b24a05`). Unchanged-proxy certs remain cached by file **mtime+size** and rebuild lazily on new connections; failure keeps `last_good` and logs a warning (`client/src/plugin.rs:227-343`). Changed proxies are recreated by reload (pick up new cert). Residual differences: no proactive reload-time cert read for unchanged proxies, and no proxy-status field carrying the reload error (log only). Only new connections see a new cert (same as official) |
| generated self-signed cert (`crtPath=""`) | unchanged on reload | `tls_bridge` generates/reuses in-memory config (test `tls_bridge_without_cert_generates_and_reuses_in_memory_config`) |
| `https2http` cert used for outbound HTTPS verify? | `https2http` has `trustedCaFile` etc | Implemented |
| `http2https` / `https2https` HTTP/2 | configurable `enableHTTP2` default true | Implemented; bridge h2 prior-knowledge / TLS via rustls; tests round 10/21 |
| `static_file`, `http_proxy`, `socks5` auth | official optional basic auth | Implemented (plugin option fields; tests in `plugin_bridge.rs`) |

## 5. v0.72.1 release-delta audit (v0.71.0 → v0.72.1)

The tag diff touches 127 files. Release-note bullets and other behavioral hunks
were checked one by one:

| # | Official change | NFRP status / evidence |
|---|---|---|
| 0.72.0-1 | frpc verifies server certs with **system CAs**, optionally combined with `trustedCaFile` | P: `common/src/frp/tls.rs:256-374,699-768`; native roots are combined with file CAs; native failure falls back to file CA only if file valid; tests `official_use_system_ca_*`; validation requires TLS/wss and client-only |
| 0.72.0-2 | `frpc reload` refreshes `https2http`/`https2https` certs for unchanged proxies, keeps old on failure, reports error in status/logs | Partial P: `nfrp-client reload` + `/api/reload` now exist (`5b24a05`), and `https2*` uses lazy mtime-based refresh + last-good fallback (`tls_bridge_reuses_tls_config_across_connections_and_reloads_on_cert_change`). Residual: unchanged proxies are not proactively re-read at reload time (new connection triggers the cache check), and reload errors are logged but not surfaced in proxy status |
| 0.72.0-3 | `metricsServer` added to frps **and frpc**: separate listener for `/healthz`, `/metrics`, optional pprof; defaults 127.0.0.1; disabled unless port set; own credentials/TLS; frps serves business metrics without `enablePrometheus`; frpc runtime metrics only; deprecated webServer endpoints | P: probe §7. `common/src/metrics_http.rs`, server `serve/startup.rs:1109-1132`, client `main.rs:448-485`; auth/TLS/pprof tests; `--check` validates TLS |
| 0.72.0-4 | frpc reload changes not lost during reconnect; config source updates with control handoff | P*: reload is applied in the client main loop, updates the pending proxy table even while disconnected, and rebuilds the control session on proxy-set changes (`client/src/reload.rs`). This is a full-session rebuild (brief reconnect) rather than official's selective control handoff; unchanged proxies keep their state where possible. Tests in `client/src/reload.rs` |
| 0.72.0-5 | yamux busy-loop / blocked-write close fixes | Rust yamux 0.13 vs Go fatedier/yamux 0.3.1: cannot map one-to-one; NFRP mux has its own keepalive/watchdog/stream cap tests (round 21/23). No direct repro of upstream Go bug in NFRP |
| 0.72.0-6 | frps closes replaced/failed control session mux context immediately | P*: NFRP mux session lifecycle / control replacement tests round 21–23; server control channel is per-session |
| 0.72.0-7 | xlog prefix data race | Rust `tracing` has no shared mutable prefix; NFRP log fields safe; round 21 log sanitization |
| 0.72.0-8 | HTTPS/tcpmux listener handoff pending connection closed | NFRP has own listener cleanup / abort on drop (`vhost/listen.rs`), plus round 23/22 tests; not directly equivalent |
| 0.72.0-9 | negative `pool_count` rejected (panic/DoS fix) | P*: official `frpc verify` accepts negative (rejection is at server Control init); NFRP server does not preallocate from `Login.pool_count`, so no panic path; config accepts negative like official client verify. Round 24 corpus did not add a client-side rejection |
| 0.72.0-10 | `frpc verify` honors `featureGates` | P: NFRP already uses `validate_feature_gates` in both verify/startup (round 10/21/24) |
| 0.72.0-11 | case-insensitive customDomains under subDomainHost | P*: NFRP host canonicalization lowercases; domain validation tests; `f67e51f` |
| 0.72.0-12 | **v2 binary UDP codec** `binary-v1` negotiation; JSON fallback when not negotiated | P: `common/src/frp/wire.rs:21,67-69,251-263` advertises/selects `binary-v1`; `frp/msg.rs:1035-1300` codec; `frp/conn.rs` v2 codec selection + v1 `udp_large` extension; round 12/21 tests |
| 0.72.1-1 | port allocation race when reused reserved port | P*: NFRP auto-port reservations are atomic (round 22 `r22-tcp-group-auto`; `registry` auto-port tests); no separate race repro against official |
| 0.72.1-2 | frps releases already-opened listeners on init failure | P*: NFRP `StartupTasks` drops/aborts listeners on failure; `server/src/serve/startup.rs` + collision preflight; in-process tests round 17–23 |
| 0.72.1-3 | tcpmux/HTTP listener underlying close when muxer start fails; WS listener shutdown | P*: NFRP per-listener tasks are owned/aborted; vhost listener tests |
| 0.72.1-4 | legacy `pprof_enable` ignored unless dashboard TLS | P: `frp_legacy.rs:539,1210`, tests at `:2514-2585`; `effective_pprof_enable()` independent of TLS |
| 0.72.1-5 | xtcp only serves QUIC from hole-punched peer address | P: `client/src/p2p.rs:188-201,1587-1760`, `sameUDPAddr` exact IP+port + IPv4-mapped handling; tests `peer_addr_match_is_port_exact_and_accepts_mapped_v4` etc (round 23) |
| 0.72.1-6 | waits for first byte head-of-line: WS/KCP accepts no longer block | P*: NFRP accepts each TCP/WS/KCP connection into its own task; WS/HTTP sniff at per-connection (`serve/conn.rs:192-270`), KCP accept loop spawns per conn |
| 0.72.1-7 | HTTP vhost no-route → 404 directly (not reverse proxy) | P: `server/src/vhost/http.rs:264-278` returns `not_found_response(&opts)`; tests custom 404 (`:2365-2395`) |
| 0.72.1-8 | prelogin gate: max 2 streams before login, 30 s login deadline; bounded prelogin error writes | Partial: 2 streams / 30 s implemented for yamux & QUIC (`serve/conn.rs:60-64,144-150,310-337,414-490`; `SessionLoginGate`); error reply write bound: only `START_WORK_CONN_ERROR_TIMEOUT` in `work.rs:124`; generic `reject_with` / invalid `NewWorkConn` reply paths are not wrapped in a write timeout (**minor residual gap, reported**; no exploit claimed) |
| 0.72.1-9 | tcpmux `httpconnect`: `httpPassword` alone enables auth (was ignored if user empty) | P: `server/src/vhost/tcpmux.rs:158-167` (`!http_user.is_empty() || !http_pwd.is_empty()`); generic vhost uses same rule (`vhost/http.rs:287`); tests |
| 0.72.1-10 | yamux window-update overflow rejection (fatedier/yamux v0.3.1) | Dependency-level: NFRP uses `yamux 0.13` (rust-yamux), which has its own window accounting; not a byte-for-byte Go change. No adapter possible. Mux has its own stream-count / keepalive tests |
| 0.72.1-11 | xtcp visitor `allowUsers` enforced when hole session created directly | P: `p2p.rs:817-895` precheck + signature + allow check before `start_session`; `nathole_official.rs:1027-1035`; round 23 `d21267c` rekeyed visitors |
| other delta | `client/health`: reset failed streak on success; wait using timer | P: `client/src/health.rs` resets `consecutive_failures` on success, tests `one_success_clears_the_streak`, `needs_several_failures_before_giving_up` |
| other delta | vhost `checkRouteAuthByRequest(nil)` false + CONNECT body rejection | P: NFRP routes then auths; no-route 404; CONNECT with body rejected at `vhost/http.rs:337-369` |
| other delta | `certificate` refresh snapshot with `GetCertificate` (new conns only) | NFRP lazy cache mtime; existing connections keep old TLS config (test); gap is status reporting (§4.4) |

## 6. NFRP extensions and cross-cutting features

These are NFRP supersets, not v0.72.1 parity requirements, but they are part of
the feature matrix requested for Round 24.

### 6.1 NLink v1 (`docs/nlink.md`; `common/src/nlink/`; `client/src/nlink.rs`, `server/src/nlink.rs`)

Default-off, bilaterally negotiated extension; official traffic is byte-for-byte
unchanged when not negotiated. Capability/config inventory:

| Capability | Config (client / server) | Status / evidence |
|---|---|---|
| QUIC transport + connection migration | `[nlink] enable`, `quic`, `quic_addr`, `quic_migrate`; server `quic_listen` | Implemented; `docs/nlink.md` capability table; e2e NLink cases (20 in docs) |
| Session resumption + listener/port/vhost/visitor retention | client `resume`; server `resume_ttl` (default 30) | Implemented; round 21/23 resume commits, token binding, `ResumeCommit` v2 + chunking |
| Zero-trust identity token on work conns | `identity_ttl`; auto when NLink enabled | Implemented; round 21/23 (`r23-nlink-resume-auth`, `r23-workconn-auth`) |
| Per-user × proxy rate limiting | server `[[nlink.limits]]` (`user`, `proxy`, `rate`, `burst`) | Implemented; round 22 bucket bound; round 21 nlink pool permit |
| Port knocking | server `[[nlink.knock]]` (`port`, `secret`, `window`); client `knock_secret` | Implemented; docs |
| Batched work connections | `batch_work_conn` | Implemented; docs |
| End-to-end trace | `trace_id` in frames; server `features` includes `trace` | Implemented; docs |
| XTCP mixed-version policy | `xtcp_policy` / `xtcp-policy` capability | Implemented; round 23 exact peer check; docs compatibility matrix |
| Compile-time trim | Cargo feature `nlink`; `--no-default-features` | CI `cargo check --workspace --no-default-features`; round 21/22 fixes |

Compatibility: NFRP×NFRP supports all; NFRP×official falls back for QUIC/migration,
resume, token, rate-limit, batch, knock, trace (official side never sees NLink);
XTCP direct uses explicit policy. Preamble failure auto-falls back to standard
mode. `docs/nlink.md` says every compatibility-matrix row has an e2e case.

### 6.2 VirtualNet (`common/src/vnet_config.rs`, `common/src/vnet.rs`, `client/src/vnet.rs`, `server/src/vnet.rs`)

| Item | Official v0.72.1 | NFRP |
|---|---|---|
| Enabling | `featureGates.VirtualNet = true` + `virtualNet.address` on client; provider `virtual_net` proxy plugin + visitor `virtual_net` plugin (`destinationIP`) | `featureGates.VirtualNet`; `[virtualNet] address` / `serverPort` (default 7003 for client when omitted); server `[vnet] subnet` + `serverPort`/`vnet_port`; `virtual_net` plugin names recognized |
| Data plane | visitor plugin tunnel through server/controller; TUN at both ends | Native dedicated TCP `vnet_port` protocol (`VnetHub`), TUN via Linux `/dev/net/tun` or Windows Wintun; no macOS TUN (clear error) — documented |
| Addressing | single `address`; official controller assigns/routes | `address`, `autoAssign`, `gateway`, `network`, `subnet`, `mtu`; auto-assign pool; same-network isolation; NFRP extension |
| Routing | server controller routes by destination `/32` from visitor plugin | NFRP routes by subnet/address; `destinationIP` validated; `virtual_net` proxy requires native runtime (else explicit error/verify failure) |
| Security | ACL/role hooks | Source-address spoofing check (`dropped_spoofed`), network isolation, ACL on VNet entry; rounds 4/7/10/21/22 tests |
| Feature trim | official always built | NFRP Cargo feature `vnet`; with it off, config preflight reports unsupported |

Known caveat: Windows Wintun requires admin + user-supplied `wintun.dll`; the
real-adapter data-plane tests are `#[ignore]`d/manual (README "Current limitations"),
and macOS TUN is unsupported.

### 6.3 Load balancing

| Feature | Official v0.72.1 | NFRP |
|---|---|---|
| `loadBalancer.group` + `groupKey` for tcp/udp/http/https/tcpmux groups | yes; group auth; vhost group router | P; group key constant-time check; HTTP/HTTPS/TCPMUX scope; auto-port group sharing; round 21/22 fixes |
| `remotePort = 0` group member shares first member's auto port | upstream behavior | P (round 22 `r22-tcp-group-auto`, `r22-udp-autoport-group`) |
| Scheduling | official uses channel/round-robin | default `roundrobin`; optional NFRP `lbPolicy = "leastconn"` (default roundrobin, documented superset) |
| HTTP/tcpmux group auth consistency | group members must share auth/routeByHTTPUser | P (round 21 `r21-tcpmux-lb`, `40c074e`) |

`lbPolicy` only affects NFRP scheduling; doesn't change wire. Default matches
official. Evidence: `server/src/registry.rs:2395-2505`; tests `lb_policy_parsing`,
`lb_policy` default roundrobin.

### 6.4 Bandwidth limiting

| Feature | Official v0.72.1 | NFRP |
|---|---|---|
| Per-proxy `transport.bandwidthLimit` (`KB`/`MB`, case-insensitive, numeric forms) | yes | P; parsing/normalization round 21 `r21-throttle-units`; supports numeric bytes |
| `bandwidthLimitMode` = `client` (default) / `server` | yes; server applies limiter only in server mode | P; server-side limiter implemented round 5; both sides don't double-limit; round 21 `r21-bw-leftover` covers leftover bytes; tests |
| Applied to TCP/UDP/vhost/plugin/P2P | official per proxy | P with per-proxy shared `SharedLimiter` (`client/src/registry.rs:127-136`), including UDP/SUDP/plugin/P2P; round 21 overflow-safe |
| NFRP `nlink.limits` rate limiting | extension | separately implemented (see §6.1) |

## 7. Metrics, health and observability

### 7.1 Endpoint matrix (live probe, `probe-metricsserver/`)

Config used: official `metricsServer.{addr=127.0.0.1,port=17611,user=monitor,password=secret,pprofEnable=true}`
vs NFRP `[metricsServer]` same. `webServer` disabled. Requests were sent with and
without Basic Auth; results identical unless noted:

| Path / method | Official v0.72.1 | NFRP | Verdict |
|---|---|---|---|
| `GET /healthz` anonymous | 200, empty body, no Content-Type | 200, empty body, `text/plain; charset=utf-8` | P (status/body empty; header extra benign) |
| `GET /metrics` no auth | 401 `Unauthorized` | 401 `Unauthorized` | P |
| `GET /metrics` auth | 200; `frp_server_*` business + Go runtime/process metrics | 200; `frp_server_*` business + `nfrp_*` extra metrics | P for business series (`5e17fdb`); Go/process runtime series still absent (D) |
| `GET /` `/api/status` (any auth) | 404 | 404 | P (metricsServer has no dashboard/API) |
| `GET /debug/pprof/` no auth / auth | 401 / 200 HTML | 401 / 200 HTML | P status |
| `GET /debug/pprof` (no slash) | 404 | 404 | P |
| `GET /debug/pprof/profile?seconds=1` | 200 protobuf CPU profile (on Windows too) | on Windows: 501 with explicit message; on 64-bit Unix returns protobuf | D (README/QUALITY document platform limits) |
| `GET /debug/pprof/symbol` | 200 `num_symbols: …` | 200 `num_symbols: 0` | D approximation |
| `GET /debug/pprof/trace`, `/heap`, `/allocs`, `/block`, `/goroutine`, `/mutex`, `/threadcreate` | 200 real Go data | 200 text explaining Rust runtime / only CPU profile | D approximation |
| `/debug/pprof/cmdline`, `/debug/pprof/unknown` | 404 | 404 | P |
| pprof disabled | 404 | 404 | P (`metrics_http.rs:380-403`) |

Both also implement Basic Auth for one-sided credentials (password-only) and
`/healthz` anonymous; NFRP tests `healthz_is_anonymous_but_metrics_requires_auth`,
`pprof_routes_are_exact_and_opt_in`.

### 7.2 `webServer` health/metrics (probe `probe-metrics/`)

| Endpoint | Official v0.72.1 | NFRP |
|---|---|---|
| `GET /healthz` | 200 empty | 200 `ok\n`; headers `text/plain`; NFRP also exposes `/api/healthz` |
| `GET /metrics` with `enablePrometheus = true` | 200 `frp_server_*` + Go/process metrics | 200 `frp_server_*` + `nfrp_*` metrics |
| `GET /metrics` without flag | 404 (`404 page not found`) | 404 with hint text `enablePrometheus = true` |
| `/api/status` etc | official server API (see §8) | custom API (see §8) |

`/healthz` body difference is documented in NFRP docs (`/api/healthz` returns
`ok`), but official upstream README says "empty HTTP 200 response". Status-compatible,
body differs. Not fixed because existing NFRP docs/tests assert `ok\n`; report as
minor documented divergence.

`enablePrometheus` is deprecated in official 0.72 in favor of `metricsServer`;
NFRP keeps the legacy endpoint gated exactly like official and serves metrics
on metricsServer regardless. `metricsServer` on frpc exposes Rust runtime
approximations; tests only require `go_goroutines`/`go_info` naming and no `frp_`
business metrics (`client/src/runtime_metrics.rs`).

### 7.3 Health-check feature (`proxies[].healthCheck`)

| Behavior | Official v0.72.1 | NFRP |
|---|---|---|
| `tcp` / `http` probes; `path`, `httpHeaders`, timeout, interval, maxFailed | yes | yes (`client/src/health.rs`); round 24 validates type/path/HTTP header names |
| failed streak reset on success (0.72 change) | yes | P; tests `one_success_clears_the_streak`, `needs_several_failures_before_giving_up` |
| HTTP probe timeout / no follow redirects | official | NFRP probe timeout; HTTP 200 only; headers sent |
| unhealthy → CloseProxy; recovered → NewProxy; health state per generation | yes | P; round 10/15/16/21 health race fixes; `r24-alias-remove-health` in progress |
| status in client web | official `/api/status` per-proxy | NFRP `/api/status` `healthy` field |

### 7.4 Prometheus metric parity (was G5; fixed in `5e17fdb`)

Official `server/metrics` probe (with `enablePrometheus=true`):
`frp_server_client_counts`, `frp_server_proxy_counts` (`type`),
`frp_server_proxy_counts_detailed` (`type`,`name`), `frp_server_connection_counts`
(`name`,`type`), `frp_server_traffic_in` / `frp_server_traffic_out` (`name`,`type`),
plus Go/process/promhttp metrics. Source:
`pkg/metrics/prometheus/server.go:54-145`.

NFRP `GET /metrics` probe **before** `5e17fdb` (with `enablePrometheus=true`):
`nfrp_clients_total`, `nfrp_clients_rejected`, `nfrp_proxies_total`,
`nfrp_proxy_failures`, `nfrp_conns_total`, `nfrp_conns_rejected`,
`nfrp_bytes_up_total`, `nfrp_bytes_down_total`, `nfrp_http_requests_total`,
`nfrp_https_conns_total`, `nfrp_tcpmux_conns_total`, `nfrp_visitor_conns_total`,
`nfrp_visitor_rejected_total`, `nfrp_p2p_success_total`, `nfrp_p2p_failed_total`,
`nfrp_clients_active`, `nfrp_proxies_active`, `nfrp_conns_active`,
`nfrp_uptime_seconds`.

After `5e17fdb`, NFRP emits the same six official frps business series with the
official names / HELP / TYPE / label order alongside the old `nfrp_*` metrics:

* `frp_server_client_counts` = current online clients;
* `frp_server_proxy_counts{type}` = current proxy count by type;
* `frp_server_proxy_counts_detailed{name,type}` = current 0/1 per proxy (label
  series retained at 0 after close, bounded to 8192 entries with LRU over idle
  labels);
* `frp_server_connection_counts{name,type}`;
* `frp_server_traffic_in{name,type}` / `frp_server_traffic_out{name,type}`.

Values derive from the registry's live counters; vhost/visitor traffic and
connections are attributed to per-proxy labels, HTTP vhost traffic is counted,
and `proxies_active` now decrements for non-port proxies on close/admin remove.
Both `/metrics` paths (`webServer` and `metricsServer`) call
`registry.metrics_snapshot()`. Evidence:
`server/src/observability.rs:81-190,575-780,1085-1230`; tests
`official_frp_server_metrics_use_official_names_labels_and_values`,
`official_empty_vectors_emit_no_family_like_go_client`; post-fix live probe:
`/metrics` contains `frp_server_client_counts 0` when no clients.

Residual: NFRP server `/metrics` has **no Go runtime/process/promhttp series**
(`go_gc_*`, `go_memstats_*`, `go_goroutines`, `go_info`, `process_*`,
`promhttp_metric_handler_requests_*`), which official's scrape also contains.
An official dashboard that uses only the six `frp_server_*` series now works;
one that relies on Go/process series does not. Per-proxy traffic is a single
cumulative series set (no daily date buckets; official admin API traffic dates
are zero/empty — see §8).

## 8. Admin / management API matrix

Official routes: `server/api_router.go:27-70` and `client/api_router.go:27-70`.
NFRP routes: server `server/src/dashboard.rs` + `server/src/api_v2.rs`; client
`client/src/web.rs:739-860` (official-compatible handlers at `:749-848`).

### 8.1 Server admin API (fixed in `211a3d5`; caveats below)

Official v0.72.1 routes are now dispatched ahead of the NFRP-native routes by
`server/src/api_v2.rs:1029-1115` (`route_official`), after the same Basic Auth /
CSRF / loopback-Host gates as the NFRP dashboard
(`server/src/dashboard.rs:479-530`). The pre-fix probe (in
`probe-metrics/`, preserved in this report) showed NFRP returning 404 for every
official route while official returned 200; the **post-fix** probe at
127.0.0.1:17601 returned:

| Official v0.72.1 route | Official pre-fix probe | NFRP post-fix probe (`211a3d5`) | Status / caveat |
|---|---|---|---|
| `GET /healthz` (anonymous) | 200 empty | 200 `ok\n` | functional parity; body differs (documented) |
| `GET /metrics` (`enablePrometheus`) | 200 business + Go runtime | 200 `frp_server_*` + `nfrp_*` | business parity `5e17fdb`; no Go runtime (see §7.4) |
| `GET /api/serverinfo` | 200 JSON | **200** `{"bindPort":17600,"clientCounts":0,...,"version":"0.72.1",...}` | P; `totalTrafficIn/Out` are today's per-proxy totals (UTC day); default `heartbeatTimeout=-1` matches official tcpMux defaults (`a99ab55`); `maxPoolCount` reports NFRP's effective setting (default 0 = unlimited vs official 5). |
| `GET /api/proxy/tcp` | 200 `{"proxies":[]}` | **200** `{"proxies":[]}` | P; includes retained offline stats; `todayTraffic*`, `curConns`, `lastStartTime`/`lastCloseTime` populated. Duplicate wire names resolve `remotePort`/`curConns` by `(run_id, name)`; non-port `curConns` from per-proxy connection counters. |
| `GET /api/proxy/{type}/{name}`, `GET /api/proxies/{name}` | 200/404 | **implemented** (official v1 envelope) | P; tests cover encodings/unknown names |
| `GET /api/traffic/{name}` | 200 | **implemented**; per-proxy 7-day bucket arrays (today first) | P for shape; UTC day boundaries (official uses local date) |
| `GET /api/clients`, `GET /api/clients/{key}` | 200 | **implemented**; filters `user`/`clientId`/`runId`/`status` | P; online + offline retained records (explicit clientID); `hostname`/`version` from Login, `firstConnectedAt`/`lastConnectedAt`/`disconnectedAt`, `clientIP`/`wireProtocol`; offline `runID` cleared per official. Entries without explicit clientID are dropped on disconnect (official `setClientOffline`). |
| `DELETE /api/proxies?status=offline` | 200 | **implemented**; requires CSRF header; returns `{"Code":200,"Msg":"success"}`, clears retained offline proxies | P shape; prune count observable via `/api/v2/system/prune` |
| `GET /api/v2/users`, `GET /api/v2/system/info` | 200 official envelope | **200** official envelope | P; `/users` counts offline clients/proxies; server status `totalTraffic*` is today's total, `clientCounts`/`proxyTypeCount` stay online-only |
| `POST /api/v2/system/prune` | 200/400 | **implemented** (`?type=offline_proxies`); requires CSRF header; `cleared`/`total` from retained offline stats | P |
| `GET /api/v2/clients/{key}`, `GET /api/v2/proxies/{name}`, `GET /api/v2/proxies/{name}/traffic` | 200 | **implemented** official item shape | P; offline items stay queryable, `phase:"offline"`, empty type block in `spec`, real traffic/timestamps |
| `GET /api/v2/clients`, `GET /api/v2/proxies` | 200 official `{code,msg,data}` | **200 official `{code,msg,data}` by default**; native NFRP `{api,data,pagination}` via `?format=nfrp`/`?envelope=nfrp` (+`all=1`/filter) or native `all`/`page_size`/`client` params | P; official SDKs work unmodified; native callers opt out explicitly |
| NFRP-native routes (`/api/status`, `/api/v2/status`, `/api/v2/visitors`, `/api/v2/ports`, `/api/v2/audit`, `POST /api/proxies/add|remove`, `POST /api/clients/kick`) | no official equivalents | unchanged | NFRP extensions; `POST /api/proxies/add` still works after official dispatch |

Post-fix probe lines (exact): `/api/serverinfo` 200 len=302;
`/api/proxy/tcp` 200 `{"proxies":[]}`; `/api/clients` 200 `[]`;
`/api/v2/users` 200 `{"code":200,"data":{"items":[],"page":1,"pageSize":50,"total":0},"msg":"success"}`;
`/api/v2/system/info` 200; `/api/v2/clients?format=official` 200 official
envelope; `/api/v2/clients?all=1` 200 NFRP
`{"api":"v2","data":[],"pagination":{...}}`; `/api/status` remains the NFRP
schema. The old pre-fix NFRP 404 bodies (`{"api":"v2","error":...}`) in the
earlier probe are historical evidence of the gap; they are no longer the
current response.

Additional caveats from the implementation:

* **CSRF headers**: official-style POST/DELETE writes (`POST /api/v2/system/prune`,
  `DELETE /api/proxies`, and the existing NFRP write routes) require
  `X-Nfrp-Csrf: 1` (and same-origin `Origin` when present), not sent by official
  frp clients/SDKs. The dashboard/curl with the header works.
* **Residual fidelity limits (Round 25)**: per-proxy traffic buckets and
  "today" totals use **UTC** day boundaries (official uses server local date);
  per-proxy stats are keyed by wire name like official `mem.ProxyStatistics`,
  so two NFRP clients sharing one wire name also share traffic buckets (their
  `remotePort`/`curConns` are still resolved per `(run_id, name)`). Login
  `hostname`/`version` need the `note_client_login` hook; clients that never
  reach it (unit-level inserts) show empty values. `maxPoolCount` default 0
  remains NFRP's "unlimited" (official defaults 5). CSRF headers still apply
  to official-style writes.

### 8.2 Client admin API (fixed in `5b24a05` + `02e5ae2`; caveats below)

The pre-fix probe (in `probe-client-api/`) showed NFRP 404 for `/api/reload`,
`/api/config`, `/api/proxy/demo/config`, `/api/store/proxies`; official `frpc`
returned 200/404 according to state. After `5b24a05` + `02e5ae2`, a post-fix
probe at 127.0.0.1:17631 returned:

| Official v0.72.1 route | NFRP post-fix probe | Status / caveat |
|---|---|---|
| `GET /healthz` | 200 `ok` | functional; body differs; NFRP also `/api/healthz` |
| `GET /api/status` | 200 custom NFRP JSON | **unchanged custom schema**; official's `/api/status` is a different shape (see G9) |
| `GET /api/reload` | **200 empty** | P; reloads config of the running process, works even while disconnected; error official envelope (400 invalid / 500 apply); `strictConfig` parsed but NFRP is always strict |
| `GET /api/config` | **200** raw config text (259 bytes in probe) | P; reads the startup `-c` file |
| `PUT /api/config` | **implemented** (200 empty; writes file only, no auto reload; empty body 400) | P; requires `X-Nfrp-Client: 1` CSRF header; official SDK does not send it |
| `GET /api/proxy/{name}/config` | **200** official proxy-definition JSON (`{"name":"demo","tcp":{...}}`); unknown 404 official envelope | P; probe `demo` 200 |
| `GET /api/visitor/{name}/config` | **implemented**; current reloaded visitor snapshot | P |
| `GET /api/store/proxies`, `GET/POST/PUT/DELETE /api/store/proxies/{name}` | **implemented** when `[store] path` enabled; with store disabled probe returned official `{"Code":404,"Msg":"store disabled: ..."}` | P for store proxies; writes require `X-Nfrp-Client: 1` |
| `GET /api/store/visitors`, `GET /api/store/visitors/{name}` | store disabled: 404 official envelope; store enabled: empty list / 404 detail | **Caveat:** NFRP store persists proxies only; visitor store is not implemented |
| `POST/PUT/DELETE /api/store/visitors*` | **501** official error envelope (`store visitors API is not supported by NFRP`) | Caveat; GET list/detail available only when store enabled |
| `POST /api/stop` | 403 without `X-Nfrp-Client: 1`, 200 with | existing NFRP CSRF hardening; official clients/SDKs do not send the header |
| NFRP-native `/api/proxies`, `POST /api/proxies/add|remove` | 200 | NFRP extension; still present |

Client probe output (post-fix): `GET /api/reload` 200 len=0;
`GET /api/config` 200 text/plain len=259; `GET /api/proxy/demo/config` 200
len=271; `GET /api/store/proxies` (store disabled) 404
`{"Code":404,"Msg":"store disabled: store API is disabled"}`;
`POST /api/store/visitors` 501
`{"Code":501,"Msg":"store visitors API is not supported by NFRP (only proxies are stored)"}`.

Reload semantics/caveats (from `client/src/reload.rs` header):
* Only proxies / visitors / `start` are applied; global parameters keep their
  startup values. Validation failure rejects the whole reload and old config
  stays active. Changes are applied in the client main loop, including while
  disconnected.
* Changing the proxy set rebuilds the control connection (brief reconnect)
  rather than official's selective proxy restart/control handoff. Unchanged
  proxies keep state where possible.
* Unknown config fields are always strict, even if `strictConfig=false`.
* Unchanged `https2http`/`https2https` proxies still refresh certs lazily via
  mtime+size cache on new connections; reload does not proactively re-read them
  and does not surface reload cert errors in proxy status (logs only).

## 9. SSH gateway, TLS and NAT traversal

### 9.1 SSH tunnel gateway

| Behavior | Official v0.72.1 | NFRP |
|---|---|---|
| Supported proxy types | `tcp`, `http`, `https`, `tcpmux`, `stcp` (`pkg/ssh/server.go:274`) | same (`server/src/ssh_gateway.rs:21,70`) |
| `bindPort`, `privateKeyFile`, `autoGenPrivateKeyPath` (default `./.autogen_ssh_key`), `authorizedKeysFile` | yes | same; NFRP writes key mode 0600; validates empty authorized keys; default path |
| Auth: `authorizedKeysFile` empty → no client public-key auth, virtual client must authenticate with token | yes | same; NFRP requires `--user` when `--token` used; public-key comment = frp user |
| `authorizedKeysFile` entries' comments → user | yes | P; UTF-8-safe comment/user (round 21); tests |
| Extra payload parse (`frpc`-style options) | `parseClientAndProxyConfigurer` | P; `TunnelCmd::parse`; tests for valid/invalid |
| `httpPlugins` gating (NewProxy/NewUserConn) | yes | P (round 21 `r21-ssh-gate`; tests at `ssh_gateway.rs:1414+`) |
| Data plane via work conns / ssh channel | yes | P; e2e `scripts/e2e_ssh_gateway.py` (tcp/tcpmux/stcp) |
| Session kick / limits | official | NFRP kick permit/UTF-8 run_id fixes round 21 |

### 9.2 TLS

| Feature | Official v0.72.1 | NFRP |
|---|---|---|
| Default TLS enabled / custom first byte disabled | yes (`enable=true`, `disableCustomTLSFirstByte=true`) | same defaults |
| `disableCustomTLSFirstByte=false` custom first byte (0x17) | yes | supported; auto-detect 0x16/0x17 |
| Client cert / key (mTLS), server `trustedCaFile` forces TLS | yes | P; server mTLS tests |
| `useSystemCa` only client transport; combines system + `trustedCaFile`; error if no roots; `wss` allowed without enable | v0.72.0 | P; `tls.rs` tests; server/web/metrics useSystemCa rejected; validation |
| `verifyServerCert` NFRP legacy option | official uses trustedCa/useSystemCa instead | NFRP extra; implies verification; documented |
| TLS protocols/ciphers | Go defaults incl. TLS1.3, P-521 | rustls 1.2/1.3, aws-lc-rs; P-521 support round 21; no RSA client certs (russh feature note) |
| `transport.tls.force` server | yes | supported; server rejects plaintext at main port |
| `webServer.tls` / `metricsServer.tls` cert/key + HTTPS; useSystemCa rejected | v0.72 adds metricsServer TLS | P; preflight validates certs (round 21) |
| WSS outer TLS always on | yes | P; `protocol=wss` semantics |

### 9.3 NAT hole punching / nathole

| Feature | Official v0.72.1 | NFRP |
|---|---|---|
| `natHoleStunServer` default `stun.easyvoip.com:3478`; RFC 5389 STUN mapping | yes | P; `common/src/stun.rs`; round 21/23 stale-DNS/STUN fixes |
| NAT classification, modes 0–4, behavior table, NAT scores, port prediction, random ports, TTL/delay/timeouts | `pkg/nathole/{analysis,classify,controller}.go` | P*: `server/src/nathole_official.rs` mirrors MODE0–4 and behavior tables; README says mode branches tested; 0.72 preserved these |
| `mapped_addrs` / `assisted_addrs`, candidate compacting | yes | P; copies all candidates; round 21 IPv6-first assisted fix |
| Hole result reports / counters | yes | P; `p2p_success/failed`, reclassification race protected; round 21/22 |
| `xtcp allowUsers` on precheck and direct session | v0.72.1 fix | P; see §5 row 11 |
| `natholeAnalysisDataReserveHours` (default 168) and cache bound | yes | P; round 22 reserve=0/cache bound; `record_analysis` |
| QUIC / KCP direct transports; visitor `protocol` / `fallbackTo` / timeout | yes | P for QUIC + KCP official NatHole path; visitor `protocol` ignored (K, uses top-level `xtcp_transport`); fallback tests |
| Private NFRP rendezvous via `p2p_port` | NFRP extension | `common/src/p2p.rs`, `server/src/p2p.rs`; bounded hub/outcome maps round 22/23 |
| `frpc nathole` CLI | official subcommand | missing (CLI gap) |

## 10. Gap ledger, known divergences, caveats

### 10.1 New gaps found this round and resolution

| ID | Gap | Severity | Evidence | Action |
|---|---|---|---|---|
| G1 | NFRP rejected official JSON/YAML config files | High for config compatibility | `probe-formats/`: official `frps verify -c frps.json`/`.yaml` exit 0; NFRP pre-fix `toml error: TOML parse error at line 1, column 1` | **Fixed** in `746e9f7`, 5 tests + `includes` + CLI verify probes |
| G2 | Official server admin API absent (`/api/serverinfo`, `/api/proxy/*`, `/api/v2/users`, `/api/v2/system/info`, `/api/v2/clients`, `/api/v2/proxies`) | High for tooling compatibility | Pre-fix: official 200, NFRP 404 (§8.1). Post-fix probe: `/api/serverinfo`, `/api/proxy/tcp`, `/api/clients`, `/api/v2/users`, `/api/v2/system/info` all 200 | **Fixed** in `211a3d5` (`feat: round 24 add official server admin API compatibility`); caveats: v2 list envelope defaults to NFRP unless `?format=official`, zero traffic/timestamps/offline stats, CSRF header required — see §8.1 |
| G3 | Official client admin API absent (`/api/reload`, `/api/config`, `/api/proxy/{name}/config`, `/api/store/*`) | High for tooling + reload | Pre-fix: official 200/404, NFRP 404 (§8.2). Post-fix probe: `/api/reload` 200, `/api/config` 200, `/api/proxy/demo/config` 200, store disabled 404 official envelope, visitor store write 501 | **Fixed** in `5b24a05` + `02e5ae2`; caveats: CSRF headers for writes, store visitors GET-only (501 writes), no auto-reload on `PUT /api/config`, `/api/status` schema unchanged — see §8.2 |
| G4 | `frpc` hot reload missing; docs advertise `nfrp-client reload` but CLI has no `reload` subcommand; no runtime reload/cert refresh status | High feature gap | Pre-fix `nfrp-client --help` had only verify/status/stop. Now `nfrp-client reload` parses; `GET /api/reload` 200; `GET /api/config` 200; reload hooks in `client/src/reload.rs` / main loop | **Fixed** in `5b24a05`. Caveats: proxy-set changes rebuild control session; strict always; unchanged `https2*` certs use lazy mtime cache and reload cert errors are log-only (no status field) |
| G5 | Official Prometheus series names/labels (`frp_server_*`) not exposed; NFRP emits only `nfrp_*` aggregate | Medium/High for dashboards | Pre-fix `/metrics` probe had only `nfrp_*`; post-fix has `frp_server_*` six business series (§7.4) | **Fixed** in `5e17fdb`: official names/labels/HELP/TYPE + nfrp_*; tests and post-fix probe. Residual: no Go/process runtime metrics on NFRP server |
| G6 | Visitor xtcp tuning fields ignored (`protocol`, `keepTunnelOpen`, `maxRetriesAnHour`, `minRetryInterval`, `natTraversal.disableAssistedAddrs`) | Medium | NFRP source comments + normalize code (`frp_config.rs`); official `pkg/config/v1/visitor.go:143-166`, `pkg/nathole/controller.go` | **Fixed** in `5b24a05` (`r24-xtcp-tuning`): protocol override, proactive keepalive, official token-bucket retry limiting, and assisted-address gating for visitor + provider; tests cover defaults/retention, QUIC/KCP override, retry bucket, proactive keepalive, and assisted filtering |
| G7 | CLI: frpc single-proxy commands, `nathole`, `completion` absent; `--config-dir`, `--strict-config` absent; 24 official frps flags absent. (`frps verify` fixed `1a52f72`; `frpc reload` fixed `5b24a05`) | Low/Medium (config-file equivalents exist) | `upstream_diff --only cli`: pass 14 / known 14 / diff 0; `--help` probes; official-only-flags rows; `nfrp-server verify -c frps.json` passes after fix; `nfrp-client --help` now lists `reload` | **`frps verify` + `frpc reload` fixed**; remaining report-only |
| G8 | Prelogin error-reply write bound incomplete: only `START_WORK_CONN_ERROR_TIMEOUT` path has timeout; `reject_with` / invalid `NewWorkConn` reply writes have no explicit write deadline | Low | `server/src/serve/work.rs:124` has timeout; `work.rs:432-438` and invalid work-conn writes in `serve/conn.rs`/`work.rs` not wrapped | Report; no exploit demonstrated, upstream v0.72.1 added `connWriteTimeout` for all pre-login replies |
| G9 | Official admin API compatibility caveats: v2 list routes originally defaulted to NFRP envelope; per-proxy traffic/timestamps zero; offline stats `cleared=0`; totals cumulative; duplicate wire-name attribution; non-port `curConns=0` | Medium (partial compatibility) | Post-fix probes and source in §8; `client/src/reload.rs` header; `server/src/api_v2.rs` envelope dispatch | **Fixed in `3c6e1c9`**: timestamps, 7-day per-proxy traffic (UTC days), offline proxy/client history + prune counts, Login hostname/version, today totals, `(run_id,name)` remotePort/curConns and non-port `curConns`; official v2 list envelope is the default with `?format=nfrp` native opt-out. Residual: UTC dates, shared name-keyed traffic for duplicate wire names, CSRF headers, store visitors 501 |
| G10 | YAML 1.1 vs 1.2 scalar resolution: NFRP accepts unquoted `name: y` as string; official Go YAML rejects it as bool | Low (permissive) | `probe-formats/frpc.yaml`: NFRP verify passes `[y]`; official `frpc verify` errors `cannot unmarshal bool into ... name` | Report; quote ambiguous YAML scalars |

### 10.2 Existing / intentional divergences (not new)

* **`udpPacketSize` default**: official 1500; NFRP default `65507` (documented in
  README "Current limitations"; explicit `1500` restores upstream). This is a
  behavior divergence for users relying on upstream default truncation limit.
* **`local_addr` merged form**: NFRP primary `local_addr = "ip:port"`; official
  `localIP` + `localPort`; NFRP accepts both but not mixed in one proxy.
  Documented.
* **Log rotation time**: NFRP UTC midnight vs official local time; documented.
* **Dashboard / client web security**: NFRP refuses non-loopback dashboard
  without credentials; CSRF headers (`X-Nfrp-Csrf: 1`, `X-Nfrp-Client: 1`);
  remote pushes cannot include plugins or overwrite config proxies; work
  connections require credentials; empty token + external bind refused.
  Documented in README upgrade notes.
* **Client `loginFailExit`**: NFRP only exits after explicit server rejection;
  connect failures retry exponentially. Documented behavior change favorable to
  autostart.
* **`webServer /healthz` body** `ok\n` vs official empty (status-compatible);
  `/api/healthz` NFRP extra. Documented in NFRP docs.
* **pprof**: non-Unix and 32-bit targets return explicit 501; Windows/Android/
  ARM64 MIPS constraints documented in README/QUALITY; only CPU profile real.
* **`metricsServer` frpc runtime metrics**: approximate Rust gauges under
  official names `go_goroutines`/`go_info`; no full Go runtime/process set.
  Documented in `client/src/runtime_metrics.rs`.
* **Client `metricsServer` pprof**: `/debug/pprof/symbol` returns
  `num_symbols: 0`; `/debug/pprof/trace` text only (approximation).
* **`xtcp` visitor tuning**: `protocol` overrides `xtcp_transport` only when
  explicitly set (empty keeps NFRP's top-level default); `keepTunnelOpen` uses
  the official 8/hour + 90 s defaults and 10 s minimum makeNatHole spacing;
  `natTraversal.disableAssistedAddrs` gates official NatHole assisted addresses
  (visitor + xtcp provider; the private RTNL path has no assisted concept).
* **VirtualNet**: native `vnet_port` design vs official visitor-plugin
  controller; NFRP adds `autoAssign`, `network`, `subnet`, `mtu`, `gateway`,
  `serverPort`; official `virtualNet` only `address`. Preflight is intentionally
  stricter (reports configs official verify accepts but runtime no-ops).
* **NFRP-only config/behavior**: NLink v1 (`[nlink]`, extension frames and
  preamble), `p2p_port`/private P2P rendezvous, `xtcp_transport`, `lbPolicy`
  (`leastconn`), `[acl]`, `[[roles]]`, `[audit]`, `[limits]`, `websocket` block,
  `verifyServerCert` alias, `allow_insecure_*` escape hatches, custom NFRP API
  paths and multiple new `nfrp_*` metrics.
* **Admin API compatibility mode**: NFRP now serves both its native dashboard
  API and official-compatible routes. `/api/v2/clients` and `/api/v2/proxies`
  default to the official envelope; the native NFRP shape is selected with
  `?format=nfrp` / `?envelope=nfrp` (plus `all=1` or a filter) or native
  parameters (`all`, `page_size`, `client`), and native full enumeration still
  requires `all=1`. Write endpoints retain NFRP CSRF headers. See G9 / §8 for
  the residual caveats.

### 10.3 Verification caveats

* Live probes ran on **Windows amd64** only. Linux-only behaviors (TUN VNet,
  io_uring splice, signals/pid) are source/test reviewed, not re-run here.
* pprof on Windows intentionally returns 501 (docs); official Go produces a
  profile on Windows, so a direct Windows comparison will always show this
  difference.
* Config format probe used `frps`/`frpc` verify only for JSON/YAML; NFRP
  server/client `--check`/verify were run after rebuild. Full e2e start with
  JSON/YAML was not separately run (same parse path as verify); `includes`
  JSON/YAML tested in unit test with `ClientConfig::load`.
* `serde_norway` is a maintained fork of deprecated `serde_yaml`; it adds
  `unsafe-libyaml-norway` (no cargo-audit warning) + `ryu`. `Cargo.lock` and
  `supply-chain/config.toml` exemptions were committed by `r24-rustix-audit` in
  `5ef4fc1` on top of `746e9f7`; cargo-vet reports 366 exemptions and cargo-audit
  reports 0 vulnerabilities / 1 allowed chrono warning after that commit.
* `upstream_diff.py` CLI comparison printed `diff 0 / fail 0` but marks
  official-only flags and NFRP extension flags as `ok/known` without checking
  subcommands (`verify`, `reload`, single-proxy commands); `verify`/`reload`
  were separately probed here. The comparison was run before the final
  `frpc reload` commit; `nfrp-client --help` post-fix lists `reload`, and
  `upstream_diff --only cli` still reports pass 14 / known 14 / diff 0 for flags.
* No source-level feature can prove all edge behavior; rows marked `P*` are
  source/test inspection, not exhaustive live differential proof. The live
  probes cover metricsServer, webServer, client admin API, config formats and
  CLI help.
* This report checks behavior of **official v0.72.1** and NFRP at the commits
  above. The post-fix admin API/client API/metrics probes were run against the
  rebuilt `C:/t-frp/debug` binaries at 19:19–19:22 on 2026-12-18; pre-fix probe
  outputs remain in the report as historical evidence. The matrix's own code
  commits are `746e9f7` and `1a52f72`; the admin API, metrics, reload and xtcp
  tuning implementations are later Round 24 commits (`211a3d5`, `5b24a05`,
  `02e5ae2`, `5e17fdb`, `c347629`). The final hand-off hash is in the lead's
  merge commit.

### 10.4 Suggested follow-ups (report-only gaps)

1. ~~Harden official admin API compatibility~~ **implemented in `3c6e1c9`**:
   `/api/v2/clients` and `/api/v2/proxies` now default to the official envelope
   (`?format=nfrp`/`?all=1` keeps the native shape), per-proxy traffic,
   timestamps and offline stats are retained, and client Login metadata is
   exposed. CSRF headers remain required for official-style writes; store
   visitor persistence remains a 501 write path.
2. Add server Go/process/promhttp metric families (or document the subset) so
   official `/metrics` scrapes that use runtime metrics work unchanged.
3. Improve reload parity: proactively re-read unchanged `https2*` certs at
   reload time and surface cert reload errors in proxy status (`ReloadError`),
   and consider selective control handoff instead of rebuilding the control
   session on proxy-set changes; `strictConfig=false` remains strict.
4. ~~Wire `VisitorConfig.protocol`/`keepTunnelOpen`/retry fields or explicitly
   document as no-op; same for `natTraversal.disableAssistedAddrs`.~~
   **Implemented** in round 24 (`r24-xtcp-tuning`, `5b24a05`).
5. Add client single-proxy CLI shortcuts / `nathole` / `completion` and
   `--config-dir` / `--strict-config` if CLI parity is desired; 24 official
   frps flags remain aliases to TOML settings. (`frps verify` added in
   `1a52f72`; `frpc reload` added in `5b24a05`.)
6. Bound pre-login error reply writes with a `connWriteTimeout` equivalent to
   v0.72.1.

## 11. Commit / hash record

* This matrix file: see `git log -- run/ROUND24-FEATURE-MATRIX.md`; the commit
  message is `docs: round 24 feature/behavior matrix against frp v0.72.1`.
* Config format fix: `746e9f75330192a3c5daf1d0dfbca0943d9db79e`
  (`feat: round 24 support official JSON/YAML config formats`).
* `frps verify` subcommand: `1a52f72c20d34d99ee90aec39abdd4565204460d`
  (`feat: round 24 add official frps verify subcommand`).
* Official server admin API: `211a3d52fcc29a5587db427a1aee48cc3a3ceff4`
  (`feat: round 24 add official server admin API compatibility`).
* Official `frp_server_*` Prometheus metrics: `5e17fdb1b96527b5372cef9c8218e88a87bdad41`
  (`feat: round 24 expose official frp_server Prometheus metrics`).
* Client `nfrp-client reload` + `/api/reload` + `/api/config` + xtcp tuning:
  `5b24a056fff99aba1dce49629d6346059a996ca7`
  (`feat: round 24 add nfrp-client reload and client config admin API`).
* Client visitor/store admin APIs: `02e5ae2f18ccfd54af064d0d8aa60a8490349a0b`
  (`feat: round 24 add official client visitor and store admin APIs`).
* Matrix xtcp update by `r24-xtcp-tuning`: `c347629452ceccfb78de95de900e44d4216ed5bd`
  (`docs: round 24 mark xtcp visitor tuning implemented`).
* Dependency lock/vet sync (serde_norway, rustix): `5ef4fc18b55005c39173560bec29675cddd29f5e`
  (`fix: round 24 bump rustix to 1.1.6 and gate cargo-audit warnings`) on top of
  `746e9f7`; includes `Cargo.lock` + `supply-chain/config.toml`.
* Feature-matrix baseline: NFRP `44abafe` + Round 24 commits; official source
  tag `v0.72.1` commit `e5b06c767f624883bfde83313ff244100d73630b`.

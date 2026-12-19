# NFRP local patch: rustls 0.23.46

This directory is an unmodified copy of the `rustls` 0.23.46 crate (the
version pinned by `Cargo.lock` at HEAD) except for one match arm in
`src/server/hs.rs` (search for `NFRP-PATCH`). The same hunk applies to the
0.23.49 patch release.

## Why

Official `frpc` v0.72.1 opens the xtcp QUIC tunnel with

```go
// client/visitor/xtcp.go -> QUICTunnelSession.Init
tlsConfig, err := transport.NewClientTLSConfig("", "", "", raddr.String())
```

where `raddr` is the UDP peer address returned by `nathole.MakeHole`. For an
IPv4 peer that makes the TLS `ServerName` / SNI the string `"IP:port"`, e.g.
`"172.20.53.2:58660"`. RFC 6066 only allows a DNS host name in `host_name`
SNI, so upstream rustls rejects the ClientHello with
`PeerMisbehaved::ServerNameMustContainOneHostName`. Go's `crypto/tls` (used by
official `frps` and by an official provider) accepts and ignores the malformed
SNI instead, which is why official↔official xtcp QUIC works.

Result before the patch: an official frpc xtcp visitor could not complete the
QUIC handshake against an NFRP provider (`CRYPTO_ERROR 0x12f ... peer
misbehaved: ServerNameMustContainOneHostName`), even though UDP hole punching
itself succeeded. That is the `ONO` / `NNO` mixed matrix (official visitor,
NFRP provider).

## Change

`src/server/hs.rs`, in the ClientHello SNI extraction:

```diff
-        Some(ServerNamePayload::Invalid) => {
-            return Err(cx.common.send_fatal_alert(
-                AlertDescription::IllegalParameter,
-                PeerMisbehaved::ServerNameMustContainOneHostName,
-            ));
-        }
+        Some(ServerNamePayload::Invalid) => None,
```

i.e. treat a malformed SNI exactly like the already-lenient IP-literal SNI
case: the handshake proceeds as if no SNI was sent. NFRP always serves a
single self-signed certificate and never selects a certificate by SNI, and
the client does not verify the certificate (`InsecureSkipVerify`), so ignoring
this value has no security or routing effect.

The first rustls release with an `InvalidSniPolicy` config knob is the 0.24
development line; `quinn` 0.11 requires rustls 0.23, hence this tiny local
backport of the same "ignore invalid SNI" behavior.

## Upstream baseline

- Crate: `rustls` 0.23.46 (the version pinned in `Cargo.lock`; also checked
  against 0.23.49 — same code shape and same fix)
- Source: crates.io package `rustls-0.23.46` (present in the local cargo
  registry cache during the audit)
- Files copied unchanged except `src/server/hs.rs`: `Cargo.toml`,
  `Cargo.toml.orig`, `build.rs`, `src/`, `README.md`, `LICENSE-*`.
- The only functional change is the `NFRP-PATCH` hunk; `cargo` wires it in via
  `[patch.crates-io] rustls = { path = "third_party/rustls" }` at the root.

When upstream rustls 0.24 (with `InvalidSniPolicy::IgnoreAll`) becomes usable
with a released `quinn`, this directory and the `[patch.crates-io]` entry can
be dropped and `ServerConfig.invalid_sni_policy = InvalidSniPolicy::IgnoreAll`
set on the QUIC server config instead.

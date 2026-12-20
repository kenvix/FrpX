<div align="center">
  <img src="assets/icons/frpx-icon-256.png" alt="FrpX Logo" width="120">
  <h1>FrpX</h1>
  <p><b>frp の Rust 再実装。公式の wire protocol と互換</b></p>
</div>

<!-- lang-switch -->
<p align="center">
  <a href="README.md">English</a> &nbsp;·&nbsp; <a href="README.zh-CN.md">简体中文</a> &nbsp;·&nbsp; <strong>日本語</strong> &nbsp;·&nbsp; <a href="README.ru.md">Русский</a>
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

FrpX は [fatedier/frp](https://github.com/fatedier/frp) の Rust 再実装です。
**公式の wire protocol v1 と v2 の両方に完全対応**しており、公式の `frps` /
`frpc`（v0.72.1 で実測）とそのまま相互接続できます。サードパーティの frp
サービスが配布する設定もそのまま使えます。

デフォルトは **v1** で、公式 frp のデフォルトと同じです。そのため、
公式クライアント / サーバーは**設定を一切変更せずに**接続できます。

メモリ使用量は小さく、ただし負荷によって変わります。ある WSL2 ベンチマーク
ホスト（論理 32 CPU）では、クライアント未接続のサーバーが常駐メモリ約 3.5 MB
（3,528 KiB）、frpx-client 接続・トンネル 100 本では 7.4〜11.5 MiB でした。
同じホストの公式 frps 0.72.1 はクライアント未接続時 17.6 MiB、100 本で
21.2〜24.3 MiB（公式側は frpx-client で接続）で、2.1〜5.1 倍の差であり、
桁違いではありません。これらは round-11 の commit `493e35d` での測定で、
Round 26 以降は未再測定です。単一バイナリで、実行時依存はありません。測定方法と
注意点は [QUALITY.md](QUALITY.md) を参照してください。

さらにオプションの拡張レイヤー **NLink v1**（QUIC トランスポートと接続
マイグレーション、セッション再開、ゼロトラスト認証、細粒度レート制限、
ポートノッキング）があります。**デフォルトでは無効**で、双方のネゴシエーション
で有効化され、完全に元へ戻せます。公式 frp への影響はゼロです。詳細は
[NLink v1](#nlink-v1-ネゴシエーションで有効化する拡張レイヤーデフォルトは無効)
を参照してください。

> **完全なドキュメント**: <https://kenvix.github.io/FrpX/>
> インストール、設定リファレンス（v0.72.1 の追加項目を含む）、8 種類のプロキシ、v1 / v2 の wire protocol、
> ACL / RBAC、監査ログ、HTTP API、セキュリティ修正履歴を収録しています。
> ソースは [`docs/`](docs/) にあり、ローカルでは
> `python -m http.server -d docs 8899` で確認できます。
>
> **品質とリリース**: [QUALITY.md](QUALITY.md) — テスト分布、CI マトリクス、
> 依存関係セキュリティの実際の範囲、リリースゲート、手動チェックリスト。

## インストール

### 方法 1: crates.io（Rust ユーザーに推奨）

3 つの `frpx-*` クレートはワークスペースバージョン `1.4.1` を使用しており、
**crates.io にはまだ公開されていません**。リリースが crates.io に公開された
後に利用可能になります。それまでは
[Releases](https://github.com/kenvix/FrpX/releases) からバイナリを取得してください
（方法 2）。公開後は、プロトコルライブラリだけに依存し、
**トンネルサーバーを動かさない**使い方もできます。

```bash
# frpx-* クレートが crates.io に公開されたら:
cargo install frpx-server frpx-client
```

```toml
# または公開後: プロトコル / 設定 / 暗号だけをライブラリとして使う
[dependencies]
frpx-common = "1.4"
```

下記の crates.io / docs.rs へのリンクは公開後に有効になります。

| クレート | 用途 | リンク |
|---|---|---|
| **frpx-common** | プロトコル、設定、暗号、ACL/RBAC、ログ、トランスポート抽象 | [crates.io](https://crates.io/crates/frpx-common) · [docs.rs](https://docs.rs/frpx-common) |
| **frpx-server** | サーバー実行ファイル（公式 `frps` 相当） | [crates.io](https://crates.io/crates/frpx-server) |
| **frpx-client** | クライアント実行ファイル（公式 `frpc` 相当） | [crates.io](https://crates.io/crates/frpx-client) |

> **バージョンと提供状況**: `frpx-*` は新しいクレート名で、crates.io には
> まだ公開されていません。ワークスペースバージョンは `1.4.1` です。
> 1.4.0 より前のリリースは `nfrp-*` というクレート名を使用しており、こちらは
> crates.io に残っています（最新は `0.7.11`）。再現可能な成果物が必要なら
> [方法 2: バイナリをダウンロード](#方法-2-バイナリをダウンロード) を使ってください。
>
> **履歴メモ（1.4.0 より前）**: crates.io の `nfrp-server@0.6.6` は `v0.6.6`
> GitHub Release より前に作られたため、両者の挙動は異なる可能性があります。
> `0.7.8` 以降は「まず crates.io に公開し、**同じビルド**で Release を
> パッケージする」という順序を意図していますが、実際には `0.7.8` と `0.7.10`
> は GitHub Releases のみで配布され、旧 `nfrp-*` クレートはその後 `0.7.11`
> まで公開されました。

`frpx-common` のモジュール一覧:

| 目的 | 入口 |
|---|---|
| frp の TOML 設定を読み書き（キー名の互換を含む） | `config` · `frp_config` |
| 旧形式の `frpc.ini` / `frps.ini` を読む | `frp_legacy` |
| 独自の frp クライアント / サーバーを実装 | `frp` · `frp::msg` |
| 暗号だけ（AEAD / v1 CFB） | `frp::crypto` · `frp::v1` · `frp::tls` |
| HTTP リクエストの解析 / 転送（Web フレームワークなし） | `http1` · `http_relay` |
| IP 許可 / 拒否、RBAC、監査 | `security` |
| 日次ログローテーション | `logfile` |
| PROXY protocol v1/v2 | `proxy_protocol` |
| KCP / QUIC / WebSocket トランスポート | `frp::kcp` · `frp::quic` · `ws` |

### 方法 2: バイナリをダウンロード

[Releases](https://github.com/kenvix/FrpX/releases) からお使いの
プラットフォームのパッケージを取得してください
（Windows / Linux amd64 / Linux arm64 / Android、およびソース tarball）。
内部のバイナリ名は `frps` / `frpc` で、公式と同じです。

## 機能

### プロキシ種別

8 種類で、公式 frp の一覧と完全に一致します。

| 種別 | 説明 |
|---|---|
| `tcp` | 最も一般的なポート転送 |
| `udp` | UDP 転送。各プロキシは作業接続 1 本を使い、セッションは訪問元アドレスで区別 |
| `http` | ドメインによるルーティング。`locations` プレフィックス、Basic 認証、Host 書き換え、カスタム要求 / 応答ヘッダーに対応 |
| `https` | ClientHello の SNI だけを覗いてルーティング。TLS は終端せず、証明書は内部サービスが保持 |
| `tcpmux` | HTTP CONNECT の多重化。複数プロキシが 1 つのサーバーポートを共有し、`routeByHTTPUser` で 2 段目のルーティングが可能 |
| `stcp` | プライベートトンネル。サーバーは公開ポートを開かず、`secret_key` と `allow_users` 許可リストで保護 |
| `sudp` | stcp と同じ認証方式でデータプレーンが UDP。こちらも公開ポートを使わない |
| `xtcp` | UDP ホールパンチングと QUIC / KCP の直接接続。データはサーバーを経由しない。失敗時は自動でリレーに戻る。v0.5.8 以降、P2P ハンドシェイクには 2 段階の検証がある（プロバイダーが**派生した応答シークレット**を返し、サーバーがランデブー HELLO を制御接続の送信元 IP に束縛） |

### トランスポート

- frp v1 / v2 の二重 wire protocol。デフォルトは v1 で、`transport.wireProtocol = "v2"` で v2 を有効化
- QUIC トランスポート（`transport_protocol = "quic"`）: 1-RTT ハンドシェイク、ストリーム単位の多重化
- 劣悪回線向けの KCP: xtcp の直接接続チャネルとしても、独立したトランスポート（`kcp_bind_port`）としても使用可能
- yamux 多重化（`transport.tcpMux`）。制御接続と作業接続が 1 本の TCP を共有
- TLS（`transport.tls`）。公式のカスタム先頭バイト偽装を含む。サーバーは自己署名証明書を自動生成し、`certFile` / `keyFile` で差し替え可能。`trustedCaFile` でクライアント証明書（mTLS）を有効化。クライアントは `certFile` / `keyFile` で自身の身元を提示できる
- WebSocket / WSS（`websocket = true`）。同一ポート上でパスにより自動判別し、HTTP のみ許可するファイアウォールを通過できる
- HTTP Upgrade トランスポート（`transport.protocol = "http-upgrade"` / `http-upgrade-tls`）: HTTP `101` の後は WebSocket フレームなしで裸のバイナリを送ります。`Upgrade` は `frp` または `websocket` に偽装でき、パスとトークンは `[transport.httpUpgrade]` で設定します。**FrpX 専用:** 公式 frp v0.72.1 は `http-upgrade` プロトコルと `[transport.httpUpgrade]` を拒否するため、両端が FrpX である必要があります。`http-upgrade` は `transport.tls.enable`（既定 `true`）に従うので、平文には `enable = false`、強制 TLS には `http-upgrade-tls` を使ってください。
- Proxy Protocol v1 / v2。実際のクライアント IP を Nginx / HAProxy / バックエンドへ伝達

### Windows HTTP.sys offload（FrpX 専用、既定で有効）

**FrpX 専用拡張:** 公式 frp v0.72.1 は `[httpSys]` を未知のフィールドとして拒否します。
Windows の frps は既定でカーネルの **HTTP.sys** を、vhost HTTP / HTTPS（TLS 終端）、
HTTP.sys の URL プレフィックスへ接続した場合の `websocket` / `wss` と
`http-upgrade` / `http-upgrade-tls`、および平文の `webServer` / `metricsServer` に使います。
`webServer.tls` / `metricsServer.tls` は従来の rustls の raw listener のままです。

```toml
[httpSys]
enable = true                          # Windows の既定。false で raw listener
httpUrlPrefixes = ["http://+:80/"]     # 省略時は vhostHTTPPort から導出
httpsUrlPrefixes = ["https://+:443/"]  # 既存の HTTP.sys SSL バインディングが必要
```

- プレフィックス省略時は `vhostHTTPPort` / `vhostHTTPSPort` と実効バインドアドレス
  （`proxyBindAddr`、未設定なら `bindAddr`）から導出します。`127.0.0.1` はループバックのみ、
  `0.0.0.0` は `+`。HTTPS は HTTP.sys の SSL バインディングが**導出されるすべてのプレフィックス host**をカバーする場合のみ自動で引き受け、それ以外は raw SNI listener を残します。
- HTTPS は `LocalMachine\My` へ証明書を入れ、`netsh http add sslcert` でバインドします。
  非管理者のワイルドカード `+` には URL ACL が必要です。FrpX は証明書ストアや Root ストアを書きません。
  ```powershell
  netsh http add urlacl url=http://+:80/ user=DOMAIN\User
  netsh http add sslcert hostnameport=example.com:443 certhash=<SHA1-thumbprint> appid={00000000-0000-0000-0000-000000000000}
  netsh http show sslcert
  ```
- URL ACL / 証明書 / バインドの失敗は警告を出し、そのポートに raw listener があれば戻ります
  （明示的な `httpUrlPrefixes` だけのポートには戻り先がありません）。`enable = false` で完全に無効化。
- 制限: `100` / `101` 以外の interim 応答（`103` など）は破棄、HTTP/2 WebSocket（RFC 8441）非対応、
  vhost HTTP `CONNECT` は HTTP.sys 側で拒否、リクエスト trailers 非転送、末尾ドット付き `Host` は 400、
  `vhostHTTPSPort` を HTTP.sys が引き受けると `https` の SNI パススルーは使えず、
  証明書は全 vhost ドメインをカバーする必要があります。詳細な既知制限は英語/中国語 README を参照。

### クライアントプラグイン

公式の 9 種類をすべて実装しています: `http_proxy` / `socks5` /
`static_file` / `unix_domain_socket` / `http2http` / `http2https` /
`https2http` / `https2https` / `tls2raw`。frpc 単体でフォワードプロキシ、
静的サイト、TLS ターミネーターとして動作します。

### セキュリティとアクセス制御

- OIDC 認証（`auth.method = "oidc"`）。標準準拠の任意の IdP（Keycloak、Google、Azure AD など）に対応。クライアントは Client Credentials グラントを使い、サーバーは JWKS 署名を検証（RS256 / PS256 / ES256）
- RBAC ロールテーブル（`[[roles]]`）。順序どおりに照合し、`deny_unknown` / `default_role` でフォールバック
- IP 許可 / 拒否リスト（`[acl]`）。CIDR 記法に対応し、`deny` が優先。**v0.5.9 以降、データプレーンのすべての入口をカバー**（TCP / UDP プロキシ、vhost、VNet、xtcp ランデブー、ダッシュボード）
- 監査ログ（`[audit]`）。JSONL への追記とメモリ上のリングバッファ。無効時はオーバーヘッドなし。**v0.5.9 以降 `maxFileMB` によるローテーション**（既定 64、`.1` を 1 世代保持）
- 資格情報の比較は常に定数時間。HTTP リレーはホップバイホップヘッダーを除去し、`Host` を正規化し、CL+TE スマグリングを拒否
- ダッシュボードとクライアントのローカル UI は、**非ループバックアドレスにバインドしつつ資格情報がない場合、起動を拒否**します（緊急回避用に `allow_insecure_dashboard` / `allowInsecureRemote`）

セキュリティ修正の履歴（第 1〜17 回、v0.6.6 まで）は 1 つの文書に統合しています（日付順、各回の原文を保持）。

**[SECURITY-ALL-FIXES.md](SECURITY-ALL-FIXES.md)** — 第 1 回から第 17 回、2026-10-04 〜 2026-10-26

各回の元レポートはこの統合文書にまとめられ、独立した `SECURITY-FIXES-ROUND*.md` は
残っていません。統合文書には各回の日付と結論、および「再現 / 修正方法 / 回帰テスト」を
記録しています。その後の変更は [CHANGELOG.md](CHANGELOG.md) を参照してください。

### 運用とスケジューリング

- グループロードバランシング: 同じ `group` と `remote_port` を共有する複数プロキシを、最小接続数で分散
- ヘルスチェック: `tcp` / `http` プローブ。連続失敗でバックエンドを外し、回復後に自動で戻す
- 帯域制限: プロキシごとの `bandwidth_limit`（例 `1MB`）をトークンバケットで正確に適用
- リソース上限: クライアント数 / プロキシ数 / 転送接続数 / 保留キューなど 5 つの軸を制限し、すべてメトリクスとして公開
- ポート許可リスト: `allowPorts` + `maxPortsPerClient`
- ログの保存とローテーション: `log.to` + `log.maxDays` で日次分割と削除
- クライアントストアの永続化: 動的に追加したプロキシを保存し、再起動後に復元
- Windows サービス（SCM）: 組み込みの `service install/uninstall/start/stop/pause/continue/status`、NETWORK SERVICE として実行（[詳細](#windows-service-scm)）
- 設定のホットリロード: `log_level` やダッシュボードのパスワードを再起動なしで変更

### 可観測性と管理

- 内蔵 Web ダッシュボード + Prometheus `/metrics`（`enablePrometheus = true` で有効、既定は無効）+ 認証不要のヘルスエンドポイント。Basic 認証に対応
- ダッシュボードからプロキシの追加 / 削除、クライアントの切断が可能。設定編集や再起動は不要
- Dashboard API v2（`/api/v2/*`）: 統一されたエラーエンベロープ、ページネーション、安定した並び順。v1 エンドポイントの挙動は不変
- クライアントのローカル Web UI / API（`[webServer] port = 7400`）: トンネル / 接続 / トラフィックの確認と、プロキシの追加 / 削除
- CPU プロファイル: `pprofEnable = true` にすると、サーバーのダッシュボードとクライアントのローカル Web の両方が Go 互換の `/debug/pprof/*` を提供します。`profile` の既定は **30 秒**、正の待機は最大 300 秒、Go の `int64` duration オーバーフローは即時完了。64 ビット Unix x86_64/aarch64 はネイティブサンプリング、その他（Windows を含む）は構造的に妥当な合成 pprof（200）。`trace` は構造的に妥当な合成 Go 1.26 execution trace v2（200、`go tool trace` で開けます）。`heap` / `allocs` / `goroutine` / `block` / `mutex` / `threadcreate` は合成 pprof を返します。長待機の pprof は独立した 16 スロットのゲートを共有し、満杯時は 503。`webServer` の pprof は匿名、`metricsServer` の pprof は Basic Auth が必要です。
- SSH トンネルゲートウェイ（`sshTunnelGateway`）: サーバーに SSH サーバーを内蔵し、OpenSSH の
  `ssh -R` で `tcp` / `http` / `https` / `tcpmux` / `stcp` プロキシを直接登録できる。データプレーンは
  通常の作業接続を再利用。`authorizedKeysFile` が空でなければそのファイル内の公開鍵のみを受け付け、
  鍵のコメントが frp のユーザー名になる
- HTTP プラグイン（`httpPlugins`）: サーバーが `Login` / `NewProxy` / `CloseProxy` /
  `Ping` / `NewWorkConn` / `NewUserConn` のタイミングで外部 HTTP サービスを呼び出し、拒否や
  ログイン内容・プロキシ名 / metas の書き換えが可能。1 リクエストあたり 10 秒でタイムアウト

### NLink v1: ネゴシエーションで有効化する拡張レイヤー（デフォルトは無効）

標準の frp プロトコルは、トランスポート、セッション、認証、スケジューリングの
モデルを固定しています。要望の中には「実装が下手」ではなく、**プロトコルに
情報を載せる場所がない**ものが含まれます。たとえば接続マイグレーションには
トランスポート層の接続識別子が必要ですが、frp は TCP/TLS の上に yamux を
重ねているため、その場所が存在しません。

NLink は標準 frp wire protocol の上に重ねるレイヤーで、2 つの原則を通します。

1. **標準フレームは 1 バイトも変えない** — 拡張は独立した名前空間に置くので、
   公式 frp はこれらのバイトを決して見ません
2. **ネゴシエーションが成立しなければ存在しないのと同じ** — どちらか一方が
   非対応なら、挙動は 0.6.x と完全に同一です

**追加のラウンドトリップはゼロ。** クライアントは最初のプロトコルメッセージの
前に能力宣言を便乗させ（`FRPXLNK1` preamble）、サーバーは本来送る
`LoginResp._nlink` に確認結果を便乗させて返します。判別ではまず 8 バイトの
`FRPXLNK1` 全体を照合し、一致すればそれを消費して後続の公式ハンドシェイクを
通常どおり識別します。`FRPXLNK1`、`FRP\0\x02\r\n`、`{` は互いに衝突しません。

| 能力 | 説明 |
|---|---|
| QUIC トランスポートと接続マイグレーション | 専用 ALPN `frpx-nlink`。標準 QUIC とは別バケットで混ざらない |
| セッション再開 | プロセス単位の `ConnectionId` は変わらず、サーバーはプロキシのリスナー / ポート / vhost ルートを `resume_ttl` 秒そのまま保持 |
| ゼロトラスト認証 | 各作業接続が `v1.<exp>.<hmac>` トークンを伴い、`run_id + user + 有効期限` に束縛 |
| 細粒度レート制限 | ユーザー × プロキシ単位のトークンバケット。バーストに対応 |
| ポートノッキング | ポートは既定で不可視。正しいノック列でその IP に対して一時的に開放 |
| 作業接続のバッチ取得 | `BatchReq` 1 本で N 本の接続を得て、1 本ずつの往復を削減 |
| エンドツーエンド trace | 制御プレーンとデータプレーンが同じ trace id を共有 |

**デフォルトは無効**で、両端で明示的に有効化します。

```toml
# frps.toml
[nlink]
enable = true
quic_listen = "0.0.0.0:7000"   # 空なら QUIC を開かない
resume_ttl = 30
```

```toml
# frpc.toml
[nlink]
enable = true
resume = true
quic = true
```

**公式 frp との共存**: 公式 frps は preamble を理解せず、v1 のメッセージ
ヘッダーとしてエラーにします。クライアントはその失敗を捕捉し、**自動的に
標準モードへフォールバックして 1 回だけ再試行**し、ログに 1 行の警告を
残します。トンネルはそのまま動作します。

| 組み合わせ | 挙動 |
|---|---|
| FrpX × FrpX | ネゴシエーション結果に従って有効化 |
| FrpX × 公式 frp | 標準モードにフォールバック。機能は縮退するが**接続性に影響なし** |
| 公式 × 公式 | まったく影響なし |

`--no-default-features` でコンパイルすると拡張フィールドが丸ごと消え、
wire format は 0.6.x とバイト単位で同一になります。

> ハンドシーケンス図、TLV フレーミング、各能力の載せ方、互換性マトリクス、
> 設計上の制約は [ドキュメントサイトの NLink ページ](https://kenvix.github.io/FrpX/#/nlink)
> を参照してください。

### エンジニアリング品質

Linux で自動テスト 2812 件を通過。実際の QUIC スタックのハンドシェイク、エンドツーエンド
統合、公式 frpc/frps から取得した暗号文に対する復号回帰を含みます。
`cargo audit` の脆弱性検出はゼロ、許容している unmaintained 警告が 1 件
（chrono 0.4.45、修正版なし。詳細は QUALITY.md）。CI リリース成果物には
`SHA256SUMS`、CycloneDX SBOM、および成果物ごとの cosign keyless `.bundle` 署名を
添付しています（任意の `release.py` Ed25519 署名は手動/旧来の経路です）。リポジトリには
再現可能な `cargo-fuzz` target が 6 つ（`config_toml`、`http_head`、`frp_v1_frame`、
`frp_v2_frame`、`cidr`、`proxy_protocol`）あり、CI はビルドごとに各 60 秒実行し、
失敗時はクラッシュ成果物をアップロードします。

テスト分布、CI マトリクス、依存関係セキュリティの実際の範囲、リリースゲート、
手動チェックリストは **[QUALITY.md](QUALITY.md)** にまとめています。

## クイックスタート

### ビルド

```bash
cargo build --release
# 成果物: <target_directory>/release/frpx-server (frps)、<target_directory>/release/frpx-client (frpc)
# target_directory は `cargo metadata` に従う: CARGO_TARGET_DIR や
# `.cargo/config.toml` を設定している場合、成果物は ./target 配下ではない
```

Rust 1.89 以上が必要です。Windows では MSVC ツールチェーンを使います。

リリースパッケージをダウンロードすることもできます。内部のバイナリ名は
`frps` / `frpc` で公式と同じです。

**ビルドプロファイル（Linux / OpenWrt の 5 リリースターゲット）:**

| プロファイル | 最適化 | UPX |
|---|---|---|
| `release`（既定） | グローバル `z`、ホットクレートは `3` | なし |
| `performance` | グローバル `3`（O3） | なし |
| `min-size` | グローバル `s`（-Os） | 条件付き |
| `min-size-oz`（MIPS / MIPSLE のみ） | グローバル `z`（-Oz） | 条件付き |

`release`・`performance`・`min-size` は 5 つの Linux / OpenWrt ターゲットすべてが
対象で、`min-size-oz` は MIPS / MIPSLE のみです。Windows と Android はこの
バリアントの対象外です。`min-size` と `min-size-oz` が UPX を使うのは、圧縮成功・
`upx -t` 通過・元より厳密に小さい、の 3 条件を満たした場合だけで、2 つの
バイナリは個別に判定されます。UPX 圧縮されたバイナリは起動のたびに自己解凍する
ため、起動時の CPU 時間と遅延が増え、常駐メモリが増える可能性があります。
新しいプロファイルの性能・サイズ・メモリはまだ実測されておらず、`release` より
速い・小さい・省メモリとは保証できません。命名、選び方、検証範囲は
[docs/build-profiles.md](docs/build-profiles.md) を参照してください。

### サーバー（公開ホスト）

```toml
# frps.toml
bind_addr = "0.0.0.0"
bind_port = 7000
token = "十分にランダムな秘密に置き換えてください"

# 任意: xtcp の真の P2P 用ランデブーポート（UDP を許可する）
p2p_port = 7002

# 任意: 内蔵ダッシュボード（/metrics は enablePrometheus = true も必要）
dashboard_port = 7500
dashboard_user = "admin"
dashboard_pwd = "強力なパスワードに置き換えてください"

# Windows のみ（FrpX 専用、既定で有効）: HTTP.sys offload
# [httpSys]
# enable = true
# httpUrlPrefixes = ["http://+:8080/"]
# httpsUrlPrefixes = ["https://+:8443/"]
```

```bash
./frpx-server -c frps.toml
# 組み込みのサンプル設定を生成:
./frpx-server --gen-config frps.toml
```

### クライアント（内部ホスト）

```toml
# frpc.toml
server_addr = "your.server.com"
server_port = 7000
token = "サーバーと同じ秘密"

[[proxies]]
name = "ssh"
type = "tcp"
local_addr = "127.0.0.1:22"
remote_port = 6000

# 任意: FrpX 専用の HTTP Upgrade トランスポート。
# 平文には [transport.tls] enable = false が必要（既定は true）。
# http-upgrade-tls は TLS を強制。サーバーも FrpX である必要があります。
# [transport]
# protocol = "http-upgrade"       # または http-upgrade-tls
# [transport.httpUpgrade]
# path = "/~!frp-upgrade"
# upgrade = "frp"                 # または websocket
```

```bash
./frpx-client -c frpc.toml
```

これで `your.server.com:6000` が内部ホストの 22 番ポートに転送されます。

### 公式 frp との相互接続

FrpX は公式 frp のどちら側でも動作し、双方向とも実測で確認しています。

| サーバー | クライアント | 状態 |
|---|---|---|
| FrpX サーバー | 公式 frpc（tcpMux on/off、TLS on、各種プロキシ） | 通過 |
| 公式 frps | FrpX クライアント（tcp_mux on/off、TLS on、各種プロキシ） | 通過 |
| FrpX サーバー | 公式 frpc（stcp プロバイダー / ビジター） | 通過 |

**wire 互換マーカーは変更できません**: `frpx-client -v` / `frpx-server -v`（および
パッケージ内の `frpc -v` / `frps -v`）は引き続き裸の `0.72.1` を出力し、wire magic
とバージョン文字列も維持しています。リリースパッケージ内の実行ファイル名は
上流互換の `frps` / `frpc` のままで、Cargo のビルド成果物と crates.io で配布する
実行ファイルは `frpx-server` / `frpx-client` です。パッケージ内の名前を変えても
wire 互換性は壊れませんが、`frps` / `frpc` を前提とするスクリプトや
サードパーティ製パネルは動かなくなります。

<a id="windows-service-scm"></a>

## Windows サービス（SCM）

Windows では、両方のバイナリが Service Control Manager（SCM）に自分自身を
登録し、Windows サービスとして管理できます。これは FrpX の拡張で（公式 frp
v0.72.1 に組み込みのサービスインストーラーはありません）、**Windows ビルド限定の
組み込み機能**です。`service` サブコマンドは Windows 版にだけ存在し、
Linux / macOS ビルドは SCM コードをコンパイルせず、サブコマンドも認識しません。
Linux にも組み込みのインストーラーはありません。リポジトリのサンプル systemd
ユニット [`packaging/systemd/`](packaging/systemd/) を手動で使うか、
ディストリビューションのサービス管理を使ってください。

`install` / `uninstall` と SCM 制御操作は **管理者権限の PowerShell**
（スタートメニュー →「ターミナル(管理者)」、UAC を承認）で実行します。これらの
コマンドは自ら昇格しません。管理者権限がない場合、インストールはアクセス拒否で
失敗します。`status` は読み取り専用（`sc.exe query` / `Get-Service` と同様）で、
昇格は不要です。インストールされたサービスは
**`NT AUTHORITY\NETWORK SERVICE`** として動作します。LocalSystem でも対話
ユーザーでもない低権限アカウントで、管理者トークンを持たず、自ら昇格できません。
必要性と影響範囲を理解した場合を除き、LocalSystem に変更しないでください。

`frpx-server service ...` と `frpx-client service ...` は同じ操作を持ちます。
`install` ではサービス名と設定ファイルの明示が必須です。それ以外の操作は
`--name`（既定 `frpx-server` / `frpx-client`）を受け付け、すべての操作で同じ
名前を使ってください。

| 操作 | 内容 |
|---|---|
| `service install --name NAME -c PATH` | サービスを登録（管理者権限が必要）。`--name` と `-c/--config` は必須で、`install` に既定のサービス名や既定の設定ファイルはありません。 |
| `service uninstall [--name NAME]` | 登録を削除（管理者権限が必要）。 |
| `service start [--name NAME]` / `service stop [--name NAME]` | SCM 経由でサービスを開始 / 停止。 |
| `service pause [--name NAME]` / `service continue [--name NAME]` | 実行中のサービスを SCM 経由で一時停止 / 再開（後述）。 |
| `service status [--name NAME]` | SCM の状態・PID・（0 でない場合）終了コードを表示。読み取り専用。 |
| `service run [--name NAME] [-c PATH]` | SCM が起動するサービス本体。通常は手動実行しません。 |

`install` のオプションは `--display-name TEXT`、`--description TEXT`、
`--start-type auto|demand|disabled`（既定 `auto`、別名 `automatic` / `manual` /
`disable`）です。表示名と説明を省略すると `FrpX Server` / `FrpX Client` と
対応する短い説明が既定になります。`-c` / `--config` は存在するファイルを指す
必要があり、インストール時に絶対パスが記録されます。`service run` は手動
デバッグ用に既定値を持ちます：`--name` は `frpx-server` / `frpx-client`、
設定はサブコマンドの `-c` → トップレベルの `-c` → カレントディレクトリの
`server.toml` / `client.toml` の順にフォールバックします。

### インストール・確認・削除

```powershell
# 管理者 PowerShell（管理者として実行）。設定はサービスアカウントが読める場所
# （例: C:\ProgramData\frpx）に置いてください（権限は後述）。
frpx-server service install --name frpx-server -c C:\ProgramData\frpx\frps.toml
frpx-client service install --name frpx-client -c C:\ProgramData\frpx\frpc.toml

# 表示名・説明・スタートアップの種類を指定:
frpx-client service install `
  --name frpx-client-lab `
  --display-name "FrpX client (lab)" `
  --description "Tunnel from the lab network" `
  --start-type demand `
  -c C:\ProgramData\frpx\frpc-lab.toml

frpx-server service status
Get-Service frpx-server
sc.exe query frpx-server
sc.exe qc frpx-server          # バイナリパス・スタートアップの種類・実行アカウント

frpx-server service start
frpx-server service pause
frpx-server service continue
frpx-server service stop

frpx-server service uninstall
```

PowerShell の `sc` は `Set-Content` のエイリアスです。`sc.exe` と書くか、
`cmd.exe` から `sc` を使ってください。`Get-Service frpx-server` は状態
（`Running` / `Stopped` / `Paused`）を表示し、`sc.exe query frpx-server` は
`STATE : 4 RUNNING`（一時停止中は `STATE : 7 PAUSED`）を出力します。
`--start-type auto`（既定）はブート時に開始、`demand` はブート後に明示的な
`start` が必要、`disabled` は種類を戻すまで開始できません。インストール済みの
サービスを無効にするには `Set-Service <name> -StartupType Disabled` または
`sc.exe config <name> start= disabled`（`start=` の後に空白が必要）を実行します。
`service start` / `service stop` は SCM 経由で、`Start-Service` / `Stop-Service`
や `sc.exe start` / `sc.exe stop` と同じです。
`service start` は SCM が `RUNNING` を報告し、短い（300 ms）安定確認でサービスが
終了していないことを確認した時点で成功を返します。サービスは
設定を解析しリスナーをバインドする前に `RUNNING` を報告するため、設定やバインドの
エラーは直後に `STOPPED` と非ゼロの終了コードとして現れることがあります。サービス
が起動し続けない場合は `service status` を確認してください。

サービスは SCM の `STOP`、`SHUTDOWN`、`PAUSE` / `CONTINUE`、`INTERROGATE`
（`sc.exe interrogate frpx-server`）を受け付けます。`PARAMCHANGE` は確認のみで
設定を再読み込みしません。

SCM が起動するコマンドラインは次のとおりです。

```text
"C:\path\to\frpx-server.exe" service run --name "frpx-server" --config "C:\ProgramData\frpx\frps.toml"
```

記録される設定パスは正規化された絶対パスで（Windows では通常 `\\?\` 接頭辞
付き）、`sc.exe qc` にもその形で表示されます。

`service run` は作業ディレクトリを設定ファイルのディレクトリへ移し、その後は
コンソール版と同じループを実行します。設定内の相対的な証明書・ログ・store・
include パスは `C:\Windows\System32` ではなく設定ファイルのディレクトリ基準に
なります。インストーラーは実行ファイルのパスと各引数を引用符で囲みます。

`service stop` は Ctrl+C と同じ停止経路を通ります。サーバーは処理中の raw TCP /
vhost / HTTP.sys の作業を最大 5 秒間ドレインし（ベストエフォート）、クライアント
は制御セッションを即座に中断してドレインしません。通常の停止では SCM ラッパーは
最大 10 秒アプリの終了を待ちますが、OS のシャットダウン
（`SERVICE_CONTROL_SHUTDOWN`）では `WaitToKillServiceTimeout` が通常 5 秒の
ため、より短い 4 秒の猶予を使います。終わらなければアプリ future を abort し、
サービス固有終了コード 3 で `STOPPED` を報告します。サービス管理コンソールや
`Stop-Service` による停止も同じ経路です。

同じ名前のサービスが既に存在すると `install` は失敗します。先に `service stop`
して `service uninstall` するか、別の `--name` を使ってください。アップグレードは
サービスを停止し、実行ファイルを置き換え、再開します。実行ファイルや設定を
移動した場合は、記録されたパスを更新するためアンインストールして再インストール
してください。`uninstall` は登録だけを削除し、設定・ログ・証明書・実行ファイルは
削除しません。またインストール時に設定 / 実行ファイルへ追加した allow ACE も
残ります。サービス管理コンソールや `sc.exe` のウィンドウなど、別のハンドルが
開いたままだと、Windows は削除したサービスを**削除待ち**の状態に保つことが
あります。その間の同名再インストールは
`ERROR_SERVICE_MARKED_FOR_DELETE`（1072）で失敗します。該当ウィンドウを閉じて
再試行し、改善しなければ再起動してください。`uninstall` は実行中のサービスに
停止を要求し、最大 30 秒 `STOPPED` をポーリングしてから登録を削除し、最大 5 秒
サービスが消えるのを待ちます。別のハンドルが開いている場合は待機後に成功として
戻ります（サービスはハンドルが閉じるまで削除待ちのままです）。`sc.exe delete` を使う場合や、
サービスが異常な状態のままアンインストールする場合も、プロセス終了まで削除待ちが
続くことがあります。
SCM はサービスを名前だけで識別します：`uninstall --name X` は `X` に登録された
サービスを停止・削除し、どのバイナリがインストールしたかは確認しません。一意の
名前を使い、不明な場合は先に `sc.exe qc X` を確認してください。
設定ファイルの編集は SCM のイベントではありません。有効ならバイナリ自身の
ホットリロード（例: `frpx-client reload` やダッシュボード）を使うか、
`service stop` → `service start` で再起動してください。SCM の `PARAMCHANGE` は
確認するだけで設定を再読み込みしません。登録された設定パスの変更には
アンインストールと再インストールが必要です。

### 一時停止と再開

`service pause` は SCM に実行中のサービスの一時停止を要求し、`service continue`
は再開を要求します。一時停止は**すべてのトラフィックを止めるわけではなく**、
2 つのバイナリで意味が異なります。

| | `frpx-server service pause` | `frpx-client service pause` |
|---|---|---|
| 既存のトンネル | 転送を継続：確立済みの制御接続・作業接続、QUIC / KCP セッションとリレータスクは中断されません。 | 制御セッションは中断されますが、確立済みの作業接続リレーと開いている visitor 接続は閉じるまで動作を続けます。一時停止したセッションの P2P トンネルマネージャー キャッシュはクリアされますが、進行中の P2P タスクは中止されません。 |
| 新しいメインプロトコル接続 | 待機：TCP メインポートの accept ループ、QUIC、KCP のリスナーがゲートされるため、新しいログインや `tcpMux = false` で新規にダイヤルされる TCP 作業接続は `continue` までディスパッチされません。一時停止直前に TCP ハンドシェイクを終えた、またはリスナーに到達した接続は保持され、`continue` 後にディスパッチされます。 | 新しい visitor 接続は次の制御セッションを待ちます。`continue` まで新しい制御セッションや作業接続は作られません。 |
| その他のリスナー | 独立した vhost HTTP/HTTPS ポート、ダッシュボード / metrics、SSH ゲートウェイ、P2P / VNet リスナーは受け付けを続けます。 | visitor リスナーはバインドされたままで、新しいローカル接続は `continue` を待ちます。 |
| `continue` | メインポートの accept ゲートを再び開きます。 | 一時停止を解除し、残りの再接続バックオフを飛ばして即座に再接続します。 |
| 一時停止中 | `stop` / シャットダウンは引き続き有効です。 | `stop` / シャットダウンは引き続き有効です。既存のリレーは継続し、一時停止中は再接続もバックオフ消費も行いません。 |

`service pause` は SCM が一時停止状態を報告すると戻ります。このとき
`sc.exe query <name>` は `PAUSED`、`service status` は小文字の状態名
（`running` / `paused` / `stopped` など。例:
`服务「frpx-server」状态：paused`）を表示します。この方法で一時停止した
サーバーは、独立した vhost などメインプロトコル入口以外のリスナーをまだ
提供しています。完全に静かにしたい場合は `service stop` を使ってください。
既定の `tcpMux = true` では新しい作業ストリームは既存の制御接続上の yamux
ストリームとして多重化されるため、メインポートのゲートによる遅延はありません。
クライアントでは、一時停止はすでに開いているリレーの通信停止ではありません。
それらは接続が閉じるまで動き続けられ、新しい visitor 接続は次のセッションを
待ちます。

**クライアントの起動リトライ。** ネットワークの準備前にクライアントサービスが
起動した場合、接続失敗（ネットワーク / プロキシ / KCP 未準備）では終了せず、
最初のログインを 1、2、4、8、10、10… 秒のバックオフ（上限 10 秒）で再試行します。
サーバーがログインを明確に拒否した場合は、`loginFailExit = true`（既定）なら
終了し、`loginFailExit = false` なら再試行を続けます。無変更の reload は残りの
バックオフをリセットしなくなりました。

### サービスアカウントと権限

サービスは **`NT AUTHORITY\NETWORK SERVICE`**（SCM アカウント名は
`NT AUTHORITY\NetworkService`、SID は `S-1-5-20`）として動作し、管理者権限を
持ちません。独自のプロファイル
（`C:\Windows\ServiceProfiles\NetworkService`）を使い、あなたのユーザー
プロファイルやユーザー証明書ストアは共有しません。

**実行ファイルとそのディレクトリは管理者の管理下に置いてください。** `install`
は NETWORK SERVICE に実行ファイルの読み取り / 実行を付与しますが、誰が書き込める
かは確認しません。実行ファイルを置き換えられるローカルの非管理者ユーザーは、
NETWORK SERVICE としてコードを実行できます。バイナリは管理者が管理する
ディレクトリ（例: `C:\Program Files\FrpX`、または書き込み権限を絞った
`C:\ProgramData\frpx`）に置き、設定・証明書 / 鍵・`tokenSource` 入力・include・
プラグインデータを他のローカルユーザーが書き込めないようにしてください。
`tokenSource` コマンドとプラグインは NETWORK SERVICE として動作します。

管理者チェック（サービスの作成権限で SCM を開く。非管理者はここで失敗し、
ACL には触れません）の後、`install` は設定ファイル・実行ファイル・両方の
すべての祖先ディレクトリ（実行ファイルのシンボリックリンク先を含む）を
読み取り専用で事前スキャンし、継承 ACE を含む DACL を読み取ります。
NETWORK SERVICE に必要なアクセスと重なる deny ACE（NETWORK SERVICE 自身、
Everyone、Authenticated Users、Users、SERVICE が対象）、ACL を読めない場合、
サポートされない ACE
タイプがある場合は、パス・SID・アクセス マスクと手動修正の案内（列挙された DENY ACE の削除・調整。継承 DENY は元の祖先で変更する必要があり、子オブジェクトへの `/remove:d` は効かないことが多い。明示 ACE は `icacls <パス> /remove:d "<SID>"` で削除可能）を出して中止し、この場合は何も変更しません。問題がなければ NETWORK SERVICE に対する**安全な allow ACE だけ**（設定ファイルの読み取り
`R`、実行ファイルの読み取り・実行 `RX`。NETWORK SERVICE 自身に必要な権限を
満たす allow ACE がない場合だけ）を追加し、
書き込み後に DACL を再読み取りして確認します。祖先ディレクトリの ACL や継承は
変更せず、deny ACE の削除も行わず、書き込み権限も付与しません。

祖先ディレクトリの走査は、NETWORK SERVICE に既定で有効な「トラバース検査の
バイパス」特権（走査のみで、一覧表示は不可）に依存します。ローカルポリシーで
この特権が外されている場合、インストーラーは修正できません。サポートされない
ACE タイプ（条件付き / コールバック ACE など）は保守的にインストールを中止します。
整合性ラベルは評価せず、EFS 暗号化も確認しません。そのため実行時にアクセスが
失敗することがあります。ACE 追加後にインストール
が失敗した場合（`CreateService` の失敗など）、追加した allow ACE は残ります。
安全で冪等です。

設定から参照されるその他のファイルは自動では変更されません。TLS の証明書 /
秘密鍵 / CA、`tokenSource`、include ファイル、カスタムエラーページ、プラグイン
データなどは NETWORK SERVICE が読める場所に置くか、自分で読み取り権限を付けて
ください。例：

```powershell
# 設定から参照するファイル（TLS 証明書 / 鍵 / CA、tokenSource、include、
# カスタムエラーページ、プラグイン）：読み取り + 実行のみ。
icacls "C:\ProgramData\frpx\certs" /grant "*S-1-5-20:(OI)(CI)(RX)"
```

`*S-1-5-20` は Network Service アカウントの既知の SID です（英語の表示名は
`NT AUTHORITY\NETWORK SERVICE`）。`icacls` に SID を使えばローカライズされた
Windows でも動作します。

プロセスは**書き込む場所**への書き込み権限も必要です。`(M)` は必要なディレクトリ
にだけ与えてください：

- `[log] to`（ファイルパス。例: `C:\ProgramData\frpx\logs\frps.log`）とその
  ディレクトリ。`[log] to` を設定しないと出力は stdout に流れますが、サービスに
  コンソールはないため失われます。サービスは Windows イベントログへ自動的に
  書き込みません。
- サーバーの `[audit] path`（監査ログを有効にしている場合）。
- クライアントの `[store] path`（およびそのディレクトリ。動的プロキシ /
  visitor を保存する場合）。
- その他、設定した出力パス（プラグインの状態ディレクトリなど）。

`C:\ProgramData\frpx` の下に最小権限で置くのが分かりやすい例です。

```powershell
# 設定 / 証明書：読み取り + 実行のみ。後から置くファイルへ継承。
icacls "C:\ProgramData\frpx" /grant "*S-1-5-20:(OI)(CI)(RX)"

# ログ（および監査）：書き込み可能なディレクトリ。
New-Item -ItemType Directory -Force C:\ProgramData\frpx\logs | Out-Null
icacls "C:\ProgramData\frpx\logs" /grant "*S-1-5-20:(OI)(CI)(M)"

# クライアントが [store] を使う場合のみ。
New-Item -ItemType Directory -Force C:\ProgramData\frpx\store | Out-Null
icacls "C:\ProgramData\frpx\store" /grant "*S-1-5-20:(OI)(CI)(M)"
```

`(OI)(CI)` は ACE をファイルとサブディレクトリへ継承させ、`(RX)` は読み取り /
実行、`(M)` は変更です。`C:\Users\<あなた>` の下ではなく `C:\ProgramData` 配下の
明示的なディレクトリを推奨します。トラバース検査のバイパス特権により、ユーザー
プロファイルの祖先ディレクトリに ACL を追加しなくても走査はできますが、設定
ファイル自体に読み取り権限がなければ読めません。またプロフィールや祖先に必要な
アクセスを妨げる deny ACE があると install は中止します。Windows の `ProgramData` の既定 ACL は
ファイルを NETWORK SERVICE から**書き込み可能にはしません**。書き込むディレクトリ
には明示的に `(M)` を付けてください。設定ファイルを削除して作り直すと、明示的な
ACE が失われることがあります。`service uninstall` してから `service install`
するか（install は既存サービスを ACL 変更前に拒否します）、ディレクトリの継承読み
取り ACE を残す / 手動で読み取りを付与してください。グループや継承由来の deny ACE は削除されません
（阻害する DENY があれば install は中止します）。EFS 暗号化は確認しません。
サービスがアクセス拒否を報告する場合は `icacls <パス>`
で確認してください。

サービスには対話デスクトップがないため、Windows の次の 2 点に注意してください。

- **Windows ファイアウォール**はサービスに対して「アクセスを許可」のプロンプトを
  表示できません。サーバーが公開するポート（およびリモートのダッシュボード /
  metrics ポート）の受信規則を自分で作成してください。外向き接続だけの
  クライアントは通常不要です。
- Windows では `[httpSys]` が既定で有効です。ワイルドカード `+` プレフィックスは
  非管理者の Network Service アカウントに URL ACL が必要です。ない場合
  HTTP.sys は警告をログに出し、そのポートに raw リスナーがあれば raw リスナー
  へフォールバックします。サービス開始前に管理者で次を実行してください
  （英語以外の Windows ではローカライズされたアカウント名を使います）：

  ```powershell
  netsh http add urlacl url=http://+:80/ user="NT AUTHORITY\NETWORK SERVICE"
  ```

  HTTPS プレフィックスにはさらに `LocalMachine\My` のマシン全体の証明書バインド
  （`netsh http add sslcert ...`）が必要です。Windows の VirtualNet は Wintun
  アダプターを作成しますが、これには既定の NETWORK SERVICE アカウントにない
  管理者権限が必要です。利用する場合は別途昇格して設定するか、サービスアカウント
  を変更してください。

マシン状態を変えるのはインストール / アンインストールと SCM 制御だけで、実行中の
サービスは NETWORK SERVICE のまま昇格できません。設定・証明書・`tokenSource` の
入力は管理者と NETWORK SERVICE だけが読めるようにし、他のローカルユーザーが
書き込めないようにしてください。実行ファイルとそのディレクトリも管理者だけが
書き込めるようにします。ログと store のディレクトリはサービスアカウントと
管理者だけが書き込めるようにしてください。

## 設定

設定キーは公式 frp に揃えてあり、**元の `frps.toml` / `frpc.toml` をそのまま
使えます**（camelCase、`localIP` + `localPort` の 2 段式、`[metadatas]` なども
受け付けます）。

公式から**意図的に外している**既定値・挙動がいくつかあり、注意が必要です。

- `local_addr` は統合形式の `ip:port`（`127.0.0.1:8080`）で、公式の
  `localIP` + `localPort` の 2 段式ではありません。2 段式も受け付けますが、
  2 つの書き方を混在させないでください。
- ログローテーションは **UTC** の 0 時で行います（公式はローカル時刻）。
  ログのタイムスタンプ自体が UTC だからです。
- `udpPacketSize` の既定は **65507**（UDP の上限）で、公式の 1500 ではありません。
  公式と同じ挙動には `udpPacketSize = 1500` を指定してください。
- Windows の `[httpSys]` は FrpX 専用・既定で有効な offload 層です（公式 frp に HTTP.sys offload はありません）。
  raw listener が必要なら `enable = false` にします。

長めのコメント付きサンプルは
[`assets/frps.toml`](assets/frps.toml) と
[`assets/frpc.toml`](assets/frpc.toml) にあります。`--gen-config` はより短い組み込みの
スターターテンプレートを出力します。

## アップグレード時の注意

**0.7.11（Round 26）以降:**

- **Windows: HTTP.sys offload が既定で有効。** `vhostHTTPSPort` に HTTP.sys の SSL バインディングがあると TLS は HTTP.sys が終端し、そのポートの `https` SNI パススルーと vhost `CONNECT` は使えなくなり、証明書は全 vhost ドメインをカバーする必要があります。非管理者のワイルドカードプレフィックスには URL ACL、HTTPS には `LocalMachine\My` と `netsh http add sslcert` が必要です。`[httpSys] enable = false` で従来の raw listener を維持できます。
- **FrpX 専用 HTTP 拡張。** `[httpSys]`、`[transport.httpUpgrade]`、`transport.protocol = "http-upgrade"` / `"http-upgrade-tls"` は公式 frp v0.72.1 では未知のフィールド / 不正なプロトコルとして拒否されます。`http-upgrade` は両端が FrpX である必要があり、`httpSys` は FrpX サーバーのオプションです。

0.5.2 以降、**挙動の変更**がいくつかあります。アップグレード前に確認してください。

| 変更 | 影響 | 対応 |
|---|---|---|
| ダッシュボードを非ループバックにバインドし `dashboard_user` なし | 起動を拒否 | 資格情報を設定 / `bind_addr = "127.0.0.1"` / 明示的に `allow_insecure_dashboard = true` |
| クライアント `[webServer]` を非ループバックにバインドし資格情報なし | 起動を拒否 | 緊急回避: `allowInsecureRemote = true` |
| ローカル UI の書き込みエンドポイント | ブラウザ由来の書き込みは `X-Frpx-Client: 1` が必要。ブラウザヘッダーのない Basic Auth の公式 CLI/SDK は省略可能 | ブラウザ / JS クライアントには追加、公式 CLI/SDK は不要 |
| 空 token で**明示的に**外部バインド | 起動を拒否 | token を設定 / ループバックにバインド / 明示的に `allow_insecure_no_auth = true` |
| `[acl]` 内のキー名の綴り誤り | エラーになる（以前は無視されていた） | 綴りを修正 |

**0.5.5 以降に 3 点追加**（いずれもセキュリティ修正の必然的な結果）:

| 変更 | 影響 | 対応 |
|---|---|---|
| リモートから投入するプロキシに**プラグインを持たせられなくなった**（`plugin` / `pluginUser` / `pluginPasswd` / `pluginHostHeaderRewrite` / `pluginStripPrefix`） | ダッシュボードから投入されたプラグイン付きプロキシは拒否 | プラグインは**ローカル設定ファイル**にのみ書けます（プラグインはクライアントが「何になるか」を決めるもので、サーバーがリモートで指定すべきではないため）。内部サービスへは通常の tcp/http プロキシを使ってください |
| リモートからの操作で**設定ファイルのプロキシを削除 / 上書きできない** | それらへの追加削除は明示的なエラーを返す | ローカル設定を編集してください。ダッシュボードは自身が作った動的プロキシ（とストアから復元したもの）だけを管理します |
| 作業接続に資格情報が必要 | **公式 frpc への影響なし**（既定では送らないため、サーバーは「送信元 IP 一致」に戻る） | 対応不要。FrpX 0.5.5 以降のクライアントは自動で宣言して送ります |

**0.5.6 以降に 3 点追加**（意図的な挙動変更。第 5 回を参照）:

| 変更 | 影響 | 対応 |
|---|---|---|
| **INI のセクション名とキー名を小文字化** | プロキシ名が小文字化（`[MCCC]` → `mccc`） | **公式との一致に向けた修正**です（Go の `go-ini` も小文字化するため、以前は両側で異なる名前が生成されていました）。大文字名でプロキシを参照するスクリプトは小文字に変更してください |
| **`routeByHTTPUser` によるテナント間のドメイン + パス共有を禁止** | テナント間のマルチスコープ登録は拒否（「パスは既に使用中」） | サーバーは「正当なマルチスコープ」と「寄生ハイジャック」を区別できず、後者は Basic 資格情報を直接収奪するため厳格化しました。**同一テナント**のマルチスコープ構成（公式 tcpmux 文書の用法）は影響を受けません |
| **UDP の返信は実際にパケットを送った訪問元 IP に限定** | 通信していない IP へサーバーから UDP を送れない | frps が UDP リフレクターとして使われるのを防ぎます。正直なクライアントには影響ゼロ。TFTP のように「別ポートから返す」プロトコルは**影響を受けません**（制限は IP 単位で、ポートは制限しないため） |

**0.5.7 以降に 3 点追加**（第 6 回を参照）:

| 変更 | 影響 | 対応 |
|---|---|---|
| **資格情報の鮮度チェックが 6 つの入口すべてをカバー** | タイムスタンプが `maxClockSkewSecs`（既定 ±300 秒）を超えたログイン / 作業接続 / vnet 登録 / ビジター署名 / p2p ホールパンチ署名は**すべて拒否** | **公式 frpc への影響なし**（公式は現在時刻を使うため、相互接続は実測済み）。**両端の時計が 5 分以上ずれた場合のみ**失敗します。症状は「制御ポートには接続できるがログインが拒否される」で、エラーにずれの秒数が書かれます。時計を合わせるか、`maxClockSkewSecs` を大きくしてください（`0` で検査無効） |
| **テナント間でグループ名による公開ポート共有を禁止** | `user` が異なるクライアントは、グループ名と `groupKey` が同じでもポートを共有できない | 実測で再現したハイジャック（攻撃者が利用者のトラフィックの半分を奪える）を塞ぐためです。**同一テナント**の複数 frpc（再接続、多重起動、1 つの設定に複数の `[[proxies]]`）は通常どおりグループ化され、公式の「1 人の運用者による冗長バックエンド」という用法は**影響を受けません** |
| **ビジターの `run_id` を空にできない** | `run_id = ""` のビジター接続は拒否 | 公式 frpc のビジターは**必ず**自身の `run_id` を持つため影響ゼロ。以前は空値がセッション検証を迂回していました（匿名接続で他者のトンネルへデータを送れることを実測） |

**0.5.8 以降に 4 点追加**（第 7 / 8 回。詳細は各回を参照）:

| 変更 | 影響 | 対応 |
|---|---|---|
| **xtcp のランデブーに 2 段階の検証**: サーバーが HELLO の送信元 IP をそのセッションの制御接続 IP に束縛し、プロバイダーは **`secret_key` + `sid` から派生した応答シークレット**（固定値 `"RTNL-OK"` を置き換え）を返し、ビジターは定数時間で比較 | 「通信路上で平文 HELLO を読む（sid が漏れる）⇒ プロバイダーを偽装して P2P セッションをハイジャック」を修正（第 8 回 B-1。実測で利用者の平文データを取得できました）。**バージョン混在時は P2P 直接接続が失敗し、自動でリレーに戻ります**（新旧どの組み合わせでも）: 機能に影響はなく、直接接続による高速化だけを失います | 両端とも 0.5.8 以上で P2P を確立します。片側だけのアップグレードでも接続は**失敗せず**、ホールパンチの窓（8 秒）の後にリレーになります。同じ NAT の背後では同一 IP の観測者が登録できる場合がある点に注意（2 段目のシークレットがデータを守ります） |
| **ダッシュボードのパース衛生とフルネーム削除**: `Authorization` はリクエストの**ヘッダー領域**からのみ解析（本文中の同形式の行が「紛れ込む」ことはなくなった）。一覧に表示される **wire 上のフルネーム**（`user.proxy`）をそのまま「プロキシ削除」に使える | ① 修正前は本文に `Authorization: Basic ...` を含むリクエストがダッシュボード認証を通過していた（上流のリバースプロキシ / WAF と解釈が異なるパース衛生の問題）② 修正前は一覧のフルネームで削除すると 502/400 になり**両側の状態が分裂**していた（サーバーは削除済み、クライアントは「ローカルにない」と報告） | 通常の利用では変化なし。②の修正後は一覧からコピーした名前（フルネームでも短縮名でも）で正しく削除できます |
| **`https2http` / `https2https` の上流後始末**: 訪問者が切断したら即座に上流待ちをやめて解放。上流の connect / TLS ハンドシェイクに 10 秒のタイムアウトを追加 | 修正前は上流が accept 後にぶら下がると、アクセスごと（接続 → 要求 → 離脱）に解放されない上流接続が 1 本残り（公開側から繰り返し増幅可能）。「応答ヘッダー待ち」の段階には**まだ**人為的なタイムアウトがなく、ロングポーリング / SSE は影響を受けません | 公式 frpc と同じ挙動になりました（Go の `http.Server` はクライアント切断時にリクエストコンテキストをキャンセルします）。上流が正当に遅い（データを出している）場合は影響なく、実測済みです |
| **`[acl]` が実際にデータプレーンへ適用されるようになった**（第 7 回 F7-1）: 公開 **TCP プロキシポート**と **HTTP/HTTPS vhost** の accept が IP 許可 / 拒否リストを通る（修正前は制御接続のみ） | `deny` で拒否していた送信元が「ずっと通れていた」状態で、このバージョンから拒否されます（接続を静かに閉じ、監査イベントを記録）。許可リストモード（`allow`）の配備では特に注意してください: 以前はデータプレーンに対して実質無効で、このバージョンから**許可リストへ厳格化**されます | **UDP プロキシポートと xtcp ランデブー（p2p）UDP はまだ `[acl]` の対象外**です（ダッシュボードは独自の認証を持つ）— 第 7 回に正直に記録しています。UDP の送信元を制限したい場合はファイアウォールを使ってください（**v0.5.9 以降、UDP プロキシポート / ランデブー / ダッシュボードも ACL の対象**。下記参照） |

**0.5.9 以降に 6 点追加**（第 9 回。詳細は各回を参照）:

| 変更 | 影響 | 対応 |
|---|---|---|
| **`[acl]` の適用範囲を補完**（E9-0 / E9-1 / E9-2）: **UDP プロキシポート**、**xtcp ランデブー UDP**、**管理ダッシュボード**も IP 許可 / 拒否リストを通る | 修正前、UDP プロキシポートは `[acl]` を**まったく無視**していました（資格情報なしで UDP パケットを内部サービスへ届けられる）。ランデブーとダッシュボードも同様に漏れていました（ダッシュボードには別途 Basic 認証があるため、多層防御の欠落） | 許可リスト（`allow`）モードの配備では許可範囲を確認してください。UDP の送信元だけを制限したい場合は引き続きファイアウォールも使えます。アップグレード後に送信元が突然ブロックされるのは設定どおりの動作です（以前は静かに無効でした） |
| **未認証接続の時間上限と全体ゲート**（C9-3 / C9-4）: TLS ハンドシェイク 30 秒、yamux アイドルセッションのウォッチドッグ（30 秒）、未認証ハンドシェイクの全体同時実行ゲート（2048、5 秒待ち）。`0x00` / `0x16` / `0x17` の 1 バイト後に沈黙する接続は永久に残留しない | 修正前は「1 バイト送って沈黙」で接続を無限に保持できました（実測で `0x00` 500 本が fd 500 個 + 6.4 MB を占有）。未認証のストリーム開始は **≈800 倍**に増幅可能（12 バイトで 9.5 KB） | 通常のトラフィックでは感知しません。**極端な飽和**（未認証ハンドシェイクが同時 2048 超）では新しい接続が 5 秒待ってから拒否されます。既存セッションと正当な作業ストリームは影響を受けず、正当なクライアントの再ログインも含みます |
| **監査ログのローテーション `maxFileMB`**（A9-3。既定 64、`0` で無効） | 修正前は公開トラフィックで監査ファイルをいくらでも大きくできました（実測で約 1000 件/秒、37 MB/時から、上限なし。リングバッファ内の実際のイベントも押し出される） | ローテーションは `<path>.1` を 1 世代だけ保持するので、総使用量は約 2 倍のしきい値になります。より長い履歴が必要なら `.1` を自分で退避してください。以前の無制限の挙動に戻すには `maxFileMB = 0` |
| **stcp / xtcp ビジターの既定設定が再び動作**（A9-5。0.5.7 / 0.5.8 の機能退行の修正） | 双方が `user` を設定していない場合（公式の既定セマンティクス `"" == ""`）、0.5.7 / 0.5.8 では「ログインもペアリングもできるがデータが永遠に通らない」状態になりました | `allow_users` を設定している配備の挙動は変わりません。これを回避するために双方へ `user` を固定していた場合は、このバージョンから外せます |
| **KCP セッションテーブルを 1024 に制限**（C9-1。`kcp_bind_port` 有効時のみ）: 同時 KCP セッションは最大 1024、超過分は破棄（応答なし、**既存セッションは影響なし**） | 修正前は 25 バイトの UDP パケットで ≈15 KB のメモリを占有できました（**312 倍の増幅**。実測で 757 KB の上りでメモリが 238 MB まで上昇） | KCP を使っていない配備は影響なし。単一インスタンスで KCP セッションが常時 1024 を超える配備はインスタンスを分割してください |
| **クライアントは起動時にプラグイン設定の誤りを明示**（D9-7）: 以前は Windows で `unix_domain_socket` の設定誤りが DEBUG 1 行だけで、既定レベルでは完全に沈黙 | 影響は小さい（設定誤りは元々動作しない）が、「見えない」から「すぐ分かる」へ | 対応不要。WARN に従って設定を修正してください |

その他の注意点:

- **OIDC 配備では TLS が必須**です。OIDC の `privilege_key` は生のアクセストークンで、
  ログインメッセージに平文で現れます。暗号化されていない回路上で受動的に傍受した
  者は誰でも取得できます。
- **クライアントの `transport.tls` は既定では暗号化のみで、対向の証明書を検証しません**
  （公式 frp と同じ挙動）。受動的な盗聴は防げますが中間者攻撃は防げません。
  `transport.tls.verifyServerCert = true` と `trustedCaFile`、または上流の
  `transport.tls.useSystemCa = true` を設定してください（両方なら CA ファイルをシステムルートに追加）。
  それ以外に MITM 対策が必要な場合は、**外側**にもう 1 層 TLS を重ねてください。
- **v1 のログイン資格情報の強度は token に完全に依存します**。v0.5.7 以降、
  サーバーは**タイムスタンプの鮮度を検証**し（既定 ±300 秒、上の表を参照）、
  リプレイの範囲を「無期限」から「5 分」に狭めました。ただし窓内でのリプレイは
  依然可能で、**オフラインでの token 総当たりのコストは時間窓とは無関係**です
  ⇒ 公衆回線へ配備する場合は十分にランダムな token を使い、v2 / OIDC を優先して
  ください。
- **`user` はクライアントの自己申告で、サーバーは検証できません**。
  `[[roles]]` がなければ単なるラベルですし、**`[[roles]]` を設定しても同じ**です
  — 共有 token を持つ者は誰でも他人の `user` を名乗ってそのロールを得られます。
  ⇒ `[[roles]]` は**テナント分離ではありません**。誤操作を防ぐ層にすぎません
  （v0.5.7 以降、サーバーはこれについて起動時に警告を出します）。本当の分離が
  必要なら OIDC（検証済みの `sub` から身元を得る）を使うか、テナントごとに
  別 token を発行してインスタンスを分けて配備してください。
- **xtcp の「データはサーバーを経由しない」は「サーバーに対する防御」では
  ありません**: サーバーは `secret_key` を保持し `sid` を自分で生成するため、
  理論上 P2P のシークレットを計算できます。これは**経路上の第三者**に対する
  防御で、サーバー自身に対する防御ではありません。
- 内部の詳細を露出したくない場合は `detailed_errors_to_client = false`
  （既定は公式と同じ `true`）を設定してください。クライアントへ送るエラーが
  統一された短い文言になり、stcp/xtcp のトンネル名の列挙面も減ります。
- **UDP プロキシの返信先は制限されています**（v0.5.6 以降）: サーバーは
  「最近そのポートへ実際にパケットを送ってきた訪問元 IP」にのみ UDP を返します。
  これは frps が UDP リフレクターとして使われるのを防ぐためです。通常の
  クライアントは受け取ったアドレスにしか返さないため**感知しません**。
- サンプル設定には既定でプロキシが**含まれていません**。必要な箇所のコメントを
  外してください。SSH は既定で公開されなくなりました。

## Round 28 公式 frp v0.72.1 との整合メモ

Round 28 で HTTP、管理 API、数値設定、OIDC、VirtualNet、プラグインの残りの差分を埋めました。以下は特記なき限りテストで固定されています。

- **h2c（平文 HTTP/2）**: raw vhost リスナー（および raw 主ポートの HTTP vhost mux）は prior-knowledge `PRI * HTTP/2.0...` を受け付け、HTTP/1.1 と同一ポートで共用します。上限は Go の HTTP/2 既定値（同時ストリーム 250、ヘッダーリスト 64 KiB、ハンドシェイク 10 秒）。`Upgrade: h2c` は未実装（公式と同じ）。h2 `CONNECT` と RFC 8441 WebSocket は FrpX のスーパーセットです（公式 frps は 500 / PROTOCOL_ERROR）。HTTP.sys の HTTP/2 は TLS のみで、Windows 既定では `vhostHTTPPort` を引き受けるため、h2c には `[httpSys] enable = false` か raw ポートが必要です。
- **HTTP.sys**: `https://` プレフィックスは TLS 終端後にマッチするので `wss` / `http-upgrade-tls` のみ。平文 `websocket` / `http-upgrade` は `http://` プレフィックスのみです。読み終えた fixed / chunked の POST/PUT は keep-alive を維持し、不正な上流レスポンスヘッダー / フレーミングは fail closed。body なし・`Content-Length` なしの POST は HTTP.sys が 411 を返すため `Content-Length: 0` を付けてください。自動 HTTPS 引き受けには導出される全プレフィックス host をカバーする SSL バインディングが必要です。Ctrl+C では raw TCP/vhost と HTTP.sys の処理中リクエストを最大 5 秒ドレインします（best-effort、公式 frp はドレインしません）。yamux の終了競合は未解決です。
- **vhost HTTP**: `X-Forwarded-For` は peer を追記、`X-Forwarded-Host` / `X-Forwarded-Proto` は元の Host / scheme で上書き、`Forwarded` は削除、`X-Real-IP` はクライアントが送った場合のみ転送（自動追加なし）。`OPTIONS *` はルーティング / 認証前に 200。401/407 は realm `Restricted`、Go と同じ本文で keep-alive 可能。gzip の自動ネゴシエーション / 復号は Go 準拠（HEAD/Range は自動付与なし）。レスポンスの HTTP バージョンはリクエストに合わせて正規化。レスポンスの CL+TE は TE 優先・CL 削除、同値の重複 CL は統合、204/304 は CL なし。Round 29 ではリクエスト側 CL+TE と同値の重複 CL も正規化され、非 chunked TE は 501 です（下記参照）。
- **pprof / 静的配信**: `/debug/pprof/profile` の既定は 30 秒、正の待機は最大 300 秒、Go `int64` duration オーバーフローは即時完了。長待機は独立した 16 スロットのゲートで、満杯時は 503。64 ビット Unix x86_64/aarch64 はネイティブサンプリング、その他（Windows 含む）は構造的に妥当な合成 pprof を 200 で返します。`trace` は構造的に妥当な合成 Go 1.26 execution trace v2（200、`go tool trace` で開けます）。heap / allocs / goroutine / block / mutex / threadcreate は合成 pprof。`webServer` の pprof は匿名、`metricsServer` は Basic Auth が必要です。`assetsDir` は公式レイアウト（`/` → 301 `/static/`、`/static/*`）、GET のみ（HEAD 405）、トラバーサル / シンボリックリンク対策、404。
- **クライアント管理 / CLI**: `GET /api/status` は既定で公式 `{proxyType: [...]}` map、FrpX の rich state は `?format=frpx`。ブラウザ由来の書き込みは loopback `Origin` と `X-Frpx-Client: 1` が必要ですが、ブラウザヘッダーのない Basic Auth の公式 CLI/SDK は省略可能です。`--api-timeout` は Go duration。usage error は 1、`--help` / `-v` は 0、`nathole` は help を表示して 0。ローカル Web は同時 128 接続・リクエスト全体の読み取り 10 秒タイムアウト。`[store]` は公式 frpc JSON（`proxies` + `visitors`、camelCase `localIP` / `localPort`）、移行 / 書き換え前に `.bak`、`/api/store/proxies*` と `/api/store/visitors*` に対応。
- **数値設定**: Go `int64` フィールドは負値をパース / verify で受け入れ、実行時は公式と同じ意味を保ちます（QUIC も同様）。`7000.0` / `1e3` などの整値 float は可、`7000.5` は不可。`serverPort` は `int64`（`-1` / `65536` は verify 通過・dial 時にエラー、`0` は 7000）。`remotePort` は従来通り `u16` の早期検証（`-1` は拒否）。`frpx-server verify` の `-c` なしは “the configuration file is not specified” を表示して 0、`verify -c` は追加の設定 flag を無視します。
- **OIDC / VirtualNet / プラグイン**: Windows は CurrentUser ROOT と LocalMachine ROOT の両方を読み、`useSystemCa` も同じローダーを使います。OIDC の `trustedCaFile` はシステムルートを置換。公式 frpc の OIDC クライアントは自身の wire 名を維持し（subject prefix なし）、FrpX クライアントは従来通り subject namespace です。VirtualNet は IPv4 / IPv6 対応（`fd00::2/64`、`fd00::/64`、ICMPv6 / ND）、Wintun 名は `frpx-<pid>-<seq>-<rand>`、`virtual_net` visitor は `vnet_port` 経由で stcp ではありません。FrpX の VirtualNet 制御プレーンは公式 frp と**非互換**です。`https2http` / `https2https` は既定 ALPN `h2` + `http/1.1`、`enableHTTP2=false` で `http/1.1` のみ、SNI / Host 不一致は 421。`static_file` は公式の prefix / GET-only、Range / IMS / 404。KCP は kcp-go の 10+3 FEC と既定 TLS（`tls.enable=true` + `0x17`）で公式と相互接続可能。QUIC の `tls.enable=false` は CA / 証明書 / `useSystemCa` を無視し insecure-skip-verify・クライアント証明書なし（QUIC 自体は暗号化のまま）。

## Round 29 公式 frp v0.72.1 との整合メモ

Round 29 は pprof、HTTP 解析、管理 API、プラグイン、設定、OIDC、NLink、混在相互運用の残りの差分を埋めました。

- **pprof**: `/debug/pprof/trace` は構造的に妥当な合成 Go 1.26 execution trace v2（200、`go tool trace` で開けます）を返し、501 ではなくなりました。profile / trace / delta の正の待機は最大 300 秒、Go `int64` duration オーバーフローは即時完了、長待機は独立した 16 スロットのゲート（満杯時 503）です。heap / allocs / goroutine / block / mutex / threadcreate は合成/metadata pprof のままです。
- **h2c / HTTP.sys / vhost**: 1xx 後の `RST_STREAM` で handler を取消、`:authority` 欠落時は `Host` にフォールバック、早期 413 は有界の猶予、CL 不一致は残余ストリームを RST。HTTP.sys は HTTPS の可能性がある場合のみ `netsh http show sslcert` を実行し、WS/upgrade の生 TE を保持。リクエスト CL+TE / 同値の重複 CL は正規化され、非 chunked TE は 501、不正 chunk は 404。`Date`、Content-Type sniff、HTTP/1.0 の版/フレーミング/keep-alive、gzip 境界、`Expect: 100-continue` の応答と転送が Go 準拠です。
- **管理 HTTP**: API の HEAD は 405、未知 `/api/v2/*` は plain-text 404、Basic Auth の realm は `Restricted`、公式 `/healthz` は 200 空 body（FrpX 拡張 `/api/healthz` は `ok`）、既定 favicon は 200、percent-encoded DELETE も CSRF を通過します。
- **プラグイン**: `static_file` は `MakeHTTPGzipHandler` の怪癖（大文字小文字を区別する `gzip` 部分一致、200/301/304/412/206/エラー）、multi-range、`If-Range`、条件バリデータ、`Date`、index symlink confinement に対応。`http_proxy` は auth（任意 scheme の base64 と user/password いずれか必須）、CONNECT、gzip、CL/バッファリング、重複 Host 400 を公式準拠に。ブリッジの SNI/Host 421 は任意の合法 scheme の absolute URI authority を使い、重複 Host は 400。SOCKS5 は失敗時 REP 5/4、成功時は実 BND を返します。
- **設定 / OIDC**: legacy INI include は `[common]` なしでも INI（glob、後勝ち）、TOML include は strict TOML。`localIP` 省略時 127.0.0.1、`localPort` 省略/空は 0。`proxyProtocolVersion` は `""`/`"v1"`/`"v2"` の完全一致で `[proxies.transport]` に置きます。`allowPorts` は Go の zero 値意味論、`-c ""` は未指定扱い。OIDC は discovery の issuer 完全一致・署名 alg 制限、未知 kid / 古い JWKS での単一飛行・10 秒間隔・10 秒上限の同期更新、空 sub の正当な subject 扱い、公式 frps 接続時の wire 名を設定 `user` にフォールバックします。
- **NLink / 混在相互運用**: `features = []` は trace を暗黙有効化せず、有効能力なしなら preamble なし。`batch_work_conn` は双方交渉時のみ送信しサーバー上限で clamp。`knock_secret` で組み込み knocker が明示 TCP `remotePort` に 33 バイトを周期送信（自動割当ポートは未対応、visitor と同一 source IP が必要）。公式 frpc の `IP:port` QUIC SNI を許容、NatHole 信令の graceful shutdown、登録中 work conn の p2p route 保持、Windows KCP の一時 recv error 許容、tcpmux の 404/custom404 と CONNECT 解析を修正しました。
- **VirtualNet / I/O**: 既定は native `vnet_port`、`virtualNet.mode = "official"` は FrpX クライアント専用の公式 STCP wire モード（IPv4/IPv6 相互運用済み）。Linux io_uring は既定 off のまま、既定の TLS/yamux では到達せず、Round 29 の WSL2 再測定も利得なし（21.0 / 17.9 / 21.3 MiB/s）。CI は optional 経路をビルド・テストし、`bench_relay.py --no-tls` で裸 TCP に到達します。Windows IOCP は Tokio/mio のままです。

## 品質保証

<!-- test-ignored: windows=16 linux=13 -->
```bash
cargo fmt --all -- --check                              # フォーマット
cargo clippy --workspace --all-targets -- -D warnings   # 静的解析、警告 0
cargo test --workspace                                  # 2812 通過 / 0 失敗 / 13 ignored（Linux）
```

ignored の件数はプラットフォームで異なります。Windows は 16 件（管理者権限と
`wintun.dll` が必要な Wintun テスト 3 件、手動マイクロベンチ `bench_vhost_lookup`・
VNet フレームカーソル・HTTP 定長リレー各 1 件、`ignore` 指定のドキュメント例 10 件）、
Linux は 13 件（マイクロベンチとドキュメント例）です。壊れたテストを飛ばしているのではありません。

CI は push / PR のたびに同じ 3 つのゲートを実行し、さらに 3 つの OS での
全テスト、3 つの musl ターゲットへのクロスビルド、エンドツーエンドの
スモークテストを行います。

**詳細は [QUALITY.md](QUALITY.md)** にあります。ターゲット別のテスト表、
CI マトリクス、依存関係セキュリティが実際にどこまでカバーするか
（`cargo audit` / `deny` / `vet` はそれぞれ意味が異なります）、リリースゲート、
手動チェックリスト。

### ベンチマークと I/O モデル

性能の数字は実測値です。round-11 の数値と round-12 の再検証は [QUALITY.md](QUALITY.md) にあります。

- **メモリは負荷で変わります**：3.5 MB はクライアント未接続のサーバーの値で、
  frpx-client 接続・トンネル 100 本では 7.4〜11.5 MiB でした。アクティブな中継 1 本ごとに
  サーバー RSS は約 224〜244 KiB 増えます（relay buffer 2 × 128 KiB）。
- **既定の I/O は Tokio/mio。Linux の `io_uring` は任意の raw TCP バックエンド（既定オフ）**：
  Linux のソケットは mio の epoll、Windows のソケットは mio の IOCP ベースの readiness
  （Tokio の I/O driver であり、独自 IOCP や overlapped `WSARecv`/`WSASend` では
  ありません）。Linux には `io_uring` 中継バックエンドもありますが、**既定では無効**です。
  `--features frpx-common/io-uring` でビルドし、`FRPX_IO_URING=auto`（または `require`；
  未設定 / `off` は epoll のまま）を設定すると、両端が裸の `TcpStream` のときだけ使われます。
  TLS / yamux / 暗号化 / 圧縮 / 帯域制限は epoll のままです。`auto` のフォールバックは
  ring のセットアップ失敗時のみで、既定は固定バッファの READ/WRITE、任意で
  `FRPX_IO_URING_SPLICE=1`（既定オフ）により `IORING_OP_SPLICE` の pipe ゼロコピーを
  有効化し、非対応時は ring 内で自動フォールバックします。既定の `tls_enable=true` +
  `tcp_mux=true` ではワークストリームがラップされ io_uring に到達しないため、両端で両方
  を false にします。Round 29 の WSL2 再測定でも利得はなく（epoll 21.0 / fixed 17.9 /
  splice 21.3 MiB/s）、リリースは feature をビルドせず CI が任意経路をコンパイル・テストします
  （[QUALITY.md](QUALITY.md) 参照）。Linux TUN は引き続き
  `AsyncFd` で 1 パケットごとに read/write（io_uring なし）、Windows Wintun は専用の
  ブロッキング `WaitForMultipleObjectsEx` スレッド + バイト予算 RX キューで、IOCP ではありません。
- **再現**：`python3 scripts/bench_mem.py --frpx-bin-dir target/release`（Linux VmRSS、
  `--official-frps ...` で公式比較）、`python3 scripts/bench_relay.py --frpx-bin-dir target/release`
  （ループバック TCP goodput、`--official-bin-dir ...` / `--encrypt` / `--no-tls` / `--no-tcp-mux` / `--rss`）。
  どちらも CI ゲートではありません。数値にはホスト・負荷・オプションを併記してください。

## リリースと配備

### Docker

公式のマルチアーキテクチャイメージ（`linux/amd64`、`linux/arm64`）は Docker Hub で公開しています。

| イメージ | 内容 | エントリポイント |
|---|---|---|
| [`kenvix/frpx-server`](https://hub.docker.com/r/kenvix/frpx-server) | `frps` と `/etc/frpx/frps.toml` のサンプル設定 | `frps` |
| [`kenvix/frpx-client`](https://hub.docker.com/r/kenvix/frpx-client) | `frpc` と `/etc/frpx/frpc.toml` のサンプル設定 | `frpc` |

各リリースは不変の `:vX.Y.Z` タグを公開し、`:latest` は常に最新の安定版セマンティックバージョンを指します。古いリリースを再実行しても `latest` は後退しません。非 root の `nobody` で動作し、CA 証明書を含みます。クライアントのサンプル設定は SSH プロキシを有効にしているため、`frpc.toml` を編集してから実行してください。

```bash
docker run --rm -p 17000:17000 -p 17002:17002/udp \
  -v "$PWD/frps.toml:/etc/frpx/frps.toml:ro" kenvix/frpx-server:latest
docker run --rm \
  -v "$PWD/frpc.toml:/etc/frpx/frpc.toml:ro" kenvix/frpx-client:latest
```

リポジトリ内の `docker compose` はソースからビルドする開発者向け構成です。本番では上記の公開イメージを利用できます。

### 自分でパッケージする

パッケージング、署名、クロスコンパイル（Android NDK の環境変数を含む）、
リリースゲートの完全なコマンドは **[QUALITY.md](QUALITY.md)** にあります。

要約すると、`release.py pack` はビルドしたパッケージを展開し、中の `frps` /
`frpc` をソース成果物と sha256 で比較し、不一致なら非ゼロで終了します。
この手順は任意ではありません — 「パッケージ名もバージョンも正しいのに、
中のバイナリが前のバージョンだった」リリースが実際にあったからです。

## 現在の制限

- **VirtualNet の TUN デバイス**: Linux は `/dev/net/tun`（root または `CAP_NET_ADMIN` が必要）。
  **Windows は Wintun**（v0.6.6 以降で対応。管理者権限と、自分で用意した `wintun.dll` が必要。
  リポジトリには `#[ignore]` 付きの実機アダプター / 双方向 ping のデータプレーンテストがあり、
  管理者権限で手動実行する必要がある。DLL 不在とアクセス拒否のエラー経路は非管理者セッションで
  検証済みだが、今回は実機データプレーンを再実行していない）。
  macOS は未実装で、黙って失敗せず明確なエラーを返す。IPv4 / IPv6 の両方に
  対応（`virtualNet.address = "fd00::2/64"`、`[vnet] subnet = "fd00::/64"`；`network` は仮想ネットワーク名、IPv6 は
  ゲートウェイ `::1`、ICMPv6 echo と Neighbor Discovery に応答）。Windows の
  アダプター名は一意な `frpx-<pid>-<seq>-<rand>`。`virtual_net` ビジタープラグインは
  stcp ではなく、ネイティブ VirtualNet が `vnet_port` 経由で扱います。FrpX の
  VirtualNet 制御プレーンは公式 frp と**非互換**（フレーム形式は同じ、制御チャネルが
  異なる）で、デフォルトでは両端とも FrpX が必要です。Round 29 のオプトイン
  `virtualNet.mode = "official"`（FrpX クライアント側のみ）を使うと、公式 STCP
  `virtual_net` 線プロトコルで公式 frp v0.72.1 と相互接続できます（詳細は
  [README.md](README.md#official-wire-virtualnet-round-29-opt-in)）。
  `[virtualNet]` の実行時設定（`mode` / `address` / `mtu` と native 側の
  `autoAssign` / `network` / `gateway` / `subnet` / `serverPort`）は起動時に固定され、
  これらを変える reload（または起動時の有効状態からの停用）は TUN / ルートを再作成できない
  ため 400 と再起動要求で拒否されます。proxies / visitors の変更は従来どおり反映されます。
- 公式 frp **v0.72.1** の設定フィールドとの整合状況（Round 24 時点のスナップショット: [run/ROUND24-FEATURE-MATRIX.md](run/ROUND24-FEATURE-MATRIX.md)。その後の差分は上記 Round 28 を参照）:

  **v0.72.1 の追加**: frps/frpc の `metricsServer`、`transport.tls.useSystemCa`（システムルート、`trustedCaFile` と併用可）、`transport.wireProtocol = "v2"`、`virtualNet` と `virtual_net` ビジタープラグイン、`featureGates`。

  **実装済み**: TLS 証明書グループ（`transport.tls.certFile` / `keyFile` / `trustedCaFile`、
  サーバー側 mTLS とクライアント証明書を含む。クライアントは `verifyServerCert` と上流の `useSystemCa` も対応）、`auth.tokenSource`（ファイル / 外部コマンド、
  クライアントとサーバー）、`includes`（クライアント設定の取り込み）、`quicBindPort`、
  `enablePrometheus`、`udpPacketSize`（両端。既定は公式の 1500 ではなく 65507 —— 下記参照）、
  クライアントの `useEncryption` / `useCompression`（公式 golib の AES-128-CFB + snappy
  ストリームに合わせて実装。単体テストとメモリ上の双方向は通過。公式 frpc との組み合わせ
  e2e は未実施）、`proxyURL`（HTTP CONNECT / SOCKS5 の外向きプロキシ）、
  `dnsServer`（A/AAAA 問い合わせを独自の UDP DNS で解決）、`natHoleStunServer`（RFC 5389
  によるパブリックマッピング検出）、`pprofEnable`（Go 互換 pprof と合成 Go 1.26 trace v2。300 秒の待機上限、16 スロットの 503 ゲート、Windows などでは合成 pprof）、
  `assetsDir`（公式 `/static/` レイアウト、GET のみ）、`natholeAnalysisDataReserveHours`
  （NatHole 分析記録の保持期間、0 で保持しない）、`httpPlugins`（サーバー側のログイン / プロキシ /
  作業接続コールバック）、`sshTunnelGateway`（OpenSSH `ssh -R` トンネルゲートウェイ）。

  **公式 NatHole / xtcp**: 公式コントローラープロトコルを実装し、公式 `frpc 0.72.1` との
  実 e2e も行った（provider / visitor が `NatHoleSid` 作業接続、`NatHoleClient`、
  `NatHoleResp` を経て UDP ホールパンチングを完了し、アクセスに成功）。

  公式 `pkg/nathole/{classify,analysis}.go` に従い、**NAT 分類と mode 0〜4 の挙動選択を
  完全に実装**している: 双方 EasyNAT なら mode 0、片側 HardNAT ならポートが規則的に変化するかで
  mode 1 / 2、双方 HardNAT なら mode 3 / 4、どちらも不規則なら mode 0 の「とりあえず試す」に
  戻る。ポート予測（`portsRangeNumber` / `portsRandomNumber`）、ランダム待ち受けポート
  （`listenRandomPorts`）、TTL、`sendDelayMs` / `readTimeoutMs`、および全 STUN 候補アドレスも
  クライアントへ送信される。

  > 以前の版ではここに「mode 0 のみ対応」と書いていたが、それは 0.7.2 より前の古い結論で
  > あり、無効である。この能力の欠落は 0.7.4 で `mode_选择的六个分支与官方一致` というテストに
  > よって固定され、6 つの分岐のどれかが壊れれば赤になる。

  現実的な制限は残る: 実際に穴が開くかどうかは**両端の NAT 機器の実際の挙動**に依存する。
  HardNAT で失敗した場合、クライアントは `fallbackTo` に従ってリレーへ戻る —— これは
  設計された縮退経路である。

  **まだ未実施**: 実際の外部 IdP（Keycloak / Azure AD など）に対する OIDC 相互運用の
  e2e。現在は自己ホストの最小 HTTP IdP に対して discovery / JWKS / `client_credentials` を
  実際に流すテストを実行しているが、外部製品ではない。
  SSH ゲートウェイのデータプレーン e2e は 0.7.8 以降**カバー済み**
  （`scripts/e2e_ssh_gateway.py`、実際の `ssh -R` 経由で tcp / tcpmux / stcp）。
  このテストが 0.7.6 の token バグを発見した — ゲートウェイが生の `--token` を
  `auth_key(token, ts)` の派生値と比較していたため、正しい token がすべて拒否されていた。
  `verify_raw_token()` で修正済み。

  > ~~`webServer.tls.certFile` / `webServer.tls.keyFile`（ダッシュボード HTTPS）は未実装~~
  > —— **訂正**: ダッシュボード HTTPS は v0.6.x 以降で実装済みで、実際の HTTPS + HSTS
  > 回帰テスト（`server/src/dashboard.rs::web_server_tls_真实_https_和_hsts`）もある。
  > 元の記述は履歴を書き換えないために残しており、現在の状態はこの行による。

  > `udpPacketSize` の既定値は**意図的に公式と異なる**: 公式の既定は 1500 だが、FrpX は
  > 一貫して 65507（UDP の上限）を使ってきた。1500 に変えると既存利用者の大きな UDP データグラムが
  > **黙って切り捨てられる**（パケットは届くが内容が欠ける）—— エラーより遥かに原因究明が難しい。
  > 公式の挙動に合わせたい配備では `udpPacketSize = 1500` を明示的に設定すればよい。

## ライセンス

本プロジェクトは [Apache License 2.0](LICENSE) で公開されています。

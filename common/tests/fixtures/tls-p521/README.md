# P-521 TLS 测试证书（仅测试用）

`common/tests/tls_p521.rs` 用的静态 PKI。全部是自签测试材料，**不是密钥**。
生成时间 2026-12-18，有效期 10 年（到 2036-12-15）；过期后需按下面命令重生成。

| 文件 | 曲线 | 用途 |
|---|---|---|
| `ca-p521.pem` / `ca-p521.key` | secp521r1 | P-521 根 CA，SHA-512 自签，`CA:TRUE` + `keyCertSign` |
| `server-p521.pem` | secp521r1 | P-521 服务端叶（CN=localhost，SAN `localhost` / `127.0.0.1`，serverAuth），由该 CA 签发 |
| `server-p521.key` / `server-p521-sec1.key` | secp521r1 | 同一把 P-521 服务端私钥的 PKCS#8 与 SEC1 两种 PEM 编码 |
| `server-p384-by-p521ca.pem` / `server-p384.key` | secp384r1 / P-384 | P-384 服务端叶，由 **P-521 CA** 签发（验证 P-521 CA 签名路径） |
| `client-p521.pem` / `client-p521.key` | secp521r1 | P-521 mTLS 客户端叶（CN=nfrp-p521-client，clientAuth），由该 CA 签发 |

用 OpenSSL 3.4 生成。关键点：CA 与叶证书用 `-sha512`（ecdsa-with-SHA512），
P-521 私钥经 `openssl pkey -traditional` 另存一份 SEC1；`server.ext` 包含
`subjectAltName=DNS:localhost,IP:127.0.0.1` 和 `extendedKeyUsage=serverAuth`，
客户端扩展为 `extendedKeyUsage=clientAuth`。重生成时保持文件名与 CN/SAN 不变，
测试中的 `ServerName` 固定为 `localhost`。

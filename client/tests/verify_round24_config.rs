//! Round 24 config-auth finding 2：`nfrp-client verify` 必须像官方 frpc v0.72.1
//! 一样拒绝 OIDC 凭据、代理/访客语义以及按类型的 strict 字段错误。
//!
//! 这里启动真实二进制，锁住退出码与官方错误文案；对应的正控制（官方接受的
//! `visitor-bindport-neg1` / `visitor-xtcp-protocol`）也必须继续通过。

use std::path::PathBuf;
use std::process::{Command, Output};

const BIN: &str = env!("CARGO_BIN_EXE_nfrp-client");
const BASE: &str = "serverAddr = \"127.0.0.1\"\nserverPort = 7000\n";

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "nfrp-verify-round24-{tag}-{}-{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).expect("创建临时目录");
        Self(dir)
    }

    fn write(&self, name: &str, text: &str) -> PathBuf {
        let path = self.0.join(name);
        std::fs::write(&path, text).expect("写测试配置");
        path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn output_text(out: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

fn verify(out: &Output) -> String {
    output_text(out)
}

fn run_verify(path: &std::path::Path) -> Output {
    Command::new(BIN)
        .arg("verify")
        .arg("-c")
        .arg(path)
        .output()
        .expect("运行 nfrp-client verify")
}

const OIDC_HEAD: &str =
    "auth.method = \"oidc\"\n[auth.oidc]\nclientID = \"cid\"\ntokenEndpointURL = \"https://idp.example/token\"\n";

/// 15 条 Round 24 config-auth finding 2 失配探针：退出码必须非 0，文案对齐官方。
#[test]
fn verify_rejects_official_invalid_configs() {
    let cases: [(&str, String, &str); 15] = [
        (
            "oidc-scope-param",
            format!("{BASE}{OIDC_HEAD}[auth.oidc.additionalEndpointParams]\nscope = \"foo\"\n"),
            "auth.oidc.additionalEndpointParams.scope is not allowed; use auth.oidc.scope instead",
        ),
        (
            "oidc-audience-param",
            format!(
                "{BASE}auth.method = \"oidc\"\n[auth.oidc]\nclientID = \"cid\"\n\
                 tokenEndpointURL = \"https://idp.example/token\"\naudience = \"a\"\n\
                 [auth.oidc.additionalEndpointParams]\naudience = \"b\"\n"
            ),
            "cannot specify both auth.oidc.audience and auth.oidc.additionalEndpointParams.audience",
        ),
        (
            "oidc-ftp-url",
            format!(
                "{BASE}auth.method = \"oidc\"\n[auth.oidc]\nclientID = \"cid\"\n\
                 tokenEndpointURL = \"ftp://idp.example/token\"\n"
            ),
            "auth.oidc.tokenEndpointURL must use http or https",
        ),
        (
            "oidc-relative-url",
            format!(
                "{BASE}auth.method = \"oidc\"\n[auth.oidc]\nclientID = \"cid\"\n\
                 tokenEndpointURL = \"/token\"\n"
            ),
            "auth.oidc.tokenEndpointURL must be an absolute http or https URL",
        ),
        (
            "proxy-empty-name",
            format!(
                "{BASE}[[proxies]]\nname = \"\"\ntype = \"tcp\"\nlocalPort = 22\nremotePort = 6000\n"
            ),
            "name should not be empty",
        ),
        (
            "proxy-bad-health-type",
            format!(
                "{BASE}[[proxies]]\nname = \"p\"\ntype = \"tcp\"\nlocalPort = 22\nremotePort = 6000\n\
                 [proxies.healthCheck]\ntype = \"udp\"\n"
            ),
            "not support health check type: udp",
        ),
        (
            "proxy-health-no-path",
            format!(
                "{BASE}[[proxies]]\nname = \"p\"\ntype = \"tcp\"\nlocalPort = 22\nremotePort = 6000\n\
                 [proxies.healthCheck]\ntype = \"http\"\n"
            ),
            "health check path should not be empty",
        ),
        (
            "proxy-bad-bwmode",
            format!(
                "{BASE}[[proxies]]\nname = \"p\"\ntype = \"tcp\"\nlocalPort = 22\nremotePort = 6000\n\
                 [proxies.transport]\nbandwidthLimitMode = \"bogus\"\n"
            ),
            "bandwidth limit mode should be client or server",
        ),
        (
            "proxy-bad-proxyproto",
            format!(
                "{BASE}[[proxies]]\nname = \"p\"\ntype = \"tcp\"\nlocalPort = 22\nremotePort = 6000\n\
                 [proxies.transport]\nproxyProtocolVersion = \"v3\"\n"
            ),
            "not support proxy protocol version: v3",
        ),
        (
            "visitor-empty-name",
            format!(
                "{BASE}[[visitors]]\nname = \"\"\ntype = \"stcp\"\nserverName = \"p\"\n\
                 secretKey = \"k\"\nbindPort = 9001\n"
            ),
            "name is required",
        ),
        (
            "visitor-no-servername",
            format!(
                "{BASE}[[visitors]]\nname = \"v\"\ntype = \"stcp\"\nsecretKey = \"k\"\n\
                 bindPort = 9001\n"
            ),
            "server name is required",
        ),
        (
            "visitor-bindport-zero",
            format!(
                "{BASE}[[visitors]]\nname = \"v\"\ntype = \"stcp\"\nserverName = \"p\"\n\
                 secretKey = \"k\"\nbindPort = 0\n"
            ),
            "bind port is required",
        ),
        (
            "visitor-stcp-protocol",
            format!(
                "{BASE}[[visitors]]\nname = \"v\"\ntype = \"stcp\"\nserverName = \"p\"\n\
                 secretKey = \"k\"\nbindPort = 9001\nprotocol = \"quic\"\n"
            ),
            "unknown field `protocol`",
        ),
        (
            "visitor-stcp-fallback",
            format!(
                "{BASE}[[visitors]]\nname = \"v\"\ntype = \"stcp\"\nserverName = \"p\"\n\
                 secretKey = \"k\"\nbindPort = 9001\nfallbackTo = \"other\"\n"
            ),
            "unknown field `fallbackTo`",
        ),
        (
            "visitor-stcp-nattraversal",
            format!(
                "{BASE}[[visitors]]\nname = \"v\"\ntype = \"stcp\"\nserverName = \"p\"\n\
                 secretKey = \"k\"\nbindPort = 9001\n[visitors.natTraversal]\n\
                 disableAssistedAddrs = true\n"
            ),
            "unknown field `natTraversal`",
        ),
    ];
    let dir = TempDir::new("invalid");
    for (name, text, needle) in cases {
        let path = dir.write(&format!("{name}.toml"), &text);
        let out = run_verify(&path);
        assert!(
            !out.status.success(),
            "{name}: 官方拒绝的配置 verify 不能 rc=0：{}",
            verify(&out)
        );
        let msg = verify(&out);
        assert!(
            msg.contains(needle),
            "{name}: 错误文案应含 {needle:?}：{msg}"
        );
    }
}

/// 官方接受的两条负控制：`bindPort = -1` 与 xtcp visitor 的 `protocol = "quic"`。
#[test]
fn verify_accepts_official_valid_controls() {
    let dir = TempDir::new("valid");
    for (name, text) in [
        (
            "visitor-bindport-neg1",
            format!(
                "{BASE}[[visitors]]\nname = \"v\"\ntype = \"stcp\"\nserverName = \"p\"\n\
                 secretKey = \"k\"\nbindPort = -1\n"
            ),
        ),
        (
            "visitor-xtcp-protocol",
            format!(
                "{BASE}[[visitors]]\nname = \"v\"\ntype = \"xtcp\"\nserverName = \"p\"\n\
                 secretKey = \"k\"\nbindPort = 9001\nprotocol = \"quic\"\n"
            ),
        ),
    ] {
        let path = dir.write(&format!("{name}.toml"), &text);
        let out = run_verify(&path);
        assert!(
            out.status.success(),
            "{name}: 官方接受的配置 verify 应 rc=0：{}",
            verify(&out)
        );
    }
}

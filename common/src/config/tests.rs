//! `config` 模块内嵌测试。
//!
//! 职责：锁定 Debug 脱敏、`allowPorts`、默认值、示例配置、tcpmux、远程下发校验、glob 与 `includes` 等既有语义。
//! 并发/所有权契约：测试各自构造独立配置，无锁、无共享可变状态；涉及文件的用例只用进程独立的临时目录。
//! 不变量：测试名与断言必须与拆分前逐字一致，本文件只做 `use super::*` 适配。

use super::*;
use serde::Serialize;

#[cfg(test)]
mod has_no_auth_tests {
    use super::*;
    use crate::security::ServerAuthConfig;

    /// M6 + L11 回归：**纯 OIDC 部署不得被判为"没有认证"**。
    ///
    /// 这两条是同一个根因的两个表现（审计报告分列在 M6 与 L11）：
    /// * M6：`main.rs` 用裸 `cfg.token`，与 `guard.rs` 的 `effective_auth()` 两套口径；
    /// * L11：结果是纯 OIDC 部署被打出"未配置 token —— 任何人都能连上来"，
    ///   而**事实完全相反**。报告还点出一个二级危害：这个假告警会诱导用户
    ///   加 `allow_insecure_no_auth = true` 去"消掉它" —— 那**真的**把认证关了。
    #[test]
    fn 纯_oidc_部署不算没有认证() {
        use crate::security::AuthMethod;

        // 纯 OIDC：method=oidc、无 token ⇒ **有认证**，不该告警
        let c = ServerConfig {
            auth: ServerAuthConfig {
                method: AuthMethod::Oidc,
                ..Default::default()
            },
            token: String::new(),
            ..Default::default()
        };
        assert!(
            !c.has_no_auth(),
            "OIDC 模式没有 token 是**正常配置**，不得判为无认证"
        );

        // token 模式 + 无 token ⇒ 真的没有认证
        let c = ServerConfig {
            auth: ServerAuthConfig {
                method: AuthMethod::Token,
                ..Default::default()
            },
            token: String::new(),
            ..Default::default()
        };
        assert!(c.has_no_auth(), "token 模式无 token ⇒ 确实没有认证");

        // token 模式 + 有 token ⇒ 有认证
        let c = ServerConfig {
            auth: ServerAuthConfig {
                method: AuthMethod::Token,
                ..Default::default()
            },
            token: "s3cret".into(),
            ..Default::default()
        };
        assert!(!c.has_no_auth());
    }

    /// `effective_auth()` 的**字段合并**语义必须被继承：
    /// `[auth] token` 为空时回落到顶层 `token`。
    ///
    /// 这正是不能直接读 `self.token` 的原因 —— 只看顶层会把
    /// `[auth] token = "x"` 这种写法误判成"没有认证"。
    #[test]
    fn 判据必须走_effective_auth_的字段合并() {
        use crate::security::AuthMethod;

        // 凭据写在 [auth] 段里、顶层为空 ⇒ 仍然是"有认证"
        let c = ServerConfig {
            auth: ServerAuthConfig {
                method: AuthMethod::Token,
                token: "from-auth-section".into(),
                ..Default::default()
            },
            token: String::new(),
            ..Default::default()
        };
        assert!(
            !c.has_no_auth(),
            "顶层 token 为空但 [auth] token 有值 ⇒ 有认证（合并语义）"
        );
    }

    /// Round 23：`auth.tokenSource` 也是认证配置。
    ///
    /// `frpx-server --check` 与官方 `frps verify` 一样只校验 tokenSource 的
    /// 形状、不读取文件；此时 `token` 仍是空串，不能因此把配置误判成"无认证"
    /// 而在显式对外监听时拒绝 `--check`。
    #[test]
    fn tokensource_也算配置了认证() {
        use crate::security::{AuthMethod, FileSource, ValueSource};

        let c = ServerConfig {
            auth: ServerAuthConfig {
                method: AuthMethod::Token,
                token_source: Some(ValueSource {
                    kind: "file".into(),
                    file: Some(FileSource {
                        path: "/etc/frpx/token".into(),
                    }),
                    ..Default::default()
                }),
                ..Default::default()
            },
            bind_addr: "0.0.0.0".into(),
            bind_addr_explicitly_set: true,
            ..Default::default()
        };
        assert!(
            !c.has_no_auth(),
            "配了 auth.tokenSource 就不该被判为无认证（--check 不 resolve）"
        );
    }
}

// -----------------------------------------------------------------------
// Debug 脱敏
// -----------------------------------------------------------------------

/// 密钥绝不能通过 `Debug` 泄漏 —— 这是"等着被踩"的坑的锁定测试。
///
/// 项目里眼下没有 `println!("{cfg:?}")`，但配置结构被到处传递，
/// 只要有人加一句调试打印，明文 token / 口令 / secret_key 就会进日志。
/// 这条测试保证：**即使有人这么写，也打不出密钥**。
#[test]
fn debug_输出不得泄漏服务端密钥() {
    let c = ServerConfig {
        token: "SUPER-SECRET-TOKEN-XYZ".into(),
        dashboard_user: "admin".into(),
        dashboard_pwd: "PANEL-PASSWORD-123".into(),
        ..Default::default()
    };

    let s = format!("{c:?}");
    assert!(!s.contains("SUPER-SECRET-TOKEN-XYZ"), "token 泄漏了：{s}");
    assert!(!s.contains("PANEL-PASSWORD-123"), "面板口令泄漏了：{s}");
    // 但应当看得出"配了多长"，便于排障
    assert!(s.contains("redacted"), "应当保留可排障的脱敏标记：{s}");
    // 用户名这类非机密信息可以保留
    assert!(s.contains("admin"));
}

/// 认证子结构的 Debug 也必须脱敏。
#[test]
fn debug_输出不得泄漏认证配置的密钥() {
    let a = crate::security::ServerAuthConfig {
        token: "AUTH-SECTION-TOKEN".into(),
        ..Default::default()
    };
    let s = format!("{a:?}");
    assert!(!s.contains("AUTH-SECTION-TOKEN"), "token 泄漏了：{s}");
    assert!(s.contains("redacted"));
}

/// 客户端配置里的 token / webServer 口令 / 代理 secret_key 都要脱敏。
#[test]
fn debug_输出不得泄漏客户端密钥() {
    let c = ClientConfig {
        token: "CLIENT-TOKEN-ABC".into(),
        web_server: WebServerConfig {
            password: "WEB-PASSWORD-456".into(),
            ..Default::default()
        },
        proxies: vec![ProxyConfig {
            name: "p1".into(),
            proxy_type: "stcp".into(),
            secret_key: "PROXY-SECRET-KEY".into(),
            ..Default::default()
        }],
        ..Default::default()
    };

    let s = format!("{c:?}");
    assert!(!s.contains("CLIENT-TOKEN-ABC"), "客户端 token 泄漏了：{s}");
    assert!(!s.contains("WEB-PASSWORD-456"), "Web 口令泄漏了：{s}");
    // 代理是按数量展示的，不会展开 secret_key
    assert!(s.contains("proxies"), "{s}");
}

/// 序列化（serde）**不受影响** —— 脱敏只针对 Debug 输出。
///
/// 这条很重要：如果为了"脱敏"把 serde 也改了，`--gen-config` 之类的
/// 功能就会输出假的密钥，那是另一种破坏。
#[test]
fn 脱敏不影响_serde_序列化() {
    let c = ServerConfig {
        token: "ROUNDTRIP-TOKEN".into(),
        ..Default::default()
    };
    let text = toml::to_string(&c).unwrap();
    assert!(
        text.contains("ROUNDTRIP-TOKEN"),
        "序列化必须保留真实 token：{text}"
    );
}

/// 默认 Web/Metrics TLS 未配置时，序列化不能输出一张空的 `[...tls]` 表：
/// 回读时空表会被识别为“用户显式写了 TLS 表”，缺少 certFile/keyFile 就报错。
/// 这条锁住 fuzz `config_toml` 的“序列化 → 再解析”基线，也覆盖显式 TLS 仍保留。
#[test]
fn 默认_web_tls_序列化省略空表且可回读() {
    let server = toml::to_string(&ServerConfig::default()).unwrap();
    assert!(!server.contains("[webServer.tls]"), "{server}");
    assert!(!server.contains("[metricsServer.tls]"), "{server}");
    let server_back = parse_server_toml(&server).expect("默认服务端配置必须可回读");
    assert!(!server_back.web_server.tls.present);
    assert!(!server_back.metrics_server.tls.present);

    let client = toml::to_string(&ClientConfig::default()).unwrap();
    assert!(!client.contains("[webServer.tls]"), "{client}");
    assert!(!client.contains("[metricsServer.tls]"), "{client}");
    let client_back = parse_client_toml(&client).expect("默认客户端配置必须可回读");
    assert!(!client_back.web_server.tls.present);
    assert!(!client_back.metrics_server.tls.present);

    for (raw, expected) in [
        (
            "[webServer.tls]\ncertFile = \"cert.pem\"\nkeyFile = \"key.pem\"\n",
            true,
        ),
        ("[webServer.tls]\n", false),
    ] {
        let parsed = parse_server_toml(raw);
        if expected {
            let cfg = parsed.expect("成对证书应通过");
            let encoded = toml::to_string(&cfg).unwrap();
            let back = parse_server_toml(&encoded).expect("显式 TLS 配置序列化后仍可回读");
            assert!(back.web_server.tls.present);
            assert_eq!(back.web_server.tls.cert_file, "cert.pem");
            assert_eq!(back.web_server.tls.key_file, "key.pem");
        } else {
            assert!(parsed.is_err(), "显式空 TLS 表仍应被校验拒绝");
        }
    }
}

/// 真实 TCP 代理（含默认关闭的加密/压缩与空 hostHeaderRewrite）序列化后
/// 不能再带着 http 专用字段，否则按类型的 strict 校验会拒绝自己的输出。
#[test]
fn 默认客户端与_tcp_代理序列化可回读() {
    let raw = "serverAddr = \"127.0.0.1\"\nserverPort = 7000\ntoken = \"test-token\"\n\n[[proxies]]\nname = \"demo\"\ntype = \"tcp\"\nlocalIP = \"127.0.0.1\"\nlocalPort = 8080\nremotePort = 18080\n";
    let first = parse_client_toml(raw).expect("示例客户端配置");
    let encoded = toml::to_string(&first).expect("序列化");
    assert!(!encoded.contains("hostHeaderRewrite"), "{encoded}");
    let second = parse_client_toml(&encoded).expect("序列化后的客户端配置必须能再解析");
    assert_eq!(second.proxies.len(), 1);
    assert_eq!(second.proxies[0].name, "demo");
    assert_eq!(second.proxies[0].remote_port, 18080);
    assert!(!second.proxies[0].use_encryption);
    assert!(!second.proxies[0].use_compression);

    let enabled = parse_client_toml(
        "serverAddr = \"127.0.0.1\"\n[[proxies]]\nname = \"enc\"\ntype = \"tcp\"\nlocalPort = 8080\nremotePort = 18081\n[proxies.transport]\nuseEncryption = true\nuseCompression = true\n",
    )
    .expect("启用加密压缩");
    let encoded = toml::to_string(&enabled).unwrap();
    let back = parse_client_toml(&encoded).expect("启用加密压缩后仍可回读");
    assert!(back.proxies[0].use_encryption);
    assert!(back.proxies[0].use_compression);
}

// -----------------------------------------------------------------------
// allowPorts（PortRange / parse_port_ranges / port_allowed）
// -----------------------------------------------------------------------

#[test]
fn 端口列表解析对齐官方的逗号串写法() {
    let rs = parse_port_ranges("1000-2000,3000,4000-5000").unwrap();
    assert_eq!(rs.len(), 3);
    assert_eq!(rs[0], PortRange::new(1000, 2000));
    assert_eq!(rs[1], PortRange::single(3000));
    assert_eq!(rs[2], PortRange::new(4000, 5000));
    assert_eq!(format_port_ranges(&rs), "1000-2000,3000,4000-5000");
    // 允许空格（官方 `strings.TrimSpace` 每段都 trim）
    assert_eq!(
        format_port_ranges(&parse_port_ranges(" 1000 - 2000 , 3000 ").unwrap()),
        "1000-2000,3000"
    );
    // 空串 = 空列表（不是错误）
    assert!(parse_port_ranges("   ").unwrap().is_empty());
}

#[test]
fn 端口列表的非法写法要报错() {
    // 区间反了：官方 `NewPortsRangeSliceFromString` 也报错
    assert!(parse_port_ranges("3000-2000").is_err());
    // 不是数字
    assert!(parse_port_ranges("abc").is_err());
    // 超出 u16
    assert!(parse_port_ranges("70000").is_err());
    // 三段（`1-2-3`）
    assert!(parse_port_ranges("1-2-3").is_err());
    // 半截区间
    assert!(parse_port_ranges("1000-").is_err());
}

#[test]
fn 端口白名单为空等于不限制() {
    assert!(port_allowed(&[], 22));
    assert!(port_allowed(&[], 65535));
    let only = parse_port_ranges("8000-9000").unwrap();
    assert!(port_allowed(&only, 8000));
    assert!(port_allowed(&only, 9000));
    assert!(!port_allowed(&only, 7999));
    assert!(!port_allowed(&only, 9001));
}

/// 官方 TOML 的 `{ start = …, end = … }` / `{ single = … }` 两种表都要认。
#[test]
fn 官方表写法的_allow_ports_能读进来() {
    let raw = r#"
bindPort = 7000
allowPorts = [
  { start = 2000, end = 3000 },
  { single = 3001 },
  { start = 4000, end = 5000 },
]
"#;
    let cfg = parse_server_toml(raw).unwrap();
    assert_eq!(cfg.allow_ports.len(), 3);
    assert_eq!(
        format_port_ranges(&cfg.allow_ports),
        "2000-3000,3001,4000-5000"
    );
    assert!(cfg.port_allowed(3001));
    assert!(!cfg.port_allowed(3999));
}

/// 字符串写法（legacy INI / 官方 `--allow_ports`）也要认，元素里还能带逗号。
#[test]
fn 字符串写法的_allow_ports_能读进来() {
    let cfg = parse_server_toml("allowPorts = [\"1000-2000,3000\"]\n").unwrap();
    assert_eq!(format_port_ranges(&cfg.allow_ports), "1000-2000,3000");
    assert!(cfg.port_allowed(1500));
    assert!(!cfg.port_allowed(3001));
}

/// Round 29：官方 `allowPorts` 在 TOML 里就是 `[]types.PortsRange`（int 字段、
/// 无自定义 Unmarshal、`ValidateServerConfig` 不校验区间）—— verify 接受
/// `start > end` / 空对象 / `single` 与 start/end 并存等形状。运行期语义见
/// `ports.Manager.newManagerWithClock`：`single > 0` 优先，否则 `for i:=Start;
/// i<=End`（反过来 = 空集）。
#[test]
fn allow_ports_表形状对齐官方运行时语义() {
    // 反区间：接受，且一个端口都不放行（官方 for 条件一开始就为假）。
    let cfg = parse_server_toml("allowPorts = [{ start = 3000, end = 2000 }]\n").unwrap();
    assert_eq!(format_port_ranges(&cfg.allow_ports), "3000-2000");
    assert!(!cfg.port_allowed(2500));
    assert!(!cfg.port_allowed(3000));
    assert!(!cfg.port_allowed(2000));
    assert!(!cfg.port_allowed(4000));

    // `single > 0` 优先于 start/end（官方 `if pair.Single > 0` 分支）。
    let cfg =
        parse_server_toml("allowPorts = [{ start = 1000, end = 2000, single = 8443 }]\n").unwrap();
    assert!(cfg.port_allowed(8443));
    assert!(!cfg.port_allowed(1500));

    // 空对象 / 只有未知键：Go 零值 PortsRange（Start=End=Single=0）→ 只"放行" 0。
    for raw in ["allowPorts = [{}]\n", "allowPorts = [{ foo = 1 }]\n"] {
        let cfg = parse_server_toml(raw).unwrap_or_else(|e| panic!("{raw}: {e:#}"));
        assert_eq!(cfg.allow_ports.len(), 1, "{raw}");
        assert!(!cfg.port_allowed(6000), "{raw}");
    }

    // 只写 start、缺 end：End=0 → 空区间（旧实现当单端口，与官方不一致）。
    let cfg = parse_server_toml("allowPorts = [{ start = 8443 }]\n").unwrap();
    assert!(!cfg.port_allowed(8443));
    // 只写 end：Start=0 → 0..end。
    let cfg = parse_server_toml("allowPorts = [{ end = 2000 }]\n").unwrap();
    assert!(cfg.port_allowed(2000));
    assert!(!cfg.port_allowed(2001));
    // 只写 single。
    let cfg = parse_server_toml("allowPorts = [{ single = 8443 }]\n").unwrap();
    assert!(cfg.port_allowed(8443));
    assert!(!cfg.port_allowed(8444));
}

#[test]
fn 序列化回官方表写法() {
    #[derive(Serialize)]
    struct W {
        allow_ports: Vec<PortRange>,
    }
    let w = W {
        allow_ports: vec![PortRange::single(8443), PortRange::new(20000, 30000)],
    };
    let s = toml::to_string(&w).unwrap();
    assert!(s.contains("single = 8443"), "{s}");
    assert!(s.contains("start = 20000"), "{s}");
    assert!(s.contains("end = 30000"), "{s}");
    // 写出去的东西必须还能读回来（`--gen-config` 之后手改再加载）
    let back = parse_server_toml(&s).unwrap();
    assert_eq!(back.allow_ports, w.allow_ports);
}

// -----------------------------------------------------------------------
// 新增字段的默认值与解析
// -----------------------------------------------------------------------

#[test]
fn 安全相关字段的默认值对齐官方() {
    let cfg = ServerConfig::default();
    assert!(cfg.allow_ports.is_empty(), "空 = 不限制（官方语义）");
    assert_eq!(cfg.max_ports_per_client, 0, "0 = 不限");
    assert!(
        cfg.detailed_errors_to_client,
        "官方 `Complete()` 里 EmptyOr(…, true)"
    );
    assert_eq!(cfg.vhost_http_timeout, 60, "官方 EmptyOr(…, 60)");
    assert_eq!(cfg.max_days, 3, "官方 LogConfig.Complete 里 EmptyOr(…, 3)");
    assert!(cfg.custom_404_page.is_empty());
    assert_eq!(cfg.log_to, "");
    assert!(cfg.vhost_http_timeout().is_some());
    assert!(ServerConfig {
        vhost_http_timeout: 0,
        ..Default::default()
    }
    .vhost_http_timeout()
    .is_none());
}

#[test]
fn 服务端的日志与虚拟主机字段能读进来() {
    let raw = r#"
bindPort = 7000
vhostHTTPTimeout = 12
custom404Page = "/etc/frps/404.html"
detailedErrorsToClient = false
maxPortsPerClient = 8

[log]
to = "/var/log/frps.log"
level = "debug"
maxDays = 7
"#;
    let cfg = parse_server_toml(raw).unwrap();
    assert_eq!(cfg.vhost_http_timeout, 12);
    assert_eq!(cfg.custom_404_page, "/etc/frps/404.html");
    assert!(!cfg.detailed_errors_to_client);
    assert_eq!(cfg.max_ports_per_client, 8);
    assert_eq!(cfg.log_to, "/var/log/frps.log");
    assert_eq!(cfg.log_level, "debug");
    assert_eq!(cfg.max_days, 7);
    assert!(
        cfg.unsupported_fields.is_empty(),
        "这几项都已实现，不该再报未实现：{:?}",
        cfg.unsupported_fields
    );
}

#[test]
fn 客户端的日志字段能读进来() {
    let raw = r#"
serverAddr = "1.2.3.4"
serverPort = 7000

[log]
to = "frpc.log"
maxDays = 5
"#;
    let cfg = parse_client_toml(raw).unwrap();
    assert_eq!(cfg.log_to, "frpc.log");
    assert_eq!(cfg.max_days, 5);
}

/// `sk` 是官方 INI 里 `secret_key` 的写法，TOML 下也必须接受。
///
/// serde **不拒绝未知字段**，漏了这个别名的话用户照 INI 习惯写 `sk`
/// 会被静默忽略 —— 注册时才报「必须配置 secret_key」，排查成本很高。
#[test]
fn sk_别名必须等价于_secret_key() {
    let toml_str = r#"
server_addr = "127.0.0.1"
server_port = 17000

[[proxies]]
name = "p"
type = "sudp"
localIP = "127.0.0.1"
localPort = 1234
sk = "abc"
allowUsers = ["dave"]

[[visitors]]
name = "v"
type = "sudp"
serverName = "p"
serverUser = "carol"
sk = "abc"
bindPort = 2222
"#;
    // 走 `parse_client`（也就是 `ClientConfig::load` 的真实路径），
    // 顺带覆盖 `localIP` + `localPort` → `local_addr` 的原版写法。
    let cfg: ClientConfig = parse_client(toml_str).expect("sk 必须能解析");
    assert_eq!(cfg.proxies[0].secret_key, "abc", "proxy 的 sk → secret_key");
    assert_eq!(
        cfg.visitors[0].secret_key, "abc",
        "visitor 的 sk → secret_key"
    );
    assert_eq!(cfg.proxies[0].allow_users, vec!["dave".to_string()]);
}

/// 示例配置是**手写**的 TOML，一旦字段名与结构体漂移，
/// 用户 `--gen-config` 出来的文件就根本加载不了 —— 而这类错误
/// 只有真正去解析才会暴露，所以必须测。
/// 官方 `[webServer]` + `[webServer.tls]` 必须能直接解析，且 TLS
/// cert/key 必须成对；`dashboard_port` 显式值优先。
#[test]
fn web_server_tls_解析与优先级() {
    let raw = r#"
bind_port = 27000
[webServer]
addr = "127.0.0.1"
port = 27010
user = "admin"
password = "pw"
assetsDir = "/srv/assets"
pprofEnable = true
[webServer.tls]
certFile = "/etc/frpx/cert.pem"
keyFile = "/etc/frpx/key.pem"
trustedCaFile = "/etc/frpx/ca.pem"
serverName = "dashboard.example.com"
"#;
    let cfg = parse_server_toml(raw).expect("官方 webServer 写法应能解析");
    assert_eq!(cfg.effective_dashboard_port(), Some(27010));
    assert_eq!(
        cfg.effective_dashboard_creds(),
        ("admin".to_string(), "pw".to_string())
    );
    assert_eq!(cfg.effective_assets_dir(), "/srv/assets");
    assert!(cfg.effective_pprof_enable());
    let (cert, key) = cfg.web_tls().files().unwrap().expect("cert/key 成对");
    assert_eq!(cert, "/etc/frpx/cert.pem");
    assert_eq!(key, "/etc/frpx/key.pem");

    // 显式 dashboard_port 优先于 webServer.port
    let cfg2 =
        parse_server_toml("bind_port = 27000\ndashboard_port = 27011\n[webServer]\nport = 27010\n")
            .unwrap();
    assert_eq!(cfg2.effective_dashboard_port(), Some(27011));

    // 只配一半必须报错，不能静默退回 HTTP
    let bad = r#"
bind_port = 27000
[webServer.tls]
certFile = "/tmp/cert.pem"
"#;
    let e = parse_server_toml(bad).expect_err("缺 keyFile 必须在解析校验时拒绝");
    assert!(e.to_string().contains("keyFile"), "{e}");
}

#[test]
fn web_server_tls_客户端解析() {
    let raw = r#"
serverAddr = "127.0.0.1"
serverPort = 27000
[webServer]
addr = "127.0.0.1"
port = 7400
user = "u"
password = "p"
[webServer.tls]
certFile = "cert.pem"
keyFile = "key.pem"
"#;
    let cfg = parse_client_toml(raw).expect("客户端 webServer.tls 应能解析");
    assert_eq!(cfg.web_server.port, 7400);
    assert!(cfg.web_server.tls.is_enabled());
    assert_eq!(
        cfg.web_server.tls.files().unwrap(),
        Some(("cert.pem", "key.pem"))
    );
}

#[test]
fn server_example_config_loads() {
    let cfg: ServerConfig =
        toml::from_str(&ServerConfig::example_toml()).expect("服务端示例配置必须可解析");
    assert_eq!(cfg.p2p_port, Some(7002), "示例里要展示 P2P 端口");
    assert_eq!(cfg.dashboard_port, Some(7500));
    assert!(cfg.hot_reload, "示例里应示范热重载");
    assert_eq!(cfg.max_clients, 100);
    assert_eq!(cfg.max_total_conns, 5000);
    // 示例里必须示范**安全相关**的那几项，否则用户根本不知道它们存在
    assert_eq!(cfg.allow_ports.len(), 1, "示例要示范端口白名单");
    assert!(cfg.port_allowed(25000));
    assert!(!cfg.port_allowed(22), "22 不该在白名单里");
    assert_eq!(cfg.max_ports_per_client, 20);
    assert_eq!(cfg.vhost_http_timeout, 60);
    // 示例里的 token 不能是空的，否则用户照抄会得到一个不设防的服务端
    assert!(!cfg.token.is_empty());
}

#[test]
fn client_example_config_loads() {
    let cfg: ClientConfig =
        toml::from_str(&ClientConfig::example_toml()).expect("客户端示例配置必须可解析");
    assert_eq!(cfg.p2p_port, Some(7002));
    assert!(cfg.p2p_enable);
    assert_eq!(cfg.proxies.len(), 1);
    assert_eq!(cfg.proxies[0].name, "ssh");
    assert_eq!(cfg.proxies[0].proxy_type, "tcp");
    assert_eq!(cfg.proxies[0].remote_port, 6000);
    assert!(!cfg.token.is_empty());
}

/// 两端默认的 P2P 端口一致时才能开箱即用。
#[test]
fn example_configs_agree_on_p2p_port() {
    let s: ServerConfig = toml::from_str(&ServerConfig::example_toml()).unwrap();
    let c: ClientConfig = toml::from_str(&ClientConfig::example_toml()).unwrap();
    assert_eq!(
        s.p2p_port, c.p2p_port,
        "两端示例的 p2p_port 必须一致，否则用户照抄会打不通"
    );
}

#[test]
fn defaults_are_lenient() {
    // 老配置文件里没有新字段时必须照样能起来
    let s: ServerConfig = toml::from_str("token = \"t\"").expect("最小服务端配置");
    // 不填端口时用 frp 原生的 7000（示例里也是这个值）
    assert_eq!(s.frp_bind_port(), 7000);
    assert!(s.p2p_port.is_none(), "默认不启用 P2P");
    assert!(!s.hot_reload);
    assert_eq!(s.max_clients, 0, "0 = 不限");

    let c: ClientConfig = toml::from_str("server_addr = \"127.0.0.1\"").expect("最小客户端配置");
    assert_eq!(c.server_port, 7000, "与 frp 原生默认值保持一致");
    assert!(c.p2p_enable, "默认允许 P2P，只是没端口可用");
}

/// 回归：`verify` 曾经对未实现的插件类型回「配置校验通过」。
///
/// 官方 frp 对未知插件是**解码阶段**就报 `unknown plugin type`
/// （`pkg/config/v1/decode.go:115`），所以这里也在解析阶段拒绝。
///
/// 官方 0.71 的 9 个插件现已**全部实现**，所以「尚未实现」那条分支目前走不到。
/// 这条断言留在这是给以后的自己看的：哪天官方新增插件类型，把
/// [`OFFICIAL_PLUGIN_TYPES`] 补上之后它会立刻变红，提醒你那条分支要开始工作了。
#[test]
fn 官方插件现在全部实现() {
    let missing = unimplemented_plugin_types();
    assert!(
        missing.is_empty(),
        "以下插件没实现，解析阶段会拒绝它们：{missing:?}"
    );
}

/// 官方的 9 个插件类型全部能过解析阶段 —— 一个都不能被这条校验误伤。
#[test]
fn 官方九个插件都能过解析阶段() {
    for kind in OFFICIAL_PLUGIN_TYPES {
        let cfg_text = format!(
            r#"
server_addr = "127.0.0.1"
server_port = 7000

[[proxies]]
name = "p"
type = "tcp"
localIP = "127.0.0.1"
localPort = 80
remote_port = 6000

[proxies.plugin]
type = "{kind}"
localAddr = "127.0.0.1:9000"
localPath = "/tmp/x"
crtPath = "/tmp/x.crt"
keyPath = "/tmp/x.key"
"#
        );
        assert!(parse_client(&cfg_text).is_ok(), "官方的 {kind} 被误伤了");
    }
}

/// 拼错的插件名与「官方有但没有」要报不同的错 —— 否则用户没法判断该改拼写还是该换方案。
#[test]
fn 拼错的插件名要报不认识而不是没实现() {
    let cfg_text = r#"
server_addr = "127.0.0.1"
server_port = 7000

[[proxies]]
name = "p"
type = "tcp"
localIP = "127.0.0.1"
localPort = 80
remote_port = 6000

[proxies.plugin]
type = "magic_proxy"
"#;
    let err = parse_client(cfg_text).expect_err("不认识的插件必须被拒");
    let msg = format!("{err:#}");
    assert!(msg.contains("不认识"), "{msg}");
    assert!(!msg.contains("尚未实现"), "不能把拼错说成没实现：{msg}");
}

// ---- tcpmux ----

/// 官方 `frpc_full_example.toml` 里 tcpmux 那一段（含 camelCase 字段名）。
#[test]
fn 官方示例里的_tcpmux_段能整体解析() {
    let cfg_text = r#"
serverAddr = "127.0.0.1"
serverPort = 7000

[[proxies]]
name = "tcpmuxhttpconnect"
type = "tcpmux"
multiplexer = "httpconnect"
localIP = "127.0.0.1"
localPort = 10701
customDomains = ["tunnel1"]
routeByHTTPUser = "user1"
"#;
    let c = parse_client(cfg_text).expect("官方 tcpmux 写法必须能解析");
    let p = &c.proxies[0];
    assert_eq!(p.proxy_type, "tcpmux");
    assert_eq!(p.multiplexer, "httpconnect");
    assert_eq!(p.route_by_http_user, "user1");
    assert_eq!(p.local_addr, "127.0.0.1:10701");
}

/// tcpmux 的三条必填约束都要在**解析阶段**拦下 —— 不然 `frpc verify` 回绿灯，
/// 用户拿去上线才发现服务端拒绝（这就是之前那批"假绿灯"的同一个坑）。
#[test]
fn tcpmux_缺字段或缺域名要在解析阶段就报错() {
    let base = |extra: &str| {
        format!(
            r#"
server_addr = "127.0.0.1"
server_port = 7000

[[proxies]]
name = "mux"
type = "tcpmux"
localIP = "127.0.0.1"
localPort = 10701
{extra}
"#
        )
    };

    // ① 没写 multiplexer
    let err = parse_client(&base("customDomains = [\"a.b\"]")).expect_err("缺 multiplexer 该报错");
    let msg = format!("{err:#}");
    assert!(msg.contains("multiplexer"), "{msg}");

    // ② multiplexer 拼错 / 用了官方没有的值
    let err = parse_client(&base(
        "multiplexer = \"httpconnectt\"\ncustomDomains = [\"a.b\"]",
    ))
    .expect_err("未知 multiplexer 该报错");
    assert!(format!("{err:#}").contains("multiplexer"), "{err:#}");

    // ③ 一个域名都没有：tcpmux 不绑端口，没有域名就等于没有入口
    let err = parse_client(&base("multiplexer = \"httpconnect\"")).expect_err("没有域名该报错");
    let msg = format!("{err:#}");
    assert!(
        msg.contains("customDomains") || msg.contains("subdomain"),
        "{msg}"
    );

    // 配齐了就该过
    assert!(parse_client(&base(
        "multiplexer = \"httpconnect\"\ncustomDomains = [\"a.b\"]"
    ))
    .is_ok());
}

/// Round 23：官方按代理类型分结构 unmarshal，strict 模式会对"不属于该类型"
/// 的字段报 unknown field。FrpX 的扁平 `ProxyConfig` 原先会静默接受（值被
/// 忽略）并回 verify 绿灯。这里锁定按类型归属校验。
#[test]
fn 代理类型用错字段按官方报_unknown_field() {
    let base = |ty: &str, extra: &str| {
        format!(
            "serverAddr = \"127.0.0.1\"\n[[proxies]]\nname = \"p\"\ntype = \"{ty}\"\nlocalPort = 22\n{extra}"
        )
    };

    // http 不接受 remotePort（官方 HTTPProxyConfig 没有该字段）。
    for (ty, extra, official) in [
        (
            "http",
            "remotePort = 0\ncustomDomains = [\"a.example.com\"]\n",
            "remotePort",
        ),
        (
            "https",
            "remotePort = 0\ncustomDomains = [\"a.example.com\"]\n",
            "remotePort",
        ),
        (
            "tcpmux",
            "remotePort = 0\nmultiplexer = \"httpconnect\"\ncustomDomains = [\"tunnel1\"]\n",
            "remotePort",
        ),
        ("stcp", "remotePort = 0\nsecretKey = \"sk\"\n", "remotePort"),
        ("xtcp", "remotePort = 0\nsecretKey = \"sk\"\n", "remotePort"),
        ("sudp", "remotePort = 0\nsecretKey = \"sk\"\n", "remotePort"),
        (
            "tcp",
            "remotePort = 0\ncustomDomains = [\"a.example.com\"]\n",
            "customDomains",
        ),
        ("udp", "remotePort = 0\nsecretKey = \"sk\"\n", "secretKey"),
        (
            "https",
            "customDomains = [\"a.example.com\"]\nlocations = [\"/\"]\n",
            "locations",
        ),
        (
            "tcpmux",
            "multiplexer = \"httpconnect\"\ncustomDomains = [\"t\"]\nsecretKey = \"sk\"\n",
            "secretKey",
        ),
    ] {
        let err = parse_client_toml(&base(ty, extra))
            .expect_err(&format!("{ty} + {official} 应按官方报 unknown field"));
        let msg = format!("{err:#}");
        assert!(msg.contains("unknown field"), "{ty}: {msg}");
        assert!(
            msg.contains(official),
            "{ty}: 报错要回显官方字段名 {official}: {msg}"
        );
    }

    // 合法组合不能被误伤：http 的域名/路径/认证、https 的域名、stcp 的密钥。
    for (ty, extra) in [
        (
            "http",
            "customDomains = [\"a.example.com\"]\nlocations = [\"/\"]\nhttpUser = \"u\"\nhttpPassword = \"p\"\nhostHeaderRewrite = \"h\"\nrouteByHTTPUser = \"u\"\n",
        ),
        ("https", "customDomains = [\"a.example.com\"]\nsubdomain = \"s\"\n"),
        ("stcp", "secretKey = \"sk\"\nallowUsers = [\"*\"]\n"),
        ("xtcp", "secretKey = \"sk\"\nallowUsers = [\"*\"]\n"),
        ("sudp", "secretKey = \"sk\"\nallowUsers = [\"*\"]\n"),
        (
            "tcpmux",
            "multiplexer = \"httpconnect\"\ncustomDomains = [\"t\"]\nhttpUser = \"u\"\nhttpPassword = \"p\"\nrouteByHTTPUser = \"u\"\n",
        ),
        ("tcp", "remotePort = 6000\n"),
        ("udp", "remotePort = 6000\n"),
    ] {
        parse_client_toml(&base(ty, extra))
            .unwrap_or_else(|e| panic!("合法的 {ty} 字段组合被误伤：{e:#}"));
    }
}

/// Round 23 追加：官方 `validateAuthTokenSource` 要求 `auth.token` 与
/// `auth.tokenSource` 互斥（`cannot specify both ...`）；FrpX 原先接受并
/// "tokenSource 优先 + 告警"，与 `frpc/frps verify` 不一致。
#[test]
fn token_与_tokensource_互斥() {
    let client = |token_field: &str| {
        format!(
            "serverAddr = \"127.0.0.1\"\n{token_field}\n\
             [auth.tokenSource]\ntype = \"file\"\n\
             [auth.tokenSource.file]\npath = \"scripts/upstream-corpus/probe/fixtures/token-ok.txt\"\n"
        )
    };
    // auth.token（官方写法）与 FrpX/旧版顶层 token 都算冲突。
    for token_field in ["auth.token = \"abc\"", "token = \"abc\""] {
        let err = parse_client_toml(&client(token_field))
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("cannot specify both auth.token and auth.tokenSource"),
            "{token_field}: {err}"
        );
    }
    let err = parse_server_toml(
        "bindPort = 7000\nauth.token = \"abc\"\n\
         [auth.tokenSource]\ntype = \"file\"\n\
         [auth.tokenSource.file]\npath = \"x\"\n",
    )
    .unwrap_err()
    .to_string();
    assert!(
        err.contains("cannot specify both auth.token and auth.tokenSource"),
        "{err}"
    );

    // 只有 tokenSource 合法（verify 阶段不读文件）。
    assert!(parse_client_toml(&client("")).is_ok());
    assert!(parse_server_toml("bindPort = 7000\n[auth.tokenSource]\ntype = \"file\"\n[auth.tokenSource.file]\npath = \"x\"\n").is_ok());

    // `auth.oidc.tokenSource` 与 `auth.token`（OIDC 控制通道密钥）**不冲突**：
    // 官方只要求它与 auth.oidc 的其它字段互斥。
    let oidc_with_control_token = parse_client_toml(
        "serverAddr = \"127.0.0.1\"\nauth.method = \"oidc\"\nauth.token = \"control-key\"\n\
         [auth.oidc.tokenSource]\ntype = \"file\"\n[auth.oidc.tokenSource.file]\npath = \"x\"\n",
    )
    .expect("auth.token 与 auth.oidc.tokenSource 可共存（控制通道密钥）");
    assert!(oidc_with_control_token.auth.oidc.token_source.is_some());
}

/// 官方 `validateAuthConfig`：`auth.additionalScopes` 只认 `HeartBeats` /
/// `NewWorkConns`；客户端原先完全不校验，非法值 verify 回绿灯。
#[test]
fn 客户端_additional_scopes_只认官方两个值() {
    for bad in ["Foo", "NewWorkConnection", "heartbeats"] {
        let err = parse_client_toml(&format!(
            "serverAddr = \"127.0.0.1\"\nauth.additionalScopes = [\"{bad}\"]\n"
        ))
        .unwrap_err()
        .to_string();
        assert!(err.contains("additional scopes"), "{bad}: {err}");
    }
    parse_client_toml(
        "serverAddr = \"127.0.0.1\"\nauth.additionalScopes = [\"HeartBeats\", \"NewWorkConns\"]\n",
    )
    .expect("官方两个取值应被接受");
}

/// 服务端两个新字段：`tcpmuxHTTPConnectPort` / `tcpmuxPassthrough`。
#[test]
fn 服务端的_tcpmux_配置项能读进来() {
    // 走 parse_server（含 frp camelCase 归一化）—— 直接 toml::from_str 是
    // 不认 `tcpmuxHTTPConnectPort` 的，那样测不出"官方配置能不能直接喂进来"
    let s = parse_server_toml(
        r#"
tcpmuxHTTPConnectPort = 1337
tcpmuxPassthrough = true
"#,
    )
    .expect("官方写法必须能解析");
    assert_eq!(s.tcpmux_http_connect_port, Some(1337));
    assert!(s.tcpmux_passthrough);

    // 不配就是"不启用"
    let d = ServerConfig::default();
    assert!(d.tcpmux_http_connect_port.is_none());
    assert!(!d.tcpmux_passthrough);
}

// -----------------------------------------------------------------------
// 远程下发的回环白名单不得接受 `localhost`
// -----------------------------------------------------------------------

/// **远程下发的 `local_addr` 回环白名单不得接受 `localhost`。**
///
/// # 原先的漏洞
///
/// `is_loopback_host()` 在 IP 解析**之前**无条件放行 `localhost`，
/// 而**同仓库** `util::is_loopback_addr()` 的结论**正好相反**
/// （注释写明"解析结果取决于 hosts 与 DNS，不能靠名字赌"）。
/// 守卫远程下发路径的是**弱的那套**。
///
/// 实测（`tmp/audit7/e_independent/repro_e1_localhost.py`，9/9）：
/// 在 `127.0.0.1:<P>` 与 `[::1]:<P>` 各起一个诱饵，下发 `localhost:<P>`
/// ⇒ **被接受**（200），且流量命中 **v6** 诱饵（v4=0 / v6=1）
/// ⇒ 用户配的"本机 v4 服务"被绕过，送到了另一个地址族。
///
/// # 这条测试测什么
///
/// 1. **`localhost` 必须被拒**（核心）；
/// 2. **明确的回环写法必须仍然放行**（`127.0.0.1` / `::1` / `127.x.x.x`）
///    —— 不能"修得过头把合法的也拒了"；
/// 3. **非回环必须仍然被拒**（H4 的原有意图不能丢）。
///
/// 另外锁住一条**跨模块一致性**：`config::is_loopback_host` 与
///   `util::is_loopback_addr` 对 `localhost` 的结论**必须一致** ——
/// E-1 的根因就是"同一语义两套相反实现"，这条断言防它再漂移。
#[test]
fn 远程下发不得接受_localhost_作回环地址() {
    let with_addr = |addr: &str| ProxyConfig {
        name: "p".into(),
        proxy_type: "tcp".into(),
        local_addr: addr.into(),
        remote_port: 6000,
        ..Default::default()
    };

    // ---- ① 核心：localhost 必须被拒 ----
    for addr in ["localhost:8000", "LocalHost:8000", "LOCALHOST:8000"] {
        assert!(
            validate_remote_proxy(&with_addr(addr), true).is_err(),
            "远程下发的 {addr:?} **必须被拒** —— \
                 `localhost` 的解析结果取决于本机 hosts 与 DNS，判据不能靠名字赌（E-1）"
        );
    }

    // ---- ② 明确的回环写法必须仍然放行（不能修得过头）----
    for addr in [
        "127.0.0.1:8000",
        "127.1.2.3:8000", // 整个 127/8 都是回环
        "[::1]:8000",     // ★ IPv6 必须带方括号（无括号的 `::1:8000` 有二义性）
    ] {
        assert!(
            validate_remote_proxy(&with_addr(addr), true).is_ok(),
            "{addr:?} 是明确的回环地址，**必须放行** —— \
                 把合法的也拒掉是把'修漏洞'变成'制造不兼容'"
        );
    }

    // 顺带锁住一条**已知且有意**的解析行为：无方括号的 `::1:8000` 有二义性
    //   （`::1` 自己就带冒号），`local_addr_host` 会整串当主机 ⇒ 解析不出 IP
    //   ⇒ 从严拒绝。这是**正确**的（宁可拒也不猜），写在这里免得后人误当 bug。
    assert!(
        validate_remote_proxy(&with_addr("::1:8000"), true).is_err(),
        "无方括号的 IPv6 + 端口有二义性，从严拒绝是**有意行为**；\
             要写 IPv6 请用 [::1]:8000"
    );
    // 而裸的 `::1`（不带端口）本身是合法主机 ⇒ 应当放行
    assert!(
        is_loopback_host("::1"),
        "裸 ::1 是明确回环（`local_addr_host` 对多冒号串整串当主机）"
    );

    // ---- ③ 非回环必须仍然被拒（H4 的原意）----
    for addr in [
        "169.254.169.254:80", // 云元数据服务（H4 的原始动机）
        "10.0.0.5:6379",
        "0.0.0.0:8000",
        "evil.example.com:80", // 域名同样不可信
    ] {
        assert!(
            validate_remote_proxy(&with_addr(addr), true).is_err(),
            "远程下发的 {addr:?} 必须被拒（H4）"
        );
    }

    // ---- ④ 本机配置文件路径不受这条限制（只作用于远程下发）----
    assert!(
        validate_remote_proxy(&with_addr("localhost:8000"), false).is_ok(),
        "本机配置文件里的 localhost 不受影响 —— 这条检查只针对远程下发"
    );

    // ---- ⑤ 跨模块一致性：两个 is_loopback 实现对 localhost 必须同结论 ----
    for name in ["localhost", "LocalHost", "LOCALHOST"] {
        assert_eq!(
            is_loopback_host(name),
            crate::util::is_loopback_addr(name),
            "{name:?} 在两个实现里的结论必须一致 —— \
                 E-1 的根因正是『同一语义两套相反实现』，这条防它再次漂移"
        );
    }
}

// -----------------------------------------------------------------------
// （附带发现）：远程下发不得接受空 `local_addr`（假绿灯）
// -----------------------------------------------------------------------

/// **远程下发的非插件代理，`local_addr` 不能为空。**
///
/// # 原先的"假绿灯"
///
/// 回环检查写的是 `if !p.local_addr.trim().is_empty()` ——
/// 空串**整个跳过**检查。而 `ProxyConfig` 里**没有** `localIP`/`localPort`
/// 字段，所以两段式写法被 serde **静默丢弃** ⇒ `local_addr` 保持空。
///
/// 净效果：面板回 **200「已生效」**、公网端口**真的被占上**、
/// `/api/status` 显示"已生效"，**但每条连接必然失败**
/// （客户端拿空地址去 `resolve_addr`）。
///
/// 实测（`tmp/audit7/e/localip_bypass_probe.py`）：
/// * `localIP`+`localPort`（无 local_addr）⇒ 400（serde required 挡住）
/// * **`local_addr:""` + 两段式** ⇒ **修复前 200 / 修复后 400**
///
/// 用**诱饵服务**做过决定性判定（`tmp/audit7/e/e71_verify_bypass.py`）：
///   两段式字段确实被丢弃、**没有**去连 `10.0.0.5`
///   ⇒ 这**不是 SSRF**，只是"面板说成功、实际不可用"的**假绿灯**。
/// 与此前的 F-1（`--check`/`verify` 假绿灯）同族，只是发生在**运行期**。
///
/// # 这条测试测什么
///
/// 1. **空 `local_addr` + 非插件 ⇒ 拒绝**（核心）；
/// 2. **填了合法回环地址 ⇒ 仍然放行**（不能修得过头）；
/// 3. **本机配置文件路径不受影响**（这条检查只针对远程下发）；
/// 4. 插件代理的空 `local_addr` **不因这条而报"空地址"错**
///    （插件路径本来就不看 `local_addr`；远程下发里它会被**插件检查**先拒）。
#[test]
fn 远程下发不得接受空_local_addr() {
    let mk = |addr: &str, plugin: &str| ProxyConfig {
        name: "p".into(),
        proxy_type: "tcp".into(),
        local_addr: addr.into(),
        plugin: plugin.into(),
        remote_port: 6000,
        ..Default::default()
    };

    // ---- ① 核心：空 local_addr + 非插件 ⇒ 必须拒 ----
    for empty in ["", "   ", "\t"] {
        let e = validate_remote_proxy(&mk(empty, ""), true).expect_err(&format!(
            "空 local_addr（{empty:?}）必须被拒 —— 它是条必然失败的代理"
        ));
        let msg = e.to_string();
        assert!(
            msg.contains("local_addr"),
            "错误里要点名 local_addr，便于排障：{msg}"
        );
        assert!(
            msg.contains("两段式") || msg.contains("localIP"),
            "★ 错误里应当提醒『两段式在远程下发里不被接受』—— \
                 这正是使用者踩坑的地方（写了 localIP/localPort 却被静默丢弃）：{msg}"
        );
    }

    // ---- ② 填了合法回环 ⇒ 仍然放行（不能修得过头）----
    for ok in ["127.0.0.1:8080", "[::1]:8080", "127.0.0.2:9000"] {
        assert!(
            validate_remote_proxy(&mk(ok, ""), true).is_ok(),
            "{ok:?} 是合法的远程下发地址，必须放行"
        );
    }

    // ---- ③ 本机配置路径不受这条影响 ----
    //
    // （本机配置的空 local_addr 是用户自己配错，且 `reject_bad_proxy`
    //   那一侧有自己的口径；这条检查**只针对远程下发**。）
    assert!(
        validate_remote_proxy(&mk("", ""), false).is_ok(),
        "本机配置文件路径不该被这条远程检查影响"
    );

    // ---- ④ 插件代理不因这条报"空地址"（它有自己的一道闸）----
    let e2 = validate_remote_proxy(&mk("", "static_file"), true)
        .expect_err("远程下发带插件本来就该被拒");
    let msg2 = e2.to_string();
    assert!(
        msg2.contains("插件"),
        "★ 插件代理应当被**插件检查**拒掉（而不是被新的空地址检查拒）—— \
             否则错误信息会误导使用者去填 local_addr，而真正的问题是插件。实际：{msg2}"
    );
}

// -----------------------------------------------------------------------
// `tlsEnable` 驼峰写法必须生效
// -----------------------------------------------------------------------

/// **方括号形式必须整段就是 `[host]:port`** —— 否则"判据看到的主机"
/// 与"实际连接用的主机"会不一致（check-vs-use）。
///
/// # 原先的洞
///
/// `local_addr_host` 用 `rest.split(']').next()` 取**第一个** `]` 之前的内容。
/// 对 `[::1].evil.com:PORT` 它取到 `::1` ⇒ 判为回环 ⇒ **放行**；
/// 而实际连接用的是**原始串**（`main.rs:1472` 的 `resolve_addr`）⇒ **走 DNS**。
///
/// # 实测（`tmp/audit7/e_independent/repro_e2_decisive.py`，7/7）
///
/// | 下发值 | 判据 | 实际转发 |
/// |---|---|---|
/// | `[::1]:<P>` | 接受 | **成功**（v6 诱饵命中）|
/// | **`[::1].nonexistent-….local:<P>`** | **接受** | **失败** |
///
/// 若连接用的也是切片后的 `::1`，第二条必应成功 —— 差异即铁证。
///
/// # 这条测试测什么
///
/// 1. **`[host]` 后面还有内容的必须被拒**（核心）；
/// 2. **合法的 `[::1]:port` 必须仍然放行**（不能修得过头）；
/// 3. 无方括号的形式不受影响（既有行为）。
#[test]
fn 方括号写法必须整段合法否则从严拒绝() {
    // ---- ① 核心：`]` 之后还有内容 ⇒ 必须被拒 ----
    //
    // 这些的"切片结果"都是回环（`::1`），但**整串不是**合法的 `[host]:port`。
    // 修复前它们会被放行，而连接时走 DNS ⇒ SSRF 面。
    for bad in [
        "[::1].evil.com:8000",
        "[::1].evil.com",
        "[127.0.0.1].evil.com:8000",
        "[::1]extra:8000",
        "[::1]x",
    ] {
        assert!(
            !is_loopback_host(local_addr_host(bad)),
            "★ {bad:?} 必须被判为**非回环** —— \
                 修复前 `split(']').next()` 会取到 `::1` 而放行，\
                 但实际连接用的是整个串（走 DNS）⇒ 判据与连接不一致（E-2）"
        );
    }

    // ---- ② 合法的 `[host]:port` 必须仍然放行 ----
    for ok in [
        "[::1]:8000",
        "[::1]",
        "[127.0.0.1]:8000",
        "[0:0:0:0:0:0:0:1]:80",
    ] {
        assert!(
            is_loopback_host(local_addr_host(ok)),
            "{ok:?} 是合法的回环写法，必须放行（不能修得过头）"
        );
    }

    // ---- ③ `]` 后跟非数字端口同样从严 ----
    for bad in ["[::1]:abc", "[::1]:", "[::1]:80x"] {
        let h = local_addr_host(bad);
        assert!(
            !is_loopback_host(h) || h == "[::1]:abc",
            "{bad:?} 不是合法的 `[host]:port`，不应当被当成回环而放行"
        );
    }

    // ---- ④ 无方括号的形式不受影响（既有行为保持不变）----
    for ok in ["127.0.0.1:8000", "127.1.2.3:8000"] {
        assert!(
            is_loopback_host(local_addr_host(ok)),
            "{ok:?} 的既有行为不能变"
        );
    }
}

// -----------------------------------------------------------------------
// `tlsEnable` 驼峰写法必须生效
// -----------------------------------------------------------------------

/// **`tlsEnable`（驼峰）与 `tls_enable`（下划线）必须都能开启 TLS。**
///
/// # 原先的陷阱
///
/// `ClientConfig` 里**命名风格混用**：
/// * `tls_verify_server_cert` → serde 名是驼峰 `verifyServerCert`
/// * `tls_trusted_ca_file` → 驼峰 `trustedCaFile`
/// * 而 `tls_enable` → **没有 rename**（只能是 `tls_enable`）
///
/// ⇒ 用户照同一段配置里的风格写 `tlsEnable = true`，**serde 静默丢弃**
/// ⇒ TLS 没开。更糟的是它会让 `verifyServerCert = true` **一起失效**：
/// `tls::connect_client` 在 `enable == false` 时**第一行就返回**，
/// `verify` 参数被完全忽略 ⇒ **既不加密也不校验，且无告警**。
///
/// 实测（`tmp/audit7/b_independent/repro_b2_tls.py`）：明文链路里
/// 直接可见 `"privilege_key":"35a8601c…"` —— 它等于 `md5(token+ts)`，
/// **可以直接重放登录**。
///
/// # 这条测试测什么
///
/// 1. **驼峰 `tlsEnable = true` 必须真的把 `tls_enable` 置为 true**（核心）；
/// 2. **下划线写法照常工作**（纯增量，不能破坏既有配置）；
/// 3. 官方 `[transport.tls] enable = true` 写法也仍然工作。
#[test]
fn tls_开关的驼峰写法必须生效() {
    let parse = |body: &str| {
        parse_client(&format!(
            "server_addr = \"127.0.0.1\"\nserver_port = 7000\n{body}"
        ))
        .expect("配置应能解析")
    };

    // ---- ① 驼峰写法（B-2 的核心）----
    let c = parse("tlsEnable = true\nverifyServerCert = true\n");
    assert!(
        c.tls_enable,
        "★ 驼峰 `tlsEnable = true` 必须真的开启 TLS —— \
             原先 serde 静默丢弃它，导致 TLS 与证书校验**双双失效**且无告警（B-2）"
    );
    assert!(c.tls_verify_server_cert, "verifyServerCert 也应生效");

    // ---- ② 下划线写法照常工作（不能破坏既有配置）----
    let c2 = parse("tls_enable = true\nverifyServerCert = true\n");
    assert!(c2.tls_enable, "下划线 `tls_enable` 必须继续有效");
    assert!(c2.tls_verify_server_cert);

    // ---- ③ 官方段落写法（`[transport.tls] enable`）----
    //
    // 注意：官方 0.71 的 `[transport.tls]` 段包含 `enable` /
    //   `certFile` / `keyFile` / `trustedCaFile` / `serverName` /
    //   `disableCustomTLSFirstByte`（见官方 frpc_full_example.toml）。
    //   FrpX 的 `verifyServerCert` 仍是顶层键，所以这里分开断言。
    let c3 = parse("[transport.tls]\nenable = true\n");
    assert!(c3.tls_enable, "官方 `[transport.tls] enable` 写法必须有效");

    // 顶层的 `verifyServerCert` 与段内的 `enable` 组合是最常见的写法
    let c3b = parse("verifyServerCert = true\n[transport.tls]\nenable = true\n");
    assert!(c3b.tls_enable, "段内 enable 应生效");
    assert!(
        c3b.tls_verify_server_cert,
        "顶层 verifyServerCert 应生效（官方 schema 里它就是顶层键）"
    );

    // ---- ④ 不配也开启 TLS（与官方 0.50 起的默认值一致）----
    let c4 = parse("token = \"t\"\n");
    assert!(
        c4.tls_enable,
        "官方 TLSClientConfig.Complete 默认 enable=true"
    );
    assert!(
        !c4.tls_custom_first_byte,
        "官方默认 disableCustomTLSFirstByte=true，不发送 0x17"
    );
    assert!(
        !c4.tls_verify_server_cert,
        "默认必须是不校验（改默认会破坏『官方 frpc 零配置直连』）"
    );

    // ---- ⑤ 只写 verifyServerCert ⇒ TLS 默认已开启，校验能实际生效 ----
    let c5 = parse("verifyServerCert = true\n");
    assert!(
        c5.tls_enable,
        "TLS 默认开启，verifyServerCert 无需再配 enable"
    );
    assert!(c5.tls_verify_server_cert, "该字段本身要如实解析");
}

// ==================================================================
// `includes`（客户端配置包含）与 `glob_match`
// ==================================================================

#[test]
fn glob_匹配语义对齐_go_filepath_match() {
    // `*` 匹配任意长度（含空）
    assert!(glob_match("*.toml", "a.toml"));
    assert!(glob_match("*.toml", ".toml"), "`*` 要能匹配空串");
    assert!(!glob_match("*.toml", "a.yaml"));
    assert!(glob_match("a*", "abc"));
    assert!(glob_match("*", "anything"));

    // `?` 恰好一个字符
    assert!(glob_match("a?c", "abc"));
    assert!(!glob_match("a?c", "ac"), "`?` 不能匹配空");
    assert!(!glob_match("a?c", "abbc"));

    // 字符集
    assert!(glob_match("a[bc]d", "abd"));
    assert!(glob_match("a[bc]d", "acd"));
    assert!(!glob_match("a[bc]d", "aed"));
    assert!(glob_match("a[a-c]d", "abd"), "区间要生效");
    assert!(!glob_match("a[a-c]d", "azd"));
    assert!(glob_match("a[^bc]d", "aed"), "^ 取反");
    assert!(!glob_match("a[^bc]d", "abd"));

    // `[` 未闭合：按字面处理（比 Go 的报错更宽容，不会让配置直接失败）
    assert!(glob_match("a[b", "a[b"));

    // 字面量
    assert!(glob_match("frpc.toml", "frpc.toml"));
    assert!(!glob_match("frpc.toml", "frpc.toml.bak"));

    // 多个 `*` 与回溯：a*b*c 要能匹配 aXXbYYc
    assert!(glob_match("a*b*c", "aXXbYYc"));
    assert!(!glob_match("a*b*c", "aXXbYY"));
}

/// 造一个临时目录；返回目录路径。
fn tmp_dir(tag: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("frpx-inc-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn quoted_include(path: &std::path::Path) -> String {
    format!("\"{}\"", path.to_string_lossy().replace('\\', "/"))
}

/// includes：命中文件的 `proxies` 要真的追加进来。
#[test]
fn includes_会合并_proxies() {
    let d = tmp_dir("merge");
    let main = format!(
        "serverAddr = \"example.com\"\nincludes = [{}]\n\
         [[proxies]]\nname = \"main\"\ntype = \"tcp\"\nlocalPort = 1000\n",
        quoted_include(&d.join("conf.d/*.toml"))
    );
    std::fs::write(d.join("frpc.toml"), main).unwrap();
    std::fs::create_dir_all(d.join("conf.d")).unwrap();
    std::fs::write(
        d.join("conf.d/a.toml"),
        "[[proxies]]\nname = \"extra-a\"\ntype = \"tcp\"\nlocalPort = 2001\n",
    )
    .unwrap();
    std::fs::write(
        d.join("conf.d/b.toml"),
        "[[proxies]]\nname = \"extra-b\"\ntype = \"udp\"\nlocalPort = 2002\n",
    )
    .unwrap();
    // 不匹配扩展名的文件不能被加载
    std::fs::write(
        d.join("conf.d/c.yaml"),
        "[[proxies]]\nname = \"should-not-load\"\ntype = \"tcp\"\nlocalPort = 2003\n",
    )
    .unwrap();

    let cfg = ClientConfig::load(d.join("frpc.toml")).unwrap();
    let names: Vec<&str> = cfg.proxies.iter().map(|p| p.name.as_str()).collect();
    assert_eq!(
        names,
        vec!["main", "extra-a", "extra-b"],
        "主配置在前，includes 按文件名排序追加；c.yaml 不该被加载"
    );
    // 只取 proxies —— includes 文件里的 serverAddr 不能覆盖主配置
    assert_eq!(cfg.server_addr, "example.com");

    let _ = std::fs::remove_dir_all(&d);
}

/// includes 里各文件的**其它字段一律忽略**（不是配置继承）。
#[test]
fn includes_不覆盖主配置的其它字段() {
    let d = tmp_dir("noovr");
    std::fs::write(
        d.join("frpc.toml"),
        format!(
            "serverAddr = \"main.example\"\nserverPort = 7000\nincludes = [{}]\n",
            quoted_include(&d.join("*.toml"))
        ),
    )
    .unwrap();
    std::fs::write(
        d.join("extra.toml"),
        "serverAddr = \"evil.example\"\nserverPort = 9999\ntoken = \"hacked\"\n\
             [[proxies]]\nname = \"p1\"\ntype = \"tcp\"\nlocalPort = 3000\n",
    )
    .unwrap();

    let cfg = ClientConfig::load(d.join("frpc.toml")).unwrap();
    assert_eq!(
        cfg.server_addr, "main.example",
        "includes 不能覆盖 serverAddr"
    );
    assert_eq!(cfg.server_port, 7000, "includes 不能覆盖 serverPort");
    assert_eq!(cfg.token, "", "includes 不能覆盖 token");
    assert_eq!(cfg.proxies.len(), 1, "只取 proxies");

    let _ = std::fs::remove_dir_all(&d);
}

/// 合并后重名要**明确报错**，不能静默放过。
#[test]
fn includes_重名代理必须报错() {
    let d = tmp_dir("dup");
    std::fs::write(
        d.join("frpc.toml"),
        format!(
            "serverAddr = \"x\"\nincludes = [{}]\n\
             [[proxies]]\nname = \"same\"\ntype = \"tcp\"\nlocalPort = 1\n",
            quoted_include(&d.join("*.toml"))
        ),
    )
    .unwrap();
    std::fs::write(
        d.join("dup.toml"),
        "[[proxies]]\nname = \"same\"\ntype = \"tcp\"\nlocalPort = 2\n",
    )
    .unwrap();

    let err = ClientConfig::load(d.join("frpc.toml")).unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("same"), "错误里要指出哪个名字：{msg}");
    assert!(msg.contains("重复"), "要说清是重名：{msg}");

    let _ = std::fs::remove_dir_all(&d);
}

/// 目录不存在时要报错，且回显用户写的那条模式。
#[test]
fn includes_目录不存在时报错() {
    let d = tmp_dir("nodir");
    std::fs::write(
        d.join("frpc.toml"),
        format!(
            "serverAddr = \"x\"\nincludes = [{}]\n",
            quoted_include(&d.join("missing_dir/*.toml"))
        ),
    )
    .unwrap();

    let err = ClientConfig::load(d.join("frpc.toml")).unwrap_err();
    let msg = err.to_string();
    assert!(
        msg.contains("missing_dir"),
        "要回显用户写的 includes：{msg}"
    );

    let _ = std::fs::remove_dir_all(&d);
}

/// 官方 `LoadAdditionalClientConfigs` 以进程 cwd 解析相对 includes
/// （`filepath.Abs(filepath.Dir(path))`），不是主配置文件所在目录。
#[test]
fn includes_相对路径按_cwd_解析而不是配置文件目录() {
    fn relative_to_cwd(target: &std::path::Path) -> std::path::PathBuf {
        let cwd = std::env::current_dir().unwrap();
        let cwd_parts: Vec<_> = cwd.components().collect();
        let target_parts: Vec<_> = target.components().collect();
        let mut common = 0;
        while common < cwd_parts.len()
            && common < target_parts.len()
            && cwd_parts[common] == target_parts[common]
        {
            common += 1;
        }
        let mut rel = std::path::PathBuf::new();
        for _ in common..cwd_parts.len() {
            rel.push("..");
        }
        for part in &target_parts[common..] {
            rel.push(part.as_os_str());
        }
        rel
    }

    let d = tmp_dir("cwd-resolve");
    let cfg_dir = d.join("cfg");
    std::fs::create_dir_all(&cfg_dir).unwrap();
    let main = cfg_dir.join("frpc.toml");
    let cwd_basename = format!("frpx-cwd-inc-{}.toml", std::process::id());
    let config_dir_inc = cfg_dir.join(&cwd_basename);
    std::fs::write(
        &config_dir_inc,
        "[[proxies]]\nname = \"config-dir-inc\"\ntype = \"tcp\"\nlocalPort = 2001\n",
    )
    .unwrap();
    std::fs::write(
        &main,
        format!(
            "serverAddr = \"127.0.0.1\"\nincludes = [{}]\n",
            quoted_include(std::path::Path::new(&cwd_basename))
        ),
    )
    .unwrap();

    let cfg = ClientConfig::load(&main).expect("load");
    assert!(
        cfg.proxies.is_empty(),
        "相对 includes 不能按配置目录里的同名文件加载"
    );

    let cwd_inc = d.join("cwd-inc.toml");
    std::fs::write(
        &cwd_inc,
        "[[proxies]]\nname = \"cwd-inc\"\ntype = \"tcp\"\nlocalPort = 2002\n",
    )
    .unwrap();
    let rel = relative_to_cwd(&cwd_inc);
    std::fs::write(
        &main,
        format!(
            "serverAddr = \"127.0.0.1\"\nincludes = [{}]\n",
            quoted_include(&rel)
        ),
    )
    .unwrap();
    let cfg = ClientConfig::load(&main).expect("按 cwd 相对路径应能加载 include");
    assert_eq!(
        cfg.proxies
            .iter()
            .map(|p| p.name.as_str())
            .collect::<Vec<_>>(),
        vec!["cwd-inc"]
    );

    let _ = std::fs::remove_dir_all(&d);
}

/// include 文件的 common 段只解码、不跑 ValidateClientCommonConfig；官方会
/// 丢弃这些字段，所以 include 里的 `transport.tls.useSystemCa` 不能因与
/// `tls.enable=false` 的耦合校验拦住整个加载。strict 未知字段检查仍保留。
#[test]
fn includes_忽略_common_段语义校验但保留_strict_检查() {
    let d = tmp_dir("inc-common");
    let inc = d.join("inc.toml");
    let main = d.join("frpc.toml");
    let main_body = format!(
        "serverAddr = \"127.0.0.1\"\nincludes = [{}]\n",
        quoted_include(&inc)
    );
    std::fs::write(&main, main_body).unwrap();
    std::fs::write(
        &inc,
        "transport.tls.useSystemCa = true\n\
         transport.tls.enable = false\n\
         [[proxies]]\nname = \"from-inc\"\ntype = \"tcp\"\nlocalPort = 80\nremotePort = 6000\n",
    )
    .unwrap();
    let cfg = ClientConfig::load(&main).expect("include common 字段的语义校验应被跳过");
    assert_eq!(cfg.proxies.len(), 1);
    assert_eq!(cfg.proxies[0].name, "from-inc");

    std::fs::write(
        &inc,
        "bogusInc = 1\n\
         [[proxies]]\nname = \"from-inc\"\ntype = \"tcp\"\nlocalPort = 80\nremotePort = 6000\n",
    )
    .unwrap();
    let err = ClientConfig::load(&main)
        .expect_err("include 里的未知字段在 strict 模式下仍应拒绝")
        .to_string();
    assert!(err.contains("bogusInc"), "{err}");
    crate::config::load_client_config(&main, false).expect("非严格模式应忽略 include 里的未知字段");

    let _ = std::fs::remove_dir_all(&d);
}

// ==================================================================
// `udpPacketSize`（两端）
// ==================================================================

/// 默认是 65507（FrpX 一直用的值），**不是**官方的 1500。
///
/// 这条锁住"默认不被改成 1500" —— 改了会截断现有用户的大 UDP 报文，
/// 而且是静默截断（收得到包、内容少一截），比报错难查得多。
#[test]
fn udp_packet_size_默认是_65507() {
    assert_eq!(
        ServerConfig::default().udp_packet_size,
        MAX_UDP_PACKET_SIZE as i64
    );
    assert_eq!(
        ClientConfig::default().udp_packet_size,
        MAX_UDP_PACKET_SIZE as i64
    );
    assert_eq!(MAX_UDP_PACKET_SIZE, 65507);
}

/// 两端都能读（官方 camelCase 与 FrpX snake_case 都认）。
#[test]
fn udp_packet_size_两端都能读() {
    let sv = parse_server_toml("bind_port = 7000\nudpPacketSize = 1500\n").unwrap();
    assert_eq!(sv.udp_packet_size, 1500, "服务端 camelCase");

    let sv2 = parse_server_toml("bind_port = 7000\nudp_packet_size = 1400\n").unwrap();
    assert_eq!(sv2.udp_packet_size, 1400, "服务端 snake_case");

    let cl = parse_client_toml("serverAddr = \"x\"\nudpPacketSize = 1200\n").unwrap();
    assert_eq!(cl.udp_packet_size, 1200, "客户端 camelCase");

    let cl2 = parse_client_toml("server_addr = \"x\"\nudp_packet_size = 1100\n").unwrap();
    assert_eq!(cl2.udp_packet_size, 1100, "客户端 snake_case");
}

/// 夹紧：0 退回默认，超上限夹到 65507。
#[test]
fn udp_packet_size_会夹紧到有意义范围() {
    assert_eq!(clamp_udp_packet_size(0), MAX_UDP_PACKET_SIZE, "0 没意义");
    assert_eq!(clamp_udp_packet_size(1), 1, "1 是合法的最小值");
    assert_eq!(clamp_udp_packet_size(1500), 1500);
    assert_eq!(
        clamp_udp_packet_size(70_000),
        MAX_UDP_PACKET_SIZE,
        "超过 UDP 协议上限要夹住"
    );
    assert_eq!(
        clamp_udp_packet_size(MAX_UDP_PACKET_SIZE as i64),
        MAX_UDP_PACKET_SIZE
    );
}

/// 实现了就不能再出现在"未实现字段"清单里（否则是反向假警报）。
#[test]
fn udp_packet_size_不再被报未实现() {
    let sv = parse_server_toml("bind_port = 7000\nudpPacketSize = 1500\n").unwrap();
    assert!(
        sv.unsupported_fields.is_empty(),
        "服务端不该再报：{:?}",
        sv.unsupported_fields
    );

    let cl = parse_client_toml("serverAddr = \"x\"\nudpPacketSize = 1500\n").unwrap();
    assert!(
        cl.unsupported_fields.is_empty(),
        "客户端不该再报：{:?}",
        cl.unsupported_fields
    );
}

/// 没配 includes 时**不碰文件系统**（走老路径，行为完全不变）。
#[test]
fn 没配_includes_时行为不变() {
    let cfg = parse_client(
        "serverAddr = \"x\"\n[[proxies]]\nname = \"a\"\ntype = \"tcp\"\nlocalPort = 1\n",
    )
    .unwrap();
    assert!(cfg.includes.is_empty());
    assert_eq!(cfg.proxies.len(), 1);
}

// ---------------------------------------------------------------------------
// Round 10：HTTP / HTTPS / TCPMUX 域名校验（客户端 + 服务端）
// ---------------------------------------------------------------------------

fn domain_proxy_toml(kind: &str, custom_domains: &str, subdomain: &str) -> String {
    format!(
        r#"
serverAddr = "127.0.0.1"
[[proxies]]
name = "p"
type = "{kind}"
localIP = "127.0.0.1"
localPort = 80
{custom_domains}
{subdomain}
"#
    )
}

/// 官方 `validateDomainConfigForClient`：http / https / tcpmux 的
/// `customDomains` 与 `subdomain` 不能同时为空。原先只有 tcpmux 检查了
/// 「至少一个域名」，http / https 完全没查。
#[test]
fn http_https_缺域名要在解析阶段被拒() {
    for kind in ["http", "https"] {
        let err = parse_client(&domain_proxy_toml(kind, "", "")).unwrap_err();
        let msg = format!("{err:#}");
        assert!(
            msg.contains("subdomain and custom domains should be both empty"),
            "{kind} 应给出与上游一致的域名缺失说明：{msg}"
        );
        assert!(
            msg.contains("customDomains") && msg.contains("subdomain"),
            "{msg}"
        );

        // 有 customDomains 或 subdomain 之一即可 —— 不能修得过头。
        assert!(
            parse_client(&domain_proxy_toml(
                kind,
                r#"customDomains = ["a.example.com"]"#,
                ""
            ))
            .is_ok(),
            "{kind} + customDomains 应放行"
        );
        assert!(
            parse_client(&domain_proxy_toml(kind, "", r#"subdomain = "web""#)).is_ok(),
            "{kind} + subdomain 应放行"
        );
    }

    // tcpmux 同样按上游顺序先查域名：空域名时也要提到两个字段。
    let err = parse_client(
        r#"
serverAddr = "127.0.0.1"
[[proxies]]
name = "mux"
type = "tcpmux"
multiplexer = "httpconnect"
localIP = "127.0.0.1"
localPort = 80
"#,
    )
    .unwrap_err();
    let msg = format!("{err:#}");
    assert!(
        msg.contains("subdomain and custom domains should be both empty"),
        "{msg}"
    );
}

/// 远程下发（面板 / ServerCmd）与配置文件共用结构化校验：http 无域名同样拒绝。
#[test]
fn 远程下发_http_缺域名同样被拒() {
    let mut p = ProxyConfig {
        name: "p".into(),
        proxy_type: "http".into(),
        local_addr: "127.0.0.1:80".into(),
        ..Default::default()
    };
    let err = validate_remote_proxy(&p, true).unwrap_err().to_string();
    assert!(
        err.contains("subdomain and custom domains should be both empty"),
        "{err}"
    );
    p.custom_domains.push("a.example.com".into());
    assert!(validate_remote_proxy(&p, true).is_ok());
}

/// 官方 `validateDomainConfigForServer`：
/// * customDomains 不能落在 subdomainHost 下（大小写不敏感，含 `*.` 泛域名）；
/// * subdomain 不能含 `.` / `*`；
/// * 用了 subdomain 但服务端没配 subdomainHost 也要拒绝。
#[test]
fn 服务端域名规则对齐上游() {
    let host = "frp.example.com";
    for domain in [
        "victim.frp.example.com",
        "victim.FRP.example.com",
        "*.FRP.example.com",
    ] {
        let msg = validate_domain_config_for_server(&[domain.to_string()], "", host)
            .unwrap_err()
            .to_string();
        assert!(
            msg.contains("should not belong to subdomain host"),
            "{domain}: {msg}"
        );
    }
    // 外部域名 / 与 subdomainHost 同 label 数的域（上游按“更长的子域”判断）放行。
    for domain in ["victim.example.net", "frp.example.com"] {
        assert!(
            validate_domain_config_for_server(&[domain.to_string()], "", host).is_ok(),
            "{domain} 应按上游放行"
        );
    }

    for bad in ["a.b", "*", "a.*"] {
        let msg = validate_domain_config_for_server(&[], bad, host)
            .unwrap_err()
            .to_string();
        assert!(
            msg.contains("'.' and '*' are not supported in subdomain"),
            "{bad}: {msg}"
        );
    }
    assert!(validate_domain_config_for_server(&[], "web01", host).is_ok());

    let msg = validate_domain_config_for_server(&[], "web01", "")
        .unwrap_err()
        .to_string();
    assert!(
        msg.contains("subdomain is not supported because this feature is not enabled in server"),
        "{msg}"
    );
    // 没有 subdomain 时，空 subdomainHost 是正常配置。
    assert!(validate_domain_config_for_server(&["a.example.com".into()], "", "").is_ok());
}

// ---------------------------------------------------------------------------
// Round 10：官方 v0.72.1 virtual_net 插件配置
// ---------------------------------------------------------------------------

/// `[visitors.plugin]` 不能被静默丢弃：必须落到 VisitorConfig 并在 verify 时
/// 能看出它是 virtual_net visitor（而不是普通 stcp → 空转）。
#[test]
fn virtual_net_visitor_插件字段被保留() {
    let cfg = parse_client_toml(
        r#"
serverAddr = "127.0.0.1"
featureGates = { VirtualNet = true }
virtualNet.address = "100.86.0.4/24"
[[visitors]]
name = "vnet-visitor"
type = "stcp"
serverName = "vnet-server"
secretKey = "sk"
bindPort = -1
[visitors.plugin]
type = "virtual_net"
destinationIP = "100.86.0.1"
"#,
    )
    .expect("官方 virtual_net visitor 配置应能解析");
    let v = &cfg.visitors[0];
    assert_eq!(v.plugin, "virtual_net");
    assert_eq!(v.plugin_destination_ip, "100.86.0.1");
    assert!(v.is_virtual_net_plugin());
    assert_eq!(v.bind_port, -1);
    assert!(validate_virtual_net_preflight(&cfg).is_ok());
}

/// FrpX 原生平铺写法（与 `ProxyConfig` 的 `plugin = "..."` 一致）也要能表达
/// virtual_net visitor；`normalize_visitor_record` 不能把它当子表强转报错。
#[test]
fn virtual_net_visitor_原生平铺写法也能解析() {
    let cfg = parse_client_toml(
        r#"
serverAddr = "127.0.0.1"
featureGates = { VirtualNet = true }
virtualNet.address = "100.86.0.4/24"
[[visitors]]
name = "vnet-visitor"
type = "stcp"
serverName = "vnet-server"
secretKey = "sk"
bindPort = -1
plugin = "virtual_net"
plugin_destination_ip = "100.86.0.1"
"#,
    )
    .expect("原生平铺 plugin 写法应能解析");
    let v = &cfg.visitors[0];
    assert!(v.is_virtual_net_plugin());
    assert_eq!(v.plugin_destination_ip, "100.86.0.1");
}

/// virtual_net visitor 的 `destinationIP` 是官方插件构造时的必填项且必须合法：
/// verify 不能对它回绿灯。
#[test]
fn virtual_net_visitor_缺或坏_destination_ip_被拒() {
    let base = |dest: &str| {
        format!(
            r#"
serverAddr = "127.0.0.1"
featureGates = {{ VirtualNet = true }}
virtualNet.address = "100.86.0.4/24"
[[visitors]]
name = "vnet-visitor"
type = "stcp"
serverName = "vnet-server"
secretKey = "sk"
bindPort = -1
[visitors.plugin]
type = "virtual_net"
{dest}
"#
        )
    };
    let err = parse_client(&base("")).unwrap_err().to_string();
    assert!(err.contains("destinationIP"), "{err}");
    let err = parse_client(&base(r#"destinationIP = "not-an-ip""#))
        .unwrap_err()
        .to_string();
    assert!(err.contains("destinationIP"), "{err}");
    // 官方示例的 visitor 只有 `destinationIP`；不能把未知 plugin 字段误放行。
    let err = parse_client(&base(
        r#"destinationIP = "100.86.0.1"
destinationIPP = "100.86.0.2""#,
    ))
    .unwrap_err()
    .to_string();
    assert!(err.contains("destinationIPP"), "{err}");
}

/// 官方 address-only `virtualNet`（没有 FrpX 私有 `serverPort`）：
/// verify / 启动共用的预检必须放行，并落到默认端口。
#[test]
fn 官方_address_only_virtual_net_配置通过预检并落到默认端口() {
    let cfg = parse_client_toml(
        r#"
serverAddr = "127.0.0.1"
featureGates = { VirtualNet = true }
virtualNet.address = "100.86.1.1/24"
[[proxies]]
name = "vnet-server"
type = "stcp"
secretKey = "sk"
[proxies.plugin]
type = "virtual_net"
"#,
    )
    .expect("address-only VirtualNet 应能解析");
    assert_eq!(cfg.virtual_net.server_port, 0);
    assert_eq!(
        cfg.virtual_net.effective_server_port(),
        crate::vnet::DEFAULT_VNET_SERVER_PORT
    );
    assert!(
        validate_virtual_net_preflight(&cfg).is_ok(),
        "address-only 配置不能因为缺 serverPort 而拒绝启动"
    );

    // 显式端口优先（服务端 vnet_port 不是默认值时）。
    let cfg = parse_client_toml(
        r#"
serverAddr = "127.0.0.1"
featureGates = { VirtualNet = true }
virtualNet.address = "100.86.1.1/24"
virtualNet.serverPort = 7501
"#,
    )
    .unwrap();
    assert_eq!(cfg.virtual_net.effective_server_port(), 7501);
}

/// 只配 `virtual_net` 插件、却没启用原生 VirtualNet 运行时（官方 full example
/// 的默认状态）：verify / 启动共同预检必须**明确拒绝**，不能假绿灯。
#[test]
fn virtual_net_插件缺虚拟网运行时在预检阶段被拒() {
    let cfg = parse_client_toml(
        r#"
serverAddr = "127.0.0.1"
[[proxies]]
name = "vnet-server"
type = "stcp"
secretKey = "sk"
[proxies.plugin]
type = "virtual_net"
"#,
    )
    .expect("仅位于解析阶段仍应通过（官方 verify 也允许这种形状）");
    let err = validate_virtual_net_preflight(&cfg)
        .unwrap_err()
        .to_string();
    assert!(
        err.contains("VirtualNet-dependent configuration requires a VirtualNet runtime"),
        "{err}"
    );
    assert!(err.contains("virtualNet.address"), "{err}");

    // 官方完整示例同样处于“有 vnet 插件、没开 address”的状态 → 必须明确报错。
    let full = parse_client_toml(include_str!("testdata/frpc_full_example.toml")).unwrap();
    let err = validate_virtual_net_preflight(&full)
        .unwrap_err()
        .to_string();
    assert!(
        err.contains("VirtualNet-dependent configuration"),
        "完整示例里的 virtual_net 插件不能静默空转：{err}"
    );
}

/// 未知访客插件类型在解析阶段拒绝（与未知 proxy 插件同一口径）。
#[test]
fn 未知访客插件类型被拒() {
    let err = parse_client(
        r#"
serverAddr = "127.0.0.1"
[[visitors]]
name = "v"
type = "stcp"
serverName = "x"
secretKey = "sk"
bindPort = -1
[visitors.plugin]
type = "magic_visitor"
"#,
    )
    .unwrap_err()
    .to_string();
    assert!(err.contains("magic_visitor"), "{err}");
    assert!(err.contains("不受支持"), "{err}");
}

/// 文档里的 `[vnet] bindPort = <port>` 与 `serverPort` 等价，服务端
/// `vnet_listen_port()` 必须认它（从而真正开始监听虚网端口）。
#[test]
fn 服务端_vnet_bind_port_别名生效() {
    let cfg = parse_server_toml(
        r#"
bindPort = 7000
[vnet]
bindPort = 7501
subnet = "100.86.0.0/24"
"#,
    )
    .expect("文档里的 [vnet] bindPort 写法应能解析");
    assert_eq!(cfg.vnet_listen_port(), Some(7501));
    assert!(cfg.vnet_enabled());
}

// ---------------------------------------------------------------------------
// maxClockSkewSecs / max_clock_skew_secs（Round 21 auth-token）
// ---------------------------------------------------------------------------

/// 文档与 `check_freshness` 的报错文案写的是 `maxClockSkewSecs`，而 serde 字段
/// 名是 snake_case。两种写法都必须能通过 `--check` 同一条解析路径，并且真的
/// 落到登录时间窗口上（`0` = 关闭校验，不写 = 默认 ±300 秒）。
#[test]
fn max_clock_skew_secs_的文档写法与原生写法都生效() {
    assert_eq!(
        parse_server_toml("bindPort = 7000\n")
            .unwrap()
            .max_clock_skew_secs,
        300,
        "不写时默认 ±300 秒"
    );

    // 文档/报错文案里的 camelCase（`--check` 走 parse_server -> toml 路径）
    let camel = parse_server("bindPort = 7000\nmaxClockSkewSecs = 0\n")
        .expect("文档里的 maxClockSkewSecs 必须能解析（0 是逃生开关）");
    assert_eq!(camel.max_clock_skew_secs, 0);
    assert!(
        camel.unsupported_fields.is_empty(),
        "maxClockSkewSecs 已实现，不该被报未实现：{:?}",
        camel.unsupported_fields
    );

    let camel = parse_server_toml("bindPort = 7000\nmaxClockSkewSecs = 900\n").unwrap();
    assert_eq!(camel.max_clock_skew_secs, 900);

    // FrpX 原生 snake_case 继续有效
    let snake = parse_server_toml("bindPort = 7000\nmax_clock_skew_secs = 600\n").unwrap();
    assert_eq!(snake.max_clock_skew_secs, 600);

    // 官方 Go 解码按 ASCII 大小写折叠：大小写变体也要认。
    for key in [
        "MaxClockSkewSecs",
        "MAXCLOCKSKEWSECS",
        "MAX_CLOCK_SKEW_SECS",
    ] {
        let text = format!("bindPort = 7000\n{key} = 120\n");
        let cfg = parse_server_toml(&text).unwrap_or_else(|e| panic!("{key} 应能解析：{e}"));
        assert_eq!(cfg.max_clock_skew_secs, 120, "键 {key} 未生效");
    }

    // 折叠大小写不等于放过拼写错误：别的名字仍是 unknown field。
    let err = parse_server_toml("bindPort = 7000\nmaxClockSkew = 10\n")
        .expect_err("拼错的名字不能被静默接受")
        .to_string();
    assert!(err.contains("unknown field"), "{err}");
    assert!(err.contains("maxClockSkew"), "{err}");
}

/// TOML 两套写法同时出现：沿用 `frp_config` 的「FrpX 原生键优先」规则，
/// snake_case 生效、camelCase 被 normalizer 丢弃，不能撞出 serde 的
/// `duplicate field`；与文件里的先后顺序无关。
#[test]
fn max_clock_skew_secs_两种写法同时出现时原生键优先() {
    for text in [
        "bindPort = 7000\nmaxClockSkewSecs = 900\nmax_clock_skew_secs = 30\n",
        "bindPort = 7000\nmax_clock_skew_secs = 30\nmaxClockSkewSecs = 900\n",
    ] {
        let cfg = parse_server_toml(text).unwrap_or_else(|e| panic!("混写不能报 duplicate：{e}"));
        assert_eq!(
            cfg.max_clock_skew_secs, 30,
            "两套写法同时出现时应以原生 snake_case 为准"
        );
    }
}

/// JSON（直接 serde 解码）侧：camelCase 别名同样生效；两个键同时出现时
/// serde 必须明确报 `duplicate field`，而不是任选其一或静默回落到默认值。
#[test]
fn max_clock_skew_secs_的_json_别名与重复冲突() {
    let camel: ServerConfig = serde_json::from_str(r#"{"maxClockSkewSecs": 0}"#)
        .expect("JSON 的 camelCase 别名也应被 serde alias 接受");
    assert_eq!(camel.max_clock_skew_secs, 0);

    let snake: ServerConfig = serde_json::from_str(r#"{"max_clock_skew_secs": 42}"#).unwrap();
    assert_eq!(snake.max_clock_skew_secs, 42);

    let err = serde_json::from_str::<ServerConfig>(
        r#"{"maxClockSkewSecs": 900, "max_clock_skew_secs": 30}"#,
    )
    .expect_err("JSON 两个键同时出现必须报重复冲突")
    .to_string();
    assert!(err.contains("duplicate field"), "{err}");
    assert!(err.contains("max_clock_skew_secs"), "{err}");
}

// ---------------------------------------------------------------------------
// Round 24：官方 v0.72.1 verify-time 校验补齐
// ---------------------------------------------------------------------------

/// 官方 `validateLogConfig`（客户端 + 服务端）：非法级别必须拒绝，合法级别
/// 与空串（`Complete()` 回落 info）必须接受。之前 FrpX 把非法级别交给
/// `EnvFilter`，解析失败后静默回落 info，`verify` 仍回绿灯。
#[test]
fn log_level_只认官方五个值且空串回落_info() {
    for bad in ["verbose", "INFO", "warning", "trace,debug"] {
        let client = format!("serverAddr = \"127.0.0.1\"\nlog.level = {bad:?}\n");
        let err = parse_client_toml(&client)
            .expect_err(&format!("client log.level={bad:?} 应被拒"))
            .to_string();
        assert!(err.contains("invalid log level"), "{bad}: {err}");

        let server = format!("bindPort = 7000\nlog.level = {bad:?}\n");
        let err = parse_server_toml(&server)
            .expect_err(&format!("server log.level={bad:?} 应被拒"))
            .to_string();
        assert!(err.contains("invalid log level"), "{bad}: {err}");
    }

    for good in ["trace", "debug", "info", "warn", "error"] {
        let client = format!("serverAddr = \"127.0.0.1\"\nlog.level = {good:?}\n");
        assert_eq!(parse_client_toml(&client).unwrap().log_level, good);
        let server = format!("bindPort = 7000\nlog.level = {good:?}\n");
        assert_eq!(parse_server_toml(&server).unwrap().log_level, good);
    }

    // 官方 `LogConfig.Complete()`：显式空串 = 未配置 → info。
    let c = parse_client_toml("serverAddr = \"127.0.0.1\"\nlog.level = \"\"\n").unwrap();
    assert_eq!(c.log_level, "info");
    let s = parse_server_toml("bindPort = 7000\nlog.level = \"\"\n").unwrap();
    assert_eq!(s.log_level, "info");
}

/// 官方 `validateTransportConfig` 的心跳约束：
/// `heartbeatInterval > 0 && heartbeatTimeout > 0 && timeout < interval` 才拒绝；
/// 任一方 <= 0（关闭）或按 `tcpMux` 回落成 `-1` 时不比较。
#[test]
fn 客户端心跳超时小于间隔按官方口径被拒() {
    for bad in [
        "transport.heartbeatInterval = 60\ntransport.heartbeatTimeout = 10\n",
        "transport.heartbeatInterval = 10\ntransport.heartbeatTimeout = 5\n",
        "transport.tcpMux = false\ntransport.heartbeatInterval = 60\ntransport.heartbeatTimeout = 10\n",
        // tcpMux=false 时缺省 interval 是 30，10 < 30 也要拒。
        "transport.tcpMux = false\ntransport.heartbeatTimeout = 10\n",
    ] {
        let text = format!("serverAddr = \"127.0.0.1\"\n{bad}");
        let err = parse_client_toml(&text)
            .expect_err(&format!("应报 heartbeatTimeout：{bad}"))
            .to_string();
        assert!(err.contains("invalid transport.heartbeatTimeout"), "{err}");
    }

    // 官方 v0.72.1：tcpMux 默认 true ⇒ 缺省 heartbeatInterval 归为 -1，
    // 只写 heartbeatTimeout=10 是**合法官方配置**，不能被 FrpX 的 30 秒默认误拒。
    let c = parse_client_toml("serverAddr = \"127.0.0.1\"\ntransport.heartbeatTimeout = 10\n")
        .expect("tcpMux=true 仅写 timeout 应接受");
    assert_eq!(c.heartbeat_interval, -1);
    assert_eq!(c.heartbeat_timeout, 10);

    // 明确大于等于间隔 / 任一方关闭 / 负数关闭都应接受。
    for good in [
        "transport.heartbeatInterval = 5\ntransport.heartbeatTimeout = 10\n",
        "transport.heartbeatInterval = 30\ntransport.heartbeatTimeout = 30\n",
        "transport.heartbeatInterval = 0\ntransport.heartbeatTimeout = 10\n",
        "transport.tcpMux = false\ntransport.heartbeatInterval = -1\ntransport.heartbeatTimeout = 10\n",
        "transport.tcpMux = false\ntransport.heartbeatInterval = 60\ntransport.heartbeatTimeout = -1\n",
    ] {
        let text = format!("serverAddr = \"127.0.0.1\"\n{good}");
        parse_client_toml(&text).unwrap_or_else(|e| panic!("应接受：{good}: {e:#}"));
    }
}

#[test]
fn 心跳字段_零值默认与负数按官方_complete_归一() {
    let c = parse_client_toml(
        "serverAddr = \"127.0.0.1\"\ntransport.heartbeatInterval = 0\ntransport.heartbeatTimeout = 0\n",
    )
    .unwrap();
    assert_eq!(
        (c.heartbeat_interval, c.heartbeat_timeout),
        (-1, -1),
        "tcpMux 默认 true 时 0 回落 -1"
    );

    let c = parse_client_toml(
        "serverAddr = \"127.0.0.1\"\ntransport.tcpMux = false\ntransport.heartbeatInterval = 0\ntransport.heartbeatTimeout = 0\n",
    )
    .unwrap();
    assert_eq!(
        (c.heartbeat_interval, c.heartbeat_timeout),
        (30, 90),
        "tcpMux=false 时 0 回落 30/90"
    );

    let c = parse_client_toml(
        "serverAddr = \"127.0.0.1\"\ntransport.heartbeatInterval = -1\ntransport.heartbeatTimeout = -1\n",
    )
    .expect("官方明确支持负数关闭心跳");
    assert_eq!((c.heartbeat_interval, c.heartbeat_timeout), (-1, -1));

    // 服务端官方字段同样允许负数（`Set negative value to disable it`）；`0`
    // 按 `tcpMux` 归一：默认 `tcpMux = true` ⇒ `-1`（官方 Complete），
    // `tcpMux = false` ⇒ 90。
    let s = parse_server_toml("bindPort = 7000\ntransport.heartbeatTimeout = -1\n").unwrap();
    assert_eq!(s.heartbeat_timeout, -1);
    let s = parse_server_toml("bindPort = 7000\ntransport.heartbeatTimeout = 0\n").unwrap();
    assert_eq!(s.heartbeat_timeout, -1, "tcpMux 默认 true 时 0 回落 -1");
    let s = parse_server_toml(
        "bindPort = 7000\ntransport.tcpMux = false\ntransport.heartbeatTimeout = 0\n",
    )
    .unwrap();
    assert_eq!(s.heartbeat_timeout, 90, "tcpMux=false 时 0 回落 90");
}

/// Round 25 config-auth F2：服务端 `heartbeatTimeout` 的缺省 / 显式值按官方
/// `ServerTransportConfig.Complete()` 归一 —— `tcpMux = true`（默认）时缺省
/// `-1`，`tcpMux = false` 时缺省 90；显式正数在两种 tcpMux 下都原样保留
/// （运行时由控制循环独立于 tcpMux 强制执行）。
#[test]
fn 服务端心跳缺省按_tcp_mux_归一且显式正数保留() {
    let s = parse_server_toml("bindPort = 7000\n").unwrap();
    assert_eq!(s.heartbeat_timeout, -1, "tcpMux 默认 true 时缺省应为 -1");
    assert!(s.tcp_mux);

    let s = parse_server_toml("bindPort = 7000\ntransport.tcpMux = false\n").unwrap();
    assert_eq!(s.heartbeat_timeout, 90, "tcpMux=false 时缺省应回落到 90");
    assert!(!s.tcp_mux);

    for (text, want) in [
        ("bindPort = 7000\ntransport.heartbeatTimeout = 2\n", 2),
        (
            "bindPort = 7000\ntransport.tcpMux = false\ntransport.heartbeatTimeout = 2\n",
            2,
        ),
        ("bindPort = 7000\ntransport.heartbeatTimeout = 0\n", -1),
        (
            "bindPort = 7000\ntransport.tcpMux = false\ntransport.heartbeatTimeout = 0\n",
            90,
        ),
        ("bindPort = 7000\ntransport.heartbeatTimeout = -1\n", -1),
        (
            "bindPort = 7000\ntransport.tcpMux = false\ntransport.heartbeatTimeout = -5\n",
            -5,
        ),
    ] {
        let s = parse_server_toml(text).unwrap_or_else(|e| panic!("{text}: {e:#}"));
        assert_eq!(s.heartbeat_timeout, want, "{text}");
    }

    assert_eq!(
        ServerConfig::default().heartbeat_timeout,
        -1,
        "Default 应与官方 flags-only / 默认配置（tcpMux=true）一致"
    );
}

/// 官方 `validateTransportConfig`：`transport.protocol` 只认五种，且空串按
/// `Complete()` 回落 tcp。
#[test]
fn transport_protocol_只认官方五种且空串回落_tcp() {
    for bad in ["foo", "ws", "websockets", "udp"] {
        let text = format!("serverAddr = \"127.0.0.1\"\ntransport.protocol = {bad:?}\n");
        let err = parse_client_toml(&text)
            .expect_err(&format!("transport.protocol={bad:?} 应被拒"))
            .to_string();
        assert!(err.contains("invalid transport.protocol"), "{bad}: {err}");
    }
    for good in ["tcp", "kcp", "quic", "websocket", "wss"] {
        let text = format!("serverAddr = \"127.0.0.1\"\ntransport.protocol = {good:?}\n");
        let c = parse_client_toml(&text).unwrap_or_else(|e| panic!("{good}: {e:#}"));
        assert_eq!(c.transport_protocol, good);
    }
    let c = parse_client_toml("serverAddr = \"127.0.0.1\"\ntransport.protocol = \"\"\n").unwrap();
    assert_eq!(c.transport_protocol, "tcp");
}

/// 官方 `ValidateServerConfig`：`httpPlugins[*].ops` 只认六个事件名。
#[test]
fn http_plugin_ops_只认官方六个事件() {
    let bad = r#"
bindPort = 7000
[[httpPlugins]]
name = "p"
addr = "127.0.0.1:9000"
path = "/x"
ops = ["Login", "Bogus"]
"#;
    let err = parse_server_toml(bad)
        .expect_err("未知 ops 应被拒")
        .to_string();
    assert!(err.contains("invalid http plugin ops"), "{err}");

    let good = r#"
bindPort = 7000
[[httpPlugins]]
name = "p"
addr = "127.0.0.1:9000"
path = "/x"
ops = ["Login", "NewProxy", "CloseProxy", "Ping", "NewWorkConn", "NewUserConn"]
"#;
    let c = parse_server_toml(good).expect("官方六个 ops 应全部接受");
    assert_eq!(c.http_plugins[0].ops.len(), 6);
}

/// 官方 `validateProxyBaseConfigForClient` 的客户端代理语义校验：这些配置
/// 官方 `frpc verify` 拒绝，而 FrpX 之前回绿灯（值被忽略或运行期才暴露）。
#[test]
fn 客户端代理语义非法值按官方报错() {
    let base = |extra: &str| {
        format!(
            "serverAddr = \"127.0.0.1\"\n[[proxies]]\nname = \"p\"\ntype = \"tcp\"\nlocalPort = 22\nremotePort = 6000\n{extra}"
        )
    };
    for (extra, needle) in [
        (
            "transport.proxyProtocolVersion = \"v9\"\n",
            "not support proxy protocol version",
        ),
        (
            "transport.bandwidthLimitMode = \"sideways\"\n",
            "bandwidth limit mode should be client or server",
        ),
        (
            "healthCheck.type = \"udp\"\n",
            "not support health check type",
        ),
        (
            "healthCheck.type = \"http\"\n",
            "health check path should not be empty",
        ),
        ("transport.bandwidthLimit = \"abc\"\n", "unit not support"),
        ("transport.bandwidthLimit = \"1XB\"\n", "unit not support"),
    ] {
        let err = parse_client_toml(&base(extra))
            .expect_err(&format!("{extra} 应被拒"))
            .to_string();
        assert!(err.contains(needle), "{extra}: {err}");
    }

    // 空代理名（官方 `name should not be empty`）。
    let err = parse_client_toml(
        "serverAddr = \"127.0.0.1\"\n[[proxies]]\nname = \"\"\ntype = \"tcp\"\nlocalPort = 22\nremotePort = 6000\n",
    )
    .expect_err("空 name 应被拒")
    .to_string();
    assert!(err.contains("name should not be empty"), "{err}");

    // localPort 越界（官方 `ValidatePort` 0..65535）；FrpX 合并成 local_addr 后仍要查。
    for (port, needle) in [(70000, "port number 70000"), (-1, "port number -1")] {
        let text = format!(
            "serverAddr = \"127.0.0.1\"\n[[proxies]]\nname = \"p\"\ntype = \"tcp\"\nlocalPort = {port}\nremotePort = 6000\n"
        );
        let err = parse_client_toml(&text)
            .expect_err("localPort 越界应被拒")
            .to_string();
        assert!(err.contains(needle), "{port}: {err}");
    }

    // 合法官方写法不能被误伤：FrpX 既有的带宽扩展单位依旧接受。
    for extra in [
        "transport.proxyProtocolVersion = \"v2\"\n",
        "transport.bandwidthLimitMode = \"server\"\n",
        "transport.bandwidthLimit = \"1MB\"\n",
        "transport.bandwidthLimit = \"1.5KB\"\n",
        "transport.bandwidthLimit = \"1GB\"\n",
        "transport.bandwidthLimit = \"0\"\n",
        "healthCheck.type = \"http\"\nhealthCheck.path = \"/healthz\"\n",
        "healthCheck.type = \"tcp\"\n",
    ] {
        parse_client_toml(&base(extra)).unwrap_or_else(|e| panic!("{extra} 应接受：{e:#}"));
    }
    // 官方 `validateProxyBaseConfigForClient` 对 `proxyProtocolVersion` 是
    // 大小写精确的 `slices.Contains([]string{"", "v1", "v2"})`：`"V2"` /
    // `" v1 "` 在官方 verify 直接被拒（实测 v0.72.1，Round 29）。
    for bad in [
        "transport.proxyProtocolVersion = \"V2\"\n",
        "transport.proxyProtocolVersion = \" v1 \"\n",
    ] {
        let err = parse_client_toml(&base(bad))
            .expect_err(&format!("{bad} 官方 verify 拒绝，FrpX 也必须拒"))
            .to_string();
        assert!(
            err.contains("not support proxy protocol version"),
            "{bad}: {err}"
        );
    }
}

/// 白名单里的 11 条差异中，3 条 remotePort 范围属于**有意提前失败**：
/// 官方 `int` 在 verify 接受 -1/65536/70000，FrpX `u16` 直接在解析拒绝。
/// 这里锁定“拒绝早、合法值照常”的契约，避免有人把 u16 改成 int 后失去保护。
#[test]
fn remote_port_越界属于有意提前失败() {
    for port in ["-1", "65536", "70000"] {
        let text = format!(
            "serverAddr = \"127.0.0.1\"\n[[proxies]]\nname = \"p\"\ntype = \"tcp\"\nlocalPort = 22\nremotePort = {port}\n"
        );
        let err = parse_client_toml(&text)
            .expect_err("越界 remotePort 提前拒绝")
            .to_string();
        assert!(err.contains("expected u16"), "{port}: {err}");
    }
    for port in ["0", "1", "65535"] {
        let text = format!(
            "serverAddr = \"127.0.0.1\"\n[[proxies]]\nname = \"p\"\ntype = \"tcp\"\nlocalPort = 22\nremotePort = {port}\n"
        );
        let c = parse_client_toml(&text).unwrap_or_else(|e| panic!("{port}: {e:#}"));
        assert_eq!(c.proxies[0].remote_port, port.parse::<u16>().unwrap());
    }
}

/// 白名单里的 VirtualNet 私有扩展（`autoAssign` / `serverPort`）是有意差异：
/// 官方 v0.72.1 的 `VirtualNetConfig` 只有 `address`，会报 unknown field；
/// FrpX 认识它们，并且仍要求 `featureGates.VirtualNet` 门控。
#[test]
fn virtual_net_私有扩展_autoassign_serverport_被识别但受门控() {
    let cfg = parse_client_toml(
        "serverAddr = \"127.0.0.1\"\nfeatureGates = { VirtualNet = true }\n[virtualNet]\nautoAssign = true\n",
    )
    .expect("autoAssign 是 FrpX 扩展，应被接受");
    assert!(cfg.virtual_net.auto_assign);
    assert!(cfg.virtual_net.is_enabled());
    assert!(validate_virtual_net_preflight(&cfg).is_ok());

    let err = parse_client_toml("serverAddr = \"127.0.0.1\"\n[virtualNet]\nautoAssign = true\n")
        .expect_err("autoAssign 未开门控应被拒")
        .to_string();
    assert!(err.contains("VirtualNet feature is not enabled"), "{err}");

    let cfg = parse_client_toml(
        "serverAddr = \"127.0.0.1\"\nfeatureGates = { VirtualNet = true }\nvirtualNet.address = \"100.86.1.1/24\"\nvirtualNet.serverPort = 0\n",
    )
    .expect("serverPort 是 FrpX 扩展，0 回落到默认端口");
    assert_eq!(cfg.virtual_net.server_port, 0);
    assert_eq!(
        cfg.virtual_net.effective_server_port(),
        crate::vnet::DEFAULT_VNET_SERVER_PORT
    );
    assert!(validate_virtual_net_preflight(&cfg).is_ok());
}

/// 白名单里的三条 `gate-vnet-plugin-*` / `gate-vnet-visitor-only-no-gate`：
/// 只有 `virtual_net` 插件、却没有 `featureGates.VirtualNet` + `virtualNet.address`
/// 时，官方 verify 接受但运行时静默空转；FrpX 预检拒绝。三种形状分别锁定。
#[test]
fn virtual_net_插件缺运行时的三种形状都被预检拒绝() {
    let proxy_tail =
        "localPort = 22\nsecretKey = \"sk\"\n[proxies.plugin]\ntype = \"virtual_net\"\n";
    let cases = [
        (
            "no-gate-no-address",
            format!(
                "serverAddr = \"127.0.0.1\"\n[[proxies]]\nname = \"p\"\ntype = \"stcp\"\n{proxy_tail}"
            ),
        ),
        (
            "gate-true-no-address",
            format!(
                "serverAddr = \"127.0.0.1\"\nfeatureGates = {{ VirtualNet = true }}\n[[proxies]]\nname = \"p\"\ntype = \"stcp\"\n{proxy_tail}"
            ),
        ),
        (
            "visitor-only-no-gate",
            "serverAddr = \"127.0.0.1\"\n[[visitors]]\nname = \"v\"\ntype = \"stcp\"\nserverName = \"p\"\nsecretKey = \"sk\"\nbindPort = -1\n[visitors.plugin]\ntype = \"virtual_net\"\ndestinationIP = \"100.86.0.1\"\n".to_string(),
        ),
    ];
    for (name, text) in cases {
        let cfg = parse_client_toml(&text)
            .unwrap_or_else(|e| panic!("{name}: 仅解析应通过（官方 verify 也接受）：{e:#}"));
        let err = validate_virtual_net_preflight(&cfg)
            .expect_err(&format!("{name}: 缺运行时必须被预检拒绝"))
            .to_string();
        assert!(
            err.contains("VirtualNet-dependent configuration requires a VirtualNet runtime"),
            "{name}: {err}"
        );
    }

    // 补上 address + 门控后同形状必须放行（官方 full example 只需补这两项）。
    let gated = format!(
        "serverAddr = \"127.0.0.1\"\nfeatureGates = {{ VirtualNet = true }}\nvirtualNet.address = \"100.86.1.1/24\"\n[[proxies]]\nname = \"p\"\ntype = \"stcp\"\n{proxy_tail}"
    );
    let cfg = parse_client_toml(&gated).expect("补齐门控与 address 后应可解析");
    assert!(validate_virtual_net_preflight(&cfg).is_ok());
}

// ---------------------------------------------------------------------------
// Round 24 config-auth finding 2：OIDC 凭据、访客、strict 字段与插件必填项
// ---------------------------------------------------------------------------

fn oidc_validate(text: &str) -> Result<(), String> {
    let cfg = parse_client_toml(text).map_err(|e| e.to_string())?;
    cfg.auth.validate().map_err(|e| format!("{e:#}"))
}

/// 官方 `ValidateOIDCClientCredentialsConfig` 的四条规则 + 边界。
///
/// `verify` 与启动都走 `ClientAuthConfig::validate` → `ClientOidcConfig::validate`
/// → [`validate_oidc_client_credentials`]，所以这里在 `parse` 之后显式调
/// `auth.validate()`，模拟 `cmd_verify` 的完整校验路径。
#[test]
fn oidc_凭据校验对齐官方规则() {
    let head = "serverAddr = \"127.0.0.1\"\n[auth]\nmethod = \"oidc\"\n[auth.oidc]\n";
    let with = |tail: &str| format!("{head}{tail}");
    let expect_err = |tail: &str, needle: &str| {
        let e = oidc_validate(&with(tail)).expect_err(&format!("应拒绝：{tail}"));
        assert!(e.contains(needle), "{tail}: {e}");
    };

    expect_err(
        "tokenEndpointURL = \"https://idp.example/token\"\n",
        "auth.oidc.clientID is required",
    );
    expect_err(
        "clientID = \"cid\"\n",
        "auth.oidc.tokenEndpointURL is required",
    );
    expect_err(
        "clientID = \"cid\"\ntokenEndpointURL = \"/token\"\n",
        "auth.oidc.tokenEndpointURL must be an absolute http or https URL",
    );
    expect_err(
        "clientID = \"cid\"\ntokenEndpointURL = \"https://\"\n",
        "auth.oidc.tokenEndpointURL must be an absolute http or https URL",
    );
    expect_err(
        "clientID = \"cid\"\ntokenEndpointURL = \"https://idp.example:bad/token\"\n",
        "auth.oidc.tokenEndpointURL must be an absolute http or https URL",
    );
    expect_err(
        "clientID = \"cid\"\ntokenEndpointURL = \"ftp://idp.example/token\"\n",
        "auth.oidc.tokenEndpointURL must use http or https",
    );
    expect_err(
        "clientID = \"cid\"\ntokenEndpointURL = \"https://idp.example/token\"\n\
         [auth.oidc.additionalEndpointParams]\nscope = \"foo\"\n",
        "auth.oidc.additionalEndpointParams.scope is not allowed; use auth.oidc.scope instead",
    );
    expect_err(
        "clientID = \"cid\"\ntokenEndpointURL = \"https://idp.example/token\"\n\
         audience = \"a\"\n[auth.oidc.additionalEndpointParams]\naudience = \"b\"\n",
        "cannot specify both auth.oidc.audience and auth.oidc.additionalEndpointParams.audience",
    );

    // 合法官方写法：scheme 大小写由 Go `url.Parse` 折叠；只写
    // additionalEndpointParams.audience（不写 audience 字段）不冲突。
    for ok in [
        "clientID = \"cid\"\ntokenEndpointURL = \"https://idp.example/token\"\n",
        "clientID = \"cid\"\ntokenEndpointURL = \"HTTP://idp.example/token\"\n",
        "clientID = \"cid\"\ntokenEndpointURL = \"https://idp.example/token\"\n\
         audience = \"a\"\n",
        "clientID = \"cid\"\ntokenEndpointURL = \"https://idp.example/token\"\n\
         [auth.oidc.additionalEndpointParams]\naudience = \"b\"\n",
        "clientID = \"cid\"\ntokenEndpointURL = \"https://idp.example/token\"\n\
         [auth.oidc.additionalEndpointParams]\nresource = \"https://api.example/res\"\n",
    ] {
        oidc_validate(&with(ok)).unwrap_or_else(|e| panic!("{ok}: {e}"));
    }

    // tokenSource 模式：不要求 clientID / tokenEndpointURL（官方同样跳过
    // `ValidateOIDCClientCredentialsConfig`）。
    let ts = r#"
serverAddr = "127.0.0.1"
auth.method = "oidc"
[auth.oidc.tokenSource]
type = "file"
[auth.oidc.tokenSource.file]
path = "some-token-file.txt"
"#;
    oidc_validate(ts).expect("tokenSource 模式不需要 clientID/tokenEndpointURL");
}

fn visitor_base(tail: &str) -> String {
    format!(
        "serverAddr = \"127.0.0.1\"\n[[visitors]]\nname = \"v\"\ntype = \"stcp\"\n\
         serverName = \"p\"\nsecretKey = \"k\"\nbindPort = 9001\n{tail}"
    )
}

/// 官方 `validateVisitorBaseConfig`：name / serverName / bindPort 必填；
/// `bindPort = -1` 是官方合法的“不监听本地端口”写法（fallback 目标）。
#[test]
fn visitor_base_必填项按官方报错() {
    let cases = [
        (
            "serverAddr = \"127.0.0.1\"\n[[visitors]]\nname = \"\"\ntype = \"stcp\"\n\
             serverName = \"p\"\nsecretKey = \"k\"\nbindPort = 9001\n",
            "name is required",
        ),
        (
            "serverAddr = \"127.0.0.1\"\n[[visitors]]\nname = \"v\"\ntype = \"stcp\"\n\
             secretKey = \"k\"\nbindPort = 9001\n",
            "server name is required",
        ),
        (
            "serverAddr = \"127.0.0.1\"\n[[visitors]]\nname = \"v\"\ntype = \"stcp\"\n\
             serverName = \"p\"\nsecretKey = \"k\"\nbindPort = 0\n",
            "bind port is required",
        ),
    ];
    for (text, needle) in cases {
        let e = parse_client_toml(text)
            .expect_err(&format!("缺必填项应被拒：{needle}"))
            .to_string();
        assert!(e.contains(needle), "{needle}: {e}");
    }

    parse_client_toml(&visitor_base("")).expect("基准 stcp visitor 应通过");
    parse_client_toml(
        "serverAddr = \"127.0.0.1\"\n[[visitors]]\nname = \"v\"\ntype = \"stcp\"\n\
         serverName = \"p\"\nsecretKey = \"k\"\nbindPort = -1\n",
    )
    .expect("bindPort=-1 应通过");
}

/// 官方 visitor 按类型 strict 解码 + `validateXTCPVisitorConfig`：
/// stcp / sudp 只认 base 字段；xtcp 才允许 protocol / fallback / natTraversal 等。
#[test]
fn visitor_按类型严格字段与_xtcp_protocol() {
    for (ty, field, extra) in [
        ("stcp", "protocol", "protocol = \"quic\"\n"),
        ("stcp", "fallbackTo", "fallbackTo = \"other\"\n"),
        ("stcp", "fallbackTimeoutMs", "fallbackTimeoutMs = 100\n"),
        ("stcp", "keepTunnelOpen", "keepTunnelOpen = true\n"),
        ("stcp", "maxRetriesAnHour", "maxRetriesAnHour = 8\n"),
        ("stcp", "minRetryInterval", "minRetryInterval = 90\n"),
        (
            "stcp",
            "natTraversal",
            "[visitors.natTraversal]\ndisableAssistedAddrs = true\n",
        ),
        ("sudp", "protocol", "protocol = \"quic\"\n"),
    ] {
        let text = format!(
            "serverAddr = \"127.0.0.1\"\n[[visitors]]\nname = \"v\"\ntype = \"{ty}\"\n\
             serverName = \"p\"\nsecretKey = \"k\"\nbindPort = 9001\n{extra}"
        );
        let e = parse_client_toml(&text)
            .expect_err(&format!("{ty} 用了 xtcp 私有字段应被拒：{extra}"))
            .to_string();
        assert!(e.contains("unknown field"), "{ty}/{field}: {e}");
        assert!(e.contains(field), "{ty}/{field}: {e}");
    }

    let xtcp = |extra: &str| {
        format!(
            "serverAddr = \"127.0.0.1\"\n[[visitors]]\nname = \"v\"\ntype = \"xtcp\"\n\
             serverName = \"p\"\nsecretKey = \"k\"\nbindPort = 9001\n{extra}"
        )
    };
    for ok in [
        "protocol = \"quic\"\n",
        "protocol = \"kcp\"\n",
        "protocol = \"\"\n",
        "fallbackTo = \"other\"\nfallbackTimeoutMs = 500\n",
        "keepTunnelOpen = true\nmaxRetriesAnHour = 8\nminRetryInterval = 90\n",
        "[visitors.natTraversal]\ndisableAssistedAddrs = true\n",
        "protocol = \"quic\"\nfallbackTo = \"other\"\n\
         [visitors.natTraversal]\ndisableAssistedAddrs = false\n",
    ] {
        let cfg = parse_client_toml(&xtcp(ok)).unwrap_or_else(|e| panic!("{ok}: {e:#}"));
        assert_eq!(cfg.visitors.len(), 1);
    }

    let e = parse_client_toml(&xtcp("protocol = \"bogus\"\n"))
        .expect_err("xtcp protocol 只认 kcp/quic")
        .to_string();
    assert!(e.contains("protocol should be kcp or quic"), "{e}");

    // 解码期 unknown field 在 enabled 过滤之前；取值校验在过滤之后。
    let e = parse_client_toml(
        "serverAddr = \"127.0.0.1\"\n[[visitors]]\nname = \"v\"\ntype = \"stcp\"\n\
         serverName = \"p\"\nsecretKey = \"k\"\nbindPort = 9001\nenabled = false\n\
         protocol = \"quic\"\n",
    )
    .expect_err("enabled=false 也不能绕过 strict 解码");
    assert!(e.to_string().contains("unknown field"), "{e}");

    let cfg = parse_client_toml(
        "serverAddr = \"127.0.0.1\"\n[[visitors]]\nname = \"v\"\ntype = \"xtcp\"\n\
         serverName = \"p\"\nsecretKey = \"k\"\nbindPort = 9001\nenabled = false\n\
         protocol = \"bogus\"\n",
    )
    .expect(
        "enabled=false 的非法 protocol 在过滤后被摘掉（官方 ValidateAllClientConfig 在过滤后）",
    );
    assert!(cfg.visitors.is_empty());
}

/// Round 24：xtcp visitor 调优字段不再「接受后丢弃」——解析后必须保留在
/// `VisitorConfig` 里，默认值与官方 `XTCPVisitorConfig.Complete()` 对齐
/// （protocol=quic、maxRetriesAnHour=8、minRetryInterval=90）。
#[test]
fn xtcp_visitor_tuning_fields_are_retained_with_official_defaults() {
    let cfg = parse_client_toml(
        r#"
serverAddr = "127.0.0.1"
[[visitors]]
name = "v"
type = "xtcp"
serverName = "p"
secretKey = "k"
bindPort = 9001
protocol = "kcp"
keepTunnelOpen = true
maxRetriesAnHour = 3
minRetryInterval = 120
[visitors.natTraversal]
disableAssistedAddrs = true
"#,
    )
    .expect("xtcp visitor 调优字段必须能解析");
    let v = &cfg.visitors[0];
    assert_eq!(v.protocol, "kcp");
    assert!(v.keep_tunnel_open, "keepTunnelOpen 必须保留");
    assert_eq!(v.max_retries_an_hour, 3, "maxRetriesAnHour 必须保留");
    assert_eq!(v.min_retry_interval, 120, "minRetryInterval 必须保留");
    assert!(
        v.nat_traversal.disable_assisted_addrs,
        "disableAssistedAddrs 必须保留"
    );
    assert_eq!(v.effective_max_retries_an_hour(), 3);
    assert_eq!(
        v.effective_min_retry_interval(),
        std::time::Duration::from_secs(120)
    );

    let defaults = parse_client_toml(
        r#"
serverAddr = "127.0.0.1"
[[visitors]]
name = "v"
type = "xtcp"
serverName = "p"
secretKey = "k"
bindPort = 9001
"#,
    )
    .expect("缺省调优字段的 xtcp visitor 必须能解析");
    let v = &defaults.visitors[0];
    assert!(!v.keep_tunnel_open);
    assert_eq!(v.max_retries_an_hour, 0);
    assert_eq!(v.min_retry_interval, 0);
    assert!(!v.nat_traversal.disable_assisted_addrs);
    assert_eq!(v.effective_max_retries_an_hour(), 8, "官方 Complete 默认 8");
    assert_eq!(
        v.effective_min_retry_interval(),
        std::time::Duration::from_secs(90),
        "官方 Complete 默认 90 秒"
    );

    // xtcp proxy 的 natTraversal 也要落到 ProxyConfig，供 provider 的
    // 官方 NatHole Prepare 读取。
    let proxy = parse_client_toml(
        r#"
serverAddr = "127.0.0.1"
[[proxies]]
name = "p"
type = "xtcp"
localPort = 22
secretKey = "k"
[proxies.natTraversal]
disableAssistedAddrs = true
"#,
    )
    .expect("xtcp proxy 的 natTraversal 必须能解析");
    assert!(proxy.proxies[0].nat_traversal.disable_assisted_addrs);
}

/// 官方 strict 解码：`requestHeaders` / `responseHeaders` 只有 http 有；
/// `natTraversal` 只有 xtcp 有（normalize 会提前搬走这些字段，故在 frp_config 拦）。
#[test]
fn proxy_按类型严格字段补齐() {
    let https_with_headers = r#"
serverAddr = "127.0.0.1"
[[proxies]]
name = "p"
type = "https"
localPort = 22
customDomains = ["a.example.com"]
requestHeaders.set.x = "y"
"#;
    let e = parse_client_toml(https_with_headers)
        .expect_err("https 不接受 requestHeaders")
        .to_string();
    assert!(
        e.contains("unknown field") && e.contains("requestHeaders"),
        "{e}"
    );

    let tcp_with_headers = r#"
serverAddr = "127.0.0.1"
[[proxies]]
name = "p"
type = "tcp"
localPort = 22
remotePort = 6000
responseHeaders.set.x = "y"
"#;
    let e = parse_client_toml(tcp_with_headers)
        .expect_err("tcp 不接受 responseHeaders")
        .to_string();
    assert!(
        e.contains("unknown field") && e.contains("responseHeaders"),
        "{e}"
    );

    // http 的 requestHeaders / responseHeaders 是官方合法字段（FrpX 解析接受、
    // 暂未实现具体头改写）。
    parse_client_toml(
        r#"
serverAddr = "127.0.0.1"
[[proxies]]
name = "p"
type = "http"
localPort = 8080
customDomains = ["a.example.com"]
requestHeaders.set.x = "y"
responseHeaders.set.x = "y"
"#,
    )
    .expect("http 的 requestHeaders/responseHeaders 应接受");

    for (ty, extra) in [
        (
            "tcp",
            "[proxies.natTraversal]\ndisableAssistedAddrs = true\n",
        ),
        (
            "stcp",
            "[proxies.natTraversal]\ndisableAssistedAddrs = true\n",
        ),
    ] {
        let text = format!(
            "serverAddr = \"127.0.0.1\"\n[[proxies]]\nname = \"p\"\ntype = \"{ty}\"\n\
             localPort = 22\nremotePort = 6000\nsecretKey = \"k\"\n{extra}"
        );
        let e = parse_client_toml(&text)
            .expect_err(&format!("{ty} 不接受 natTraversal"))
            .to_string();
        assert!(
            e.contains("unknown field") && e.contains("natTraversal"),
            "{ty}: {e}"
        );
    }
    parse_client_toml(
        r#"
serverAddr = "127.0.0.1"
[[proxies]]
name = "p"
type = "xtcp"
localPort = 22
secretKey = "k"
[proxies.natTraversal]
disableAssistedAddrs = true
"#,
    )
    .expect("xtcp 的 natTraversal 应接受");

    // enabled=false 的代理同样要过 strict 解码（官方 decode 在过滤之前）。
    let e = parse_client_toml(
        r#"
serverAddr = "127.0.0.1"
[[proxies]]
name = "p"
type = "https"
localPort = 22
customDomains = ["a.example.com"]
enabled = false
requestHeaders.set.x = "y"
"#,
    )
    .expect_err("enabled=false 不能绕过 strict 解码")
    .to_string();
    assert!(
        e.contains("unknown field") && e.contains("requestHeaders"),
        "{e}"
    );
}

/// 官方 `ValidateClientPluginOptions`：几类桥接/文件插件缺必填项要在 verify 报错；
/// 官方没有必填项的插件（http_proxy / socks5 / http2http / virtual_net）不得误伤。
#[test]
fn plugin_必填项按官方校验() {
    let proxy = |plugin: &str, extra: &str| {
        format!(
            "serverAddr = \"127.0.0.1\"\n[[proxies]]\nname = \"p\"\ntype = \"tcp\"\n\
             localPort = 22\nremotePort = 6000\n[proxies.plugin]\ntype = \"{plugin}\"\n{extra}"
        )
    };
    for (plugin, needle, extra) in [
        (
            "http2https",
            "localAddr is required",
            "localAddr = \"127.0.0.1:80\"\n",
        ),
        (
            "https2http",
            "localAddr is required",
            "localAddr = \"127.0.0.1:80\"\n",
        ),
        (
            "https2https",
            "localAddr is required",
            "localAddr = \"127.0.0.1:80\"\n",
        ),
        (
            "tls2raw",
            "localAddr is required",
            "localAddr = \"127.0.0.1:80\"\n",
        ),
        (
            "static_file",
            "localPath is required",
            "localPath = \"./public\"\n",
        ),
        (
            "unix_domain_socket",
            "unixPath is required",
            "unixPath = \"/tmp/x.sock\"\n",
        ),
    ] {
        let e = parse_client_toml(&proxy(plugin, ""))
            .expect_err(&format!("{plugin} 缺必填项应被拒"))
            .to_string();
        assert!(e.contains(needle), "{plugin}: {e}");
        assert!(e.contains(&format!("plugin {plugin}:")), "{plugin}: {e}");
        parse_client_toml(&proxy(plugin, extra))
            .unwrap_or_else(|e| panic!("{plugin} 补齐后应通过：{e:#}"));
    }

    for plugin in ["http_proxy", "socks5", "http2http"] {
        parse_client_toml(&proxy(plugin, ""))
            .unwrap_or_else(|e| panic!("{plugin} 官方无必填项：{e:#}"));
    }
    parse_client_toml(
        "serverAddr = \"127.0.0.1\"\n[[proxies]]\nname = \"p\"\ntype = \"stcp\"\n\
         localPort = 22\nsecretKey = \"k\"\n[proxies.plugin]\ntype = \"virtual_net\"\n",
    )
    .expect("virtual_net 插件官方不要求 localAddr");
}

/// Round 27：`--strict-config=false` 对带 `deny_unknown_fields` 的官方结构
/// 也必须真的忽略未知字段；strict=true 仍必须拒绝。
#[test]
fn strict_false_ignores_unknown_fields_in_deny_structs() {
    let client_cases: &[(&str, &str)] = &[
        (
            "auth",
            "serverAddr = \"127.0.0.1\"\n[auth]\ntoken = \"x\"\nbogus = 1\n",
        ),
        (
            "auth.oidc",
            "serverAddr = \"127.0.0.1\"\n[auth.oidc]\nbogus = 1\n",
        ),
        (
            "auth.tokenSource.file",
            "serverAddr = \"127.0.0.1\"\n[auth.tokenSource]\ntype = \"file\"\n\
             [auth.tokenSource.file]\npath = \"x\"\nbogus = 1\n",
        ),
        (
            "auth.oidc.tokenSource.file",
            "serverAddr = \"127.0.0.1\"\n[auth.oidc.tokenSource]\ntype = \"file\"\n\
             [auth.oidc.tokenSource.file]\npath = \"x\"\nbogus = 1\n",
        ),
        (
            "virtualNet",
            "serverAddr = \"127.0.0.1\"\n[virtualNet]\nbogus = 1\n",
        ),
        (
            "transport.websocket",
            "serverAddr = \"127.0.0.1\"\n[transport]\nprotocol = \"tcp\"\n\
             [transport.websocket]\nbogus = 1\n",
        ),
        (
            "websocket",
            "serverAddr = \"127.0.0.1\"\n[websocket]\nbogus = 1\n",
        ),
        (
            "transport.httpUpgrade",
            "serverAddr = \"127.0.0.1\"\n[transport]\nprotocol = \"tcp\"\n\
             [transport.httpUpgrade]\nbogus = 1\n",
        ),
        (
            "httpUpgrade",
            "serverAddr = \"127.0.0.1\"\n[httpUpgrade]\nbogus = 1\n",
        ),
    ];
    for (name, raw) in client_cases {
        parse_client_with_strict(raw, false)
            .unwrap_or_else(|e| panic!("client {name}: 非严格模式应忽略未知字段：{e:#}"));
        let err = parse_client_with_strict(raw, true)
            .expect_err(&format!("client {name}: 严格模式应拒绝未知字段"))
            .to_string();
        assert!(
            err.contains("bogus"),
            "client {name}: 错误应点名 bogus：{err}"
        );
    }

    let server_cases: &[(&str, &str)] = &[
        (
            "auth",
            "bindPort = 7000\n[auth]\ntoken = \"x\"\nbogus = 1\n",
        ),
        ("auth.oidc", "bindPort = 7000\n[auth.oidc]\nbogus = 1\n"),
        (
            "auth.tokenSource.file",
            "bindPort = 7000\n[auth.tokenSource]\ntype = \"file\"\n\
             [auth.tokenSource.file]\npath = \"x\"\nbogus = 1\n",
        ),
        (
            "httpSys",
            "bindPort = 7000\n[httpSys]\nenable = false\nbogus = 1\n",
        ),
        (
            "transport.websocket",
            "bindPort = 7000\n[transport]\n[transport.websocket]\nbogus = 1\n",
        ),
        (
            "transport.httpUpgrade",
            "bindPort = 7000\n[transport]\n[transport.httpUpgrade]\nbogus = 1\n",
        ),
        ("httpUpgrade", "bindPort = 7000\n[httpUpgrade]\nbogus = 1\n"),
    ];
    for (name, raw) in server_cases {
        parse_server_with_strict(raw, false)
            .unwrap_or_else(|e| panic!("server {name}: 非严格模式应忽略未知字段：{e:#}"));
        let err = parse_server_with_strict(raw, true)
            .expect_err(&format!("server {name}: 严格模式应拒绝未知字段"))
            .to_string();
        assert!(
            err.contains("bogus"),
            "server {name}: 错误应点名 bogus：{err}"
        );
    }
}

/// 官方 `ClientCommonConfig.Complete()` 把空 `natHoleStunServer` 补成
/// `stun.easyvoip.com:3478`；不补会导致 xtcp 对官方 frps 时缺少映射地址。
#[test]
fn nat_hole_stun_server_默认值对齐官方() {
    const DEFAULT: &str = "stun.easyvoip.com:3478";
    assert_eq!(ClientConfig::default().nat_hole_stun_server, DEFAULT);

    let cfg = parse_client("serverAddr = \"127.0.0.1\"\n").expect("缺省配置应解析");
    assert_eq!(cfg.nat_hole_stun_server, DEFAULT);

    let cfg = parse_client("serverAddr = \"127.0.0.1\"\nnatHoleStunServer = \"\"\n")
        .expect("显式空串应解析");
    assert_eq!(
        cfg.nat_hole_stun_server, DEFAULT,
        "空串按官方 Complete 回落默认"
    );

    let cfg =
        parse_client("serverAddr = \"127.0.0.1\"\nnatHoleStunServer = \"stun.example:3478\"\n")
            .expect("自定义 STUN 应解析");
    assert_eq!(cfg.nat_hole_stun_server, "stun.example:3478");
}

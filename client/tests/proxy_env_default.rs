//! F5：`transport.proxyURL` 留空时按官方 `ClientTransportConfig.Complete()`
//! 回落到环境变量 `http_proxy`（`util.EmptyOr(c.ProxyURL, os.Getenv("http_proxy"))`）。
//! 放在独立测试二进制里，避免进程级环境变量影响其它测试。

use frpx_common::config::parse_client_toml;

#[test]
fn proxy_url_defaults_to_http_proxy_env_and_explicit_value_wins() {
    std::env::set_var("http_proxy", "http://127.0.0.1:3128");

    let cfg = parse_client_toml("serverAddr = \"127.0.0.1\"\n").expect("解析");
    assert_eq!(
        cfg.proxy_url, "http://127.0.0.1:3128",
        "未配 proxyURL 时应回落 http_proxy 环境变量（官方 Complete 语义）"
    );

    let cfg = parse_client_toml(
        "serverAddr = \"127.0.0.1\"\ntransport.proxyURL = \"socks5://127.0.0.1:1080\"\n",
    )
    .expect("解析");
    assert_eq!(
        cfg.proxy_url, "socks5://127.0.0.1:1080",
        "显式 proxyURL 优先于环境变量"
    );

    // 空环境变量 = 直连。
    std::env::set_var("http_proxy", "   ");
    let cfg = parse_client_toml("serverAddr = \"127.0.0.1\"\n").expect("解析");
    assert_eq!(cfg.proxy_url, "");
}

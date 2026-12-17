//! `metricsServer` 在 frpc 侧只暴露运行时指标（没有代理/流量业务指标）。
//!
//! Rust 与 Go 的运行时不同，但保留官方客户端测试会检查的 `go_goroutines`
//! 与 `go_info` 名称，方便现有 Prometheus 查询继续工作；同时附带 NFRp 自身
//! 的构建与启动时间指标。数值是当前进程的近似值，不伪造代理数据。

use std::sync::OnceLock;
use std::time::{SystemTime, UNIX_EPOCH};

static STARTED_UNIX: OnceLock<u64> = OnceLock::new();

pub fn render() -> String {
    let started = *STARTED_UNIX.get_or_init(|| {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    });
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(started);
    let threads = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1);
    format!(
        "# HELP go_goroutines Number of goroutines that currently exist (Rust runtime approximation).\n\
         # TYPE go_goroutines gauge\n\
         go_goroutines {threads}\n\
         # HELP go_info Information about the runtime environment.\n\
         # TYPE go_info gauge\n\
         go_info{{version=\"{}\"}} 1\n\
         # HELP process_start_time_seconds Start time of the process since unix epoch in seconds.\n\
         # TYPE process_start_time_seconds gauge\n\
         process_start_time_seconds {started}\n\
         # HELP nfrpclient_uptime_seconds Process uptime in seconds.\n\
         # TYPE nfrpclient_uptime_seconds gauge\n\
         nfrpclient_uptime_seconds {}\n\
         # HELP nfrpclient_build_info NFRp client build information.\n\
         # TYPE nfrpclient_build_info gauge\n\
         nfrpclient_build_info{{version=\"{}\"}} 1\n",
        format_args!("rust-nfrp-{}", env!("CARGO_PKG_VERSION")),
        now.saturating_sub(started),
        env!("CARGO_PKG_VERSION"),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exposes_official_client_metric_names_without_frp_business_metrics() {
        let s = render();
        assert!(s.contains("go_goroutines "), "{s}");
        assert!(s.contains("go_info{"), "{s}");
        assert!(!s.contains("frp_"), "{s}");
        assert!(s
            .lines()
            .any(|l| l.starts_with("# TYPE go_goroutines gauge")));
    }
}

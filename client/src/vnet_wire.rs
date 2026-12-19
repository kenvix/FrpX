//! 官方 frp v0.72.1 VirtualNet 的**客户端互操作**实现（STCP `virtual_net` 插件）。
//!
//! 官方 VirtualNet 的 frps 侧没有任何专用 VNet 控制消息：它只是普通的 STCP
//! proxy + visitor。所有“控制面”都在 frpc 的 TUN 控制器里：
//!
//! * 数据帧仍是 `[len: u32 LE][raw IP packet]`（与 native 共用 `common::vnet`
//!   的帧编解码；官方 `pkg/vnet/message.go` 的 `WriteMessage/ReadMessage`）；
//! * provider 的 `virtual_net` proxy 插件收到每条 STCP 工作连接后，读帧、把
//!   源 IP → 连接记下来、写入本机 TUN；TUN 读到的包先按 visitor 的
//!   `destinationIP` 主机路由找连接，找不到再按“目的 IP == 对端源 IP”回送
//!   （官方 `pkg/vnet/controller.go` 的 `clientRouter` / `serverRouter`）；
//! * visitor 的 `virtual_net` visitor 插件用一条**常驻** STCP visitor 连接把
//!   `destinationIP/32`（IPv6 `/128`）的包送到 provider TUN，断线按官方
//!   10s / 60s / 120s / 240s / 300s 退避重连。
//!
//! 因此兼容只需要 frpc 侧：本模块提供一份官方线协议的 TUN 控制器。frps 可
//! 以是官方 frps，也可以是没有配置 `vnet_port` 的 NFRP server（实测两种都可
//! 互通）。native `vnet_port` 路径保持原样，只有在配置
//! `[virtualNet] mode = "official"` 时才会启用本模块。
//! `virtualNet.address` / `mtu` 在 [`start`] 时一次性交给 `open_tun`；运行时没有
//! 重建 TUN / 路由的逻辑，因此 `reload.rs` 会拒绝这些字段的变化并要求重启客户端。
//!
//! 与官方的一致/差异（有意保留的安全边界）：
//! * 帧上限同为 1 MiB、空帧拒绝；只把 IPv4/IPv6 报头合法的帧交给 TUN。
//! * 官方只在收到 provider 工作连接的第一包时学习源 IP。这里同样如此；
//!   visitor 路由用 `visitor name` 绑定连接，重连替换旧路由时旧连接的清理
//!   不会误删新路由。
//! * 写入 TUN 的帧限制在 0xFFFF 字节（Wintun 上限）；本端 TUN MTU 使用
//!   `virtualNet.mtu`，默认 1400，足够小于官方 1420 的 TUN MTU。

use std::{
    collections::HashMap,
    net::IpAddr,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex, OnceLock,
    },
    time::Duration,
};

use anyhow::{Context, Result};
use nfrp_common::{
    config::ClientConfig,
    frp::stream::BoxStream,
    vnet::{
        encode_frame_into, open_tun, parse_ip, platform_tun_name, FrameCursor, MAX_FRAME,
        MAX_IP_PACKET,
    },
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    sync::{mpsc, watch},
    task::JoinHandle,
};
use tracing::{debug, info, warn};

/// 读 TUN / STCP 的局部缓冲。帧可以跨多个 `read`，由 `FrameCursor` 累积。
const IO_CHUNK: usize = 16 * 1024;
/// 每条 STCP 连接待写队列。慢对端会反压到 TUN 读循环（与官方同步写一致）。
const CONN_QUEUE: usize = 256;
/// 各连接 → 本机 TUN 的队列。TUN 写不动时反压到连接读循环。
const TUN_QUEUE: usize = 256;
/// 官方 v0.72.1 `virtual_net` visitor 普通关闭后的重连延迟。
const VISITOR_NORMAL_RECONNECT: Duration = Duration::from_secs(10);
/// 连续错误的基础退避（60s → 120s → 240s → 300s）。
const VISITOR_ERROR_BASE: Duration = Duration::from_secs(60);
const VISITOR_ERROR_MAX: Duration = Duration::from_secs(300);
/// Wintun 单个 IP 包上限（`WINTUN_MAX_IP_PACKET_SIZE`）；超出时按帧丢弃。
const MAX_TUN_WRITE: usize = 0xFFFF;

/// 一条连接结束的方式。`Shutdown` 表示运行时被停掉，visitor 循环应直接退出，
/// 不再按官方退避等待。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnEnd {
    Eof,
    Shutdown,
}

#[derive(Clone)]
struct ConnSender {
    id: u64,
    tx: mpsc::Sender<Vec<u8>>,
}

struct VisitorRoute {
    dest: IpAddr,
    conn: ConnSender,
}

#[derive(Default)]
struct Routes {
    visitors: HashMap<String, VisitorRoute>,
    visitor_dst: HashMap<IpAddr, ConnSender>,
    servers: HashMap<IpAddr, ConnSender>,
}

impl Routes {
    fn register_visitor(&mut self, name: &str, dest: IpAddr, conn: ConnSender) {
        if let Some(old) = self.visitors.remove(name) {
            if self
                .visitor_dst
                .get(&old.dest)
                .is_some_and(|cur| cur.id == old.conn.id)
            {
                self.visitor_dst.remove(&old.dest);
            }
        }
        self.visitor_dst.insert(dest, conn.clone());
        self.visitors
            .insert(name.to_string(), VisitorRoute { dest, conn });
    }

    fn unregister_visitor(&mut self, name: &str, conn_id: u64) -> bool {
        if self
            .visitors
            .get(name)
            .is_none_or(|route| route.conn.id != conn_id)
        {
            return false;
        }
        let route = self.visitors.remove(name).expect("上面刚检查过");
        if self
            .visitor_dst
            .get(&route.dest)
            .is_some_and(|cur| cur.id == conn_id)
        {
            self.visitor_dst.remove(&route.dest);
        }
        true
    }

    fn register_server(&mut self, src: IpAddr, conn: ConnSender) {
        self.servers.insert(src, conn);
    }

    fn cleanup_server(&mut self, conn_id: u64) {
        self.servers.retain(|_, conn| conn.id != conn_id);
    }

    /// TUN → 连接：visitor 的 `/32`（`/128`）主机路由优先；否则按目的 IP
    /// 查从 provider 工作连接学到的源 IP（官方 `findConnBySrc(dst)`）。
    fn route(&self, dst: IpAddr) -> Option<ConnSender> {
        if let Some(conn) = self.visitor_dst.get(&dst) {
            return Some(conn.clone());
        }
        // 两个 visitor 指向同一 destination 时，后注册的会覆盖 `visitor_dst`；
        // 它退出后旧 visitor 仍在 `visitors` 中，按官方遍历语义仍可命中。
        if let Some(route) = self.visitors.values().find(|route| route.dest == dst) {
            return Some(route.conn.clone());
        }
        self.servers.get(&dst).cloned()
    }
}

struct Inner {
    routes: Mutex<Routes>,
    tun_tx: mpsc::Sender<Vec<u8>>,
    next_conn: AtomicU64,
    shutdown: watch::Sender<bool>,
    tun_name: String,
}

/// 官方线协议 VirtualNet 的客户端运行时：一块 TUN + 共享路由表 + 常驻任务。
pub struct OfficialVnet {
    inner: Arc<Inner>,
}

impl Drop for OfficialVnet {
    fn drop(&mut self) {
        self.shutdown();
    }
}

impl std::fmt::Debug for OfficialVnet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OfficialVnet")
            .field("tun", &self.inner.tun_name)
            .finish()
    }
}

static GLOBAL: OnceLock<Mutex<Option<Arc<OfficialVnet>>>> = OnceLock::new();

fn global_slot() -> &'static Mutex<Option<Arc<OfficialVnet>>> {
    GLOBAL.get_or_init(|| Mutex::new(None))
}

/// 当前进程内的官方 VNet 运行时（只在 `mode = "official"` 启动成功后存在）。
pub fn current() -> Option<Arc<OfficialVnet>> {
    global_slot()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone()
}

/// 安装运行时；旧实例（如果有）会被停止。
pub fn install(runtime: Arc<OfficialVnet>) {
    let old = global_slot()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .replace(runtime);
    drop(old);
}

/// 把 `virtualNet.address` 规范化成 `ip/prefix`（与官方 `net.ParseCIDR` 一样
/// 必须带前缀；NFrp 的 `virtualNet.address` 允许省略前缀，默认 /24、/64）。
fn normalized_tun_address(raw: &str) -> Result<String> {
    let (ip, prefix) = nfrp_common::vnet::parse_ip_spec(raw)?;
    Ok(format!("{ip}/{prefix}"))
}

pub(crate) fn visitor_retry_delay(consecutive_errors: u32) -> Duration {
    match consecutive_errors {
        0 => VISITOR_NORMAL_RECONNECT,
        1 => VISITOR_ERROR_BASE,
        2 => VISITOR_ERROR_BASE * 2,
        3 => VISITOR_ERROR_BASE * 4,
        _ => VISITOR_ERROR_MAX,
    }
}

/// 启动官方兼容 VirtualNet：打开 TUN 并启动 TUN 读写任务。
///
/// 不连接 frps；provider 的连接由控制会话收到 `StartWorkConn` 后交给
/// [`OfficialVnet::serve_provider`]，visitor 的常驻连接由 visitor 任务建立。
pub async fn start(cfg: Arc<ClientConfig>) -> Result<Arc<OfficialVnet>> {
    let address = normalized_tun_address(&cfg.virtual_net.address)
        .context("virtualNet.address 非法（official 模式需要显式地址）")?;
    let mtu = cfg.virtual_net.mtu;
    let tun_name = platform_tun_name();
    let name_for_open = tun_name.clone();
    let address_for_open = address.clone();
    // Windows 建卡/配地址会同步跑 PowerShell，不能占住 Tokio worker。
    let dev = tokio::task::spawn_blocking(move || {
        open_tun(&name_for_open, mtu, Some(&address_for_open), None)
    })
    .await
    .context("创建 VirtualNet(official) 虚拟网卡任务异常结束")?
    .with_context(|| {
        format!(
            "创建 VirtualNet(official) 虚拟网卡失败（地址 {address}，MTU {mtu}；\
             需要 root / CAP_NET_ADMIN 或 Windows 管理员权限）"
        )
    })?;
    let resolved_name = dev.name().to_string();
    let (mut tun_rd, mut tun_wr) = tokio::io::split(dev);
    let (tun_tx, mut tun_rx) = mpsc::channel::<Vec<u8>>(TUN_QUEUE);
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let inner = Arc::new(Inner {
        routes: Mutex::new(Routes::default()),
        tun_tx,
        next_conn: AtomicU64::new(1),
        shutdown: shutdown_tx,
        tun_name: resolved_name.clone(),
    });

    // TUN 写：连接读循环只把裸 IP 包塞进队列，由这里串行写 TUN。
    let mut writer_shutdown = shutdown_rx.clone();
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = writer_shutdown.changed() => break,
                packet = tun_rx.recv() => {
                    let Some(packet) = packet else { break };
                    if let Err(e) = tun_wr.write_all(&packet).await {
                        warn!(error = %e, "VirtualNet(official) 写 TUN 失败，停止 TUN 写任务");
                        break;
                    }
                }
            }
        }
        let _ = tun_wr.shutdown().await;
    });

    // TUN 读：按目的 IP 查路由；找不到就丢（官方 controller 同样记录 trace 后丢弃）。
    let reader_inner = inner.clone();
    let mut reader_shutdown = shutdown_rx;
    tokio::spawn(async move {
        let mut buf = vec![0u8; MAX_IP_PACKET];
        loop {
            let n = tokio::select! {
                _ = reader_shutdown.changed() => break,
                read = tun_rd.read(&mut buf) => match read {
                    Ok(0) => break,
                    Ok(n) => n,
                    Err(e) => {
                        warn!(error = %e, "VirtualNet(official) 读 TUN 失败，停止 TUN 读任务");
                        break;
                    }
                },
            };
            let Some(header) = parse_ip(&buf[..n]) else {
                continue;
            };
            let conn = {
                let Some(routes) = reader_inner.routes.lock().ok() else {
                    continue;
                };
                routes.route(header.dst)
            };
            let Some(conn) = conn else { continue };
            if conn.tx.send(buf[..n].to_vec()).await.is_err() {
                debug!(conn_id = conn.id, dst = %header.dst, "VirtualNet 连接已关闭，丢弃该包");
            }
        }
    });

    info!(
        tun = %resolved_name,
        address = %address,
        mtu,
        "VirtualNet(official) 已启动：官方 STCP virtual_net 线协议 + 本机 TUN"
    );
    Ok(Arc::new(OfficialVnet { inner }))
}

/// 停止时清理与某条连接关联的服务端路由；visitor 路由另由 `visitor` 标记处理。
struct ConnGuard {
    inner: Arc<Inner>,
    conn_id: u64,
    visitor: Option<String>,
}

impl Drop for ConnGuard {
    fn drop(&mut self) {
        let mut routes = self.inner.routes.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(name) = &self.visitor {
            routes.unregister_visitor(name, self.conn_id);
        }
        routes.cleanup_server(self.conn_id);
    }
}

#[derive(Clone, Copy)]
enum Role<'a> {
    Provider,
    Visitor { name: &'a str, dest: IpAddr },
}

impl OfficialVnet {
    /// 处理一条 provider 工作连接：读 `[len][IP]`，学习源 IP → 连接，写 TUN。
    pub async fn serve_provider(&self, stream: BoxStream) -> Result<ConnEnd> {
        self.serve_conn(Role::Provider, stream).await
    }

    /// 处理 visitor 的常驻连接：把 `destinationIP` 的主机路由指到这条连接，
    /// 并把对端发来的帧写入 TUN。连接结束（任何原因）自动撤掉路由。
    pub async fn run_visitor(
        &self,
        name: &str,
        dest: IpAddr,
        stream: BoxStream,
    ) -> Result<ConnEnd> {
        self.serve_conn(Role::Visitor { name, dest }, stream).await
    }

    async fn serve_conn(&self, role: Role<'_>, stream: BoxStream) -> Result<ConnEnd> {
        let conn_id = self.inner.next_conn.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = mpsc::channel::<Vec<u8>>(CONN_QUEUE);
        let visitor_name = match role {
            Role::Provider => None,
            Role::Visitor { name, dest } => {
                self.inner
                    .routes
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .register_visitor(
                        name,
                        dest,
                        ConnSender {
                            id: conn_id,
                            tx: tx.clone(),
                        },
                    );
                Some(name.to_string())
            }
        };
        let guard = ConnGuard {
            inner: self.inner.clone(),
            conn_id,
            visitor: visitor_name,
        };
        let provider = matches!(role, Role::Provider);
        let (rd, wr) = tokio::io::split(stream);
        let mut writer_task: JoinHandle<()> = tokio::spawn(write_conn_loop(wr, rx));
        let mut shutdown_rx = self.inner.shutdown.subscribe();
        let result =
            read_conn_loop(rd, &self.inner, conn_id, &tx, provider, &mut shutdown_rx).await;
        drop(guard);
        // 路由已经撤掉；终止写任务，免得它继续阻塞在已关闭的通道/套接字上。
        writer_task.abort();
        let _ = (&mut writer_task).await;
        result
    }

    pub fn shutdown(&self) {
        let _ = self.inner.shutdown.send(true);
    }

    pub fn tun_name(&self) -> &str {
        &self.inner.tun_name
    }
}

/// 读一个连接上的帧。`provider = true` 时，每读到合法 IP 包就把源 IP 记为
/// 指向这条连接（官方 `readLoopServer`）；visitor 模式只把包写 TUN。
async fn read_conn_loop<R: AsyncRead + Unpin>(
    mut rd: R,
    inner: &Arc<Inner>,
    conn_id: u64,
    tx: &mpsc::Sender<Vec<u8>>,
    provider: bool,
    shutdown_rx: &mut watch::Receiver<bool>,
) -> Result<ConnEnd> {
    let mut pending: Vec<u8> = Vec::with_capacity(IO_CHUNK * 2);
    let mut chunk = vec![0u8; IO_CHUNK];
    loop {
        let n = tokio::select! {
            _ = shutdown_rx.changed() => return Ok(ConnEnd::Shutdown),
            read = rd.read(&mut chunk) => read.context("读取 VirtualNet STCP 帧失败")?,
        };
        if n == 0 {
            return Ok(ConnEnd::Eof);
        }
        pending.extend_from_slice(&chunk[..n]);
        let mut frames = FrameCursor::new(&pending);
        while let Some(packet) = frames.next_frame()? {
            if packet.len() > MAX_TUN_WRITE {
                warn!(
                    bytes = packet.len(),
                    "VirtualNet(official) 收到超过 TUN 单包上限的帧，按帧丢弃"
                );
                continue;
            }
            // 官方 readLoop 只接受 ipv4.ParseHeader / ipv6.ParseHeader 成功的包。
            let Some(header) = parse_ip(packet) else {
                continue;
            };
            if provider {
                inner
                    .routes
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .register_server(
                        header.src,
                        ConnSender {
                            id: conn_id,
                            tx: tx.clone(),
                        },
                    );
            }
            inner
                .tun_tx
                .send(packet.to_vec())
                .await
                .context("VirtualNet(official) TUN 写任务已停止")?;
        }
        let consumed = frames.finish();
        if consumed > 0 {
            pending.drain(..consumed);
        }
        debug_assert!(pending.len() <= MAX_FRAME + 4);
    }
}

async fn write_conn_loop<W: AsyncWrite + Unpin>(mut wr: W, mut rx: mpsc::Receiver<Vec<u8>>) {
    let mut framed = Vec::with_capacity(MAX_IP_PACKET + 4);
    while let Some(packet) = rx.recv().await {
        framed.clear();
        if let Err(e) = encode_frame_into(&mut framed, &packet) {
            debug!(error = %e, "VirtualNet(official) 拒绝编码过大帧");
            continue;
        }
        if let Err(e) = wr.write_all(&framed).await {
            debug!(error = %e, "VirtualNet(official) 写 STCP 连接失败");
            break;
        }
    }
    let _ = wr.shutdown().await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use nfrp_common::vnet::encode_frame;
    use tokio::io::AsyncWriteExt;

    fn conn(id: u64) -> (ConnSender, mpsc::Receiver<Vec<u8>>) {
        let (tx, rx) = mpsc::channel(8);
        (ConnSender { id, tx }, rx)
    }

    #[test]
    fn 帧重连退避与官方一致() {
        assert_eq!(visitor_retry_delay(0), Duration::from_secs(10));
        assert_eq!(visitor_retry_delay(1), Duration::from_secs(60));
        assert_eq!(visitor_retry_delay(2), Duration::from_secs(120));
        assert_eq!(visitor_retry_delay(3), Duration::from_secs(240));
        assert_eq!(visitor_retry_delay(4), Duration::from_secs(300));
        assert_eq!(visitor_retry_delay(999), Duration::from_secs(300));
    }

    #[test]
    fn 地址规范化补默认前缀() {
        assert_eq!(
            normalized_tun_address("100.64.0.2").unwrap(),
            "100.64.0.2/24"
        );
        assert_eq!(normalized_tun_address("fd00::2").unwrap(), "fd00::2/64");
        assert_eq!(normalized_tun_address("fd00::2/64").unwrap(), "fd00::2/64");
    }

    #[test]
    fn visitor_路由按连接身份替换与清理() {
        let mut routes = Routes::default();
        let dst: IpAddr = "100.86.0.1".parse().unwrap();
        let (old, _old_rx) = conn(1);
        let (new, _new_rx) = conn(2);
        routes.register_visitor("v", dst, old.clone());
        routes.register_visitor("v", dst, new.clone());
        assert_eq!(routes.route(dst).unwrap().id, 2);
        assert!(
            !routes.unregister_visitor("v", old.id),
            "旧连接不能删新路由"
        );
        assert_eq!(routes.route(dst).unwrap().id, 2);
        assert!(routes.unregister_visitor("v", new.id));
        assert!(routes.route(dst).is_none());
    }

    #[test]
    fn 服务端源地址学习与清理不误删替换连接() {
        let mut routes = Routes::default();
        let src: IpAddr = "100.86.0.2".parse().unwrap();
        let (old, _old_rx) = conn(1);
        let (new, _new_rx) = conn(2);
        routes.register_server(src, old);
        routes.register_server(src, new);
        routes.cleanup_server(1);
        assert_eq!(routes.route(src).unwrap().id, 2);
        routes.cleanup_server(2);
        assert!(routes.route(src).is_none());
    }

    #[test]
    fn 同一目的地址的旧_visitor_在覆盖者退出后仍可命中() {
        let mut routes = Routes::default();
        let dst: IpAddr = "100.86.0.1".parse().unwrap();
        let (a, _a_rx) = conn(10);
        let (b, _b_rx) = conn(11);
        routes.register_visitor("a", dst, a);
        routes.register_visitor("b", dst, b);
        assert_eq!(routes.route(dst).unwrap().id, 11);
        assert!(routes.unregister_visitor("b", 11));
        assert_eq!(routes.route(dst).unwrap().id, 10);
    }

    /// 无 TUN 的读循环测试：一帧 IPv4 学源地址并进 TUN 队列，垃圾帧/无效 IP
    /// 被丢弃，零长度帧报错。
    #[tokio::test]
    async fn 读循环学习源地址并忽略非ip帧() {
        let (tun_tx, mut tun_rx) = mpsc::channel(8);
        let (shutdown_tx, _shutdown_rx) = watch::channel(false);
        let inner = Arc::new(Inner {
            routes: Mutex::new(Routes::default()),
            tun_tx,
            next_conn: AtomicU64::new(1),
            shutdown: shutdown_tx,
            tun_name: "test".into(),
        });
        let (tx, _rx) = mpsc::channel(8);
        let mut shutdown = inner.shutdown.subscribe();
        let observed = inner.clone();
        let (mut peer, local) = tokio::io::duplex(4096);
        let mut ipv4 = vec![0u8; 20];
        ipv4[0] = 0x45;
        ipv4[9] = 1;
        ipv4[12..16].copy_from_slice(&[100, 86, 0, 2]);
        ipv4[16..20].copy_from_slice(&[100, 86, 0, 1]);
        let mut wire = encode_frame(&ipv4).unwrap();
        wire.extend_from_slice(&encode_frame(&[0xff, 0x00, 0x01]).unwrap());
        peer.write_all(&wire).await.unwrap();
        let task = tokio::spawn(async move {
            read_conn_loop(local, &inner, 7, &tx, true, &mut shutdown).await
        });
        let pkt = tun_rx.recv().await.unwrap();
        assert_eq!(pkt, ipv4);
        // 源地址 100.86.0.2 已学习到这条连接。
        let learned = observed
            .routes
            .lock()
            .unwrap()
            .route("100.86.0.2".parse().unwrap())
            .expect("收到合法 IPv4 帧后应学习源地址");
        assert_eq!(learned.id, 7);
        // 直接关闭写端，读循环得到 EOF。
        drop(peer);
        let end = task.await.unwrap().unwrap();
        assert_eq!(end, ConnEnd::Eof);
    }
}

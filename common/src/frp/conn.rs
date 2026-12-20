//! frp 连接：帧读写、明密文阶段切换、两套线协议（v1 / v2）的握手流程。
//!
//! 同一个 [`FrpConn`] 同时支持 v1 与 v2 —— 两者的差别被收敛成三件事：
//!
//! | | v1 | v2 |
//! |---|---|---|
//! | 外层容器 | `[类型字节][i64 长度][JSON]` | `[u16 类型号][JSON]` 装进帧 |
//! | 登录前 | 什么都不发，直接发 Login | 先发魔术字 + ClientHello，收 ServerHello |
//! | 登录后加密 | AES-128-CFB 流密码 | AES-256-GCM AEAD 帧流 |
//!
//! 消息体本身两套协议完全一样，由 [`super::msg::FrpMessage::encode_body`] 产出。
//!
//! # 服务端自动探测
//!
//! 与官方 frps 的 `wire.CheckMagic` 行为一致：先读 8 字节，等于 v2 魔术字就
//! 走 v2，否则把这 8 字节**回填**当 v1 的消息前缀 —— 所以同一个端口能同时
//! 服务两套协议的客户端，不需要任何配置。

use super::stream::BoxStream;
use anyhow::{anyhow, bail, Result};
use portable_atomic::AtomicU64;
use std::{future::Future, sync::atomic::Ordering, task::Poll, time::Duration};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::util::now_unix_secs;

use super::crypto::{derive_control_keys, transcript_hash, AeadReader, AeadWriter};
use super::msg;
use super::msg::{FrpMessage, Login, LoginResp, NewVisitorConn, NewWorkConn, StartWorkConn};
use super::v1;
use super::wire::{
    self, ClientHello, ServerHello, FRAME_CLIENT_HELLO, FRAME_MESSAGE, FRAME_SERVER_HELLO, MAGIC_V2,
};
use super::WireVersion;

// NLink 扩展层（编译期可关：关掉时下面所有 `#[cfg]` 分支都不存在）
use crate::nlink;

/// 缓冲区上限，避免对端恶意灌数据。
const MAX_BUFFER: usize = 8 * 1024 * 1024;

/// 解密后明文的缓冲上限。
///
/// 与 [`MAX_BUFFER`] 同量级：`plain` 是"已解密、还没被上层取走"的字节，
/// 正常运行时它几乎是空的（上层每条消息都会取走）。真堆到这个量级
/// 只可能是对端在灌数据 ⇒ 断开。
const MAX_PLAIN: usize = 8 * 1024 * 1024;

/// 上游 v2 控制连接缺少 ClientHello 协商时的 LoginResp 错误原文
/// （`server/service.go`：`register control error: missing v2 crypto negotiation`）。
const MISSING_V2_CRYPTO_NEGOTIATION: &str = "register control error: missing v2 crypto negotiation";

/// 单次响应写入的总时限（对齐官方 frp v0.72.1 的 `connWriteTimeout` = 5s）。
///
/// 登录前响应（`ServerHello` / `LoginResp` / `StartWorkConn.error` /
/// `NewVisitorConnResp`）以及控制循环里的回复都受它约束：对端停止读取时，
/// `write_all` 只能阻塞到这里，不能永久占住 handler / 连接 / 锁。
/// 正常发送几百字节只是拷进内核发送缓冲，毫秒级返回；5s 对高延迟链路也足够。
pub const CONN_WRITE_TIMEOUT: Duration = Duration::from_secs(5);

/// 服务端在**登录阶段**明确拒绝本次连接（令牌错、用户被禁用、协议不兼容…）。
///
/// 为什么必须是**类型化**错误：客户端要据此区分两件完全不同的事 ——
///
/// * **连不上**（`dial` 失败、DNS 没就绪、代理/KCP 通道未起、服务端还没监听）：
///   开机自启时极常见，重试就会好，必须退避重试；
/// * **被拒绝**（服务端已经回包，且明确说"不行"）：重试不会变，继续重试只会
///   把配置错误藏起来，应按 `loginFailExit` 退出。
///
/// 两者原先都只是 `anyhow!("登录失败: …")` 字符串，客户端无法区分，只能按
/// `loginFailExit` 一刀切 —— 于是开机时网络慢一点进程就退出且不再重连。
#[derive(Debug, Clone)]
pub struct LoginRejected {
    /// 服务端给出的原文（或登录阶段的协议错误说明）。
    pub message: String,
}

impl std::fmt::Display for LoginRejected {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "服务端拒绝登录：{}", self.message)
    }
}

impl std::error::Error for LoginRejected {}

/// 构造一个 [`LoginRejected`]（保留原文，客户端会原样打给用户）。
fn login_rejected(message: impl Into<String>) -> anyhow::Error {
    anyhow::Error::new(LoginRejected {
        message: message.into(),
    })
}

/// 对端在帧/消息中途 EOF 时的错误（保留 [`std::io::ErrorKind::UnexpectedEof`]，
/// 便于调用方把"半截帧断开"与正常关闭区分开）。
fn unexpected_eof(context: impl std::fmt::Display) -> anyhow::Error {
    std::io::Error::new(
        std::io::ErrorKind::UnexpectedEof,
        format!("unexpected EOF: {context}"),
    )
    .into()
}

/// 给一次写操作加总时限；超时后返回带上下文的错误（调用方随后关闭连接）。
async fn write_with_timeout<T, F>(what: &str, timeout: Duration, fut: F) -> Result<T>
where
    F: Future<Output = Result<T>>,
{
    match tokio::time::timeout(timeout, fut).await {
        Ok(r) => r,
        Err(_) => bail!("写 {what} 超时（{timeout:?}）：对端可能停止读取"),
    }
}

/// v2 的控制通道加密状态（AES-256-GCM AEAD 帧流，`golib/crypto/aead_stream.go`）。
///
/// 单独成结构体并装箱，理由见 [`ControlCrypto`]。
struct V2Crypto {
    writer: AeadWriter,
    reader: AeadReader,
}

/// 控制通道的加密状态。
///
/// 三条状态互斥，对应"握手明文期 / v1 登录后 / v2 登录后"。
///
/// 两个加密变体内的密码学状态都有一两 KB（AES 轮密钥展开 + 收发缓冲区），
/// 而一条连接只持有一份、生命周期与连接等长，所以统一装箱：
/// 否则 `FrpConn` 每条连接都要多背 1.6 KB 的枚举体量，
/// **而且明文态（工作连接/visitor 连接，数量远多于控制连接）也得跟着背**。
enum ControlCrypto {
    /// 明文：v1 登录前的握手阶段，以及所有工作连接/visitor 连接。
    None,
    /// v1：AES-128-CFB 流密码（`golib/crypto`）。
    V1(Box<v1::CryptoStream>),
    /// v2：AES-256-GCM AEAD 帧流。
    V2(Box<V2Crypto>),
}

/// 一条 frp 连接（v1 或 v2）。
///
/// 握手阶段为明文，握手成功后按协议切换加密：
/// v1 用 [`FrpConn::enable_v1_crypto`]，v2 用 [`FrpConn::upgrade`]。
pub struct FrpConn {
    stream: BoxStream,
    /// 本连接使用的线协议。
    version: WireVersion,
    /// 从套接字读到的原始字节（加密阶段为密文）。
    raw: Vec<u8>,
    /// 解密后的明文（仅加密阶段使用）。
    plain: Vec<u8>,
    /// 当前接收缓冲区中已经解码的字节数。
    consumed: usize,
    crypto: ControlCrypto,
    /// UDP 报文用二进制编码（**v2** 握手协商结果），默认 JSON。
    udp_binary: bool,
    /// v1 下也用二进制 UDP 编码（私有能力协商结果），默认 JSON。
    v1_udp_binary: bool,
    /// v1 单条入站消息的长度上限。
    ///
    /// 默认是官方 `golib/msg/json` 的 10,240；协商 `FrpxCaps.udp_large` 后
    /// 放宽到 [`v1::LARGE_UDP_MAX_MSG_LENGTH`]（66,060），以承载 65,507 B
    /// 的二进制 UDP 数据报。**v2 不用它**（v2 帧上限是 `wire::MAX_FRAME_PAYLOAD`）。
    v1_max_msg_len: i64,
    /// NLink 扩展状态：**只有协商成功（服务端在 LoginResp 里回显）才存在**。
    nlink: Option<NLinkState>,
    /// `detect_version` 吃到的 preamble，等握手阶段取走。
    nlink_pending: Option<nlink::Preamble>,
    /// 注册窗口的"只入队"发送模式（见 [`FrpConn::begin_buffered_send`]）。
    ///
    /// 初始 `NewProxy` 可能很长（v2 单帧上限 64 KiB），而服务端处理每条
    /// `NewProxy` 时是"读完一条 → 写回一条回显全名的 `NewProxyResp`"。
    /// 双方都先把自己要写的写完再读，TCP 收发缓冲区一满就会互相等待。
    /// 打开这个模式后 `send_msg` 只编码入队、不阻塞在写满的 socket 上，
    /// 调用方就能一边非阻塞推进写、一边 `recv_event` 读回执。
    buffered_send: bool,
    /// 已按当前加密状态封好、还没写出去的字节（仅 `buffered_send` 期间使用）。
    outbox: Vec<u8>,
    /// `outbox` 里已经写出的字节数（写一半被取消也能接着写，不会重发/截断）。
    outbox_pos: usize,
    /// 最近一次轮询时，底层 `WsStream` 里已接受但还没写进 socket 的字节数。
    ///
    /// `WsStream::poll_write` 把数据收进它的 `tx` 就报告已消费，此时
    /// `outbox_pos` 可能已经到 `outbox.len()`，但 `tx` 还要慢慢排空。把这段
    /// 也算进 [`Self::buffered_output_remaining`]，注册循环才能看到尾部排空
    /// 的真实进展，而不是在最后一段（≤256 KiB）上误报写停滞。
    ws_pending: usize,
}

/// 一条连接上的 NLink 状态。
///
/// 生命周期与连接等长；协商结果**中途不改**（这是约束 1 的要求：
/// 一次协商决定本次连接的全部行为）。
#[derive(Debug, Clone)]
pub struct NLinkState {
    /// 双方确认启用的能力（交集）。
    pub caps: nlink::Caps,
    /// 客户端进程级的 connection id（断线续传 / QUIC 迁移共用）。
    pub session: nlink::ConnectionId,
    /// 端到端 trace id。
    pub trace: nlink::TraceId,
    /// 客户端在 preamble 里是否要求续传。
    pub resume: bool,
    /// 客户端在 preamble 里出示的一次性续传令牌。
    ///
    /// 服务端专用：握手时从 preamble TLV 取出，交给续传校验。
    /// 客户端侧恒为 `None`（它持有的是**服务端下发**的令牌，不是自己带的）。
    pub resume_token: Option<String>,
    /// 客户端在 preamble 里请求的批量工作连接条数（`None` = 旧客户端未填写）。
    ///
    /// 仅供服务端计算最终批量上限；客户端侧没有意义。最终生效值由
    /// `frpx_common::nlink::effective_batch_work_conn(server_cap, requested)`
    /// 计算。
    pub batch_work_conn: Option<usize>,
    /// 抢占式取走的扩展帧（`recv_msg` 顺手收进来的）。
    pub inbox: Vec<nlink::Frame>,
}

impl NLinkState {
    pub fn new(caps: nlink::Caps, session: nlink::ConnectionId, trace: nlink::TraceId) -> Self {
        Self {
            caps,
            session,
            trace,
            resume: false,
            resume_token: None,
            batch_work_conn: None,
            inbox: Vec::new(),
        }
    }
}

/// `recv_event` 的返回：普通消息 / 扩展帧 / 对端关闭。
///
/// 为什么不让扩展帧伪装成 `FrpMessage`：那会污染消息枚举，所有 match 都得
/// 多一条永真分支。分开返回，控制循环只在需要时处理扩展帧。
///
/// `Msg` 里的 `FrpMessage` 有 584 字节，而扩展帧只有 32 字节 —— 枚举按最大
/// 变体开内存，若直接内联，**每一条**扩展帧事件都要按 584 字节搬运。装箱后
/// 两个变体都只剩一个指针，热路径（每条消息都会走这里）拷贝成本立降。
pub enum ConnEvent {
    Msg(Box<FrpMessage>),
    NLink(nlink::Frame),
    Closed,
}

impl FrpConn {
    pub fn new(stream: BoxStream, version: WireVersion) -> Self {
        Self {
            stream,
            version,
            raw: Vec::new(),
            plain: Vec::new(),
            consumed: 0,
            crypto: ControlCrypto::None,
            udp_binary: false,
            v1_udp_binary: false,
            v1_max_msg_len: v1::DEFAULT_MAX_MSG_LENGTH,
            nlink: None,
            nlink_pending: None,
            buffered_send: false,
            outbox: Vec::new(),
            outbox_pos: 0,
            ws_pending: 0,
        }
    }

    /// 本连接的线协议。
    pub fn version(&self) -> WireVersion {
        self.version
    }

    /// 协商成功后的 NLink 状态；未协商时为 `None`。
    pub fn nlink(&self) -> Option<&NLinkState> {
        self.nlink.as_ref()
    }

    pub fn nlink_mut(&mut self) -> Option<&mut NLinkState> {
        self.nlink.as_mut()
    }

    /// 启用 NLink（**只能在服务端回显 / 客户端收到回显之后调用**）。
    pub fn enable_nlink(&mut self, state: NLinkState) {
        self.nlink = Some(state);
    }

    /// 服务端在 `detect_version` 里吃到的 preamble（未探测到则为 `None`）。
    pub fn take_preamble(&mut self) -> Option<nlink::Preamble> {
        self.nlink_pending.take()
    }

    /// 在读满 `n` 字节之前持续从套接字补数据。
    async fn fill_exact(&mut self, n: usize) -> Result<()> {
        self.compact_input();
        while self.raw.len() < n {
            if !self.fill().await? {
                return Err(unexpected_eof(format!(
                    "对端在读满 {n} 字节前就断开了（已读 {}）",
                    self.raw.len()
                )));
            }
        }
        Ok(())
    }

    /// 解析 preamble 的固定部分 + TLV（魔术字已由调用方消费）。
    async fn read_nlink_preamble(&mut self) -> Result<nlink::Preamble> {
        // 固定部分去掉魔术字后是 28 字节：version(1)+caps(8)+flags(1)+sid(16)+tlv_len(2)
        let fixed = nlink::frame::PREAMBLE_FIXED - nlink::MAGIC.len();
        self.fill_exact(fixed).await?;
        let tlv_len = u16::from_be_bytes([self.raw[26], self.raw[27]]) as usize;
        if tlv_len > nlink::frame::MAX_FRAME {
            bail!("preamble 的 TLV 部分过长（{tlv_len}）");
        }
        self.fill_exact(fixed + tlv_len).await?;
        let pre = nlink::Preamble::decode_after_magic(&self.raw[..fixed + tlv_len])?;
        self.raw.drain(..fixed + tlv_len);
        Ok(pre)
    }

    /// 在**任何协议字节之前**写入一段原始字节（目前只有 NLink preamble 用）。
    ///
    /// 故意不复用 `write_bytes`：preamble 必须走明文，且必须在 v2 魔术字之前。
    pub async fn write_preamble(&mut self, pre: &nlink::Preamble) -> Result<()> {
        let raw = pre.encode();
        self.stream.write_all(&raw).await?;
        self.stream.flush().await?;
        Ok(())
    }

    /// 发送一条扩展帧。
    ///
    /// 未协商成功时**拒绝发送**：宁可报错，也不能让一条没有协商的连接
    /// 凭空出现扩展字节（对端会当成坏帧）。
    pub async fn send_nlink(&mut self, frame: &nlink::Frame) -> Result<()> {
        if self.nlink.is_none() {
            bail!("NLink 未协商成功，不能发送扩展帧");
        }
        let payload = frame.encode();
        if payload.len() > nlink::frame::MAX_FRAME {
            bail!("扩展帧过大（{} 字节）", payload.len());
        }
        match self.version {
            WireVersion::V2 => self.write_frame(nlink::V2_FRAME_TYPE, &payload).await,
            WireVersion::V1 => {
                // 与普通消息走同一条加密路径：登录后扩展帧也是密文。
                // v1 扩展帧同样受当前协商的消息体上限约束；`MAX_FRAME`（8 KiB）
                // 小于默认上限不代表 `v1_max_msg_len` 被显式调小时仍然安全。
                self.check_v1_message_body(payload.len())?;
                let raw = v1::encode_msg(nlink::V1_TYPE_BYTE, &payload);
                self.write_bytes(&raw).await
            }
        }
    }

    /// [`Self::send_nlink`] + 总写时限：慢读对端不能永久挂住登录 / 控制流程。
    pub async fn send_nlink_with_timeout(
        &mut self,
        frame: &nlink::Frame,
        timeout: Duration,
    ) -> Result<()> {
        write_with_timeout("NLink 扩展帧", timeout, self.send_nlink(frame)).await
    }

    /// 探测并锁定线协议（仅服务端用）。
    ///
    /// 严格对照官方 `pkg/proto/wire/wire.go` 的 `CheckMagic`：
    /// 读满 8 字节，与 v2 魔术字逐字节比较；相同则**消费掉**这 8 字节走 v2，
    /// 不同则**原样留在缓冲区里**走 v1（那 8 字节本来就是 v1 的
    /// 类型字节 + 长度前缀）。
    ///
    /// 官方用 `libnet.NewSharedConnSize` 把已读的字节"塞回去"，这里等价地
    /// 让字节留在 `raw` 缓冲区，后续解析照常从 `raw` 开头继续。
    pub async fn detect_version(&mut self) -> Result<WireVersion> {
        // 一次性读满两者里更长的那个：`MAGIC_V2` 是 7 字节（`FRP\0\x02\r\n`），
        // NLink 魔术字是 8 字节（`FRPXLNK1`）。只按 `MAGIC_V2.len()` 去填，
        // 紧接着切 8 字节会**越界 panic** —— 一个只发 7 字节就闭嘴的客户端
        // 足以打挂服务端，所以这里按较长者取。
        let probe = MAGIC_V2.len().max(nlink::MAGIC.len());
        self.fill_exact(probe).await?;

        // ---- NLink preamble（可选，搭车在第一条协议消息之前）----
        //
        // 先比较完整的 8 字节 `FRPXLNK1`，而不是只看首字节：它的首字节也是
        // `F`，与 v2 魔术字相同。匹配后消费 preamble，再识别后续官方协议；
        // 标准 frp 不会产生这段 8 字节 preamble，所以不会误判。
        if self.raw[..nlink::MAGIC.len()] == nlink::MAGIC {
            self.raw.drain(..nlink::MAGIC.len());
            let pre = self.read_nlink_preamble().await?;
            self.nlink_pending = Some(pre);
            // preamble 之后才是真正的协议字节，重新读满再判断
            self.fill_exact(probe).await?;
        }

        if self.raw[..MAGIC_V2.len()] == *MAGIC_V2 {
            self.raw.drain(..MAGIC_V2.len());
            self.version = WireVersion::V2;
        } else {
            // v1：这 8 字节属于第一条消息，留在 raw 里等 take_msg 消费
            self.version = WireVersion::V1;
        }
        Ok(self.version)
    }

    /// 设置 UDP 报文编码（由 **v2** 握手协商结果决定）。
    pub fn set_udp_codec(&mut self, binary: bool) {
        self.udp_binary = binary;
        if self.version == WireVersion::V1 {
            self.v1_udp_binary = binary;
        }
    }

    pub fn udp_codec_is_binary(&self) -> bool {
        self.udp_binary
    }

    /// v1 下改用二进制 UDP 报文编码。
    ///
    /// 只能在**双方都声明了该能力**之后调用（见 `msg::FrpxCaps`）：
    /// v1 没有握手协商这一步，官方 frps 只会发 JSON，
    /// 单方面开启会让两端的编码对不上。
    pub fn set_v1_udp_binary(&mut self, binary: bool) {
        self.v1_udp_binary = binary;
    }

    /// 本连接上 UDP 报文是不是走二进制编码（v1 / v2 各有一个开关）。
    pub fn udp_is_binary(&self) -> bool {
        if self.version == WireVersion::V1 {
            self.v1_udp_binary
        } else {
            self.udp_binary
        }
    }

    /// v1 入站单条消息的长度上限（默认 10,240；协商 `udp_large` 后 66,060）。
    pub fn v1_max_msg_len(&self) -> i64 {
        self.v1_max_msg_len
    }

    /// 直接设置 v1 入站消息上限（测试 / 内部用；正常路径走 [`Self::set_udp_large`]）。
    pub fn set_v1_max_msg_len(&mut self, max_len: i64) {
        self.v1_max_msg_len = max_len;
    }

    /// 本连接是否启用了 v1 `udp_large` 大报文上限。
    pub fn udp_large_cap(&self) -> bool {
        self.v1_max_msg_len == v1::LARGE_UDP_MAX_MSG_LENGTH
    }

    /// 设置 v1 `udp_large` 大报文上限（只有双方协商成功后才调用）。
    ///
    /// 只影响 **v1** 的 `take_msg` 入站上限；v2 的帧上限是协议常量
    /// `wire::MAX_FRAME_PAYLOAD`，与它无关。`false` 会把上限还原为官方
    /// 10,240，因此新建的工作 / visitor 连接必须显式继承本会话协商结果。
    pub fn set_udp_large(&mut self, large: bool) {
        self.v1_max_msg_len = if large {
            v1::LARGE_UDP_MAX_MSG_LENGTH
        } else {
            v1::DEFAULT_MAX_MSG_LENGTH
        };
    }

    /// 写入 v2 魔术字（客户端在 v2 下必须先发）。v1 下什么都不做。
    pub async fn write_magic(&mut self) -> Result<()> {
        if self.version.is_v2() {
            self.stream.write_all(MAGIC_V2).await?;
            self.stream.flush().await?;
        }
        Ok(())
    }

    /// v1：登录成功后给控制连接套上 AES-128-CFB 流密码。
    ///
    /// 时序必须与官方一致 —— **`Login` 与 `LoginResp` 都是明文**，
    /// 加密从下一条消息开始（Go 的 `crypto.Writer` 是惰性的：第一次写才发 IV）。
    pub fn enable_v1_crypto(&mut self, token: &str) -> Result<()> {
        if self.version != WireVersion::V1 {
            bail!("v1 控制通道加密只能用在 v1 连接上");
        }
        self.compact_input();
        self.crypto = ControlCrypto::V1(Box::new(v1::CryptoStream::new(token)));
        // 与 v2 `upgrade` 相同：LoginResp 之后粘在同一 TCP 段的密文必须立刻解出来。
        self.decrypt_raw_into_plain()
    }

    /// v2：切换为 AEAD 加密帧流。
    pub fn upgrade(&mut self, read_key: Vec<u8>, write_key: Vec<u8>) -> Result<()> {
        if self.version != WireVersion::V2 {
            bail!("AEAD 升级只能用在 v2 连接上");
        }
        self.compact_input();
        self.crypto = ControlCrypto::V2(Box::new(V2Crypto {
            writer: AeadWriter::new(&write_key)?,
            reader: AeadReader::new(&read_key)?,
        }));
        // 已经把**密文**读进 `raw` 的那部分，必须当场解出来。
        //
        // 典型场景：服务端回完 LoginResp（明文）后立刻推数据（NLink 的身份令牌、
        // 续传回执、批量申请）。两次 `write` 经常被合进同一个 TCP 段，于是
        // `take_frame` 消费掉 LoginResp 之后，`raw` 里剩下的正是加密记录。
        // 如果等到下一次 `fill()` 才处理，`read_buf()` 已经切到 `plain`，
        // 这批字节就再也没人解密 —— 症状是"对端日志明明说发了，本端一直阻塞"。
        self.decrypt_raw_into_plain()
    }

    /// 把 `raw` 里**已经收到**的密文解进 `plain`（可重复调用，幂等）。
    ///
    /// 解密不完整时剩余字节留在 `raw` 里等下一次 `fill()` 补齐。
    fn decrypt_raw_into_plain(&mut self) -> Result<()> {
        match &mut self.crypto {
            ControlCrypto::None => {}
            ControlCrypto::V1(c) => {
                // v1 是流密码：把缓冲区里所有能解的字节都解出来
                let pt = c.decrypt(&mut self.raw);
                // `plain` 也必须有自己的硬顶。
                //
                // 原先只卡了 `raw`（`fill` 里的 MAX_BUFFER），`plain` 完全没有上限。
                // 后果：**未认证**的连接就能让对端不断喂数据，把已解密明文堆到
                // 远大于 8 MiB —— 攻击者只需建约 1000 条连接（受系统 fd 限制）
                // 就能吃掉接近 8 GB 内存，无需任何凭据。
                //
                // 为什么 8 MiB 够：`plain` 里的数据会被上层按消息/帧消费掉，
                // 正常情况下几乎总是空的。真堆到 8 MiB 说明对端在灌数据而我们
                // 没消费 —— 那本身就是异常，断开是对的。
                if self.plain.len() + pt.len() > MAX_PLAIN {
                    bail!("解密缓冲超限（{MAX_PLAIN} 字节），断开连接");
                }
                self.plain.extend_from_slice(&pt);
            }
            ControlCrypto::V2(v) => {
                while let Some(pt) = v.reader.open(&mut self.raw)? {
                    if self.plain.len() + pt.len() > MAX_PLAIN {
                        bail!("解密缓冲超限（{MAX_PLAIN} 字节），断开连接");
                    }
                    self.plain.extend_from_slice(&pt);
                }
            }
        }
        Ok(())
    }

    pub fn is_encrypted(&self) -> bool {
        !matches!(self.crypto, ControlCrypto::None)
    }

    /// 写一个 v2 帧。v1 没有帧概念，调用会报错 —— 走 [`FrpConn::send_msg`]。
    pub async fn write_frame(&mut self, frame_type: u16, payload: &[u8]) -> Result<()> {
        if self.version != WireVersion::V2 {
            bail!("v1 协议没有帧结构，请用 send_msg");
        }
        // 发送端先按协议硬上限拦下来：`take_frame` 在接收端也会拒收超过
        // `MAX_FRAME_PAYLOAD` 的帧，若不先拦，对端会直接断开整条连接。
        check_v2_frame_payload(payload.len())?;
        let raw = wire::encode_frame(frame_type, payload);
        self.write_bytes(&raw).await
    }

    /// [`Self::write_frame`] + 总写时限（用于握手期 `ServerHello` 等响应）。
    pub async fn write_frame_with_timeout(
        &mut self,
        frame_type: u16,
        payload: &[u8],
        timeout: Duration,
    ) -> Result<()> {
        write_with_timeout("v2 帧", timeout, self.write_frame(frame_type, payload)).await
    }

    /// 读一个 v2 帧；对端干净关闭时返回 `Ok(None)`。
    pub async fn read_frame(&mut self) -> Result<Option<(u16, Vec<u8>)>> {
        if self.version != WireVersion::V2 {
            bail!("v1 协议没有帧结构");
        }
        loop {
            {
                self.compact_input();
                let buf = self.read_buf();
                if let Some(frame) = take_frame(buf)? {
                    return Ok(Some(frame));
                }
            }
            if !self.fill().await? {
                self.ensure_clean_eof()?;
                return Ok(None);
            }
        }
    }

    /// 按当前链路的消息上限裁剪 `UdpPacket` 的载荷。
    ///
    /// 只有真的超限才克隆并截断（`Cow::Owned`）；未超限时返回
    /// `Cow::Borrowed`，保留 v1 `udp_large` / v2 的 headroom 零拷贝快路径。
    ///
    /// 为什么是"截断 + 告警"而不是直接发或直接报错：
    /// * 对端是官方 v1 / 旧版 FrpX 时消息上限固定 10,240，发 65,507 B 的帧会让
    ///   对端 `take_msg` 报超限并断开整条 UDP 工作连接（每包重连）；
    /// * 本端在 `send_msg` 里已知道当前连接（含 codec / 是否协商 `udp_large`）
    ///   的实际上限，截断到能收下的最大载荷是唯一不打断连接的安全回退。
    ///
    /// 返回 `Ok(None)` = 连空载荷都放不下（地址开销本身超上限），调用方丢弃该帧。
    fn fit_udp_payload<'a>(
        &self,
        pkt: &'a msg::UdpPacket,
        limit: usize,
        binary: bool,
        wire: WireVersion,
    ) -> Result<Option<std::borrow::Cow<'a, msg::UdpPacket>>> {
        let max = if binary {
            msg::max_udp_binary_payload(pkt, limit)?
        } else {
            msg::max_json_udp_payload(pkt, limit)
        };
        let original = pkt.payload().len();
        let Some(max) = max else {
            warn_udp_payload_dropped(wire, binary, original, limit);
            return Ok(None);
        };
        if original <= max {
            return Ok(Some(std::borrow::Cow::Borrowed(pkt)));
        }
        warn_udp_payload_clamped(wire, binary, original, max, limit);
        Ok(Some(std::borrow::Cow::Owned(
            pkt.with_payload_truncated(max),
        )))
    }

    /// 发送一条消息（两套协议共用入口）。
    ///
    /// UDP 报文（`UdpPacket`）在 **v2** 协商为 binary codec 时会改用二进制编码，
    /// 与官方 frp 的 `V2BinaryUDPPacketReadWriter` 保持一致；v1 是否用二进制由
    /// `_frpx.udp_binary` 决定。
    ///
    /// **v1 上限**：默认 10,240（官方 `defaultMaxMsgLength`），只有服务端回显
    /// `_frpx.udp_large` 的 FrpX-v1 会话才放宽到 66,060。**v2 上限**：帧负载
    /// `MAX_FRAME_PAYLOAD`（65,536，含 2 字节消息号）。UDP 载荷超过当前上限时
    /// 截断并 `warn!`，绝不让对端因为长度检查失败而断开工作连接。
    pub async fn send_msg(&mut self, m: &FrpMessage) -> Result<()> {
        // Round 25：`StartWorkConn` 的可选地址字段可能让一条**恰好贴着**
        // `NewProxy` 帧上限注册成功的代理，在首条工作连接消息上超限
        // （v1 默认 10,240 / v2 65,534；实测多出 18 字节）。注册时已经接受
        // 了代理名，`proxy_name` 又是客户端路由键，不能截断；这里按当前连接
        // 的实际消息体上限收缩可选字段（见 [`fit_start_work_conn`]）。
        //
        // 只影响 `StartWorkConn`：其它消息（尤其 `NewProxy` / `NewProxyResp`）
        // 仍原样交给各自的 fit 逻辑，超限时继续报错。
        let fitted = match m {
            FrpMessage::StartWorkConn(start) => {
                let limit = json_message_body_limit(self);
                (!start_work_conn_fits(start, limit))
                    .then(|| FrpMessage::StartWorkConn(fit_start_work_conn(start.clone(), limit)))
            }
            _ => None,
        };
        let m = fitted.as_ref().unwrap_or(m);

        if let FrpMessage::UdpPacket(pkt) = m {
            if let Some(frame) = self.encode_udp_frame(pkt)? {
                self.write_bytes(&frame).await?;
            }
            return Ok(());
        }
        let frame = self.encode_message_frame(m)?;
        if self.buffered_send {
            let enc = self.seal_outbound(frame)?;
            if self.outbox.capacity() == 0 {
                self.outbox = enc;
            } else {
                self.outbox.extend_from_slice(&enc);
            }
            return Ok(());
        }
        self.write_bytes(&frame).await
    }

    fn encode_udp_frame(&self, pkt: &msg::UdpPacket) -> Result<Option<Vec<u8>>> {
        let (limit, binary, header) = match self.version {
            WireVersion::V1 => (self.v1_max_msg_len as usize, self.v1_udp_binary, 9),
            WireVersion::V2 => (wire::MAX_FRAME_PAYLOAD - 2, self.udp_binary, 10),
        };
        // 为协议头预留空间，直接在最终发送缓冲区中编码。
        let mut frame = if binary {
            let Some(pkt) = self.fit_udp_payload(pkt, limit, true, self.version)? else {
                return Ok(None);
            };
            msg::encode_udp_binary_with_headroom(&pkt, header)?
        } else {
            let encoded_len = pkt
                .payload()
                .len()
                .min(msg::MAX_UDP_PAYLOAD_SIZE)
                .div_ceil(3)
                * 4;
            let mut frame = Vec::with_capacity(header + 256 + encoded_len.min(limit));
            frame.resize(header, 0);
            if encoded_len <= limit && pkt.payload().len() <= msg::MAX_UDP_PAYLOAD_SIZE {
                serde_json::to_writer(&mut frame, pkt)?;
            }
            if frame.len() == header || frame.len() - header > limit {
                let Some(pkt) = self.fit_udp_payload(pkt, limit, false, self.version)? else {
                    return Ok(None);
                };
                frame.truncate(header);
                serde_json::to_writer(&mut frame, &*pkt)?;
            }
            frame
        };
        match self.version {
            WireVersion::V1 => {
                self.check_v1_message_body(frame.len() - 9)?;
                v1::finish_msg(&mut frame, v1::TYPE_UDP_PACKET);
            }
            WireVersion::V2 => {
                check_v2_frame_payload(frame.len() - 8)?;
                let id = if binary {
                    msg::TYPE_UDP_PACKET_BINARY
                } else {
                    msg::TYPE_UDP_PACKET
                };
                frame[8..10].copy_from_slice(&id.to_be_bytes());
                wire::finish_frame(&mut frame, FRAME_MESSAGE);
            }
        }
        Ok(Some(frame))
    }

    /// [`Self::send_msg`] + 总写时限。
    ///
    /// 登录前响应与控制连接回复使用它：对端停止读取时 handler 最多等
    /// `timeout`，随后返回错误让调用方关闭连接，而不是永久停在 `write_all`。
    pub async fn send_msg_with_timeout(&mut self, m: &FrpMessage, timeout: Duration) -> Result<()> {
        write_with_timeout(m.name(), timeout, self.send_msg(m)).await
    }

    /// 优雅关闭：先 flush，再对底层流 shutdown。
    ///
    /// 用于「回一条错误响应就断开」的场景（如 visitor 被拒）：
    /// 直接 drop 会让 yamux 流以 RST 收场，对端只能看到 `connection reset`，
    /// 读不到我们刚写进去的 error 文本。
    pub async fn shutdown(&mut self) -> Result<()> {
        self.stream.flush().await.ok();
        self.stream.shutdown().await.ok();
        Ok(())
    }

    /// [`Self::shutdown`] + 总时限：flush / shutdown 同样可能被不读的对端卡住。
    pub async fn shutdown_with_timeout(&mut self, timeout: Duration) -> Result<()> {
        match tokio::time::timeout(timeout, self.shutdown()).await {
            Ok(r) => r,
            Err(_) => bail!("关闭连接超时（{timeout:?}）：对端可能停止读取"),
        }
    }

    /// 接收一个事件：普通消息 / NLink 扩展帧 / 对端关闭。
    ///
    /// 未来版本 / 未来类型的扩展帧会被**整帧跳过**（记录 debug 日志），
    /// 继续等下一条 —— 这是前向兼容的落点。
    pub async fn recv_event(&mut self) -> Result<ConnEvent> {
        loop {
            let input = if self.is_encrypted() {
                &self.plain
            } else {
                &self.raw
            };
            let bytes = &input[self.consumed..];
            match self.version {
                WireVersion::V2 => {
                    let Some((ft, payload)) = peek_frame(bytes)? else {
                        if !self.fill().await? {
                            self.ensure_clean_eof()?;
                            return Ok(ConnEvent::Closed);
                        }
                        continue;
                    };
                    self.consumed += 8 + payload.len();
                    if ft == nlink::V2_FRAME_TYPE {
                        if self.nlink.is_none() {
                            bail!("未协商 NLink 却收到扩展帧");
                        }
                        match nlink::Frame::decode(payload)? {
                            nlink::frame::Decoded::Known(f) => return Ok(ConnEvent::NLink(f)),
                            nlink::frame::Decoded::Unknown { version, kind } => {
                                tracing::debug!(version, kind, "跳过不认识的 NLink 扩展帧");
                                continue;
                            }
                        }
                    }
                    if ft != FRAME_MESSAGE {
                        // 未知**帧类型**整帧跳过：v2 的帧头带长度，跳过是安全的，
                        // 而且这是"以后加新帧类型不炸老版本"的唯一前提。
                        // 与 TLV / 未知 NLink 帧种类的处理保持一致。
                        //
                        // 注意 v1 没这个待遇：v1 消息类型写在 JSON 的第一字节上，
                        // 官方 frps 遇到不认识的类型会直接断开，我们也一样
                        // （见下面 `FrpMessage::decode` 的错误分支）。
                        tracing::debug!(frame_type = ft, "跳过不认识的 v2 帧类型");
                        continue;
                    }
                    if payload.len() < 2 {
                        bail!("消息帧负载过短");
                    }
                    let type_id = u16::from_be_bytes([payload[0], payload[1]]);
                    if type_id == msg::TYPE_UDP_PACKET_BINARY {
                        if !self.udp_binary {
                            bail!("收到二进制 UDP 报文（type 19），但本连接协商的 UDP 编码是 JSON");
                        }
                        let pkt = msg::decode_udp_binary_v2(&payload[2..])?;
                        return Ok(ConnEvent::Msg(Box::new(FrpMessage::UdpPacket(pkt))));
                    }
                    if type_id == msg::TYPE_UDP_PACKET && self.udp_binary {
                        // 官方 `V2BinaryUDPPacketReadWriter` 对 JSON 帧报
                        // "received JSON UDP packet after binary codec negotiation"；
                        // 旧实现两种编码都收，双方协商不一致时不会及时发现。
                        bail!("received JSON UDP packet after binary codec negotiation");
                    }
                    return Ok(ConnEvent::Msg(Box::new(FrpMessage::decode(
                        type_id,
                        &payload[2..],
                    )?)));
                }
                WireVersion::V1 => {
                    let taken = v1::peek_msg_with_limit(bytes, self.v1_max_msg_len)?;
                    let Some((byte, body)) = taken else {
                        if !self.fill().await? {
                            self.ensure_clean_eof()?;
                            return Ok(ConnEvent::Closed);
                        }
                        continue;
                    };
                    self.consumed += 9 + body.len();
                    if byte == nlink::V1_TYPE_BYTE {
                        if self.nlink.is_none() {
                            bail!("未协商 NLink 却收到扩展帧");
                        }
                        match nlink::Frame::decode(body)? {
                            nlink::frame::Decoded::Known(f) => return Ok(ConnEvent::NLink(f)),
                            nlink::frame::Decoded::Unknown { version, kind } => {
                                tracing::debug!(version, kind, "跳过不认识的 NLink 扩展帧");
                                continue;
                            }
                        }
                    }
                    let type_id = v1::type_id(byte).expect("take_msg 已校验过类型字节");
                    if self.v1_udp_binary && byte == v1::TYPE_UDP_PACKET {
                        return Ok(ConnEvent::Msg(Box::new(FrpMessage::UdpPacket(
                            msg::decode_udp_binary(body)?,
                        ))));
                    }
                    return Ok(ConnEvent::Msg(Box::new(FrpMessage::decode(type_id, body)?)));
                }
            }
        }
    }

    /// 接收一条消息。
    ///
    /// 收到扩展帧时顺手放进 `inbox`（供 [`FrpConn::nlink`] 取用），
    /// 然后继续等下一条消息 —— 这样**所有老调用点都不用改**。
    pub async fn recv_msg(&mut self) -> Result<Option<FrpMessage>> {
        loop {
            match self.recv_event().await? {
                ConnEvent::Msg(m) => return Ok(Some(*m)),
                ConnEvent::NLink(f) => {
                    if let Some(n) = self.nlink.as_mut() {
                        n.inbox.push(f);
                    }
                }
                ConnEvent::Closed => return Ok(None),
            }
        }
    }

    /// 补充数据、切换协议阶段或移交连接时，集中移除已消费的帧。
    fn compact_input(&mut self) {
        if self.consumed != 0 {
            let n = std::mem::take(&mut self.consumed);
            self.read_buf().drain(..n);
        }
    }

    fn read_buf(&mut self) -> &mut Vec<u8> {
        if self.is_encrypted() {
            &mut self.plain
        } else {
            &mut self.raw
        }
    }

    /// `fill()` 已遇到 EOF、且解析器也没法从缓冲区取出完整帧/消息时，
    /// 只有缓冲区为空才算干净边界；还留着字节就是被截断的半帧。
    ///
    /// v2 加密连接还要同时看 `raw`：部分 stream nonce / AEAD 长度头 /
    /// 密文解不出任何明文，只会在 `raw` 里留下残片。
    fn ensure_clean_eof(&self) -> Result<()> {
        if self.raw.is_empty() && self.plain.is_empty() {
            return Ok(());
        }
        Err(unexpected_eof(format!(
            "流在完整帧/消息边界之前结束（raw 剩余 {} 字节，plain 剩余 {} 字节）",
            self.raw.len(),
            self.plain.len()
        )))
    }

    /// 把一段**明文**写出去（内部按当前加密状态处理）。
    async fn write_bytes(&mut self, data: &[u8]) -> Result<()> {
        // 若还有缓冲的注册请求没写完，先（按序）把缓冲全部写出去，
        // 否则后面的帧会插到半条帧中间，把线协议写坏。
        if !self.outbox.is_empty() {
            self.flush_outbox().await?;
        }
        match &mut self.crypto {
            ControlCrypto::None => self.stream.write_all(data).await?,
            ControlCrypto::V1(c) => {
                let enc = c.encrypt(data);
                self.stream.write_all(&enc).await?;
            }
            ControlCrypto::V2(v) => {
                let enc = v.writer.seal(data)?;
                self.stream.write_all(&enc).await?;
            }
        }
        self.stream.flush().await?;
        Ok(())
    }

    /// 按当前加密状态封装一段明文，返回应写到线上的字节。
    fn seal_outbound(&mut self, plain: Vec<u8>) -> Result<Vec<u8>> {
        Ok(match &mut self.crypto {
            ControlCrypto::None => plain,
            ControlCrypto::V1(c) => c.encrypt(&plain),
            ControlCrypto::V2(v) => v.writer.seal(&plain)?,
        })
    }

    /// 普通消息在入队或写入前按协商的协议版本检查长度。
    fn encode_message_frame(&self, m: &FrpMessage) -> Result<Vec<u8>> {
        match self.version {
            WireVersion::V2 => {
                let mut frame = m.encode_body_with_headroom(10)?;
                check_v2_frame_payload(frame.len() - 8)?;
                frame[8..10].copy_from_slice(&m.type_id().to_be_bytes());
                wire::finish_frame(&mut frame, FRAME_MESSAGE);
                Ok(frame)
            }
            WireVersion::V1 => self.encode_v1_message(m),
        }
    }

    fn check_v1_message_body(&self, len: usize) -> Result<()> {
        let max_len = self.v1_max_msg_len.max(0) as usize;
        if len > max_len {
            bail!("frp v1 消息长度 {} 超过上限 {}", len, self.v1_max_msg_len);
        }
        Ok(())
    }

    /// 把消息编码成一条完整的 v1 帧（类型字节 + 长度 + 消息体），并先做长度检查。
    ///
    /// 只用于非 UDP 消息；UDP 报文有单独的按链路上限截断逻辑。
    fn encode_v1_message(&self, m: &FrpMessage) -> Result<Vec<u8>> {
        let byte = v1::type_byte(m.type_id()).ok_or_else(|| {
            anyhow!(
                "消息 {} 在 frp v1 里没有对应的类型字节（它是 v2 独有的）",
                m.name()
            )
        })?;
        let mut frame = m.encode_body_with_headroom(9)?;
        self.check_v1_message_body(frame.len() - 9)?;
        v1::finish_msg(&mut frame, byte);
        Ok(frame)
    }

    /// 进入注册窗口的"只入队"发送模式：`send_msg` 立即返回，字节进 outbox。
    pub fn begin_buffered_send(&mut self) {
        self.buffered_send = true;
    }

    /// 退出"只入队"模式。调用前应保证 outbox 已 flush 干净。
    pub fn end_buffered_send(&mut self) {
        self.buffered_send = false;
    }

    /// outbox 里是否还有未写完（或未 flush 完）的字节。
    pub fn has_buffered_output(&self) -> bool {
        !self.outbox.is_empty()
    }

    /// outbox 里还剩多少字节没有交给底层流（用于判断非阻塞写是否有进展）。
    ///
    /// `outbox_pos` 之前的字节已经交给底层流；当它是 `WsStream` 时，这些字节
    /// 只是进了 `WsStream::tx`，还要算上 `tx` 里尚未写进 socket 的部分。
    /// 因此剩下的为 0 就等价于所有 outbox 字节都已写进底层流（并 flush 完）；
    /// 若 [`Self::has_buffered_output`] 仍为真，表示还在等 `poll_flush`。
    pub fn buffered_output_remaining(&self) -> usize {
        self.outbox.len().saturating_sub(self.outbox_pos) + self.ws_pending
    }

    /// 刷新底层 `WsStream` 的待写字节数（非 `WsStream` 时为 0）。
    fn refresh_ws_pending(&mut self) {
        self.ws_pending = crate::ws::pending_write_bytes_of(&mut self.stream).unwrap_or(0);
    }

    /// 非阻塞推进 outbox：`Ok(true)` 表示已全部写出并 flush。
    ///
    /// 用 noop waker 轮询一次 `poll_write`/`poll_flush`：返回 `false` 时调用方
    /// 应去读对端回执（或短暂让出）后再试，绝不能在这里空等写就绪 ——
    /// 那正是"对端写满回显、本端写满请求"互锁的场景。
    pub fn poll_flush_outbox(&mut self) -> Result<bool> {
        if self.outbox.is_empty() {
            self.ws_pending = 0;
            return Ok(true);
        }
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        let res = self.poll_outbox(&mut cx);
        self.refresh_ws_pending();
        match res {
            Poll::Ready(Ok(())) => Ok(true),
            Poll::Ready(Err(e)) => Err(e),
            Poll::Pending => Ok(false),
        }
    }

    /// 阻塞地把 outbox 全部写出（退出注册窗口时使用）。
    pub async fn flush_outbox(&mut self) -> Result<()> {
        let res = std::future::poll_fn(|cx| self.poll_outbox(cx)).await;
        self.refresh_ws_pending();
        res
    }

    fn poll_outbox(&mut self, cx: &mut std::task::Context<'_>) -> Poll<Result<()>> {
        if self.outbox.is_empty() {
            return Poll::Ready(Ok(()));
        }
        loop {
            if self.outbox_pos < self.outbox.len() {
                match self
                    .stream
                    .as_mut()
                    .poll_write(cx, &self.outbox[self.outbox_pos..])
                {
                    Poll::Ready(Ok(0)) => {
                        return Poll::Ready(Err(std::io::Error::new(
                            std::io::ErrorKind::WriteZero,
                            "outbox 写入返回 0 字节",
                        )
                        .into()));
                    }
                    Poll::Ready(Ok(n)) => {
                        self.outbox_pos += n;
                        continue;
                    }
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e.into())),
                    Poll::Pending => return Poll::Pending,
                }
            }
            match self.stream.as_mut().poll_flush(cx) {
                Poll::Ready(Ok(())) => {
                    self.outbox.clear();
                    self.outbox_pos = 0;
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e.into())),
                Poll::Pending => return Poll::Pending,
            }
        }
    }

    /// 从套接字补数据；返回 false 表示 EOF。
    async fn fill(&mut self) -> Result<bool> {
        self.compact_input();
        let room = MAX_BUFFER.saturating_sub(self.raw.len()).min(16 * 1024);
        if room == 0 {
            bail!("接收缓冲区超限");
        }
        // Read into the connection buffer so a suspended read retains no scratch array.
        self.raw.reserve(room);
        let n = (&mut self.stream)
            .take(room as u64)
            .read_buf(&mut self.raw)
            .await?;
        if n == 0 {
            return Ok(false);
        }
        self.decrypt_raw_into_plain()?;
        Ok(true)
    }

    /// 交回底层 BoxStream 以及**尚未消费**的残留字节。
    ///
    /// 工作连接握手完成后要转原始字节流转发，残留字节必须交给调用方，
    /// 否则会丢掉用户已经发来的第一笔数据。
    pub fn into_stream(mut self) -> (BoxStream, Vec<u8>) {
        // 加密阶段返回解密后的明文；明文阶段默认 v2 语义（工作连接不加密，
        // 只有 v2 控制连接会走到这里之外的分支）。
        self.compact_input();
        let leftover = if self.is_encrypted() {
            std::mem::take(&mut self.plain)
        } else {
            std::mem::take(&mut self.raw)
        };
        (self.stream, leftover)
    }

    /// 把一段**已读但未消费**的握手残留字节塞回读缓冲（与 [`FrpConn::into_stream`] 配对）。
    ///
    /// 握手函数（`client_visitor_conn` 等）交还的是裸流 + 残留字节：裸字节转发的
    /// 调用方（stcp）把残留直接写给对端就行，但**还要按消息继续收发**的调用方
    /// （SUDP 的 visitor 工作连接）必须把这段塞回 `FrpConn`，否则对端在握手响应
    /// 之后紧接着发来的第一帧会被静默吞掉 —— 症状是"偶发丢第一个包"，极难查。
    ///
    /// `encrypted` 表示这段字节是密文还是明文：加密阶段 `into_stream` 交出的是
    /// 解密后的明文，得塞进 `plain`；明文阶段直接塞进 `raw`。
    pub fn push_leftover(&mut self, leftover: Vec<u8>, encrypted: bool) {
        self.compact_input();
        let buf = if encrypted {
            &mut self.plain
        } else {
            &mut self.raw
        };
        if buf.is_empty() {
            *buf = leftover;
        } else {
            buf.extend_from_slice(&leftover);
        }
    }
}

/// UDP 载荷被截断 / 丢弃的告警计数（进程级）。
///
/// 65 KB 大包被高频截断时不能每个包都打一条 warn（会刷爆日志）；这里只在
/// 第 1、2 次以及之后 2 的幂次（4/8/16/…）打日志，并带上累计次数。
static UDP_CLAMP_WARN_COUNT: AtomicU64 = AtomicU64::new(0);

fn next_udp_clamp_warn() -> u64 {
    UDP_CLAMP_WARN_COUNT.fetch_add(1, Ordering::Relaxed) + 1
}

fn should_warn_udp_clamp(n: u64) -> bool {
    n <= 2 || n.is_power_of_two()
}

/// "UDP 载荷被截断"的告警正文（纯字符串，便于单测；日志字段另带数值）。
fn udp_clamp_warning(original: usize, clamped: usize, limit: usize) -> String {
    format!(
        "UDP 载荷 {original} 字节超过当前对端可收的单条消息上限（消息体上限 {limit} 字节），\
         已截断为 {clamped} 字节后继续发送；官方 v1 对端 / 未协商 udp_large 的旧版 FrpX \
         对端上限是 10,240 字节，要完整发送 65,507 字节请两端升级到支持 \
         _frpx.udp_large 的版本，或使用 wireProtocol = \"v2\""
    )
}

/// "UDP 报文被丢弃"的告警正文。
fn udp_drop_warning(original: usize, limit: usize) -> String {
    format!(
        "UDP 报文（{original} 字节载荷）的地址编码开销已经超过当前单条消息上限 {limit} 字节，\
         无法安全发送，已丢弃该帧（不会发超限帧去打死对端连接）"
    )
}

/// 载荷超过当前链路单条消息上限，已截断到 `clamped` 后发送。
fn warn_udp_payload_clamped(
    wire: WireVersion,
    binary: bool,
    original: usize,
    clamped: usize,
    limit: usize,
) {
    let n = next_udp_clamp_warn();
    if should_warn_udp_clamp(n) {
        tracing::warn!(
            wire = %wire,
            codec = if binary { "binary" } else { "json" },
            original_payload = original,
            clamped_payload = clamped,
            message_limit = limit,
            occurrences = n,
            "{}",
            udp_clamp_warning(original, clamped, limit)
        );
    }
}

/// 连空载荷都放不进当前上限（地址本身把上限吃完了）：告警并丢弃这一帧。
fn warn_udp_payload_dropped(wire: WireVersion, binary: bool, original: usize, limit: usize) {
    let n = next_udp_clamp_warn();
    if should_warn_udp_clamp(n) {
        tracing::warn!(
            wire = %wire,
            codec = if binary { "binary" } else { "json" },
            original_payload = original,
            message_limit = limit,
            occurrences = n,
            "{}",
            udp_drop_warning(original, limit)
        );
    }
}

/// v2 帧负载上限的唯一判据（发送端 `write_frame` / 缓冲编码共用）。
fn check_v2_frame_payload(len: usize) -> Result<()> {
    if len > wire::MAX_FRAME_PAYLOAD {
        bail!("v2 帧负载 {} 字节超过上限 {}", len, wire::MAX_FRAME_PAYLOAD);
    }
    Ok(())
}

/// 当前连接上一条非 UDP JSON 消息体（不含 v1 9 字节帧头 / v2 2 字节类型号）
/// 能占用的上限。
///
/// 与 `server/src/serve/work.rs::visitor_resp_body_limit`、
/// `server/src/nathole_official.rs::control_message_body_limit` 同口径：
/// v2 是帧负载上限减 2 字节类型号；v1 是会话协商的 `v1_max_msg_len`
/// （默认 10,240，协商 `udp_large` 后 66,060）。
fn json_message_body_limit(conn: &FrpConn) -> usize {
    match conn.version {
        WireVersion::V2 => wire::MAX_FRAME_PAYLOAD - 2,
        WireVersion::V1 => conn.v1_max_msg_len.max(0) as usize,
    }
}

/// `StartWorkConn` 的 JSON 消息体能否放进 `limit` 字节。
fn start_work_conn_fits(msg: &StartWorkConn, limit: usize) -> bool {
    serde_json::to_vec(msg).is_ok_and(|body| body.len() <= limit)
}

/// `StartWorkConn` 收缩后仍不够时的 `error` 截断：返回 `full_error` 在 UTF-8
/// 字符边界上的最长前缀长度，使 `probe` 序列化后不超过 `limit`。
///
/// `None` 表示连空 `error` 的 `probe` 都放不下；`Some(0)` 表示空 `error`
/// 放得下，只是没有任何非空前缀能放下。
fn longest_start_work_conn_error_prefix(
    probe: &StartWorkConn,
    full_error: &str,
    limit: usize,
) -> Option<usize> {
    if !start_work_conn_fits(probe, limit) {
        return None;
    }
    let mut bounds: Vec<usize> = full_error.char_indices().map(|(i, _)| i).collect();
    bounds.push(full_error.len());
    let (mut lo, mut hi) = (0usize, bounds.len() - 1);
    let mut best = 0usize;
    while lo <= hi {
        let mid = lo + (hi - lo) / 2;
        let mut candidate = probe.clone();
        candidate.error = full_error[..bounds[mid]].to_string();
        if start_work_conn_fits(&candidate, limit) {
            best = bounds[mid];
            lo = mid + 1;
        } else if mid == 0 {
            break;
        } else {
            hi = mid - 1;
        }
    }
    Some(best)
}

/// 把 `StartWorkConn` 收缩进当前连接的 JSON 消息体上限。
///
/// 收缩顺序按"信息价值"从低到高，尽量保留路由与来源信息：
///
/// 1. `dst_addr`、`dst_port`：只用于 PROXY protocol 的目的端；客户端在
///    `dst_addr` 为空时本来就回落 `127.0.0.1`，丢了也只是目的端口变成默认值；
/// 2. `src_port`、`src_addr`：客户端只有在两者都非零时才写 PROXY 头，所以
///    先丢 `src_port` 能尽量保留 `src_addr`（FrpX 客户端还用它区分 xtcp
///    中继 / NatHole 工作连接，避免误等 5 秒）；两者都丢时客户端按既有分支
///    跳过 PROXY 头；
/// 3. `error`：只有错误帧（及极少数带 `error` 的帧）会用到；按 UTF-8 字符
///    边界截到能放下的最长前缀，非空优先；`proxy_name` 是客户端路由键，
///    始终原样保留，绝不截断。
///
/// 正常大小的消息原样返回，不产生额外变更。所有可选字段都已清空、`error`
/// 也截到最短后仍放不下时（只可能是 `proxy_name` 本身超过当前上限，例如
/// 绕过 `NewProxy` 检查直接构造的消息），返回当前最优形态，由 `send_msg`
/// 继续走原来的超限报错路径。
fn fit_start_work_conn(mut msg: StartWorkConn, limit: usize) -> StartWorkConn {
    let original_len = match serde_json::to_vec(&msg) {
        Ok(body) => body.len(),
        Err(_) => return msg,
    };
    if original_len <= limit {
        return msg;
    }
    let proxy_name_bytes = msg.proxy_name.len();
    let mut dropped: Vec<&'static str> = Vec::new();

    // 1) 目的地址（仅 PROXY protocol 用）：先 addr 后 port。
    if !msg.dst_addr.is_empty() {
        msg.dst_addr.clear();
        dropped.push("dst_addr");
        if start_work_conn_fits(&msg, limit) {
            tracing::debug!(
                proxy_name_bytes,
                original_body = original_len,
                limit,
                dropped = ?dropped,
                "StartWorkConn 超出当前连接消息体上限，已省略可选字段"
            );
            return msg;
        }
    }
    if msg.dst_port != 0 {
        msg.dst_port = 0;
        dropped.push("dst_port");
        if start_work_conn_fits(&msg, limit) {
            tracing::debug!(
                proxy_name_bytes,
                original_body = original_len,
                limit,
                dropped = ?dropped,
                "StartWorkConn 超出当前连接消息体上限，已省略可选字段"
            );
            return msg;
        }
    }

    // 2) 来源地址（PROXY protocol / 插件 / NatHole 判定）：先丢端口，尽量保留 IP。
    if msg.src_port != 0 {
        msg.src_port = 0;
        dropped.push("src_port");
        if start_work_conn_fits(&msg, limit) {
            tracing::debug!(
                proxy_name_bytes,
                original_body = original_len,
                limit,
                dropped = ?dropped,
                "StartWorkConn 超出当前连接消息体上限，已省略可选字段"
            );
            return msg;
        }
    }
    if !msg.src_addr.is_empty() {
        msg.src_addr.clear();
        dropped.push("src_addr");
        if start_work_conn_fits(&msg, limit) {
            tracing::debug!(
                proxy_name_bytes,
                original_body = original_len,
                limit,
                dropped = ?dropped,
                "StartWorkConn 超出当前连接消息体上限，已省略可选字段"
            );
            return msg;
        }
    }

    // 3) 只剩 error 可缩；proxy_name 必须原样保留。
    if !msg.error.is_empty() {
        let full_error = std::mem::take(&mut msg.error);
        let mut probe = msg.clone();
        let Some(end) = longest_start_work_conn_error_prefix(&probe, &full_error, limit) else {
            // 空 error 都放不下：保留原 error，让调用方看到原始超限错误。
            msg.error = full_error;
            return msg;
        };
        if end > 0 {
            probe.error = full_error[..end].to_string();
            let fitted_body = serde_json::to_vec(&probe)
                .map(|body| body.len())
                .unwrap_or(usize::MAX);
            tracing::debug!(
                proxy_name_bytes,
                original_body = original_len,
                fitted_body,
                limit,
                dropped = ?dropped,
                error_truncated = true,
                "StartWorkConn 超出当前连接消息体上限，已截短 error"
            );
            return probe;
        }
        // 连一个字符都放不下时退到固定短句；短句也放不下才留空。
        let mut fallback = probe.clone();
        fallback.error = "error".to_string();
        if start_work_conn_fits(&fallback, limit) {
            tracing::debug!(
                proxy_name_bytes,
                original_body = original_len,
                limit,
                dropped = ?dropped,
                error_truncated = true,
                "StartWorkConn 超出当前连接消息体上限，error 退化为短句"
            );
            return fallback;
        }
        tracing::debug!(
            proxy_name_bytes,
            original_body = original_len,
            limit,
            dropped = ?dropped,
            error_truncated = true,
            "StartWorkConn 超出当前连接消息体上限，error 已清空"
        );
        return probe;
    }

    msg
}

/// 从缓冲区里切出一个 v2 帧（`8 字节头 + payload`）。
fn take_frame(buf: &mut Vec<u8>) -> Result<Option<(u16, Vec<u8>)>> {
    let Some((frame_type, payload)) = peek_frame(buf)? else {
        return Ok(None);
    };
    let payload = payload.to_vec();
    buf.drain(..8 + payload.len());
    Ok(Some((frame_type, payload)))
}

fn peek_frame(buf: &[u8]) -> Result<Option<(u16, &[u8])>> {
    if buf.len() < 8 {
        return Ok(None);
    }
    let frame_type = u16::from_be_bytes([buf[0], buf[1]]);
    let flags = u16::from_be_bytes([buf[2], buf[3]]);
    if flags != 0 {
        bail!("不支持的帧 flags: {flags}");
    }
    let len = u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]) as usize;
    if len > wire::MAX_FRAME_PAYLOAD {
        bail!("帧负载 {} 超过上限 {}", len, wire::MAX_FRAME_PAYLOAD);
    }
    if buf.len() < 8 + len {
        return Ok(None);
    }
    Ok(Some((frame_type, &buf[8..8 + len])))
}

/// 构造登录消息（两套协议共用）。
///
/// `version` 必须是**官方的裸版本号**（如 `0.71.0`），不能带 `frpx/` 之类
/// 的前缀：第三方 frps 与面板会解析这个字段，不认识的写法可能直接被判为
/// "不支持的客户端版本"。
fn build_login(
    cred: &crate::security::Credential,
    client_id: &str,
    user: &str,
    metas: &std::collections::HashMap<String, String>,
    pool_count: i32,
    ts: i64,
) -> Login {
    Login {
        version: super::FRP_WIRE_VERSION.to_string(),
        hostname: crate::util::hostname(),
        os: std::env::consts::OS.to_string(),
        arch: std::env::consts::ARCH.to_string(),
        // 官方 frps 用 Login.User 匹配 stcp/xtcp 的 allow_users 白名单
        user: user.to_string(),
        // 两种认证方式的 privilege_key 语义完全不同：
        // token = hex(md5(secret+ts))，OIDC = 原样的 access token。
        // 统一走 Credential 生成，别在这里手写。
        privilege_key: cred.wire_value(ts),
        timestamp: ts,
        client_id: client_id.to_string(),
        // frp 的 `[metadatas]` 原样透传：不少 frp 平台靠 `metas["token"]`
        // 识别隧道（拿不到它只会回一句「FRPC 配置文件错误」）
        metas: metas.clone(),
        pool_count,
        ..Default::default()
    }
}

// ---------------------------------------------------------------------------
// 客户端握手
// ---------------------------------------------------------------------------

/// 客户端建立控制连接，返回 `(连接, run_id, udp_binary)`。
#[allow(clippy::too_many_arguments)]
pub async fn client_handshake(
    stream: BoxStream,
    version: WireVersion,
    cred: &crate::security::Credential,
    client_id: &str,
    user: &str,
    metas: &std::collections::HashMap<String, String>,
    pool_count: i32,
    caps: msg::FrpxCaps,
) -> Result<(FrpConn, String, bool, msg::FrpxCaps)> {
    client_handshake_with(
        stream, version, cred, client_id, user, metas, pool_count, caps, None,
    )
    .await
}

/// [`client_handshake`] + NLink preamble。
///
/// `pre` 为 `Some` 时会在**任何协议字节之前**先把 preamble 写出去（v2 的
/// 魔术字也在它之后）。服务端的协商结果仍然搭 `LoginResp` 回来，所以
/// 全程没有新增往返。
#[allow(clippy::too_many_arguments)]
pub async fn client_handshake_with(
    stream: BoxStream,
    version: WireVersion,
    cred: &crate::security::Credential,
    client_id: &str,
    user: &str,
    metas: &std::collections::HashMap<String, String>,
    pool_count: i32,
    caps: msg::FrpxCaps,
    pre: Option<nlink::Preamble>,
) -> Result<(FrpConn, String, bool, msg::FrpxCaps)> {
    client_handshake_with_run_id(
        stream, version, cred, client_id, user, metas, pool_count, caps, pre, None,
    )
    .await
}

/// [`client_handshake_with`] + 上次登录服务端下发的 `run_id`。
///
/// 官方 frpc 重连时把旧 run_id 放进 `Login.run_id`，frps 据此在旧控制连接
/// 仍半开时替换它并释放旧会话资源。空 / 首次登录仍由服务端生成。
#[allow(clippy::too_many_arguments)]
pub async fn client_handshake_with_run_id(
    stream: BoxStream,
    version: WireVersion,
    cred: &crate::security::Credential,
    client_id: &str,
    user: &str,
    metas: &std::collections::HashMap<String, String>,
    pool_count: i32,
    caps: msg::FrpxCaps,
    pre: Option<nlink::Preamble>,
    previous_run_id: Option<&str>,
) -> Result<(FrpConn, String, bool, msg::FrpxCaps)> {
    let (conn, run_id, udp_binary, caps, _effective_user) = client_handshake_with_run_id_user(
        stream,
        version,
        cred,
        client_id,
        user,
        metas,
        pool_count,
        caps,
        pre,
        previous_run_id,
    )
    .await?;
    Ok((conn, run_id, udp_binary, caps))
}

/// [`client_handshake_with_run_id`] + 服务端回显的实际生效登录身份。
///
/// 返回的第五项就是 `LoginResp.user`：`Some(sub)`（OIDC）或 `Some(改写后的
/// user)`（token + 登录插件）；`None` 表示对端没回显（官方 frps），调用方应
/// 回退到配置里的 `user`。注意 `Some("")` 是**已验签的空身份**，不能和
/// `None` 混为一谈。
///
/// 单独加一个返回第五项的函数而不是改所有旧调用点：绝大多数测试 / 兼容
/// 路径只关心原来的四项。
#[allow(clippy::too_many_arguments)]
pub async fn client_handshake_with_run_id_user(
    stream: BoxStream,
    version: WireVersion,
    cred: &crate::security::Credential,
    client_id: &str,
    user: &str,
    metas: &std::collections::HashMap<String, String>,
    pool_count: i32,
    caps: msg::FrpxCaps,
    pre: Option<nlink::Preamble>,
    previous_run_id: Option<&str>,
) -> Result<(FrpConn, String, bool, msg::FrpxCaps, Option<String>)> {
    let mut conn = FrpConn::new(stream, version);
    let ts = now_unix_secs() as i64;
    let mut login = build_login(cred, client_id, user, metas, pool_count, ts);
    if let Some(run_id) = previous_run_id.filter(|s| !s.is_empty()) {
        login.run_id = run_id.to_string();
    }
    // 只是"声明支持"，真正开不开由服务端在 LoginResp 里回显决定
    login.frpx = if caps.any() { Some(caps) } else { None };

    // NLink preamble 必须最先写：它要早于 v2 魔术字 / v1 的 Login。
    if let Some(p) = pre {
        conn.write_preamble(&p).await?;
    }

    // ---------------------------------------------------------------- v1
    if version == WireVersion::V1 {
        conn.send_msg(&FrpMessage::Login(login)).await?;
        let login_resp: LoginResp = match conn.recv_msg().await? {
            Some(FrpMessage::LoginResp(r)) => r,
            Some(other) => bail!("期望 LoginResp，收到 {}", other.name()),
            None => bail!("服务端在 LoginResp 之前断开连接"),
        };
        if !login_resp.error.is_empty() {
            return Err(login_rejected(login_resp.error));
        }
        if login_resp.run_id.is_empty() {
            return Err(login_rejected("服务端未下发 run_id"));
        }
        // 官方时序：Login / LoginResp 明文，之后的控制消息才走 CFB
        conn.enable_v1_crypto(&cred.control_key())?;
        // v1 的二进制 UDP 只有在**服务端回显**了才算数：连官方 frps 时
        // 它不会回这个字段，于是这里拿到 default()，行为与以前完全一致。
        let accepted = login_resp.frpx.clone().unwrap_or_default();
        conn.set_v1_udp_binary(accepted.udp_binary);
        // v1 大报文上限同样只认服务端回显（官方 / 旧版 FrpX 不回显 ⇒ 保持 10,240）。
        conn.set_udp_large(accepted.udp_large);
        apply_nlink_ack(&mut conn, &login_resp);
        return Ok((
            conn,
            login_resp.run_id,
            accepted.udp_binary,
            accepted,
            login_resp.user,
        ));
    }

    // ---------------------------------------------------------------- v2
    conn.write_magic().await?;

    let hello = wire::new_client_hello("tcp", false, false);
    let hello_payload = serde_json::to_vec(&hello)?;
    conn.write_frame(FRAME_CLIENT_HELLO, &hello_payload).await?;

    conn.send_msg(&FrpMessage::Login(login)).await?;

    // 1) ServerHello
    let (ft, sh_payload) = conn
        .read_frame()
        .await?
        .ok_or_else(|| anyhow!("服务端在 ServerHello 之前断开"))?;
    if ft != FRAME_SERVER_HELLO {
        bail!("期望 ServerHello 帧，实际收到帧类型 {ft}");
    }
    let server_hello: ServerHello = serde_json::from_slice(&sh_payload)?;
    if !server_hello.error.is_empty() {
        return Err(login_rejected(format!(
            "ServerHello 返回错误: {}",
            server_hello.error
        )));
    }
    wire::validate_server_hello(&hello, &server_hello)?;
    let algorithm = server_hello.selected.crypto.algorithm.clone();

    // 2) LoginResp（仍然是明文）
    let login_resp: LoginResp = match conn.recv_msg().await? {
        Some(FrpMessage::LoginResp(r)) => r,
        Some(other) => bail!("期望 LoginResp，收到 {}", other.name()),
        None => bail!("服务端在 LoginResp 之前断开连接"),
    };
    if !login_resp.error.is_empty() {
        return Err(login_rejected(format!("登录失败: {}", login_resp.error)));
    }
    if login_resp.run_id.is_empty() {
        return Err(login_rejected("服务端未下发 run_id"));
    }

    // 3) 协商出的 UDP 报文编码：官方 frps 默认选二进制
    let udp_binary =
        server_hello.selected.message.udp_packet_codec == wire::UDP_PACKET_CODEC_BINARY;
    conn.set_udp_codec(udp_binary);

    // 4) 切换到加密帧流
    let transcript = transcript_hash(&hello_payload, &sh_payload);
    // 控制通道密钥始终是配置里解析后的 `auth.token`（官方 `EncryptionKey()`），
    // OIDC 也一样；access token 只用于登录认证，不参与密钥派生。
    // 服务端用 `AuthProvider::control_key(login.privilege_key)` 得到同样的字节。
    let (c2s, s2c) = derive_control_keys(cred.control_key().as_bytes(), &algorithm, &transcript)?;
    conn.upgrade(s2c, c2s)?; // 客户端用 s2c 读、c2s 写

    // 5) 私有能力：仍然只认服务端回显的那一份
    let accepted = login_resp.frpx.clone().unwrap_or_default();
    apply_nlink_ack(&mut conn, &login_resp);
    Ok((
        conn,
        login_resp.run_id,
        udp_binary,
        accepted,
        login_resp.user,
    ))
}

/// 服务端对一次 preamble 的协商结果。
struct NegotiatedNLink {
    /// 要回显给客户端的协商结果。
    ///
    /// 只有打开 `nlink` feature 时 `LoginResp` 才有这个字段可写；
    /// 关掉时它无处安放，所以单独放行"未读取"。
    #[cfg_attr(not(feature = "nlink"), allow(dead_code))]
    ack: nlink::LoginAck,
    caps: nlink::Caps,
    session: nlink::ConnectionId,
    trace: nlink::TraceId,
    resume: bool,
    /// 客户端 preamble TLV 请求的批量条数；旧客户端为 `None`。
    batch_work_conn: Option<usize>,
    /// 客户端出示的一次性续传令牌（preamble TLV 带上来）。
    ///
    /// `None` 有两种可能：普通首连（本来就没有令牌），或 0.7.1 及更早的
    /// 客户端（那时还没有这个机制）。服务端看到 `None` 会走旧式校验并记 warn。
    resume_token: Option<String>,
}

/// 计算协商结果：编译期实现 ∩ 对端声明 ∩ 运行期允许。
///
/// 返回 `None` 的情况（都等价于"这次连接没有 NLink"）：
/// * 对端没发 preamble（官方 frpc / 老版 FrpX）；
/// * 运行期没开（`nlink_enabled == None`）；
/// * 对端 preamble 显式标了"不启用"；
/// * 交集为空。
fn negotiate_nlink(pre: Option<nlink::Preamble>, enabled: Option<u64>) -> Option<NegotiatedNLink> {
    if !cfg!(feature = "nlink") {
        return None;
    }
    let pre = pre?;
    let mask = enabled?;
    if !pre.enabled() {
        return None;
    }
    let caps = nlink::Caps::agree(nlink::compiled_caps(), pre.caps, nlink::Caps::new(mask));
    if !caps.any() {
        return None;
    }
    let trace = pre
        .tlvs
        .get(nlink::frame::TAG_TRACE_ID)
        .and_then(|v| <[u8; 16]>::try_from(v).ok())
        .map(nlink::TraceId::from_bytes)
        .unwrap_or_else(nlink::TraceId::random);
    // 客户端请求的批量条数只在协商了 CAP_BATCH_WORK 时读取；旧客户端
    // 不带这个 TLV → None → 服务端沿用自身配置（兼容既有行为）。
    let batch_work_conn = if caps.contains(nlink::CAP_BATCH_WORK) {
        pre.tlvs
            .get(nlink::frame::TAG_BATCH_WORK_CONN)
            .and_then(|v| v.get(..4))
            .map(|b| u32::from_be_bytes([b[0], b[1], b[2], b[3]]) as usize)
    } else {
        None
    };
    Some(NegotiatedNLink {
        ack: nlink::LoginAck {
            version: nlink::PROTOCOL_VERSION,
            caps: caps.bits(),
            trace_id: trace.to_hex(),
            session: pre.session.to_hex(),
        },
        caps,
        session: pre.session,
        trace,
        resume: pre.wants_resume(),
        batch_work_conn,
        resume_token: pre
            .tlvs
            .get_str(nlink::frame::TAG_RESUME_TOKEN)
            .filter(|s| !s.is_empty()),
    })
}

/// 把 `LoginResp._nlink` 的协商结果落到连接状态上。
///
/// 只有服务端回显了**非空能力**才启用；回显为空 / 没有这个字段（官方 frps）
/// 一律视为未协商。
fn apply_nlink_ack(conn: &mut FrpConn, resp: &LoginResp) {
    #[cfg(feature = "nlink")]
    {
        let Some(ack) = resp.nlink.as_ref() else {
            return;
        };
        let caps = nlink::Caps::new(ack.caps);
        if !caps.any() {
            return;
        }
        let session = nlink::TraceId::parse(&ack.session)
            .map(|t| nlink::ConnectionId::from_bytes(*t.as_bytes()))
            .unwrap_or_else(nlink::ConnectionId::random);
        let trace = nlink::TraceId::parse(&ack.trace_id).unwrap_or_else(nlink::TraceId::random);
        conn.enable_nlink(NLinkState::new(caps, session, trace));
        tracing::debug!(
            caps = %caps,
            trace = %trace,
            "NLink 协商成功"
        );
    }
    #[cfg(not(feature = "nlink"))]
    {
        let _ = (conn, resp);
    }
}

// ---------------------------------------------------------------------------
// 服务端握手
// ---------------------------------------------------------------------------

/// 服务端接受一条连接后的分类。
pub enum ServerAccept {
    /// 控制连接（已通过 token 校验并升级加密）
    Control {
        conn: FrpConn,
        /// 装箱：`Login` 是这个枚举里最大的成员，直接内联会把整个枚举撑大
        /// （clippy::large_enum_variant）。只有控制连接会用到它，装箱零代价。
        login: Box<Login>,
        /// 本次会话的角色（RBAC）。未启用 RBAC 时是「全权」角色。
        role: crate::security::Role,
        /// 本次会话协商出的 UDP 报文编码（true = 二进制）
        udp_binary: bool,
        /// 服务端**确认**启用的 FrpX 私有能力。
        ///
        /// 官方 frpc 不会在 Login 里声明能力，所以这里永远是 `default()`
        /// （全关）—— 于是它发这些私有消息的路径根本不会打开。
        caps: msg::FrpxCaps,
        /// 本次控制会话实际使用的 run_id（客户端提供的非空值优先，否则用服务端随机生成的值）。
        run_id: String,
        /// 待会话登记成功后再提交的 OIDC subject 绑定（token 模式为 `None`）。
        ///
        /// 握手阶段只验签，不写 verifier 的绑定表：授权拒绝 / `LoginResp`
        /// 发送失败 / 服务端 `max_clients` 拒绝等情况直接 drop 它 ⇒ 不会留下
        /// 孤儿绑定，也不会覆盖同 run_id 上仍在线的会话绑定。
        oidc_binding: Option<crate::auth::oidc::PendingSubjectBinding>,
    },
    /// 工作连接（明文，等待分配代理后回 StartWorkConn）
    Work { conn: FrpConn, msg: NewWorkConn },
    /// visitor 连接（stcp / xtcp / sudp 的接入方，明文，等待校验后回 NewVisitorConnResp）。
    ///
    /// 注意 `conn` 上已经带着这条控制会话协商出的 UDP 报文编码；配对 SUDP 时
    /// **不要**再去覆盖它——工作连接那侧也各自继承自己的协商值，两边本就一致。
    Visitor { conn: FrpConn, msg: NewVisitorConn },
}

/// v1 第一条消息应使用的长度上限；`Ok(None)` 表示消息体还没收全、需要继续读。
///
/// 默认是官方 10,240。`udp_large` 是**控制会话**协商出来的，而工作连接 /
/// visitor 是新建的连接：它们的首条消息（`NewWorkConn` / `NewVisitorConn`）
/// 可能带 10 KB+ 的代理名。这两类消息都带 `run_id`，所以先按 `run_id` 查到
/// 该会话协商出的上限再解析；查不到会话 / 未协商时仍按 10,240 拒绝，与官方
/// v1 对端的行为一致。
///
/// 只有这两类首消息才可能因 `udp_large` 合法超过默认上限；`Login`、`NewProxy`
/// 等其它类型仍按默认上限判断（`Login` 时 `udp_large` 尚未协商，不可能生效）。
fn v1_first_msg_max_len(buf: &[u8], lookup: Option<V1RunIdMaxMsgLen<'_>>) -> Result<Option<i64>> {
    // 头不全：按默认上限等着（超长 / 未知类型的报错仍由 take_msg_with_limit 给出）。
    if buf.len() < 9 {
        return Ok(Some(v1::DEFAULT_MAX_MSG_LENGTH));
    }
    let type_byte = buf[0];
    if type_byte != v1::TYPE_NEW_WORK_CONN && type_byte != v1::TYPE_NEW_VISITOR_CONN {
        return Ok(Some(v1::DEFAULT_MAX_MSG_LENGTH));
    }
    let Some(lookup) = lookup else {
        return Ok(Some(v1::DEFAULT_MAX_MSG_LENGTH));
    };
    let len = i64::from_be_bytes(buf[1..9].try_into().expect("9 字节 v1 头"));
    if len < 0 {
        return Ok(Some(v1::DEFAULT_MAX_MSG_LENGTH));
    }
    if len > v1::LARGE_UDP_MAX_MSG_LENGTH {
        // 已超过协商后的最大上限：用大上限解析，报错文案才是对端实际被允许的 66,060。
        return Ok(Some(v1::LARGE_UDP_MAX_MSG_LENGTH));
    }
    let len = len as usize;
    if buf.len() < 9 + len {
        // 消息体还没收全：先别把「超过 10,240」提前报出去，继续读。
        return Ok(None);
    }
    // 只窥探 `run_id`；未知字段由 serde 忽略。解析失败 / 没有 run_id 时
    // 退回默认上限，让正常的解析错误在调用方暴露出来。
    #[derive(serde::Deserialize)]
    struct RunIdOnly {
        #[serde(default)]
        run_id: String,
    }
    let Ok(peek) = serde_json::from_slice::<RunIdOnly>(&buf[9..9 + len]) else {
        return Ok(Some(v1::DEFAULT_MAX_MSG_LENGTH));
    };
    let limit = lookup(&peek.run_id)
        .unwrap_or(v1::DEFAULT_MAX_MSG_LENGTH)
        .clamp(v1::DEFAULT_MAX_MSG_LENGTH, v1::LARGE_UDP_MAX_MSG_LENGTH);
    Ok(Some(limit))
}

/// 服务端握手。**自动探测**对端是 v1 还是 v2（与官方 frps 一致）。
///
/// * `run_id` —— 本次会话的标识，会写进 LoginResp 下发给客户端。
/// * `max_clock_skew_secs` —— 登录时间戳允许的偏差（0 = 不校验）。
pub async fn server_handshake(
    stream: BoxStream,
    auth: &crate::security::AuthProvider,
    run_id: &str,
    max_clock_skew_secs: u64,
) -> Result<ServerAccept> {
    // 不做授权：任何通过认证的用户都拿到全权角色，等价于"没启用 RBAC"。
    server_handshake_authz(
        stream,
        auth,
        run_id,
        |_| Ok(crate::security::Role::unrestricted()),
        max_clock_skew_secs,
    )
    .await
}
/// 带授权的服务端握手。
///
/// `authorize` 在**认证通过之后、`LoginResp` 发出之前**被调用 —— 只有它返回
/// `Ok` 才会回"登录成功"，否则回一条带 `error` 的 `LoginResp`。
///
/// 这个顺序是硬要求。把授权放在响应之后（先回 OK 再断开）会出现一个很难查的
/// 现象：客户端认为自己**登录成功**了，于是这次断开只当成普通掉线，
/// 转入无限重连 —— 而 `loginFailExit`（默认 true，NetTool 那类宿主靠
/// "看子进程活没活"判断成败）永远不会触发，表现为"显示绿灯但实际不可用"。
pub async fn server_handshake_authz<F>(
    stream: BoxStream,
    auth: &crate::security::AuthProvider,
    run_id: &str,
    authorize: F,
    max_clock_skew_secs: u64,
) -> Result<ServerAccept>
where
    F: FnOnce(&str) -> std::result::Result<crate::security::Role, String>,
{
    server_handshake_authz_ext(
        stream,
        auth,
        run_id,
        authorize,
        max_clock_skew_secs,
        None,
        None,
        None,
    )
    .await
}

/// 服务端解析 v1 第一条消息前，按其中的 `run_id` 查询该控制会话协商出的
/// v1 单条消息上限（`Some(66_060)` = 协商了 `udp_large`；`None` = 未知会话）。
///
/// `udp_large` 属于**控制会话**，而工作连接 / visitor 是独立的新连接：它们的
/// 第一条消息（`NewWorkConn` / `NewVisitorConn`）可能带 10 KB+ 的代理名，
/// 必须在解析**之前**先按 `run_id` 拿到协商值，否则会被默认的 10,240 提前拒掉。
pub type V1RunIdMaxMsgLen<'a> = &'a (dyn Fn(&str) -> Option<i64> + Send + Sync);

/// [`server_handshake_authz`] + 官方 `[[httpPlugins]]` 的 Login 钩子。
///
/// 插件在**认证之前**执行：它可以拒绝登录（`reject`）或改写登录内容
/// （例如把 `user` 换成插件查出来的账号）。这与官方 `Control.worker()`
/// 的顺序一致 —— 插件先于 token/OIDC 校验。
///
/// `peer` 只用于插件响应的 `client_address` 字段；`None` 时留空。
///
/// `nlink_enabled` 是**运行期允许启用的能力位**（`None` = 运行期关掉 NLink）。
/// 协商结果 = 编译期实现 ∩ 对端声明 ∩ 运行期允许，三者缺一不可。
///
/// 参数确实多（连接、认证、run_id、授权闭包、时钟容差、插件、对端地址、
/// NLink 能力位），但每个都是握手必需的独立输入。打包成结构体只会把
/// 同一组参数搬到另一处定义，所以这里放行。
#[allow(clippy::too_many_arguments)]
pub async fn server_handshake_authz_ext<F>(
    stream: BoxStream,
    auth: &crate::security::AuthProvider,
    run_id: &str,
    authorize: F,
    max_clock_skew_secs: u64,
    plugins: Option<&crate::plugin::PluginManager>,
    peer: Option<std::net::SocketAddr>,
    nlink_enabled: Option<u64>,
) -> Result<ServerAccept>
where
    F: FnOnce(&str) -> std::result::Result<crate::security::Role, String>,
{
    server_handshake_authz_ext_with_v1_limit(
        stream,
        auth,
        run_id,
        authorize,
        max_clock_skew_secs,
        plugins,
        peer,
        nlink_enabled,
        None,
    )
    .await
}

/// [`server_handshake_authz_ext`] + 按 `run_id` 查询 v1 首条消息上限。
///
/// 服务端接入路径（`server/src/serve/conn.rs`）用它在解析 v1 首条
/// `NewWorkConn` / `NewVisitorConn` **之前**查该 `run_id` 对应控制会话的
/// `udp_large` 协商结果。其它调用方（测试 / 尚未接入 registry 的调用）
/// 走 [`server_handshake_authz_ext`]，首条消息仍按默认 10,240 解析。
#[allow(clippy::too_many_arguments)]
pub async fn server_handshake_authz_ext_with_v1_limit<F>(
    stream: BoxStream,
    auth: &crate::security::AuthProvider,
    run_id: &str,
    authorize: F,
    max_clock_skew_secs: u64,
    plugins: Option<&crate::plugin::PluginManager>,
    peer: Option<std::net::SocketAddr>,
    nlink_enabled: Option<u64>,
    v1_run_id_max_msg_len: Option<V1RunIdMaxMsgLen<'_>>,
) -> Result<ServerAccept>
where
    F: FnOnce(&str) -> std::result::Result<crate::security::Role, String>,
{
    server_handshake_authz_ext_with_v1_limit_and_hook(
        stream,
        auth,
        run_id,
        authorize,
        |_, _| {},
        max_clock_skew_secs,
        plugins,
        peer,
        nlink_enabled,
        v1_run_id_max_msg_len,
    )
    .await
}

/// [`server_handshake_authz_ext_with_v1_limit`] + 写成功 `LoginResp` 前的回调。
///
/// 官方 frp（`server/service.go` 的 `gate.markLoggedIn()`，0d37206a / f32adb3b）
/// 的顺序是：认证 / 授权 / 登记控制会话成功之后、**写出成功 LoginResp 之前**
/// 就把多路复用会话标为已登录。客户端一读到 LoginResp 就可能立刻并发打开
/// 工作 / visitor stream；若服务端等到握手返回才标记，这些合法流会被误算成
/// 登录前流，超过 2 条就关掉整条会话（Round 27 F2）。
///
/// `on_login_accepted(effective_run_id, resume_requested)` 在成功 `LoginResp`
/// 写入之前恰好调用一次（认证 / 授权 / 插件 / 校验失败的路径不会调用）：
///
/// * `effective_run_id` 是最终写进 LoginResp 的 run_id（客户端带回的优先）；
/// * `resume_requested` 表示 NLink 续传（`CAP_RESUME` + `FLAG_RESUME`）已协商，
///   调用方据此知道本次登录可能复用暂停会话、不占新的 `max_clients` 名额。
///
/// 回调是同步的；它只应做状态登记（不能 await、不能写 conn）。
#[allow(clippy::too_many_arguments)]
pub async fn server_handshake_authz_ext_with_v1_limit_and_hook<F, H>(
    stream: BoxStream,
    auth: &crate::security::AuthProvider,
    run_id: &str,
    authorize: F,
    on_login_accepted: H,
    max_clock_skew_secs: u64,
    plugins: Option<&crate::plugin::PluginManager>,
    peer: Option<std::net::SocketAddr>,
    nlink_enabled: Option<u64>,
    v1_run_id_max_msg_len: Option<V1RunIdMaxMsgLen<'_>>,
) -> Result<ServerAccept>
where
    F: FnOnce(&str) -> std::result::Result<crate::security::Role, String>,
    H: FnOnce(&str, bool),
{
    // 先用 v1 建连接对象：探测只在 raw 缓冲区上做事，跟协议无关
    let mut conn = FrpConn::new(stream, WireVersion::V1);
    let version = conn.detect_version().await?;

    // NLink：preamble 已经在 detect_version 里吃掉，这里只做"是否同意"。
    // 注意协商发生在**认证之前**也没问题：它只决定"能不能用扩展"，
    // 不携带任何身份信息，认证仍然在下面照常做。
    let negotiated = negotiate_nlink(conn.take_preamble(), nlink_enabled);

    // 首帧/首消息的解析：v2 要先处理 ClientHello，v1 直接就是消息
    let (type_id, body, crypto_state) = if version.is_v2() {
        let (ft, payload) = conn
            .read_frame()
            .await?
            .ok_or_else(|| anyhow!("客户端在发送首帧前断开"))?;
        let first_frame_type = ft;

        let mut msg_payload: Option<Vec<u8>> = None;
        let crypto_state = if ft == FRAME_CLIENT_HELLO {
            let hello: ClientHello = serde_json::from_slice(&payload)?;
            let server_hello = match wire::new_server_hello(&hello) {
                Ok(h) => h,
                Err(e) => {
                    let mut h = ServerHello::default();
                    h.selected.message.codec = wire::MESSAGE_CODEC_JSON.to_string();
                    h.error = e.to_string();
                    h
                }
            };
            let sh_payload = serde_json::to_vec(&server_hello)?;
            conn.write_frame_with_timeout(FRAME_SERVER_HELLO, &sh_payload, CONN_WRITE_TIMEOUT)
                .await?;
            if !server_hello.error.is_empty() {
                bail!("ServerHello 协商失败: {}", server_hello.error);
            }
            let algorithm = server_hello.selected.crypto.algorithm.clone();
            // 与 frp 一致：客户端宣告支持 binary 就选 binary
            let udp_binary =
                server_hello.selected.message.udp_packet_codec == wire::UDP_PACKET_CODEC_BINARY;
            conn.set_udp_codec(udp_binary);

            let next = conn
                .read_frame()
                .await?
                .ok_or_else(|| anyhow!("客户端在发送 Login 前断开"))?;
            if next.0 != FRAME_MESSAGE {
                bail!("期望消息帧，实际收到帧类型 {}", next.0);
            }
            msg_payload = Some(next.1);
            // ClientHello 的原始字节要留着算 transcript 哈希（v2 密钥派生的输入）
            Some((payload.clone(), sh_payload, algorithm, udp_binary))
        } else {
            None
        };

        let payload = msg_payload.unwrap_or(payload);
        if payload.len() < 2 {
            bail!("消息帧负载过短");
        }
        let type_id = u16::from_be_bytes([payload[0], payload[1]]);
        // 没走 ClientHello 的首帧必须是普通消息帧（v2 工作连接 / visitor
        // 按协议就不发 ClientHello）。非消息帧的负载即使碰巧长得像 Login，
        // 也留到下面按"缺少 v2 加密协商"回错误 LoginResp，而不是当成成功登录。
        if first_frame_type != FRAME_CLIENT_HELLO
            && first_frame_type != FRAME_MESSAGE
            && type_id != msg::TYPE_LOGIN
        {
            bail!("期望消息帧（帧类型 {FRAME_MESSAGE}），实际收到帧类型 {first_frame_type}");
        }
        (type_id, payload[2..].to_vec(), crypto_state)
    } else {
        // v1：第一条就是消息本身（类型字节 + 长度 + JSON），已由探测阶段
        // 留在缓冲区里，这里直接解析。
        //
        // 工作连接 / visitor 是独立的新连接，但 `udp_large` 由它们所属的
        // **控制会话**协商。首条消息可能带 10 KB+ 的代理名：先按 `run_id`
        // 查到协商上限，再用它解析；查不到会话 / 未协商仍按默认 10,240。
        loop {
            let max_len = match v1_first_msg_max_len(&conn.raw, v1_run_id_max_msg_len)? {
                Some(max_len) => max_len,
                None => {
                    // 大消息体还没收全：先别急着按默认上限报「超过 10,240」。
                    if !conn.fill().await? {
                        conn.ensure_clean_eof()?;
                        bail!("客户端在发送第一条消息前断开");
                    }
                    continue;
                }
            };
            let taken = {
                let buf = &mut conn.raw;
                v1::take_msg_with_limit(buf, max_len)?
            };
            if let Some((byte, body)) = taken {
                // 按控制会话协商值解析成功的首条消息：同一上限也要落到本连接，
                // 后续错误响应（例如长名 visitor 被拒）才能用它发送。
                conn.set_v1_max_msg_len(max_len);
                break (v1::type_id(byte).expect("take_msg 已校验"), body, None);
            }
            if !conn.fill().await? {
                conn.ensure_clean_eof()?;
                bail!("客户端在发送第一条消息前断开");
            }
        }
    };

    // ---- 工作连接：不允许携带 ClientHello ----
    if type_id == msg::TYPE_NEW_WORK_CONN {
        if crypto_state.is_some() {
            bail!("工作连接不允许携带 ClientHello");
        }
        let m = FrpMessage::decode(type_id, &body)?;
        match m {
            FrpMessage::NewWorkConn(nwc) => return Ok(ServerAccept::Work { conn, msg: nwc }),
            _ => unreachable!(),
        }
    }

    // ---- visitor 连接：同样不允许携带 ClientHello ----
    if type_id == msg::TYPE_NEW_VISITOR_CONN {
        if crypto_state.is_some() {
            bail!("visitor 连接不允许携带 ClientHello");
        }
        let m = FrpMessage::decode(type_id, &body)?;
        match m {
            FrpMessage::NewVisitorConn(nvc) => {
                return Ok(ServerAccept::Visitor { conn, msg: nvc });
            }
            _ => unreachable!(),
        }
    }

    if type_id != msg::TYPE_LOGIN {
        bail!("期望 Login 或 NewWorkConn，收到 type_id {type_id}");
    }
    let mut login = match FrpMessage::decode(type_id, &body)? {
        FrpMessage::Login(l) => l,
        _ => unreachable!(),
    };

    // v2 控制连接的 Login 必须在 ClientHello/ServerHello 之后：
    // 只有走完协商，后面才能用 transcript 派生 AEAD 密钥。
    //
    // 必须在插件钩子、认证和任何成功 LoginResp 之前拒绝：否则会先回
    // 成功 LoginResp，再在末尾误走 `enable_v1_crypto`（v2 连接直接报错），
    // 客户端会把"已登录后掉线"当成普通重连而不触发 loginFailExit。
    // 错误文案与上游 `newControlReadWriter` 的 missing v2 crypto negotiation 对齐。
    if version.is_v2() && crypto_state.is_none() {
        let _ = conn
            .send_msg_with_timeout(
                &FrpMessage::LoginResp(LoginResp {
                    version: super::FRP_WIRE_VERSION.to_string(),
                    error: MISSING_V2_CRYPTO_NEGOTIATION.to_string(),
                    ..Default::default()
                }),
                CONN_WRITE_TIMEOUT,
            )
            .await;
        bail!("{MISSING_V2_CRYPTO_NEGOTIATION}");
    }

    // ---- 官方 `[[httpPlugins]]`：Login 钩子 ----
    //
    // 必须在 token / OIDC 校验之前，与官方 frps 的 `Control.worker()` 一致。
    // 插件可以：① 直接拒绝（用户管理 / 黑名单）；② 改写 user 等字段，让
    // 后面的认证按插件给定的身份执行。失败/拒绝时明文回 LoginResp，
    // 让客户端明确知道"登录被拒"而不是无限重连。
    if let Some(plugins) = plugins {
        if !plugins.is_empty() {
            let content = crate::plugin::login_content(
                &login,
                &peer.map(|p| p.to_string()).unwrap_or_default(),
            )?;
            match plugins
                .handle_mutable(crate::plugin::OP_LOGIN, content)
                .await
            {
                Ok(mut new_content) => {
                    // 插件通常会原样带回 `client_address`，但把它去掉更稳妥：
                    // Login 结构里本来就没有这个字段，serde 会忽略，不过
                    // 这里显式移除能避免插件把任意大对象塞回来。
                    if let Some(obj) = new_content.as_object_mut() {
                        obj.remove("client_address");
                    }
                    if let Err(e) = crate::plugin::apply_login_content(&mut login, new_content) {
                        // Round 21 extra x15-plugin-http：插件返回的 JSON 信封合法、
                        // 但 `content` 字段类型不对时，不能经 `?` 直接把错误冒泡
                        // 成握手级错误（客户端只看到断链、反复重连）。与插件拒绝 /
                        // 调用失败同一条路径：先回带 error 的 `LoginResp` 再关闭。
                        let reason = format!(
                            "send {} request to plugin error: {e:#}",
                            crate::plugin::OP_LOGIN
                        );
                        let _ = conn
                            .send_msg_with_timeout(
                                &FrpMessage::LoginResp(LoginResp {
                                    error: reason.clone(),
                                    ..Default::default()
                                }),
                                CONN_WRITE_TIMEOUT,
                            )
                            .await;
                        bail!("HTTP 插件返回的 Login 内容无法解析：{reason}");
                    }
                }
                Err(e) => {
                    let reason = e.to_string();
                    let _ = conn
                        .send_msg_with_timeout(
                            &FrpMessage::LoginResp(LoginResp {
                                error: reason.clone(),
                                ..Default::default()
                            }),
                            CONN_WRITE_TIMEOUT,
                        )
                        .await;
                    bail!("HTTP 插件拒绝登录：{reason}");
                }
            }
        }
    }

    // **先校验时间戳新鲜性**，
    //   再比凭证。
    //
    // 顺序有讲究：先判时间成本更低，而且能让"过期"与"凭证错"两种失败
    // 在日志里**分开**，便于运维定位（时钟不准 vs 配置错）。
    //
    // 为什么必须加这一步：v1 的凭证是 `md5(token + ts)`，原先只用报文
    // 自报的 ts 重算比对、**不做新鲜性校验**；而 `Login` 在加密建立之前
    // **明文发送**。⇒ 同链路嗅探到一条 Login 就能**原样重放**拿到完整会话
    // （无期限），并且每个候选 token 只需 1 次 MD5 即可离线验证。
    //
    // `max_clock_skew_secs == 0` 表示关闭（逃生开关，给时钟严重不准的设备）。
    // 官方 frpc 的 `Login.Timestamp` 就是发报文时的 unix 时间，
    // 默认 ±300 秒窗口对它**零感知**。
    //
    // **这一步不再单独调用** ——
    //   新鲜性校验已经并进 `verify_login` 内部（见那里的长注释）。
    //
    //   为什么并进去：原先它是**独立的一步**，于是"想校验凭证就顺手调一下"
    //   成了调用方的责任，而**另外四条凭证路径全都忘了**（vnet / 工作连接 /
    //   visitor 签名 / p2p 打洞签名），实测可无限期重放并打通双向 MITM。
    //   现在 `verify_login` 的 `skew` 是必需参数，**没有"只校验凭证"的入口**。
    //
    //   两种失败在日志里仍然分得开（错误文案不同），所以原设计的收益没丢。

    // 认证：token 方式比 `md5(secret+ts)`，OIDC 方式验签 access token。
    //
    // 失败时回的文案与官方 frps **逐字一致**（token 方式下），因为第三方
    // 平台的错误提示会拿它做匹配 —— 换了措辞用户会以为是自己配置错了。
    // 官方 frps 会复用客户端在 Login.run_id 里提供的标识（同一个客户端重连时
    // 会带上上次服务端下发的 run_id）。先校验再按它回 LoginResp；旧控制连接
    // 的替换由上层 registry 处理。
    let effective_run_id = if login.run_id.is_empty() {
        run_id.to_string()
    } else {
        login.run_id.clone()
    };
    if let Err(e) = validate_run_id(&effective_run_id) {
        let _ = conn
            .send_msg_with_timeout(
                &FrpMessage::LoginResp(LoginResp {
                    error: e.clone(),
                    ..Default::default()
                }),
                CONN_WRITE_TIMEOUT,
            )
            .await;
        bail!("invalid run id: {e}");
    }
    let (subject, oidc_binding) = match auth.verify_login_pending(
        &login.privilege_key,
        login.timestamp,
        &effective_run_id,
        max_clock_skew_secs,
    ) {
        Ok(v) => v,
        Err(e) => {
            // 官方 frps 也是明文回这条错误（此时还没建立加密）
            let _ = conn
                .send_msg_with_timeout(
                    &FrpMessage::LoginResp(LoginResp {
                        error: e.to_string(),
                        ..Default::default()
                    }),
                    CONN_WRITE_TIMEOUT,
                )
                .await;
            bail!("认证失败：{e}");
        }
    };
    if auth.method() == crate::security::AuthMethod::Oidc {
        // 空 `sub`（无 sub 的 client-credentials token）也要留下这条日志：
        // 它不是"没做 OIDC 认证"，而是"已验证但无租户身份"。
        tracing::debug!(subject = %subject, user = %login.user, "OIDC 登录成功");
    }

    // 授权（RBAC / 用户白名单）。必须在这里做 —— 见函数注释：
    // 落到 LoginResp 之后，客户端就会把"被拒"当成"连上又掉线"。
    //
    // 授权身份由 `resolve_login_identity` 统一裁决：
    // * OIDC：只信 token 验签后的 `sub`。`sub` 缺失 / null 会被归一成空串
    //   （go-oidc 语义，见 `auth::oidc::subject_from_claims`），空串**就是**
    //   已验证身份，绝不能再回退到客户端自报的 `login.user` —— 否则任何
    //   无 `sub` 的 M2M token 只要把 `user` 写成 `admin` 就能命中
    //   `[[roles]]` / `allowUsers`（Round 21 x25/x44：RBAC 绕过）。
    // * token：沿用官方语义的 `login.user`（共享密钥模式没有 subject）。
    //
    // `login.user` 也一并覆盖为授权身份（OIDC 空 `sub` 同样覆盖成空串），
    // 这样进入 `ClientState.user`、后续 `allowUsers` / `{user}.` 命名空间 /
    // 审计的都是已验身份，而不是客户端自报值。
    let (auth_identity, effective_login_user) =
        crate::security::resolve_login_identity(auth.method(), &subject, &login.user);
    let role = match authorize(auth_identity) {
        Ok(r) => r,
        Err(e) => {
            // 此刻还没升级加密，LoginResp 明文发（与认证失败路径一致）
            let _ = conn
                .send_msg_with_timeout(
                    &FrpMessage::LoginResp(LoginResp {
                        error: e.clone(),
                        ..Default::default()
                    }),
                    CONN_WRITE_TIMEOUT,
                )
                .await;
            bail!("授权失败：{e}");
        }
    };
    login.user = effective_login_user.to_string();

    // 能力协商：客户端声明了、且服务端也支持，才回显 —— 回显了才算生效。
    let declared = login.frpx.clone().unwrap_or_default();
    let mut caps = msg::FrpxCaps::default();
    if declared.server_cmd {
        caps.server_cmd = true;
    }
    // 回显"工作连接必须带凭证"。
    //
    // 这是**服务端对这条会话的期待**，由客户端自己在 Login 里声明
    // （FrpX ≥ 0.5.5 恒声明）。回显之后服务端就知道：这条会话的
    // 工作连接**必须**带正确凭证，空凭证一律拒绝。
    //
    // 官方 frpc 不声明这个位 ⇒ 不会回显 ⇒ 服务端对它的工作连接
    // 退回"源 IP 一致"校验（官方默认不带凭证，实测一刀切会把它挡死）。
    if declared.work_conn_cred {
        caps.work_conn_cred = true;
    }
    // v2 的二进制 UDP 是握手协商出来的，与 Login 里的声明无关；
    // v1 没有握手协商这一步，只能靠这里。
    if version == WireVersion::V1 && declared.udp_binary {
        caps.udp_binary = true;
        conn.set_v1_udp_binary(true);
    }
    // v1 大报文上限：与 udp_binary 一样只对 v1 协商，且必须由客户端声明、
    // 服务端回显才生效（旧版 FrpX 客户端不会声明 ⇒ 仍按 10,240 收）。
    // v2 有自己的 64 KiB 帧上限，不参与这个能力位。
    if version == WireVersion::V1 && declared.udp_large {
        caps.udp_large = true;
        conn.set_udp_large(true);
    }

    // 官方顺序：决定回成功 LoginResp 之后、写出之前，把多路复用会话记为已登录。
    // 客户端读到 LoginResp 后立刻并发打开的 stream 不得再被计入登录前额度
    // （Round 27 F2）。认证 / 授权 / 校验失败的路径都在上面提前返回，不会走到
    // 这里；调用方按 `resume_requested` 区分"可能复用暂停会话"的情况。
    let resume_requested = negotiated
        .as_ref()
        .is_some_and(|n| n.resume && n.caps.contains(nlink::CAP_RESUME));
    on_login_accepted(&effective_run_id, resume_requested);

    // LoginResp 必须明文发送（客户端此时还没升级加密）。
    // 多挂一个 `_frpx` 字段：官方 frpc 会忽略未知字段，而 FrpX 客户端
    // 只认**回显**过来的能力 —— 这是"连官方 frps 时行为不变"的关键。
    conn.send_msg_with_timeout(
        &FrpMessage::LoginResp(LoginResp {
            version: super::FRP_WIRE_VERSION.to_string(),
            run_id: effective_run_id.clone(),
            // 回显**已生效**的登录身份（OIDC 是验签后的 sub；token 模式是
            // 插件改写后的 user）。客户端配置里的 `user` 常为空或与之不同，
            // 没有这个回显它就无法按服务端的 `{user}.` 命名空间解析回显全名。
            user: Some(login.user.clone()),
            frpx: if caps.any() { Some(caps.clone()) } else { None },
            #[cfg(feature = "nlink")]
            nlink: negotiated.as_ref().map(|n| n.ack.clone()),
            ..Default::default()
        }),
        CONN_WRITE_TIMEOUT,
    )
    .await?;

    // 控制通道加密密钥：无论 token 还是 OIDC，都是配置里解析后的 auth.token
    // （OIDC-only 时为空）；access token 只用于登录认证。
    let control_key = auth.control_key(&login.privilege_key);
    let udp_binary = crypto_state
        .as_ref()
        .map(|(_, _, _, udp_binary)| *udp_binary)
        .unwrap_or(false)
        || caps.udp_binary;
    match (version, crypto_state) {
        // v2：用 transcript 派生 AEAD 密钥
        (WireVersion::V2, Some((ch_payload, sh_payload, algorithm, _))) => {
            let transcript = transcript_hash(&ch_payload, &sh_payload);
            let (c2s, s2c) = derive_control_keys(control_key.as_bytes(), &algorithm, &transcript)?;
            conn.upgrade(c2s, s2c)?; // 服务端用 c2s 读、s2c 写
        }
        // v1：套 PBKDF2 + AES-128-CFB
        (WireVersion::V1, None) => conn.enable_v1_crypto(&control_key)?,
        // 上面的 Login 闸门已经拦下缺 ClientHello 的 v2 控制连接；
        // 这里再兜底，绝不能把 v1 的 CFB 套到 v2 连接上。
        (WireVersion::V2, None) => bail!("{MISSING_V2_CRYPTO_NEGOTIATION}"),
        (WireVersion::V1, Some(_)) => bail!("v1 控制连接不应带有 v2 ClientHello 协商"),
    }

    // NLink 状态在加密**之后**落到连接上：之后的扩展帧都走密文，
    // 与标准消息同一条路径。
    if let Some(n) = negotiated {
        let mut st = NLinkState::new(n.caps, n.session, n.trace);
        st.resume = n.resume;
        st.batch_work_conn = n.batch_work_conn;
        // 客户端出示的一次性续传令牌，服务端在续传判定时要校验并消费它
        st.resume_token = n.resume_token;
        conn.enable_nlink(st);
    }

    Ok(ServerAccept::Control {
        conn,
        login: Box::new(login),
        role,
        udp_binary,
        caps,
        run_id: effective_run_id,
        oidc_binding,
    })
}

fn validate_run_id(run_id: &str) -> Result<(), String> {
    if run_id.is_empty() {
        return Err("run id cannot be empty".to_string());
    }
    if run_id.len() > 64 {
        return Err(format!(
            "run id is too long: length {} exceeds maximum 64",
            run_id.len()
        ));
    }
    // 与官方 `validation.ValidateRunID` 的 `!unicode.IsPrint(r)` 同口径
    // （`char::is_control` 只覆盖 Cc，会放过 U+2028 / U+00A0 / U+200B 等
    // Go 拒绝的非打印字符；见 `util::is_go_printable`）。
    if run_id.chars().any(|c| !crate::util::is_go_printable(c)) {
        return Err("run id contains non-printable character".to_string());
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// 工作连接握手（助手）
// ---------------------------------------------------------------------------

/// 客户端建立一条工作连接并等待 `StartWorkConn`。
///
/// 返回 `(stream, leftover, start_msg)`：之后直接在这条流上转发原始字节。
pub async fn client_work_conn(
    stream: BoxStream,
    version: WireVersion,
    run_id: &str,
    token: &str,
    ts: i64,
) -> Result<(BoxStream, Vec<u8>, StartWorkConn)> {
    client_work_conn_with(
        stream,
        version,
        run_id,
        &crate::security::Credential::Token(token.to_string()),
        ts,
        None,
        v1::DEFAULT_MAX_MSG_LENGTH,
    )
    .await
}

/// [`client_work_conn`] + NLink 身份令牌。
///
/// 会话协商了 `CAP_IDENTITY` 时，服务端会**要求**这张令牌；没协商时传 `None`，
/// 报文与 0.6.x 逐字节一致（`_nlink` 字段不会出现）。
pub async fn client_work_conn_with(
    stream: BoxStream,
    version: WireVersion,
    run_id: &str,
    // 这里必须是 `Credential` 而不是 `&str`：
    //   token 模式发 `auth_key(token, ts)` 派生值，OIDC 模式必须发**原始 JWT**
    //   （服务端 OIDC 分支要解析签名与 sub）。0.7.6 及以前固定发派生值，
    //   导致 OIDC 部署下所有工作连接被服务端以「不是合法的 JWT」拒掉 ——
    //   控制连接能登录、代理列表也显示已注册，但**一条隧道都用不了**。
    credential: &crate::security::Credential,
    ts: i64,
    // 关掉 `nlink` feature 时这个参数用不上（下面整段被 cfg 掉），
    // 但签名保持一致，免得调用点也要跟着写 `#[cfg]`。
    #[cfg_attr(not(feature = "nlink"), allow(unused_variables))] nlink_identity: Option<&str>,
    // 本会话协商出的 v1 单条消息上限（默认 10,240；`udp_large` 后 66,060）。
    // `StartWorkConn` 带线上全名，长名代理必须按协商值收发，否则握手就被
    // 默认上限拒掉。v2 用固定帧上限，这个参数不影响它。
    v1_max_msg_len: i64,
) -> Result<(BoxStream, Vec<u8>, StartWorkConn)> {
    let mut conn = FrpConn::new(stream, version);
    conn.set_v1_max_msg_len(v1_max_msg_len);
    // v2 要求每条连接都先发魔术字；v1 什么都不发，直接上消息
    conn.write_magic().await?;
    let privilege_key = credential.wire_value(ts);
    // 两种 feature 配置下字段数不同，所以整个构造函数写两遍。
    // 用 `#[cfg]` 而不是 `..Default::default()`：后者在默认配置下会被
    // clippy 判成"所有字段都已指定、这行没作用"（needless_update）。
    #[cfg(feature = "nlink")]
    let new_work = NewWorkConn {
        run_id: run_id.to_string(),
        privilege_key,
        timestamp: ts,
        nlink: nlink_identity.map(str::to_string),
    };
    #[cfg(not(feature = "nlink"))]
    let new_work = NewWorkConn {
        run_id: run_id.to_string(),
        privilege_key,
        timestamp: ts,
    };
    conn.send_msg(&FrpMessage::NewWorkConn(new_work)).await?;

    match conn.recv_msg().await? {
        Some(FrpMessage::StartWorkConn(s)) => {
            if !s.error.is_empty() {
                bail!("StartWorkConn 返回错误: {}", s.error);
            }
            let (stream, leftover) = conn.into_stream();
            Ok((stream, leftover, s))
        }
        Some(other) => bail!("期望 StartWorkConn，收到 {}", other.name()),
        None => bail!("服务端在工作连接握手完成前断开"),
    }
}

/// 客户端建立一条 **visitor 连接**（stcp / xtcp 的接入通道）。
///
/// 时序与工作连接类似，但首帧是 `NewVisitorConn`，服务端回 `NewVisitorConnResp`。
/// 校验通过后这条连接直接变成裸字节通道（服务端会把它与 provider 的工作连接对接）。
///
/// 返回 `(stream, leftover)`：leftover 是已经读进来但还没消费的字节
/// （visitor 收到 Resp 后可能立刻开始发数据，必须原样交给转发方）。
pub async fn client_visitor_conn(
    stream: BoxStream,
    version: WireVersion,
    run_id: &str,
    proxy_name: &str,
    secret_key: &str,
) -> Result<(BoxStream, Vec<u8>)> {
    client_visitor_conn_with_transport(
        stream,
        version,
        run_id,
        proxy_name,
        secret_key,
        false,
        false,
        v1::DEFAULT_MAX_MSG_LENGTH,
    )
    .await
}

/// 同 [`client_visitor_conn`]，可指定加解密 / 压缩与 v1 消息上限。
///
/// `v1_max_msg_len` 填会话协商值（默认 10,240；协商 `udp_large` 后 66,060）：
/// `NewVisitorConn` 的 `proxy_name` 与回包都可能因长代理名超过默认上限，
/// 握手连接必须继承控制会话的协商结果，而不能用 `FrpConn::new` 的默认值。
#[allow(clippy::too_many_arguments)]
pub async fn client_visitor_conn_with_transport(
    stream: BoxStream,
    version: WireVersion,
    run_id: &str,
    proxy_name: &str,
    secret_key: &str,
    use_encryption: bool,
    use_compression: bool,
    v1_max_msg_len: i64,
) -> Result<(BoxStream, Vec<u8>)> {
    let mut conn = FrpConn::new(stream, version);
    conn.set_v1_max_msg_len(v1_max_msg_len);
    conn.write_magic().await?;

    let ts = now_unix_secs() as i64;
    conn.send_msg(&FrpMessage::NewVisitorConn(NewVisitorConn {
        run_id: run_id.to_string(),
        proxy_name: proxy_name.to_string(),
        // 与官方 frpc 一致：hex(md5(secret_key + timestamp))
        sign_key: msg::auth_key(secret_key, ts),
        timestamp: ts,
        use_encryption,
        use_compression,
    }))
    .await?;

    match conn.recv_msg().await? {
        Some(FrpMessage::NewVisitorConnResp(r)) => {
            if !r.error.is_empty() {
                bail!("NewVisitorConnResp 返回错误: {}", r.error);
            }
            let (stream, leftover) = conn.into_stream();
            if use_encryption || use_compression {
                let key = use_encryption.then(|| super::v1::derive_key(secret_key.as_bytes()));
                let wrapped = super::proxy_stream::ProxyStream::new(
                    super::stream::PrefixedStream::new(leftover, stream),
                    key,
                    use_compression,
                );
                return Ok((Box::pin(wrapped), Vec::new()));
            }
            Ok((stream, leftover))
        }
        Some(other) => bail!("期望 NewVisitorConnResp，收到 {}", other.name()),
        None => bail!("服务端在 visitor 连接握手完成前断开"),
    }
}

// ---------------------------------------------------------------------------
// 测试
// ---------------------------------------------------------------------------
//
// 这里用 `tokio::io::duplex` 当场造一条内存流，一端跑真的客户端握手，
// 另一端当"假 frps"**直接看线上字节**。价值在于：握手时序（哪条消息是明文、
// 从哪一条开始加密）是纯时序契约，只有盯着字节才能验证。
#[cfg(test)]
mod tests {
    use super::*;
    use crate::frp::msg::{FrpMessage, LoginResp, Ping};
    use crate::frp::v1;
    use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite};

    const TOKEN: &str = "tok";
    const RUN_ID: &str = "run-1";

    #[tokio::test]
    async fn coalesced_messages_keep_one_buffer_and_preserve_handoff_bytes() {
        for version in [WireVersion::V1, WireVersion::V2] {
            let (stream, _peer) = tokio::io::duplex(64);
            let mut conn = FrpConn::new(Box::pin(stream), version);
            let frame = conn.encode_message_frame(&FrpMessage::ReqWorkConn).unwrap();
            let mut bytes = frame.repeat(128);
            bytes.extend_from_slice(b"first bytes");
            let ptr = bytes.as_ptr();
            conn.push_leftover(bytes, false);
            for _ in 0..128 {
                assert!(matches!(
                    conn.recv_msg().await.unwrap(),
                    Some(FrpMessage::ReqWorkConn)
                ));
                assert_eq!(conn.raw.as_ptr(), ptr);
                assert_eq!(conn.raw.len(), 128 * frame.len() + 11);
            }
            let (_, tail) = conn.into_stream();
            assert_eq!(tail, b"first bytes");
        }
    }

    #[test]
    fn v2_帧解析_拒绝非法_flags_和超长负载() {
        let mut partial = vec![0u8, 16, 0, 0, 0, 0];
        assert!(take_frame(&mut partial).unwrap().is_none(), "头不完整");

        let mut bad_flags = wire::encode_frame(FRAME_MESSAGE, b"x");
        bad_flags[2] = 1;
        let err = take_frame(&mut bad_flags).unwrap_err().to_string();
        assert!(err.contains("flags"), "{err}");

        let mut too_big = Vec::new();
        too_big.extend_from_slice(&FRAME_MESSAGE.to_be_bytes());
        too_big.extend_from_slice(&0u16.to_be_bytes());
        too_big.extend_from_slice(&((wire::MAX_FRAME_PAYLOAD + 1) as u32).to_be_bytes());
        let err = take_frame(&mut too_big).unwrap_err().to_string();
        assert!(err.contains("超过上限"), "{err}");
    }

    #[test]
    fn v2_帧解析_保留剩余字节并允许零长负载() {
        let mut buf = wire::encode_frame(FRAME_MESSAGE, b"hello");
        buf.extend_from_slice(&wire::encode_frame(FRAME_SERVER_HELLO, b""));
        let (ft, payload) = take_frame(&mut buf).unwrap().unwrap();
        assert_eq!(ft, FRAME_MESSAGE);
        assert_eq!(payload, b"hello");
        let (ft, payload) = take_frame(&mut buf).unwrap().unwrap();
        assert_eq!(ft, FRAME_SERVER_HELLO);
        assert!(payload.is_empty());
        assert!(take_frame(&mut buf).unwrap().is_none());
    }

    fn assert_unexpected_eof(err: anyhow::Error, case: &str) {
        let kind = err
            .downcast_ref::<std::io::Error>()
            .map(std::io::Error::kind);
        assert_eq!(
            kind,
            Some(std::io::ErrorKind::UnexpectedEof),
            "{case} 必须返回 UnexpectedEof，实际：{err:#}"
        );
    }

    /// v2 明文帧在 EOF 时若只剩半截帧头/帧体，必须报 UnexpectedEof，
    /// 不能伪装成"对端正常关闭"。
    #[tokio::test]
    async fn v2_明文部分帧头或帧体在_eof_时报_unexpected_eof() {
        let full = wire::encode_frame(FRAME_MESSAGE, b"hello");
        for (case, bytes) in [
            ("部分帧头（4/8 字节）", full[..4].to_vec()),
            (
                "部分帧体（帧头声明 5 字节，仅 3 字节）",
                full[..full.len() - 2].to_vec(),
            ),
        ] {
            let (mut peer, server_io) = tokio::io::duplex(64 * 1024);
            peer.write_all(&bytes).await.unwrap();
            drop(peer);
            let mut conn = FrpConn::new(Box::pin(server_io), WireVersion::V2);
            let err = conn
                .read_frame()
                .await
                .expect_err("半帧不能被当成 clean EOF");
            assert_unexpected_eof(err, case);
        }
    }

    #[tokio::test]
    async fn v2_明文完整帧边界与空流_eof_仍返回_none() {
        // 空流：本来就在帧边界，属于正常关闭。
        let (peer, server_io) = tokio::io::duplex(64 * 1024);
        drop(peer);
        let mut empty = FrpConn::new(Box::pin(server_io), WireVersion::V2);
        assert!(
            empty.read_frame().await.unwrap().is_none(),
            "空流 EOF 应保持 clean EOF"
        );

        // 完整帧之后 EOF：第一帧照常返回，下一次读取才是 clean EOF。
        let (mut peer, server_io) = tokio::io::duplex(64 * 1024);
        peer.write_all(&wire::encode_frame(FRAME_MESSAGE, b"ok"))
            .await
            .unwrap();
        drop(peer);
        let mut conn = FrpConn::new(Box::pin(server_io), WireVersion::V2);
        let (ft, payload) = conn.read_frame().await.unwrap().expect("应读出完整帧");
        assert_eq!(ft, FRAME_MESSAGE);
        assert_eq!(payload, b"ok");
        assert!(
            conn.read_frame().await.unwrap().is_none(),
            "完整帧边界后的 EOF 应保持 clean EOF"
        );
    }

    fn sealed_v2_wire(plain: &[u8]) -> Vec<u8> {
        crate::frp::crypto::AeadWriter::new(&[7u8; 32])
            .unwrap()
            .seal(plain)
            .unwrap()
    }

    async fn read_v2_encrypted_at_eof(wire_bytes: Vec<u8>) -> Result<Option<(u16, Vec<u8>)>> {
        let (mut peer, server_io) = tokio::io::duplex(64 * 1024);
        peer.write_all(&wire_bytes).await.unwrap();
        drop(peer);
        let mut conn = FrpConn::new(Box::pin(server_io), WireVersion::V2);
        conn.upgrade(vec![7u8; 32], vec![9u8; 32]).unwrap();
        conn.read_frame().await
    }

    /// AEAD 流在 EOF 截断：缺 stream nonce、缺长度头/密文，或者解出了一截
    /// 不完整的明文帧，都必须报 UnexpectedEof（半截密文以前会被静默丢掉）。
    #[tokio::test]
    async fn v2_加密流部分_nonce_或密文帧在_eof_时报_unexpected_eof() {
        let full = sealed_v2_wire(&wire::encode_frame(FRAME_MESSAGE, b"hello"));
        let partial_plain = sealed_v2_wire(&wire::encode_frame(FRAME_MESSAGE, b"hello")[..3]);
        for (case, bytes) in [
            ("部分 stream nonce（5/12 字节）", full[..5].to_vec()),
            (
                "只有完整 12 字节 stream nonce、缺长度头",
                full[..12].to_vec(),
            ),
            (
                "stream nonce + 部分长度头（12+2 字节）",
                full[..14].to_vec(),
            ),
            (
                "部分 AEAD 密文（截掉末尾 3 字节）",
                full[..full.len() - 3].to_vec(),
            ),
            ("密文完整但明文帧只有 3 字节", partial_plain.clone()),
        ] {
            let err = read_v2_encrypted_at_eof(bytes)
                .await
                .expect_err("加密半帧不能被当成 clean EOF");
            assert_unexpected_eof(err, case);
        }
    }

    #[tokio::test]
    async fn v2_加密完整帧边界与空流_eof_仍返回_none() {
        let (peer, server_io) = tokio::io::duplex(64 * 1024);
        drop(peer);
        let mut empty = FrpConn::new(Box::pin(server_io), WireVersion::V2);
        empty.upgrade(vec![7u8; 32], vec![9u8; 32]).unwrap();
        assert!(
            empty.read_frame().await.unwrap().is_none(),
            "加密连接空流 EOF 应保持 clean EOF"
        );

        let (mut peer, server_io) = tokio::io::duplex(64 * 1024);
        peer.write_all(&sealed_v2_wire(&wire::encode_frame(FRAME_MESSAGE, b"ok")))
            .await
            .unwrap();
        drop(peer);
        let mut conn = FrpConn::new(Box::pin(server_io), WireVersion::V2);
        conn.upgrade(vec![7u8; 32], vec![9u8; 32]).unwrap();
        let (ft, payload) = conn.read_frame().await.unwrap().expect("应读出完整加密帧");
        assert_eq!(ft, FRAME_MESSAGE);
        assert_eq!(payload, b"ok");
        assert!(
            conn.read_frame().await.unwrap().is_none(),
            "加密完整帧边界后的 EOF 应保持 clean EOF"
        );
    }

    /// v1 明文半截消息：1 个类型字节 + 不完整长度头、或不完整 JSON 体。
    #[tokio::test]
    async fn v1_明文部分消息头或消息体在_eof_时报_unexpected_eof() {
        let body = serde_json::to_vec(&Ping {
            timestamp: 7,
            ..Default::default()
        })
        .unwrap();
        let full = v1::encode_msg(v1::TYPE_PING, &body);
        for (case, bytes) in [
            ("部分消息头（类型字节 + 4/8 长度字节）", full[..5].to_vec()),
            (
                "部分消息体（长度声明完整，截掉末尾 2 字节）",
                full[..full.len() - 2].to_vec(),
            ),
        ] {
            let (mut peer, server_io) = tokio::io::duplex(64 * 1024);
            peer.write_all(&bytes).await.unwrap();
            drop(peer);
            let mut conn = FrpConn::new(Box::pin(server_io), WireVersion::V1);
            let err = conn
                .recv_msg()
                .await
                .expect_err("半截消息不能被当成 clean EOF");
            assert_unexpected_eof(err, case);
        }
    }

    /// v1 登录后是 CFB 流密码：密文被截断时解出的明文同样是不完整消息，
    /// EOF 必须报 UnexpectedEof。
    #[tokio::test]
    async fn v1_加密流部分消息在_eof_时报_unexpected_eof() {
        let body = serde_json::to_vec(&Ping {
            timestamp: 8,
            ..Default::default()
        })
        .unwrap();
        let plain = v1::encode_msg(v1::TYPE_PING, &body);
        let mut enc = v1::CryptoStream::new(TOKEN);
        let full = enc.encrypt(&plain);

        for (case, bytes) in [
            ("只有 16 字节 IV、没有任何密文", full[..v1::IV_LEN].to_vec()),
            (
                // 只截掉密文尾巴：IV 仍在，能解出一段不完整明文。
                "加密消息体截断",
                full[..full.len() - 2].to_vec(),
            ),
        ] {
            let (mut peer, server_io) = tokio::io::duplex(64 * 1024);
            peer.write_all(&bytes).await.unwrap();
            drop(peer);
            let mut conn = FrpConn::new(Box::pin(server_io), WireVersion::V1);
            conn.enable_v1_crypto(TOKEN).unwrap();
            let err = conn
                .recv_msg()
                .await
                .expect_err("加密半截消息不能被当成 clean EOF");
            assert_unexpected_eof(err, case);
        }
    }

    #[tokio::test]
    async fn v1_完整消息边界与空流_eof_仍返回_none() {
        // 明文空流 / 完整消息后的 EOF。
        for encrypted in [false, true] {
            let (peer, server_io) = tokio::io::duplex(64 * 1024);
            drop(peer);
            let mut empty = FrpConn::new(Box::pin(server_io), WireVersion::V1);
            if encrypted {
                empty.enable_v1_crypto(TOKEN).unwrap();
            }
            assert!(
                empty.recv_msg().await.unwrap().is_none(),
                "v1 encrypted={encrypted}: 空流 EOF 应保持 clean EOF"
            );

            let body = serde_json::to_vec(&Ping {
                timestamp: 9,
                ..Default::default()
            })
            .unwrap();
            let plain = v1::encode_msg(v1::TYPE_PING, &body);
            let bytes = if encrypted {
                v1::CryptoStream::new(TOKEN).encrypt(&plain)
            } else {
                plain
            };
            let (mut peer, server_io) = tokio::io::duplex(64 * 1024);
            peer.write_all(&bytes).await.unwrap();
            drop(peer);
            let mut conn = FrpConn::new(Box::pin(server_io), WireVersion::V1);
            if encrypted {
                conn.enable_v1_crypto(TOKEN).unwrap();
            }
            assert!(
                matches!(conn.recv_msg().await.unwrap(), Some(FrpMessage::Ping(_))),
                "v1 encrypted={encrypted}: 应读出完整消息"
            );
            assert!(
                conn.recv_msg().await.unwrap().is_none(),
                "v1 encrypted={encrypted}: 完整消息边界后的 EOF 应保持 clean EOF"
            );
        }
    }

    /// 回归（Round 8）：v2 控制 Login 没带 ClientHello 时，服务端不能在
    /// 认证成功并回成功 LoginResp 后才因为 `enable_v1_crypto` 报错。
    /// 必须在插件/认证之前回错误 LoginResp（上游同款 missing v2 crypto negotiation）。
    #[tokio::test]
    async fn v2_控制_login_缺少_client_hello_时回错误_login_resp_且不进入认证() {
        use crate::security::AuthProvider;

        for first_frame_type in [FRAME_MESSAGE, FRAME_SERVER_HELLO] {
            let (mut client_io, server_io) = tokio::io::duplex(64 * 1024);
            let auth = AuthProvider::Token(TOKEN.to_string());
            let server_task = tokio::spawn(async move {
                server_handshake(Box::pin(server_io), &auth, "server-run", 0).await
            });

            // 故意用错 token：若错误变成认证失败，说明校验发生在认证之后。
            let login = build_login(
                &crate::security::Credential::Token("wrong-token".to_string()),
                "cid",
                "alice",
                &empty_metas(),
                0,
                now_unix_secs() as i64,
            );
            let payload = FrpMessage::Login(login).encode().unwrap();
            let mut bytes = MAGIC_V2.to_vec();
            bytes.extend_from_slice(&wire::encode_frame(first_frame_type, &payload));
            client_io.write_all(&bytes).await.unwrap();

            let mut client = FrpConn::new(Box::pin(client_io), WireVersion::V2);
            let (ft, resp_payload) =
                tokio::time::timeout(std::time::Duration::from_secs(2), client.read_frame())
                    .await
                    .expect("等待错误 LoginResp 超时")
                    .expect("读取错误 LoginResp 失败")
                    .expect("服务端应回错误 LoginResp，而不是直接关闭");
            assert_eq!(ft, FRAME_MESSAGE, "错误 LoginResp 也必须是消息帧");
            assert!(resp_payload.len() >= 2, "消息帧至少带 2 字节类型");
            let type_id = u16::from_be_bytes([resp_payload[0], resp_payload[1]]);
            let resp = match FrpMessage::decode(type_id, &resp_payload[2..]).unwrap() {
                FrpMessage::LoginResp(r) => r,
                other => panic!("期望 LoginResp，实际 {}", other.name()),
            };
            assert_eq!(
                resp.error, MISSING_V2_CRYPTO_NEGOTIATION,
                "first_frame_type={first_frame_type}: 应返回上游同款 missing v2 crypto negotiation"
            );
            assert!(resp.run_id.is_empty(), "错误响应不得携带成功 run_id");

            let err = match server_task.await.unwrap() {
                Ok(_) => panic!("first_frame_type={first_frame_type}: 缺 ClientHello 不得握手成功"),
                Err(e) => e,
            };
            assert!(
                err.to_string().contains("missing v2 crypto negotiation"),
                "服务端错误应指出缺失加密协商：{err:#}"
            );
        }
    }

    /// 未知帧类型必须**整帧跳过**，而不是断开。
    ///
    /// 这条以前叫 `v2_未知帧类型由_recv_拒绝`，而"拒绝"其实是个很强的承诺：
    /// 一旦 v2 侧以后要加新帧类型（比如 NLink 之外的扩展），老版本服务端会
    /// 直接把连接踢掉，等于"加一个帧类型就砸一次兼容"。现在改成跳过，
    /// 与 TLV / 未知 NLink 帧种类的处理一致 —— v2 帧头自带长度，跳过是安全的。
    ///
    /// 反过来说：这条测试盯着的是"跳过一个未知帧之后，**下一条正常消息还能收到**"，
    /// 只断言 `ft != FRAME_MESSAGE` 那种写法证明不了任何东西。
    #[tokio::test]
    async fn v2_未知帧类型被跳过_控制连接继续可用() {
        let (client, server) = tokio::io::duplex(64 * 1024);
        let mut conn = FrpConn::new(Box::pin(server), WireVersion::V2);

        let mut wire = wire::encode_frame(999, b"future-frame");
        // 后面跟一条正常消息：必须能被收出来，才说明未知帧只是被跳过、
        // 而不是把连接搞坏。
        wire.extend_from_slice(&wire::encode_frame(
            FRAME_MESSAGE,
            &FrpMessage::Ping(Ping {
                timestamp: 7,
                ..Default::default()
            })
            .encode()
            .unwrap(),
        ));
        let mut client = client;
        client.write_all(&wire).await.unwrap();

        match conn.recv_event().await.unwrap() {
            ConnEvent::Msg(m) => assert!(matches!(*m, FrpMessage::Ping(p) if p.timestamp == 7)),
            _ => panic!("期望跳过未知帧后收到 Ping"),
        }
    }

    /// 回归：`upgrade()` 之前已经读进 `raw` 的**密文**必须当场解出来。
    ///
    /// 真实触发场景：服务端回完 `LoginResp`（明文）后立刻推 NLink 身份令牌
    /// （密文），两段落进同一个 TCP 段。`take_frame` 只消费掉 LoginResp，
    /// 剩下的密文留在 `raw`；若 `upgrade` 不处理它，`read_buf()` 已切到 `plain`，
    /// 这批字节就永远没人解密 —— 对端"明明发了"，本端一直阻塞。
    ///
    /// 用 `timeout` 包住最后一步：一旦回归，失败是 2 秒后报"超时"，
    /// 而不是把整个 CI 挂死。
    #[tokio::test]
    async fn v2_升级加密时已缓冲的密文不能丢() {
        let (a, b) = tokio::io::duplex(64 * 1024);
        let mut server = FrpConn::new(Box::pin(a), WireVersion::V2);
        let mut client = FrpConn::new(Box::pin(b), WireVersion::V2);
        let (s2c, c2s) = (vec![7u8; 32], vec![9u8; 32]);

        // 1) 明文帧（相当于 LoginResp）
        server
            .send_msg(&FrpMessage::LoginResp(LoginResp {
                run_id: RUN_ID.into(),
                ..Default::default()
            }))
            .await
            .unwrap();
        // 2) 服务端升级加密后立刻推一帧（相当于身份令牌）
        server.upgrade(s2c.clone(), c2s.clone()).unwrap();
        let frame = crate::nlink::Frame::new(crate::nlink::FrameKind::Identity)
            .with(crate::nlink::frame::TAG_IDENTITY, b"v1.tok".to_vec());
        server
            .write_frame(crate::nlink::V2_FRAME_TYPE, &frame.encode())
            .await
            .unwrap();

        // 客户端此时仍是明文状态：把两段**一起**读进 raw，模拟"同一个 TCP 段"。
        client.fill().await.unwrap();
        let (ft, _) = client.read_frame().await.unwrap().unwrap();
        assert_eq!(ft, FRAME_MESSAGE);
        assert!(
            !client.raw.is_empty(),
            "密文应当已经留在 raw 里（否则这条测试没测到东西）"
        );

        client.upgrade(c2s, s2c).unwrap();
        client.enable_nlink(NLinkState::new(
            crate::nlink::Caps::new(crate::nlink::CAP_TRACE),
            crate::nlink::ConnectionId::random(),
            crate::nlink::TraceId::random(),
        ));
        let ev = tokio::time::timeout(std::time::Duration::from_secs(2), client.recv_event())
            .await
            .expect("升级后必须能立刻解出已缓冲的密文（超时 = 回归）")
            .unwrap();
        match ev {
            ConnEvent::NLink(f) => {
                assert_eq!(f.kind, crate::nlink::FrameKind::Identity);
                assert_eq!(
                    f.tlvs.get_str(crate::nlink::frame::TAG_IDENTITY).unwrap(),
                    "v1.tok"
                );
            }
            _ => panic!("期望拿到已缓冲的 NLink 帧"),
        }
    }

    fn empty_metas() -> std::collections::HashMap<String, String> {
        Default::default()
    }
    /// 从流里读一条 v1 消息（`[类型字节][i64 长度][JSON]`）。
    async fn read_v1_raw<S: AsyncReadExt + Unpin>(s: &mut S) -> (u8, Vec<u8>) {
        let mut head = [0u8; 9];
        s.read_exact(&mut head).await.unwrap();
        let len = i64::from_be_bytes(head[1..9].try_into().unwrap()) as usize;
        let mut body = vec![0u8; len];
        s.read_exact(&mut body).await.unwrap();
        (head[0], body)
    }

    /// **金标准时序测试**：v1 的 `Login` / `LoginResp` 必须是明文，
    /// 从第三条消息起必须变成 AES-128-CFB 密文，且用官方算法能解回来。
    ///
    /// 这条测试盯着三件事，任何一件错了线上就是"连上就断"：
    /// 1. 首字节就是 `'o'`（TypeLogin），**没有**任何魔术字前缀；
    /// 2. 长度是 8 字节大端 i64，消息体是可读 JSON；
    /// 3. 登录之后的字节不是明文，而是 `16 字节 IV + 密文`，且能被
    ///    `PBKDF2-HMAC-SHA1(token, "frp", 64, 16)` + AES-128-CFB 解回原文。
    #[tokio::test]
    async fn v1_登录是明文_之后立刻走_aes_cfb() {
        let (client, mut server) = tokio::io::duplex(64 * 1024);

        let client_task = tokio::spawn(async move {
            let (conn, run_id, udp, _caps) = client_handshake(
                Box::pin(client),
                WireVersion::V1,
                &crate::security::Credential::Token(TOKEN.to_string()),
                "cid",
                "alice",
                &empty_metas(),
                0,
                msg::FrpxCaps::default(),
            )
            .await
            .unwrap();
            assert!(conn.is_encrypted(), "v1 登录成功后控制通道必须已加密");
            assert_eq!(conn.version(), WireVersion::V1);
            // 登录之后的第一条消息要自己发，这样它必然落在加密阶段
            let mut conn = conn;
            conn.send_msg(&FrpMessage::Ping(Ping {
                timestamp: 42,
                ..Default::default()
            }))
            .await
            .unwrap();
            (run_id, udp)
        });

        // ---- 1) Login 必须是明文 v1 帧 ----
        let (byte, body) = read_v1_raw(&mut server).await;
        assert_eq!(byte, v1::TYPE_LOGIN, "首字节必须是 'o'（TypeLogin）");
        let login: Login = serde_json::from_slice(&body).expect("登录消息必须是可读 JSON");
        assert_eq!(
            login.version,
            crate::frp::FRP_WIRE_VERSION,
            "上报的版本号必须是官方的裸版本号（第三方平台会解析它）"
        );
        assert_eq!(login.user, "alice");
        assert!(login.timestamp > 0, "必须带时间戳（鉴权签名要用它）");
        assert_eq!(
            login.privilege_key,
            msg::auth_key(TOKEN, login.timestamp),
            "privilege_key 必须是 md5(token + timestamp)"
        );

        // ---- 2) LoginResp 同样是明文 ----
        let resp = serde_json::to_vec(&LoginResp {
            version: crate::frp::FRP_WIRE_VERSION.to_string(),
            run_id: RUN_ID.to_string(),
            ..Default::default()
        })
        .unwrap();
        server
            .write_all(&v1::encode_msg(v1::TYPE_LOGIN_RESP, &resp))
            .await
            .unwrap();

        // ---- 3) 之后的字节必须是 IV + CFB 密文 ----
        let mut iv = [0u8; v1::IV_LEN];
        server.read_exact(&mut iv).await.expect("应收到 16 字节 IV");

        let expect_plain = v1::encode_msg(
            v1::TYPE_PING,
            &serde_json::to_vec(&Ping {
                timestamp: 42,
                ..Default::default()
            })
            .unwrap(),
        );
        let mut ct = vec![0u8; expect_plain.len()];
        server.read_exact(&mut ct).await.expect("应收到等长密文");
        assert_ne!(ct, expect_plain, "登录之后的控制消息不能是明文");
        assert!(
            std::str::from_utf8(&ct).is_err(),
            "密文里不该能直接读出 JSON 文本"
        );

        // 用官方算法解密：PBKDF2-HMAC-SHA1(token, "frp", 64, 16) + AES-128-CFB
        let mut wire = iv.to_vec();
        wire.extend_from_slice(&ct);
        let mut dec = v1::CryptoStream::with_key(v1::derive_key(TOKEN.as_bytes()));
        let plain = dec.decrypt(&mut wire);
        assert_eq!(plain, expect_plain, "密文必须能用官方算法解回原来那条 Ping");

        // 解出来的确实是那条 Ping，不是别的
        let mut buf = plain;
        let (byte, body) = v1::take_msg(&mut buf).unwrap().unwrap();
        assert_eq!(byte, v1::TYPE_PING);
        assert!(String::from_utf8_lossy(&body).contains("\"timestamp\":42"));

        let (run_id, udp) = client_task.await.unwrap();
        assert_eq!(run_id, RUN_ID);
        assert!(!udp, "v1 没有 UDP 二进制编码协商，恒为 false");
    }

    /// 只发 7 字节就断开（或停住）的客户端不能把服务端打挂。
    ///
    /// 回归的是一次真实越界：`detect_version` 先用 `MAGIC_V2.len()`（7）去填，
    /// 紧接着切 `[..8]` 做 NLink 魔术字比较 —— 一个畸形首包就 panic。
    /// 现在必须变成一条**错误**（连接被拒），而不是进程级崩溃。
    #[tokio::test]
    async fn 首帧不足时_detect_version_报错而不是_panic() {
        let (mut client, server) = tokio::io::duplex(64);
        client.write_all(b"FRP\x00\x02\r").await.unwrap(); // 7 字节
        drop(client);
        let mut conn = FrpConn::new(Box::pin(server), WireVersion::V1);
        let err = conn.detect_version().await.unwrap_err().to_string();
        assert!(err.contains("断开"), "应当是明确的错误，实际：{err}");
    }

    /// 服务端必须按魔术字自动识别（对应官方 `wire.CheckMagic`）。
    ///
    /// 关键点：认不出 v2 时那 8 字节**不能丢** —— 它们就是 v1 消息的
    /// 类型字节 + 长度前缀。官方用 `SharedConn` 把它们"塞回去"，
    /// 这里靠让字节留在读缓冲区实现。
    #[tokio::test]
    async fn 服务端按魔术字自动识别_v1_与_v2() {
        // ---- v2：首字节是魔术字 ----
        let (mut client, server) = tokio::io::duplex(4096);
        client.write_all(MAGIC_V2).await.unwrap();
        // 探测要读 max(MAGIC_V2.len(), nlink::MAGIC.len()) = 8 字节，
        //   而 MAGIC_V2 只有 7 字节 —— 这里必须补足第 8 字节，否则
        //   `detect_version` 会一直等下一条永远不会来的数据（测试挂死）。
        //   识别只看前 7 字节，所以补什么都行；真机上这字节是帧头第一个字节。
        client.write_all(&[0u8]).await.unwrap();
        let mut conn = FrpConn::new(Box::pin(server), WireVersion::V1);
        assert_eq!(conn.detect_version().await.unwrap(), WireVersion::V2);

        // ---- v1：首字节是 'o'，8 字节要原样留着当消息前缀 ----
        let (mut client, server) = tokio::io::duplex(4096);
        let login_bytes = v1::encode_msg(v1::TYPE_LOGIN, br#"{"timestamp":7}"#);
        client.write_all(&login_bytes).await.unwrap();
        let mut conn = FrpConn::new(Box::pin(server), WireVersion::V1);
        assert_eq!(conn.detect_version().await.unwrap(), WireVersion::V1);
        match conn.recv_msg().await.unwrap().unwrap() {
            FrpMessage::Login(l) => assert_eq!(l.timestamp, 7, "被回填的 8 字节必须参与解析"),
            other => panic!("应当解出 Login，实际是 {}", other.name()),
        }
    }

    /// 默认线协议必须是 v1 —— 官方 frpc 的 `transport.wireProtocol` 默认就是它。
    ///
    /// 这条钉死默认值：哪天有人"顺手"把默认改成 v2，第三方面板（樱花之类）
    /// 就会全线连不上，而报错只会是含糊的"连上就断"。
    #[test]
    fn 默认线协议是_v1() {
        assert_eq!(WireVersion::default(), WireVersion::V1);
        assert_eq!(WireVersion::V1.to_string(), "v1");
        assert_eq!("v2".parse::<WireVersion>().unwrap(), WireVersion::V2);
        // 官方配置里写的就是这两个值
        assert_eq!("v1".parse::<WireVersion>().unwrap(), WireVersion::V1);
        assert_eq!(
            <WireVersion as std::str::FromStr>::from_str("").unwrap(),
            WireVersion::V1,
            "空值按官方 EmptyOr 语义落到 v1"
        );
    }
    /// 私有能力必须**服务端回显**才算数。
    ///
    /// 这条测试防的是一个很隐蔽的事故：客户端单方面"声明即启用"，
    /// 于是连官方 frps 时也按二进制去解 UDP 报文 —— 而官方 frps 发的是 JSON，
    /// 两边直接鸡同鸭讲，且症状是"UDP 代理时通时不通"，极难定位。
    #[tokio::test]
    async fn v1_能力协商_服务端不回显就不启用() {
        let (client, mut server) = tokio::io::duplex(64 * 1024);
        let declared = msg::FrpxCaps {
            udp_binary: true,
            udp_large: true,
            server_cmd: true,
            work_conn_cred: true,
        };

        let client_task = tokio::spawn(async move {
            client_handshake(
                Box::pin(client),
                WireVersion::V1,
                &crate::security::Credential::Token(TOKEN.to_string()),
                "cid",
                "alice",
                &empty_metas(),
                0,
                declared,
            )
            .await
            .unwrap()
        });

        // Login 里必须带上能力声明
        let (byte, body) = read_v1_raw(&mut server).await;
        assert_eq!(byte, v1::TYPE_LOGIN);
        let login: Login = serde_json::from_slice(&body).unwrap();
        assert_eq!(
            login.frpx,
            Some(msg::FrpxCaps {
                udp_binary: true,
                udp_large: true,
                server_cmd: true,
                work_conn_cred: true
            }),
            "客户端必须声明自己支持哪些能力"
        );

        // 官方 frps（以及任何不认识这个字段的服务端）回的 LoginResp 里没有它
        let resp = serde_json::to_vec(&LoginResp {
            version: crate::frp::FRP_WIRE_VERSION.to_string(),
            run_id: RUN_ID.to_string(),
            ..Default::default()
        })
        .unwrap();
        server
            .write_all(&v1::encode_msg(v1::TYPE_LOGIN_RESP, &resp))
            .await
            .unwrap();
        server.flush().await.unwrap();

        let (conn, run_id, udp_binary, caps) = client_task.await.unwrap();
        assert_eq!(run_id, RUN_ID);
        assert!(!udp_binary, "服务端没回显，v1 下必须继续走 JSON");
        assert!(
            !caps.udp_binary && !caps.udp_large && !caps.server_cmd,
            "没回显的能力一律当作未启用：{caps:?}"
        );
        assert_eq!(
            conn.v1_max_msg_len(),
            v1::DEFAULT_MAX_MSG_LENGTH,
            "官方 v1 对端不回显 udp_large 时上限必须保持 10,240"
        );
    }

    #[tokio::test]
    async fn v1_能力协商_服务端回显后才启用() {
        let (client, mut server) = tokio::io::duplex(64 * 1024);
        let client_task = tokio::spawn(async move {
            client_handshake(
                Box::pin(client),
                WireVersion::V1,
                &crate::security::Credential::Token(TOKEN.to_string()),
                "cid",
                "alice",
                &empty_metas(),
                0,
                msg::FrpxCaps {
                    udp_binary: true,
                    udp_large: true,
                    server_cmd: true,
                    work_conn_cred: true,
                },
            )
            .await
            .unwrap()
        });

        let (_byte, _body) = read_v1_raw(&mut server).await;
        let resp = serde_json::to_vec(&LoginResp {
            version: crate::frp::FRP_WIRE_VERSION.to_string(),
            run_id: RUN_ID.to_string(),
            frpx: Some(msg::FrpxCaps {
                udp_binary: true,
                udp_large: true,
                server_cmd: true,
                work_conn_cred: true,
            }),
            ..Default::default()
        })
        .unwrap();
        server
            .write_all(&v1::encode_msg(v1::TYPE_LOGIN_RESP, &resp))
            .await
            .unwrap();
        server.flush().await.unwrap();

        let (conn, _run_id, udp_binary, caps) = client_task.await.unwrap();
        assert!(udp_binary, "服务端回显后 v1 必须走二进制 UDP");
        assert!(caps.udp_binary && caps.udp_large && caps.server_cmd);
        assert!(conn.udp_is_binary());
        assert!(conn.udp_large_cap());
        assert_eq!(conn.v1_max_msg_len(), v1::LARGE_UDP_MAX_MSG_LENGTH);
    }

    /// v1 协商成功之后，UDP 报文的**消息体**必须是二进制，类型字节仍是官方的 `'u'`。
    #[tokio::test]
    async fn v1_udp_协商后走二进制编码() {
        let (a, b) = tokio::io::duplex(64 * 1024);
        let mut sender = FrpConn::new(Box::pin(a), WireVersion::V1);
        let mut receiver = FrpConn::new(Box::pin(b), WireVersion::V1);
        sender.set_v1_udp_binary(true);
        receiver.set_v1_udp_binary(true);

        let pkt = msg::UdpPacket::new(b"hello-udp", &"203.0.113.9:45001".parse().unwrap());
        sender
            .send_msg(&FrpMessage::UdpPacket(pkt.clone()))
            .await
            .unwrap();

        // 直接看线上字节：类型字节是 'u'，但消息体不是 JSON
        let raw = sender_side_bytes(&pkt);
        assert_eq!(raw[0], v1::TYPE_UDP_PACKET, "类型字节必须还是官方的 'u'");
        assert_ne!(raw[9], b'{', "协商成功时消息体不该是 JSON");

        match receiver.recv_msg().await.unwrap() {
            Some(FrpMessage::UdpPacket(got)) => assert_eq!(got, pkt),
            other => panic!("应当解出一个 UdpPacket，实际：{other:?}"),
        }
    }

    /// 没协商时 v1 必须保持 JSON（这是与官方互通的底线）。
    #[tokio::test]
    async fn v1_udp_未协商时保持_json() {
        let (a, b) = tokio::io::duplex(64 * 1024);
        let mut sender = FrpConn::new(Box::pin(a), WireVersion::V1);
        let mut receiver = FrpConn::new(Box::pin(b), WireVersion::V1);

        let pkt = msg::UdpPacket::new(b"x", &"203.0.113.9:1".parse().unwrap());
        let raw = v1::encode_msg(v1::TYPE_UDP_PACKET, &serde_json::to_vec(&pkt).unwrap());
        assert_eq!(raw[9], b'{', "未协商时消息体必须是 JSON");
        sender
            .send_msg(&FrpMessage::UdpPacket(pkt.clone()))
            .await
            .unwrap();
        match receiver.recv_msg().await.unwrap() {
            Some(FrpMessage::UdpPacket(got)) => assert_eq!(got, pkt),
            other => panic!("应当解出一个 UdpPacket，实际：{other:?}"),
        }
    }

    /// 单独编码一个二进制 UDP 帧（供上面那条断言对照）。
    fn sender_side_bytes(pkt: &msg::UdpPacket) -> Vec<u8> {
        v1::encode_msg(
            v1::TYPE_UDP_PACKET,
            &msg::encode_udp_binary(pkt).expect("二进制编码"),
        )
    }

    /// Round 12：v1 `udp_large` 协商 —— 只在 v1 生效、必须服务端回显；
    /// 两端上限都放宽到 66,060，65,507 B 的二进制 UDP 帧可以经加密控制连接往返。
    #[tokio::test]
    async fn v1_udp_large_协商后_65507_往返_且_v2_不回显() {
        use crate::security::AuthProvider;

        // ---- v1：声明 udp_binary + udp_large → 服务端回显并放宽两端上限 ----
        let (client_io, server_io) = tokio::io::duplex(256 * 1024);
        let declared = msg::FrpxCaps {
            udp_binary: true,
            udp_large: true,
            ..Default::default()
        };
        let client_task = tokio::spawn(async move {
            client_handshake(
                Box::pin(client_io),
                WireVersion::V1,
                &crate::security::Credential::Token(TOKEN.to_string()),
                "cid",
                "alice",
                &empty_metas(),
                0,
                declared,
            )
            .await
        });
        let auth = AuthProvider::Token(TOKEN.to_string());
        let accept = server_handshake(Box::pin(server_io), &auth, "server-run", 0)
            .await
            .expect("v1 登录应成功");
        let ServerAccept::Control {
            conn: mut server_conn,
            caps: server_caps,
            udp_binary,
            ..
        } = accept
        else {
            panic!("期望 Control");
        };
        let (mut client_conn, _run_id, client_udp_binary, client_caps) =
            client_task.await.unwrap().expect("客户端握手应成功");
        assert!(udp_binary && client_udp_binary);
        assert!(
            server_caps.udp_large && client_caps.udp_large,
            "v1 协商成功必须回显 udp_large：server={server_caps:?} client={client_caps:?}"
        );
        assert!(server_conn.udp_large_cap() && client_conn.udp_large_cap());
        assert_eq!(server_conn.v1_max_msg_len(), v1::LARGE_UDP_MAX_MSG_LENGTH);
        assert_eq!(client_conn.v1_max_msg_len(), v1::LARGE_UDP_MAX_MSG_LENGTH);

        // 协商后的连接（控制通道是 CFB 密文）本身就能收 65,507 B 的二进制 UDP 帧。
        let payload: Vec<u8> = (0..msg::MAX_UDP_PAYLOAD_SIZE)
            .map(|i| (i % 251) as u8)
            .collect();
        let pkt = msg::UdpPacket::new(&payload, &"[2001:db8::1]:65535".parse().unwrap());
        client_conn
            .send_msg(&FrpMessage::UdpPacket(pkt.clone()))
            .await
            .expect("v1 udp_large 发 65,507 B 不应报错");
        let got = tokio::time::timeout(std::time::Duration::from_secs(10), server_conn.recv_msg())
            .await
            .expect("v1 udp_large 收 65,507 B 超时")
            .expect("v1 udp_large 解密 / 解析失败")
            .expect("应收到 UdpPacket");
        match got {
            FrpMessage::UdpPacket(got) => {
                assert_eq!(got.payload().len(), msg::MAX_UDP_PAYLOAD_SIZE);
                assert_eq!(got, pkt);
            }
            other => panic!("期望 UdpPacket，收到 {}", other.name()),
        }

        // ---- v2：声明同一个位也不协商（v2 走 64 KiB 帧上限）----
        let (client_io, server_io) = tokio::io::duplex(256 * 1024);
        let declared = msg::FrpxCaps {
            udp_binary: true,
            udp_large: true,
            ..Default::default()
        };
        let client_task = tokio::spawn(async move {
            client_handshake(
                Box::pin(client_io),
                WireVersion::V2,
                &crate::security::Credential::Token(TOKEN.to_string()),
                "cid",
                "alice",
                &empty_metas(),
                0,
                declared,
            )
            .await
        });
        let accept = server_handshake(Box::pin(server_io), &auth, "server-run-v2", 0)
            .await
            .expect("v2 登录应成功");
        let ServerAccept::Control {
            conn: server_conn,
            caps: server_caps,
            ..
        } = accept
        else {
            panic!("期望 Control");
        };
        let (client_conn, _run_id, _udp, client_caps) =
            client_task.await.unwrap().expect("v2 客户端握手应成功");
        assert!(
            !server_caps.udp_large && !client_caps.udp_large,
            "udp_large 只在 v1 协商，v2 不回显：server={server_caps:?} client={client_caps:?}"
        );
        assert_eq!(
            server_conn.v1_max_msg_len(),
            v1::DEFAULT_MAX_MSG_LENGTH,
            "v2 不使用 v1 消息上限"
        );
        assert_eq!(client_conn.v1_max_msg_len(), v1::DEFAULT_MAX_MSG_LENGTH);
    }

    /// Round 12：未协商 `udp_large` 的 v1 入站上限仍是官方 10,240 ——
    /// 65,507 B 的原始帧必须被拒；协商后同一帧放行。
    #[tokio::test]
    async fn v1_未协商_large_入站仍按_10240_拒绝() {
        for remote in ["127.0.0.1:65535", "[2001:db8::1]:65535"] {
            let payload = vec![0x5au8; msg::MAX_UDP_PAYLOAD_SIZE];
            let pkt = msg::UdpPacket::new(&payload, &remote.parse().unwrap());
            let raw = sender_side_bytes(&pkt);
            assert!(raw.len() > 9 + v1::DEFAULT_MAX_MSG_LENGTH as usize);

            // 默认（未协商）：接收端在取帧阶段报超限。
            {
                let (mut peer, io) = tokio::io::duplex(256 * 1024);
                peer.write_all(&raw).await.unwrap();
                let mut receiver = FrpConn::new(Box::pin(io), WireVersion::V1);
                receiver.set_v1_udp_binary(true);
                let err = receiver
                    .recv_msg()
                    .await
                    .expect_err("未协商 udp_large 时 65,507 B 帧必须被拒");
                assert!(
                    err.to_string().contains("10240"),
                    "{remote}: 错误应说明默认上限 10,240：{err:#}"
                );
            }
            // 协商 udp_large 后：同一帧正常解出。
            {
                let (mut peer, io) = tokio::io::duplex(256 * 1024);
                peer.write_all(&raw).await.unwrap();
                let mut receiver = FrpConn::new(Box::pin(io), WireVersion::V1);
                receiver.set_v1_udp_binary(true);
                receiver.set_udp_large(true);
                let got =
                    tokio::time::timeout(std::time::Duration::from_secs(5), receiver.recv_msg())
                        .await
                        .expect("udp_large 接收超时")
                        .expect("udp_large 应能解出 65,507 B 帧")
                        .expect("应收到 UdpPacket");
                match got {
                    FrpMessage::UdpPacket(got) => {
                        assert_eq!(got.payload().len(), msg::MAX_UDP_PAYLOAD_SIZE)
                    }
                    other => panic!("期望 UdpPacket，收到 {}", other.name()),
                }
            }
        }
    }

    /// Round 12：v1 二进制 UDP 未协商 `udp_large`（旧版 FrpX 对端）时，
    /// 发送端按 10,240 消息上限截断载荷（IPv4 10,229 / IPv6 10,217），
    /// 接收端正常解出截断后的包 —— 不再因为超限而断开工作连接。
    ///
    /// Round 21：scope 0 的 IPv6 现在写空 zone（Go 口径），IPv6 地址比旧
    /// `Zone:"0"` 时短 1 字节，因此二进制边界从 10,216 变为 10,217。
    #[tokio::test]
    async fn v1_二进制_旧对端按_10240_安全截断() {
        for (remote, want) in [
            ("127.0.0.1:65535", 10_229usize),
            ("[2001:db8::1]:65535", 10_217),
        ] {
            let (a, b) = tokio::io::duplex(256 * 1024);
            let mut sender = FrpConn::new(Box::pin(a), WireVersion::V1);
            let mut receiver = FrpConn::new(Box::pin(b), WireVersion::V1);
            sender.set_v1_udp_binary(true);
            receiver.set_v1_udp_binary(true);
            let payload: Vec<u8> = (0..msg::MAX_UDP_PAYLOAD_SIZE)
                .map(|i| (i % 253) as u8)
                .collect();
            let pkt = msg::UdpPacket::new(&payload, &remote.parse().unwrap());
            assert_eq!(
                msg::max_udp_binary_payload(&pkt, v1::DEFAULT_MAX_MSG_LENGTH as usize).unwrap(),
                Some(want)
            );
            sender
                .send_msg(&FrpMessage::UdpPacket(pkt.clone()))
                .await
                .expect("超限载荷应安全截断而不是报错");
            let got = tokio::time::timeout(std::time::Duration::from_secs(5), receiver.recv_msg())
                .await
                .expect("旧对端截断接收超时")
                .expect("旧对端应能解出截断帧")
                .expect("应收到 UdpPacket");
            match got {
                FrpMessage::UdpPacket(got) => {
                    assert_eq!(got.payload().len(), want, "{remote}");
                    assert_eq!(got.payload(), &payload[..want]);
                    assert_eq!(got.remote_addr, pkt.remote_addr);
                }
                other => panic!("期望 UdpPacket，收到 {}", other.name()),
            }
        }
    }

    /// Round 12：v1 JSON（官方 frp 对端 / 未协商二进制）按 10,240 消息上限
    /// 截断载荷：IPv4 7,638 / IPv6(空 zone) 7,638 / 最长 IPv6 7,617。
    ///
    /// Round 21：scope 0 的 IPv6 现在写空 zone（Go 口径），每个 IPv6 地址的
    /// JSON 少 1 字节，边界从 7,635 / 7,614 抬到 7,638 / 7,617。
    #[tokio::test]
    async fn v1_json_官方对端按_10240_安全截断() {
        for (remote, want) in [
            ("127.0.0.1:65535", 7_638usize),
            ("[2001:db8::1]:65535", 7_638),
            ("[ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff]:65535", 7_617),
        ] {
            let (a, b) = tokio::io::duplex(256 * 1024);
            let mut sender = FrpConn::new(Box::pin(a), WireVersion::V1);
            let mut receiver = FrpConn::new(Box::pin(b), WireVersion::V1);
            let payload: Vec<u8> = (0..msg::MAX_UDP_PAYLOAD_SIZE)
                .map(|i| (i % 251) as u8)
                .collect();
            let pkt = msg::UdpPacket::new(&payload, &remote.parse().unwrap());
            assert_eq!(
                msg::max_json_udp_payload(&pkt, v1::DEFAULT_MAX_MSG_LENGTH as usize),
                Some(want),
                "{remote}"
            );
            sender
                .send_msg(&FrpMessage::UdpPacket(pkt.clone()))
                .await
                .expect("v1 JSON 超限载荷应安全截断而不是报错");
            let got = tokio::time::timeout(std::time::Duration::from_secs(5), receiver.recv_msg())
                .await
                .expect("v1 JSON 截断接收超时")
                .expect("v1 JSON 截断帧应能解出")
                .expect("应收到 UdpPacket");
            match got {
                FrpMessage::UdpPacket(got) => {
                    assert_eq!(got.payload().len(), want, "{remote}");
                    assert_eq!(got.payload(), &payload[..want]);
                }
                other => panic!("期望 UdpPacket，收到 {}", other.name()),
            }
            // 截断后的 JSON 体确实不超过 10,240，再多 1 字节就超。
            let addr = remote.parse().unwrap();
            let body = serde_json::to_vec(&msg::UdpPacket::new(&payload[..want], &addr)).unwrap();
            let next =
                serde_json::to_vec(&msg::UdpPacket::new(&payload[..want + 1], &addr)).unwrap();
            assert!(
                body.len() <= v1::DEFAULT_MAX_MSG_LENGTH as usize,
                "{remote}: {}",
                body.len()
            );
            assert!(
                next.len() > v1::DEFAULT_MAX_MSG_LENGTH as usize,
                "{remote}: {}",
                next.len()
            );
        }
    }

    /// Round 12：截断 / 丢弃告警的文案与限频口径（首两次 + 2 的幂次）。
    #[test]
    fn udp_clamp_告警文案与限频口径() {
        let msg = udp_clamp_warning(65_507, 7_638, 10_240);
        assert!(
            msg.contains("65507") && msg.contains("7638") && msg.contains("10240"),
            "{msg}"
        );
        assert!(
            msg.contains("_frpx.udp_large") && msg.contains("wireProtocol = \"v2\""),
            "告警必须给出可操作的解决路径：{msg}"
        );
        let dropped = udp_drop_warning(65_507, 10);
        assert!(
            dropped.contains("65507") && dropped.contains("已丢弃"),
            "{dropped}"
        );

        for n in [1u64, 2, 4, 8, 1024] {
            assert!(should_warn_udp_clamp(n), "n={n} 应告警");
        }
        for n in [3u64, 5, 6, 7, 9, 15, 1023] {
            assert!(!should_warn_udp_clamp(n), "n={n} 应限频跳过");
        }
    }

    /// Round 12：v2 帧上限 65,536（含 2 字节消息号）。IPv4 / IPv6 remote-only
    /// 的 65,507 B 二进制 UDP 恰好放得下；带 local_addr 的 IPv6 大包超出 16 B，
    /// 发送端按帧预算安全截断，而不是写出对端必拒的帧。
    #[tokio::test]
    async fn v2_udp_65507_往返_且超帧上限按预算截断() {
        for remote in ["127.0.0.1:65535", "[2001:db8::1]:65535"] {
            let (a, b) = tokio::io::duplex(256 * 1024);
            let mut sender = FrpConn::new(Box::pin(a), WireVersion::V2);
            let mut receiver = FrpConn::new(Box::pin(b), WireVersion::V2);
            sender.set_udp_codec(true);
            receiver.set_udp_codec(true);
            let payload = vec![0x5au8; msg::MAX_UDP_PAYLOAD_SIZE];
            let pkt = msg::UdpPacket::new(&payload, &remote.parse().unwrap());
            let frame_len = 2 + msg::encode_udp_binary(&pkt).unwrap().len();
            assert!(
                frame_len <= wire::MAX_FRAME_PAYLOAD,
                "{remote}: 合法帧不应超过 65,536：{frame_len}"
            );
            sender
                .send_msg(&FrpMessage::UdpPacket(pkt.clone()))
                .await
                .unwrap();
            let got = tokio::time::timeout(std::time::Duration::from_secs(5), receiver.recv_msg())
                .await
                .expect("v2 收 65,507 超时")
                .expect("v2 解 65,507 失败")
                .expect("应收到帧");
            match got {
                FrpMessage::UdpPacket(got) => assert_eq!(got, pkt),
                other => panic!("期望 UdpPacket，收到 {}", other.name()),
            }
        }

        // IPv6 local + remote（scope 0 ⇒ 空 zone）：body 65,550 + 2 = 65,552 > 65,536。
        let (a, b) = tokio::io::duplex(256 * 1024);
        let mut sender = FrpConn::new(Box::pin(a), WireVersion::V2);
        let mut receiver = FrpConn::new(Box::pin(b), WireVersion::V2);
        sender.set_udp_codec(true);
        receiver.set_udp_codec(true);
        let payload = vec![0x5au8; msg::MAX_UDP_PAYLOAD_SIZE];
        let mut pkt = msg::UdpPacket::new(&payload, &"[2001:db8::2]:65535".parse().unwrap());
        pkt.local_addr = Some(msg::UdpAddr::from_socket(
            &"[2001:db8::1]:1234".parse().unwrap(),
        ));
        let limit = wire::MAX_FRAME_PAYLOAD - 2;
        let want = msg::max_udp_binary_payload(&pkt, limit).unwrap().unwrap();
        assert_eq!(want, msg::MAX_UDP_PAYLOAD_SIZE - 16);
        sender
            .send_msg(&FrpMessage::UdpPacket(pkt.clone()))
            .await
            .expect("v2 超帧上限应按预算截断，而不是写出必被拒的帧");
        let got = tokio::time::timeout(std::time::Duration::from_secs(5), receiver.recv_msg())
            .await
            .expect("v2 截断接收超时")
            .expect("v2 截断帧应能解出")
            .expect("应收到截断帧");
        match got {
            FrpMessage::UdpPacket(got) => {
                assert_eq!(got.payload().len(), want);
                assert_eq!(got.payload(), &payload[..want]);
                assert_eq!(got.local_addr, pkt.local_addr);
            }
            other => panic!("期望 UdpPacket，收到 {}", other.name()),
        }
    }

    /// Round 12：`write_frame` 自身按 `wire::MAX_FRAME_PAYLOAD` 硬拦，
    /// 不再静默写出接收端 `take_frame` 必拒的帧。
    #[tokio::test]
    async fn v2_write_frame_拒绝超过_max_frame_payload() {
        let (_peer, io) = tokio::io::duplex(256 * 1024);
        let mut conn = FrpConn::new(Box::pin(io), WireVersion::V2);
        let err = conn
            .write_frame(FRAME_MESSAGE, &vec![0xABu8; wire::MAX_FRAME_PAYLOAD + 1])
            .await
            .expect_err("超过 65,536 的帧负载必须被拒");
        assert!(err.to_string().contains("超过上限"), "{err}");
        drop(conn);

        // 恰好 65,536 放行，且线上帧头的长度字段就是 65,536。
        let (mut peer, io) = tokio::io::duplex(256 * 1024);
        let mut conn = FrpConn::new(Box::pin(io), WireVersion::V2);
        conn.write_frame(FRAME_MESSAGE, &vec![0xABu8; wire::MAX_FRAME_PAYLOAD])
            .await
            .expect("恰好 65,536 的帧负载应放行");
        let mut head = [0u8; 8];
        peer.read_exact(&mut head).await.unwrap();
        assert_eq!(u16::from_be_bytes([head[0], head[1]]), FRAME_MESSAGE);
        assert_eq!(
            u32::from_be_bytes([head[4], head[5], head[6], head[7]]) as usize,
            wire::MAX_FRAME_PAYLOAD
        );
        let mut body = vec![0u8; wire::MAX_FRAME_PAYLOAD];
        peer.read_exact(&mut body).await.unwrap();
        assert!(body.iter().all(|b| *b == 0xAB));
    }

    /// 把 `NewProxy` 的 v2 帧 payload（2 字节 type_id + JSON）撑到指定长度。
    ///
    /// 用单键 `annotations` 的 value 长度调：先量一次空 value 的固定开销，
    /// 再补齐差额，避免把字段名 / JSON 转义长度写死在断言里。
    fn new_proxy_with_v2_payload_len(payload_len: usize) -> FrpMessage {
        let mut np = msg::NewProxy {
            proxy_name: "alice.big".into(),
            proxy_type: "tcp".into(),
            remote_port: 7000,
            ..Default::default()
        };
        np.annotations.insert("pad".into(), String::new());
        let with_empty = FrpMessage::NewProxy(np.clone()).encode().unwrap().len();
        assert!(with_empty <= payload_len);
        np.annotations
            .insert("pad".into(), "x".repeat(payload_len - with_empty));
        let msg = FrpMessage::NewProxy(np);
        assert_eq!(
            msg.encode().unwrap().len(),
            payload_len,
            "构造出的 NewProxy v2 payload 长度必须精确等于目标值"
        );
        msg
    }

    /// 把 `NewProxy` 的 v1 消息体（JSON）撑到指定长度（10,240 / 66,060 边界用）。
    fn new_proxy_with_v1_body_len(body_len: usize) -> FrpMessage {
        let mut np = msg::NewProxy {
            proxy_name: "alice.big".into(),
            proxy_type: "tcp".into(),
            remote_port: 7000,
            ..Default::default()
        };
        np.annotations.insert("pad".into(), String::new());
        let with_empty = FrpMessage::NewProxy(np.clone())
            .encode_body()
            .unwrap()
            .len();
        assert!(with_empty <= body_len);
        np.annotations
            .insert("pad".into(), "x".repeat(body_len - with_empty));
        let msg = FrpMessage::NewProxy(np);
        assert_eq!(
            msg.encode_body().unwrap().len(),
            body_len,
            "构造出的 NewProxy v1 body 长度必须精确等于目标值"
        );
        msg
    }

    /// Round 19（cross-cutting #1）：注册窗口的初始 `NewProxy` 走缓冲编码。
    /// 旧实现只调 `wire::encode_frame`，没有 `MAX_FRAME_PAYLOAD` 检查 ——
    /// 超限帧照样入队并写出，服务端 `take_frame` 直接断开控制连接。
    /// 现在必须在**入队前**本地报错，且边界值（恰好 65,536）仍然放行。
    #[tokio::test]
    async fn buffered_initial_new_proxy_enforces_v2_frame_limit_at_boundary() {
        // 恰好到上限：编码、入队、写出、对端解出都正常。
        let at_limit = new_proxy_with_v2_payload_len(wire::MAX_FRAME_PAYLOAD);
        let (a, b) = tokio::io::duplex(256 * 1024);
        let mut sender = FrpConn::new(Box::pin(a), WireVersion::V2);
        let mut receiver = FrpConn::new(Box::pin(b), WireVersion::V2);
        sender.begin_buffered_send();
        sender
            .send_msg(&at_limit)
            .await
            .expect("payload 恰好 65,536 的初始 NewProxy 必须入队");
        assert!(sender.has_buffered_output(), "合法的大帧应在 outbox 里");
        assert!(
            sender.poll_flush_outbox().expect("flush 合法大帧"),
            "duplex 足够大，应一次写完"
        );
        let got = tokio::time::timeout(std::time::Duration::from_secs(5), receiver.recv_msg())
            .await
            .expect("接收 65,536 字节 NewProxy 超时")
            .expect("接收 65,536 字节 NewProxy 出错")
            .expect("应收到帧");
        assert!(matches!(got, FrpMessage::NewProxy(_)), "应收到 NewProxy");

        // 多 1 字节：本地直接报错，且不能把半条帧 / 超限帧留在 outbox 里。
        let over_limit = new_proxy_with_v2_payload_len(wire::MAX_FRAME_PAYLOAD + 1);
        let (a, b) = tokio::io::duplex(256 * 1024);
        let mut sender = FrpConn::new(Box::pin(a), WireVersion::V2);
        let mut receiver = FrpConn::new(Box::pin(b), WireVersion::V2);
        sender.begin_buffered_send();
        let err = sender
            .send_msg(&over_limit)
            .await
            .expect_err("payload 65,537 > 65,536 必须本地报错，不能写出必被拒的帧");
        let text = format!("{err:#}");
        assert!(
            text.contains("65537") && text.contains("65536") && text.contains("超过上限"),
            "错误必须指出超限长度与上限：{text}"
        );
        assert!(
            !sender.has_buffered_output(),
            "超限消息不能污染 outbox（否则会写出半条帧或重试超限帧）"
        );
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(100), receiver.recv_msg())
                .await
                .is_err(),
            "超限消息不应写出任何字节"
        );

        // 出错后 outbox 仍能正常承载后续消息（帧边界未被破坏）。
        sender
            .send_msg(&FrpMessage::Ping(Ping {
                ..Default::default()
            }))
            .await
            .expect("报错后的下一次 send_msg 应正常入队");
        assert!(sender.poll_flush_outbox().expect("flush 后续消息"));
        let got = tokio::time::timeout(std::time::Duration::from_secs(5), receiver.recv_msg())
            .await
            .expect("接收后续 Ping 超时")
            .expect("接收后续 Ping 出错")
            .expect("应收到 Ping");
        assert!(matches!(got, FrpMessage::Ping(_)), "应收到后续 Ping");
    }

    /// Round 19：缓冲编码的 v1 分支同样要在入队前按**当前会话协商的**
    /// `v1_max_msg_len` 拦截（默认 10,240，`udp_large` 会话 66,060），
    /// 恰好到上限放行、多 1 字节报错。
    #[tokio::test]
    async fn buffered_initial_new_proxy_enforces_v1_body_limit_at_boundary() {
        for (limit, label) in [
            (v1::DEFAULT_MAX_MSG_LENGTH as usize, "默认 10,240"),
            (v1::LARGE_UDP_MAX_MSG_LENGTH as usize, "udp_large 66,060"),
        ] {
            let at_limit = new_proxy_with_v1_body_len(limit);
            let (a, b) = tokio::io::duplex(256 * 1024);
            let mut sender = FrpConn::new(Box::pin(a), WireVersion::V1);
            let mut receiver = FrpConn::new(Box::pin(b), WireVersion::V1);
            sender.set_v1_max_msg_len(limit as i64);
            receiver.set_v1_max_msg_len(limit as i64);
            sender.begin_buffered_send();
            sender
                .send_msg(&at_limit)
                .await
                .unwrap_or_else(|e| panic!("{label}: 恰好到上限应放行：{e:#}"));
            assert!(sender.poll_flush_outbox().expect("flush 合法 v1 帧"));
            let got = tokio::time::timeout(std::time::Duration::from_secs(5), receiver.recv_msg())
                .await
                .unwrap_or_else(|_| panic!("{label}: 接收超时"))
                .unwrap_or_else(|e| panic!("{label}: 接收出错：{e:#}"))
                .unwrap_or_else(|| panic!("{label}: 应收到 NewProxy"));
            assert!(
                matches!(got, FrpMessage::NewProxy(_)),
                "{label}: 应收到 NewProxy"
            );

            let over_limit = new_proxy_with_v1_body_len(limit + 1);
            let (a, b) = tokio::io::duplex(256 * 1024);
            let mut sender = FrpConn::new(Box::pin(a), WireVersion::V1);
            let mut _receiver = FrpConn::new(Box::pin(b), WireVersion::V1);
            sender.set_v1_max_msg_len(limit as i64);
            sender.begin_buffered_send();
            let err = sender
                .send_msg(&over_limit)
                .await
                .expect_err("超过上限必须本地报错")
                .to_string();
            assert!(
                err.contains(&(limit + 1).to_string())
                    && err.contains(&limit.to_string())
                    && err.contains("超过上限"),
                "{label}: 错误必须指出超限长度与上限：{err}"
            );
            assert!(
                !sender.has_buffered_output(),
                "{label}: 超限消息不能留在 outbox 里"
            );
        }
    }

    /// Round 20：**非缓冲**的 v1 `send_msg` 也必须按当前协商的消息体上限
    /// 拦截（默认 10,240，`udp_large` 66,060），不能像旧实现那样把超限帧
    /// 直接写出、等对端 `take_msg_with_limit` 失败后断掉整条控制连接。
    ///
    /// 恰好到上限：写出并能被对端解出；多 1 字节：本地报错、一个字节都不写、
    /// 且连接仍可继续发送后续消息（帧边界未被污染）。
    #[tokio::test]
    async fn non_buffered_v1_send_msg_enforces_body_limit_at_boundary() {
        for (limit, label) in [
            (v1::DEFAULT_MAX_MSG_LENGTH as usize, "默认 10,240"),
            (v1::LARGE_UDP_MAX_MSG_LENGTH as usize, "udp_large 66,060"),
        ] {
            let at_limit = new_proxy_with_v1_body_len(limit);
            let (a, b) = tokio::io::duplex(256 * 1024);
            let mut sender = FrpConn::new(Box::pin(a), WireVersion::V1);
            let mut receiver = FrpConn::new(Box::pin(b), WireVersion::V1);
            sender.set_v1_max_msg_len(limit as i64);
            receiver.set_v1_max_msg_len(limit as i64);
            sender
                .send_msg(&at_limit)
                .await
                .unwrap_or_else(|e| panic!("{label}: 非缓冲路径恰好到上限应放行：{e:#}"));
            let got = tokio::time::timeout(std::time::Duration::from_secs(5), receiver.recv_msg())
                .await
                .unwrap_or_else(|_| panic!("{label}: 接收超时"))
                .unwrap_or_else(|e| panic!("{label}: 接收出错：{e:#}"))
                .unwrap_or_else(|| panic!("{label}: 应收到 NewProxy"));
            assert!(
                matches!(got, FrpMessage::NewProxy(_)),
                "{label}: 应收到 NewProxy"
            );

            let over_limit = new_proxy_with_v1_body_len(limit + 1);
            let (a, b) = tokio::io::duplex(256 * 1024);
            let mut sender = FrpConn::new(Box::pin(a), WireVersion::V1);
            let mut receiver = FrpConn::new(Box::pin(b), WireVersion::V1);
            sender.set_v1_max_msg_len(limit as i64);
            receiver.set_v1_max_msg_len(limit as i64);
            let err = sender
                .send_msg(&over_limit)
                .await
                .expect_err("非缓冲 v1 超过上限必须本地报错，不能写出必被对端拒收的帧")
                .to_string();
            assert!(
                err.contains(&(limit + 1).to_string())
                    && err.contains(&limit.to_string())
                    && err.contains("超过上限"),
                "{label}: 错误必须指出超限长度与上限：{err}"
            );
            assert!(
                !sender.has_buffered_output(),
                "{label}: 超限消息不能进入 outbox"
            );
            assert!(
                tokio::time::timeout(std::time::Duration::from_millis(100), receiver.recv_msg())
                    .await
                    .is_err(),
                "{label}: 超限消息不应写出任何字节（否则对端会解析失败）"
            );

            // 报错后的下一条消息仍应正常到达：证明没有留下半条帧。
            sender
                .send_msg(&FrpMessage::Ping(Ping {
                    ..Default::default()
                }))
                .await
                .unwrap_or_else(|e| panic!("{label}: 报错后的 Ping 应正常发送：{e:#}"));
            let got = tokio::time::timeout(std::time::Duration::from_secs(5), receiver.recv_msg())
                .await
                .unwrap_or_else(|_| panic!("{label}: 接收后续 Ping 超时"))
                .unwrap_or_else(|e| panic!("{label}: 接收后续 Ping 出错：{e:#}"))
                .unwrap_or_else(|| panic!("{label}: 应收到后续 Ping"));
            assert!(
                matches!(got, FrpMessage::Ping(_)),
                "{label}: 应收到后续 Ping"
            );
        }
    }

    /// Round 20：非缓冲的 v2 `send_msg` 同样在 65,536 帧负载边界放行 / 拒绝。
    /// 旧实现虽然经 `write_frame` 已会拒收，但这里钉死 `send_msg` 的对外行为：
    /// 超限时本地报错、不写任何字节，后续消息仍能正常收发。
    #[tokio::test]
    async fn non_buffered_v2_send_msg_enforces_frame_limit_at_boundary() {
        let at_limit = new_proxy_with_v2_payload_len(wire::MAX_FRAME_PAYLOAD);
        let (a, b) = tokio::io::duplex(256 * 1024);
        let mut sender = FrpConn::new(Box::pin(a), WireVersion::V2);
        let mut receiver = FrpConn::new(Box::pin(b), WireVersion::V2);
        sender
            .send_msg(&at_limit)
            .await
            .expect("payload 恰好 65,536 的非缓冲 NewProxy 应放行");
        let got = tokio::time::timeout(std::time::Duration::from_secs(5), receiver.recv_msg())
            .await
            .expect("接收 65,536 字节 NewProxy 超时")
            .expect("接收 65,536 字节 NewProxy 出错")
            .expect("应收到 NewProxy");
        assert!(matches!(got, FrpMessage::NewProxy(_)), "应收到 NewProxy");

        let over_limit = new_proxy_with_v2_payload_len(wire::MAX_FRAME_PAYLOAD + 1);
        let (a, b) = tokio::io::duplex(256 * 1024);
        let mut sender = FrpConn::new(Box::pin(a), WireVersion::V2);
        let mut receiver = FrpConn::new(Box::pin(b), WireVersion::V2);
        let err = sender
            .send_msg(&over_limit)
            .await
            .expect_err("payload 65,537 > 65,536 必须本地报错")
            .to_string();
        assert!(
            err.contains("65537") && err.contains("65536") && err.contains("超过上限"),
            "错误必须指出超限长度与上限：{err}"
        );
        assert!(!sender.has_buffered_output());
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(100), receiver.recv_msg())
                .await
                .is_err(),
            "超限消息不应写出任何字节"
        );

        sender
            .send_msg(&FrpMessage::Ping(Ping {
                ..Default::default()
            }))
            .await
            .expect("报错后的 Ping 应正常发送");
        let got = tokio::time::timeout(std::time::Duration::from_secs(5), receiver.recv_msg())
            .await
            .expect("接收后续 Ping 超时")
            .expect("接收后续 Ping 出错")
            .expect("应收到后续 Ping");
        assert!(matches!(got, FrpMessage::Ping(_)), "应收到后续 Ping");
    }

    /// （M6）：解密缓冲（`plain`）必须有硬顶。
    ///
    /// 原先只卡了 `raw`（8 MiB），`plain` 完全没有上限 ⇒ 一条**未认证**的连接
    /// 就能让对端把已解密明文堆到任意大小，约 1000 条连接即可吃掉数 GB 内存。
    ///
    /// 这里直接验证常量与判据的口径（不真的灌 8 MiB，那太慢）：
    /// 用 `MAX_PLAIN` 的边界值检查"加多少会越界"。
    #[test]
    fn 解密缓冲上限的口径() {
        assert_eq!(MAX_PLAIN, 8 * 1024 * 1024, "plain 上限应与 raw 同量级");

        // 复刻 `fill()` 里的判据：`self.plain.len() + pt.len() > MAX_PLAIN`
        let would_overflow = |have: usize, add: usize| have + add > MAX_PLAIN;

        // 正好填满：允许；多 1 字节：拒绝
        assert!(!would_overflow(0, MAX_PLAIN), "正好填满应当允许");
        assert!(would_overflow(0, MAX_PLAIN + 1), "超出 1 字节必须被拒");

        // 累计判断（不是只看单次增量）
        let have = MAX_PLAIN - 10;
        assert!(!would_overflow(have, 10), "累计正好到顶应当允许");
        assert!(would_overflow(have, 11), "累计超限必须被拒");

        // 已有内容已经超限时，再加 0 也要拒
        assert!(would_overflow(MAX_PLAIN + 1, 0), "已超限时应当继续拒绝");
    }

    /// 回归：OIDC 登录在**授权失败**时不能留下 / 覆盖 subject 绑定。
    ///
    /// 旧实现把 `remember_subject` 放在 `authorize()` 之前，且失败路径没有
    /// 回滚 ⇒ 复用同 run_id 的失败登录会把活跃会话（alice）的绑定改成
    /// 攻击者 token 的 sub（bob），并且后续也没有 guard 来清掉它。
    #[tokio::test]
    async fn oidc_授权失败不留下也不覆盖_subject_绑定() {
        use crate::auth::oidc::{OidcVerifier, ServerOidcConfig};
        use crate::security::{AuthProvider, Credential, Role};

        let verifier = OidcVerifier::new(ServerOidcConfig {
            issuer: "https://idp.test".into(),
            ..Default::default()
        })
        .unwrap();
        let token = verifier.issue_token_for_test("bob");
        // 该 run_id 上已有一个活跃会话，绑定 alice。
        verifier.bind_subject_for_test("run-reuse", "alice");
        let auth = AuthProvider::Oidc(verifier.clone());

        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let ctoken = token.clone();
        let client_task = tokio::spawn(async move {
            client_handshake_with_run_id(
                Box::pin(client_io),
                WireVersion::V1,
                &Credential::Oidc {
                    access_token: ctoken,
                    token: String::new(),
                },
                "cid",
                "bob",
                &empty_metas(),
                0,
                msg::FrpxCaps::default(),
                None,
                Some("run-reuse"),
            )
            .await
        });
        let hs = server_handshake_authz_ext(
            Box::pin(server_io),
            &auth,
            "server-run",
            |_| Err::<Role, _>("角色不允许".to_string()),
            0,
            None,
            None,
            None,
        )
        .await;
        assert!(hs.is_err(), "authorize 拒绝时握手必须失败");
        assert!(
            client_task.await.unwrap().is_err(),
            "客户端应收到带错误的 LoginResp"
        );
        assert_eq!(
            verifier.subject_for("run-reuse").as_deref(),
            Some("alice"),
            "授权失败的登录不能覆盖活跃会话的 OIDC 绑定"
        );
        assert_eq!(verifier.subject_count(), 1);
    }

    /// 回归：OIDC 登录成功时，绑定在握手阶段仍处于 pending，只有
    /// `commit()` 后才生效；旧代次不能清掉新绑定。
    #[tokio::test]
    async fn oidc_成功登录的绑定在提交后才生效且可按代次清理() {
        use crate::auth::oidc::{OidcVerifier, ServerOidcConfig};
        use crate::security::{AuthProvider, Credential, Role};

        let verifier = OidcVerifier::new(ServerOidcConfig {
            issuer: "https://idp.test".into(),
            ..Default::default()
        })
        .unwrap();
        let token = verifier.issue_token_for_test("bob");
        let old_gen = verifier.bind_subject_for_test("run-reuse", "alice");
        let auth = AuthProvider::Oidc(verifier.clone());

        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let ctoken = token.clone();
        let client_task = tokio::spawn(async move {
            client_handshake_with_run_id(
                Box::pin(client_io),
                WireVersion::V1,
                &Credential::Oidc {
                    access_token: ctoken,
                    token: String::new(),
                },
                "cid",
                "bob",
                &empty_metas(),
                0,
                msg::FrpxCaps::default(),
                None,
                Some("run-reuse"),
            )
            .await
        });
        let accept = server_handshake_authz_ext(
            Box::pin(server_io),
            &auth,
            "server-run",
            |_| Ok(Role::unrestricted()),
            0,
            None,
            None,
            None,
        )
        .await
        .expect("授权通过时握手应成功");
        let ServerAccept::Control {
            conn: _conn,
            oidc_binding,
            ..
        } = accept
        else {
            panic!("期望 Control");
        };
        assert!(client_task.await.unwrap().is_ok(), "客户端应登录成功");
        // 握手刚结束时还没有提交：旧绑定仍在，新绑定尚未写入。
        assert_eq!(verifier.subject_for("run-reuse").as_deref(), Some("alice"));
        let pending = oidc_binding.expect("OIDC + 非空 run_id 必须返回待提交绑定");
        assert_eq!(pending.subject(), "bob");
        let new_gen = pending.commit();
        assert_eq!(verifier.subject_for("run-reuse").as_deref(), Some("bob"));
        verifier.forget_session_if("run-reuse", old_gen);
        assert_eq!(
            verifier.subject_for("run-reuse").as_deref(),
            Some("bob"),
            "旧会话的延迟清理不能删掉新绑定"
        );
        verifier.forget_session_if("run-reuse", new_gen);
        assert_eq!(verifier.subject_for("run-reuse"), None);
    }

    /// 回归（Round 5）：OIDC + 配置 `auth.token` 时，双方控制通道密钥必须都用
    /// 配置里的 token（官方 `EncryptionKey()`），而不是 access token。
    ///
    /// 握手后立刻走一条**加密** Ping：两侧派生出的 v1 CFB / v2 AEAD 密钥只要
    /// 不一致（比如此前双方都用空串、或一方误用 JWT），这里就会超时/解密失败。
    #[tokio::test]
    async fn oidc_带配置_token_的握手后加密消息互通() {
        use crate::auth::oidc::{OidcVerifier, ServerOidcConfig};
        use crate::security::{AuthProvider, Credential};

        for version in [WireVersion::V1, WireVersion::V2] {
            let verifier = OidcVerifier::new_with_control_token(
                ServerOidcConfig {
                    issuer: "https://idp.test".into(),
                    ..Default::default()
                },
                "configured-control-token".to_string(),
            )
            .unwrap();
            let access_token = verifier.issue_token_for_test("bob");
            let auth = AuthProvider::Oidc(verifier.clone());

            let (client_io, server_io) = tokio::io::duplex(64 * 1024);
            let ctoken = access_token.clone();
            let client_task = tokio::spawn(async move {
                client_handshake(
                    Box::pin(client_io),
                    version,
                    &Credential::Oidc {
                        access_token: ctoken,
                        token: "configured-control-token".to_string(),
                    },
                    "cid",
                    "bob",
                    &empty_metas(),
                    0,
                    msg::FrpxCaps::default(),
                )
                .await
            });
            let accept = server_handshake(Box::pin(server_io), &auth, "server-run", 0)
                .await
                .expect("OIDC + auth.token 登录应成功");
            let ServerAccept::Control {
                conn: mut server_conn,
                ..
            } = accept
            else {
                panic!("期望 Control");
            };
            let (mut client_conn, run_id, _, _) =
                client_task.await.unwrap().expect("客户端握手应成功");
            assert_eq!(run_id, "server-run");

            server_conn
                .send_msg(&FrpMessage::Ping(Ping {
                    timestamp: 7,
                    ..Default::default()
                }))
                .await
                .expect("服务端加密发送");
            let got =
                tokio::time::timeout(std::time::Duration::from_secs(2), client_conn.recv_msg())
                    .await
                    .expect("客户端应能收到加密 Ping（密钥不一致会卡住/报错）")
                    .expect("解密应成功")
                    .expect("应收到消息");
            assert!(
                matches!(&got, FrpMessage::Ping(p) if p.timestamp == 7),
                "应收到 Ping，实际 {got:?}"
            );
        }
    }

    /// Round 21：v1 工作连接 / visitor 的首条消息可能带 10 KB+ 的代理名，
    /// 其合法上限取决于 `run_id` 对应控制会话的 `udp_large` 协商结果。
    ///
    /// 这个纯函数是服务端首条消息解析的唯一判据：协商了 `udp_large` 的会话
    /// 放宽到 66,060；查不到会话 / 未协商仍是 10,240；消息体没收全时必须返回
    /// `None`（不能提前把后面才到的 60 KB 消息按 10,240 判死）。
    #[test]
    fn v1_首条消息上限按_run_id_协商值决定() {
        let long_name = format!("alice.{}", "x".repeat(60_000));
        let body = serde_json::to_vec(&NewVisitorConn {
            run_id: "visitor-run".to_string(),
            proxy_name: long_name.clone(),
            ..Default::default()
        })
        .unwrap();
        assert!(
            body.len() > v1::DEFAULT_MAX_MSG_LENGTH as usize
                && body.len() <= v1::LARGE_UDP_MAX_MSG_LENGTH as usize,
            "测试数据应落在 10,240 与 66,060 之间：{}",
            body.len()
        );
        let frame = v1::encode_msg(v1::TYPE_NEW_VISITOR_CONN, &body);

        let large = |run: &str| (run == "visitor-run").then_some(v1::LARGE_UDP_MAX_MSG_LENGTH);
        let lookup: V1RunIdMaxMsgLen<'_> = &large;
        assert_eq!(
            v1_first_msg_max_len(&frame, Some(lookup)).unwrap(),
            Some(v1::LARGE_UDP_MAX_MSG_LENGTH),
            "协商 udp_large 的会话必须按 66,060 读首条 visitor 消息"
        );
        assert_eq!(
            v1_first_msg_max_len(&frame, None).unwrap(),
            Some(v1::DEFAULT_MAX_MSG_LENGTH),
            "没有查询能力（旧调用方）时仍按 10,240"
        );
        assert_eq!(
            v1_first_msg_max_len(&frame[..frame.len() - 1], Some(lookup)).unwrap(),
            None,
            "消息体没收全时不能提前按 10,240 判超限"
        );
        assert_eq!(
            v1_first_msg_max_len(&frame[..20], Some(lookup)).unwrap(),
            None,
            "头已完整、体没收全的大消息同样要继续等"
        );

        // 未知 run_id / 会话未协商 udp_large → 默认上限。
        let default_only = |_: &str| Some(v1::DEFAULT_MAX_MSG_LENGTH);
        assert_eq!(
            v1_first_msg_max_len(&frame, Some(&default_only)).unwrap(),
            Some(v1::DEFAULT_MAX_MSG_LENGTH),
            "会话未协商 udp_large，服务端必须按 10,240 拒绝 60 KB 首消息"
        );
        let unknown = |_: &str| None;
        assert_eq!(
            v1_first_msg_max_len(&frame, Some(&unknown)).unwrap(),
            Some(v1::DEFAULT_MAX_MSG_LENGTH),
            "查不到 run_id 对应会话时按默认上限"
        );

        // 非工作 / visitor 类型（Login、NewProxy…）始终按默认上限：Login 时
        // udp_large 尚未协商，不可能生效。
        let login_frame = v1::encode_msg(v1::TYPE_LOGIN, &body);
        assert_eq!(
            v1_first_msg_max_len(&login_frame, Some(lookup)).unwrap(),
            Some(v1::DEFAULT_MAX_MSG_LENGTH),
            "Login 不能因查询器而放宽到 66,060"
        );

        // 超过最大上限：用 66,060 解析，错误文案才是对端实际被允许的上限。
        let over = v1::encode_msg(
            v1::TYPE_NEW_VISITOR_CONN,
            &vec![b' '; v1::LARGE_UDP_MAX_MSG_LENGTH as usize + 1],
        );
        assert_eq!(
            v1_first_msg_max_len(&over, Some(lookup)).unwrap(),
            Some(v1::LARGE_UDP_MAX_MSG_LENGTH)
        );

        // 短消息也按会话协商值（连接状态要继承上限，后续回包 / 错误响应用它）。
        let short = v1::encode_msg(v1::TYPE_NEW_VISITOR_CONN, b"{\"run_id\":\"visitor-run\"}");
        assert_eq!(
            v1_first_msg_max_len(&short, Some(lookup)).unwrap(),
            Some(v1::LARGE_UDP_MAX_MSG_LENGTH),
            "短首消息的会话协商了 udp_large 时，连接上限也应是 66,060"
        );
        assert_eq!(
            v1_first_msg_max_len(&short, Some(&default_only)).unwrap(),
            Some(v1::DEFAULT_MAX_MSG_LENGTH)
        );
    }

    /// Round 21：`client_work_conn_with` 必须按传入的会话上限读取
    /// `StartWorkConn`。长名代理的 `StartWorkConn` 超过默认 10,240：旧实现
    /// 固定用默认值，客户端在握手阶段就报「超过上限 10240」，隧道无流量。
    #[tokio::test]
    async fn v1_工作连接握手按传入上限读取长名_start_work_conn() {
        let long_name = format!("alice.{}", "w".repeat(60_000));
        for (limit, expect_ok) in [
            (v1::LARGE_UDP_MAX_MSG_LENGTH, true),
            (v1::DEFAULT_MAX_MSG_LENGTH, false),
        ] {
            let (client_io, server_io) = tokio::io::duplex(256 * 1024);
            let client_task = tokio::spawn(async move {
                client_work_conn_with(
                    Box::pin(client_io),
                    WireVersion::V1,
                    "run-1",
                    &crate::security::Credential::Token(TOKEN.to_string()),
                    0,
                    None,
                    limit,
                )
                .await
            });
            let mut server = FrpConn::new(Box::pin(server_io), WireVersion::V1);
            match server.recv_msg().await.unwrap() {
                Some(FrpMessage::NewWorkConn(_)) => {}
                other => panic!("应收到 NewWorkConn，实际 {other:?}"),
            }
            server.set_udp_large(true);
            server
                .send_msg(&FrpMessage::StartWorkConn(StartWorkConn {
                    proxy_name: long_name.clone(),
                    ..Default::default()
                }))
                .await
                .expect("服务端按 udp_large 发长名 StartWorkConn");
            let got = tokio::time::timeout(std::time::Duration::from_secs(3), client_task)
                .await
                .expect("客户端握手不应挂住")
                .unwrap();
            if expect_ok {
                let (_stream, _leftover, start) =
                    got.expect("按协商上限应能读出长名 StartWorkConn");
                assert_eq!(start.proxy_name, long_name);
            } else {
                // Ok 里的 `BoxStream` 没有 `Debug`，不能用 `expect_err`。
                let err = got
                    .err()
                    .expect("仍按 10,240 时 60 KB 的 StartWorkConn 应被拒");
                assert!(
                    err.to_string().contains("10240"),
                    "错误应指出默认上限：{err:#}"
                );
            }
        }
    }

    /// Round 21：服务端解析 v1 visitor 首条消息前按 `run_id` 查协商上限，
    /// 客户端 `client_visitor_conn_with_transport` 用同一上限收发长名握手消息。
    ///
    /// 未协商 `udp_large` 的会话仍必须按默认 10,240 拒绝 60 KB 首消息。
    #[tokio::test]
    async fn v1_visitor_握手按_run_id_协商上限解析长名() {
        use crate::frp::msg::NewVisitorConnResp;
        use crate::security::{AuthProvider, Role};
        use std::time::Duration;

        let long_name = format!("alice.{}", "v".repeat(60_000));
        for negotiated in [true, false] {
            let (client_io, server_io) = tokio::io::duplex(256 * 1024);
            let client_name = long_name.clone();
            let client_task = tokio::spawn(async move {
                client_visitor_conn_with_transport(
                    Box::pin(client_io),
                    WireVersion::V1,
                    "visitor-run",
                    &client_name,
                    "secret",
                    false,
                    false,
                    v1::LARGE_UDP_MAX_MSG_LENGTH,
                )
                .await
            });
            let lookup = |run: &str| {
                (run == "visitor-run").then_some(if negotiated {
                    v1::LARGE_UDP_MAX_MSG_LENGTH
                } else {
                    v1::DEFAULT_MAX_MSG_LENGTH
                })
            };
            let accept = server_handshake_authz_ext_with_v1_limit(
                Box::pin(server_io),
                &AuthProvider::Token(String::new()),
                "server-run",
                |_| Ok(Role::unrestricted()),
                0,
                None,
                None,
                None,
                Some(&lookup),
            )
            .await;
            if negotiated {
                let ServerAccept::Visitor { mut conn, msg } =
                    accept.expect("协商 udp_large 时服务端应能解析 60 KB 的 NewVisitorConn")
                else {
                    panic!("应得到 Visitor");
                };
                assert_eq!(msg.proxy_name, long_name);
                assert_eq!(msg.run_id, "visitor-run");
                assert_eq!(
                    conn.v1_max_msg_len(),
                    v1::LARGE_UDP_MAX_MSG_LENGTH,
                    "首条消息解析成功后连接也要继承 66,060，长名回包才能发出"
                );
                conn.send_msg(&FrpMessage::NewVisitorConnResp(NewVisitorConnResp {
                    proxy_name: long_name.clone(),
                    error: String::new(),
                }))
                .await
                .expect("长名 NewVisitorConnResp 应按 66,060 发出");
                let (mut server_stream, _leftover) = conn.into_stream();
                let (mut tunnel, leftover) =
                    tokio::time::timeout(Duration::from_secs(3), client_task)
                        .await
                        .expect("客户端握手超时")
                        .unwrap()
                        .expect("客户端应按 66,060 收下长名回包");
                assert!(leftover.is_empty());
                tunnel.write_all(b"visitor-v1-long").await.unwrap();
                tunnel.flush().await.unwrap();
                let mut buf = [0u8; 15];
                server_stream.read_exact(&mut buf).await.unwrap();
                assert_eq!(&buf, b"visitor-v1-long");
            } else {
                // `ServerAccept` 没有 `Debug`，不能用 `expect_err`。
                let err = accept
                    .err()
                    .expect("未协商 udp_large 时 60 KB 首消息应按 10,240 拒绝");
                assert!(
                    err.to_string().contains("10240"),
                    "错误应指出默认上限：{err:#}"
                );
                let client_err = tokio::time::timeout(Duration::from_secs(3), client_task)
                    .await
                    .expect("客户端不应挂住")
                    .unwrap()
                    .err()
                    .expect("客户端应看到服务端拒绝");
                assert!(
                    client_err.to_string().contains("握手完成前断开"),
                    "客户端应看到握手前断开：{client_err:#}"
                );
            }
        }
    }

    /// Round 21 extra x15-plugin-http：Login 插件返回合法 JSON 信封、但 `content`
    /// 字段类型不对（`user` 是数字）时，不能经 `?` 直接把握手错误冒泡掉
    /// （客户端只看到断链、反复重连）；要与插件拒绝一样先回一条带 error 的
    /// `LoginResp` 再关闭，客户端能拿到原因。
    #[tokio::test]
    async fn login_插件返回畸形_content_时回错误_login_resp() {
        use crate::security::{AuthProvider, Credential, Role};
        use tokio::io::AsyncWriteExt;

        // 一次性 HTTP 插件：回合法 JSON 信封 + 类型不对的 Login content。
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let plugin_task = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut all = Vec::new();
            let mut buf = [0u8; 4096];
            loop {
                let n = stream.read(&mut buf).await.unwrap_or(0);
                if n == 0 {
                    break;
                }
                all.extend_from_slice(&buf[..n]);
                let Some(head_end) = all.windows(4).position(|w| w == b"\r\n\r\n") else {
                    continue;
                };
                let head = String::from_utf8_lossy(&all[..head_end]).to_ascii_lowercase();
                let want = head
                    .lines()
                    .find_map(|l| {
                        l.strip_prefix("content-length:")
                            .and_then(|v| v.trim().parse::<usize>().ok())
                    })
                    .unwrap_or(0);
                if all.len() >= head_end + 4 + want {
                    break;
                }
            }
            let body = r#"{"unchange":false,"content":{"user":123}}"#;
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = stream.write_all(head.as_bytes()).await;
            let _ = stream.write_all(body.as_bytes()).await;
        });
        let mgr = crate::plugin::PluginManager::from_config(&[crate::config::HttpPluginConfig {
            name: "malformed-login".into(),
            addr: addr.to_string(),
            path: "/handler".into(),
            ops: vec![crate::plugin::OP_LOGIN.into()],
            tls_verify: false,
        }])
        .unwrap();
        let auth = AuthProvider::Token(TOKEN.to_string());
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let client_task = tokio::spawn(async move {
            client_handshake(
                Box::pin(client_io),
                WireVersion::V1,
                &Credential::Token(TOKEN.to_string()),
                "cid",
                "alice",
                &empty_metas(),
                0,
                msg::FrpxCaps::default(),
            )
            .await
        });
        let hs = server_handshake_authz_ext(
            Box::pin(server_io),
            &auth,
            "server-run",
            |_| Ok::<Role, String>(Role::unrestricted()),
            0,
            Some(&mgr),
            None,
            None,
        )
        .await;
        let err = hs
            .err()
            .expect("畸形 Login content 时握手必须失败，而不是继续认证");
        assert!(
            err.to_string().contains("插件返回的 Login 内容无法解析"),
            "服务端错误应说明插件返回的 Login content 无法解析：{err:#}"
        );
        let res = tokio::time::timeout(std::time::Duration::from_secs(5), client_task)
            .await
            .expect("客户端握手超时")
            .expect("客户端任务 panic");
        let client_err = match res {
            Ok(_) => panic!("客户端应收到错误 LoginResp 而不是成功登录"),
            Err(e) => e,
        };
        assert!(
            client_err
                .to_string()
                .contains("插件返回的 Login 内容无法解析"),
            "客户端应通过错误 LoginResp 拿到原因，而不是只看到断链：{client_err:#}"
        );
        plugin_task.await.unwrap();
    }

    /// Round 22 / v05-ws-origin-outbox：outbox 已全部交给 `WsStream::tx`
    /// 之后的尾部排空也必须计入 `buffered_output_remaining()`。
    ///
    /// 旧实现只返回 `outbox.len() - outbox_pos`：最后一段进入 `tx` 后剩余量
    /// 提前归零，注册循环的 `progressed = drained || after < before` 看不到
    /// `poll_flush` 的持续进展；慢上行（每 tick 远小于 256 KiB 的 `tx` 软上限）
    /// 会在尾部误报「没有写入进展」。这里用带额度的慢 writer + 真正的
    /// `WsStream<BoxStream>` 验证剩余量随每次底层写进展下降，并在排空后归零。
    #[tokio::test]
    async fn buffered_output_remaining_counts_ws_tx_drain_progress() {
        use std::sync::{Arc, Mutex};
        use std::task::{Context, Poll};
        use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

        const PER_TICK: usize = 8 * 1024;

        struct SlowWriter {
            state: Arc<Mutex<SlowState>>,
        }
        struct SlowState {
            budget: usize,
        }
        impl AsyncRead for SlowWriter {
            fn poll_read(
                self: std::pin::Pin<&mut Self>,
                _cx: &mut Context<'_>,
                _buf: &mut ReadBuf<'_>,
            ) -> Poll<std::io::Result<()>> {
                Poll::Pending
            }
        }
        impl AsyncWrite for SlowWriter {
            fn poll_write(
                self: std::pin::Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<std::io::Result<usize>> {
                let mut st = self.state.lock().unwrap();
                if st.budget == 0 {
                    return Poll::Pending;
                }
                let n = st.budget.min(buf.len());
                st.budget -= n;
                Poll::Ready(Ok(n))
            }

            fn poll_flush(
                self: std::pin::Pin<&mut Self>,
                _cx: &mut Context<'_>,
            ) -> Poll<std::io::Result<()>> {
                Poll::Ready(Ok(()))
            }

            fn poll_shutdown(
                self: std::pin::Pin<&mut Self>,
                _cx: &mut Context<'_>,
            ) -> Poll<std::io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }

        let state = Arc::new(Mutex::new(SlowState { budget: PER_TICK }));
        // 生产路径里控制流是 `WsStream<BoxStream>`：先把慢 writer 装箱，再套
        // WsStream 并装箱，`pending_write_bytes_of` 的 downcast 才会命中。
        let raw: BoxStream = Box::pin(SlowWriter {
            state: state.clone(),
        });
        let ws = crate::ws::WsStream::new(raw, true, Vec::new());
        let stream: BoxStream = Box::pin(ws);
        let mut sender = FrpConn::new(stream, WireVersion::V2);
        sender.begin_buffered_send();
        let msg = new_proxy_with_v2_payload_len(wire::MAX_FRAME_PAYLOAD);
        for _ in 0..12 {
            sender.send_msg(&msg).await.expect("初始 NewProxy 入队");
        }
        assert!(
            sender.buffered_output_remaining() > 3 * 256 * 1024,
            "测试 outbox 必须远大于 WsStream 的 tx 软上限"
        );

        let mut tail_seen = false;
        let mut finished = false;
        for _ in 0..10_000 {
            // 每次只加一小段写额度，模拟慢上行。
            state.lock().unwrap().budget += PER_TICK;
            let before = sender.buffered_output_remaining();
            let drained = sender.poll_flush_outbox().expect("poll_flush_outbox");
            let after = sender.buffered_output_remaining();
            if drained {
                assert_eq!(after, 0, "flush 完成后 remaining 必须归零");
                finished = true;
                break;
            }
            if sender.outbox_pos == sender.outbox.len() {
                assert!(
                    after > 0,
                    "outbox 已全部交给 WsStream::tx 且还没排空时，remaining 不能是 0（before={before}）"
                );
                assert!(
                    after < before,
                    "底层写出 {PER_TICK} 字节后，尾部 remaining 必须下降：{before} -> {after}"
                );
                tail_seen = true;
            }
        }
        assert!(finished, "慢上行应在预算内排空");
        assert!(tail_seen, "测试必须经过 outbox_pos==len 的尾部阶段");
        assert_eq!(sender.buffered_output_remaining(), 0);
    }

    // -------------------------------------------------------------------
    // Round 25：登录前 / 控制回复写超时（官方 `connWriteTimeout` 等价物）
    // -------------------------------------------------------------------

    /// 读方向仍可用、写方向永远 Pending 的对端：模拟只发请求不读响应
    /// （或接收窗口被塞满）的慢 peer。
    struct StalledWrites<S> {
        inner: S,
    }

    impl<S> StalledWrites<S> {
        fn new(inner: S) -> Self {
            Self { inner }
        }
    }

    impl<S: AsyncRead + Unpin> AsyncRead for StalledWrites<S> {
        fn poll_read(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::pin::Pin::new(&mut self.inner).poll_read(cx, buf)
        }
    }

    impl<S: Unpin> AsyncWrite for StalledWrites<S> {
        fn poll_write(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            _buf: &[u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            std::task::Poll::Pending
        }

        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Pending
        }

        fn poll_shutdown(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Pending
        }
    }

    #[tokio::test]
    async fn write_timeout_bounds_stalled_send_msg_nlink_and_shutdown() {
        let timeout = Duration::from_millis(40);
        for wire in [WireVersion::V1, WireVersion::V2] {
            let (_peer, server_io) = tokio::io::duplex(64);
            let mut conn = FrpConn::new(Box::pin(StalledWrites::new(server_io)), wire);
            let started = std::time::Instant::now();
            let err = conn
                .send_msg_with_timeout(&FrpMessage::Ping(Ping::default()), timeout)
                .await
                .expect_err("写端一直 Pending 时 send_msg_with_timeout 必须超时");
            assert!(err.to_string().contains("超时"), "{wire:?}: {err:#}");
            assert!(
                started.elapsed() < Duration::from_secs(2),
                "{wire:?}: 实际耗时 {:?}，写超时未生效",
                started.elapsed()
            );
            let err = conn
                .shutdown_with_timeout(timeout)
                .await
                .expect_err("写端一直 Pending 时 shutdown_with_timeout 必须超时");
            assert!(
                err.to_string().contains("关闭连接超时"),
                "{wire:?}: {err:#}"
            );
        }

        let (_peer, server_io) = tokio::io::duplex(64);
        let mut conn = FrpConn::new(Box::pin(StalledWrites::new(server_io)), WireVersion::V2);
        conn.enable_nlink(NLinkState::new(
            crate::nlink::Caps::new(crate::nlink::CAP_TRACE),
            crate::nlink::ConnectionId::random(),
            crate::nlink::TraceId::random(),
        ));
        let started = std::time::Instant::now();
        let err = conn
            .send_nlink_with_timeout(&nlink::Frame::new(nlink::FrameKind::Identity), timeout)
            .await
            .expect_err("写端一直 Pending 时 send_nlink_with_timeout 必须超时");
        assert!(err.to_string().contains("超时"), "{err:#}");
        assert!(started.elapsed() < Duration::from_secs(2));

        let (_peer, server_io) = tokio::io::duplex(64);
        let mut conn = FrpConn::new(Box::pin(StalledWrites::new(server_io)), WireVersion::V2);
        let err = conn
            .write_frame_with_timeout(FRAME_SERVER_HELLO, b"{}", timeout)
            .await
            .expect_err("写端一直 Pending 时 write_frame_with_timeout 必须超时");
        assert!(err.to_string().contains("超时"), "{err:#}");
    }

    /// 成功 `LoginResp` 写不出去时，握手必须按 `CONN_WRITE_TIMEOUT` 失败，
    /// 不能在写端上永久等待（官方 v0.72.1 `connWriteTimeout` 对齐）。
    #[tokio::test(start_paused = true)]
    async fn login_resp_write_is_bounded_by_conn_write_timeout() {
        use crate::security::{AuthProvider, Role};

        let auth = AuthProvider::Token(TOKEN.to_string());
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let ts = crate::util::now_unix_secs() as i64;
        let mut client = FrpConn::new(Box::pin(client_io), WireVersion::V1);
        client
            .send_msg(&FrpMessage::Login(Login {
                user: "alice".into(),
                privilege_key: crate::frp::msg::auth_key(TOKEN, ts),
                timestamp: ts,
                ..Default::default()
            }))
            .await
            .expect("客户端 Login 应写入内存缓冲");

        let started = tokio::time::Instant::now();
        let err = match server_handshake_authz_ext(
            Box::pin(StalledWrites::new(server_io)),
            &auth,
            "run-login-write-timeout",
            |_| Ok::<Role, String>(Role::unrestricted()),
            0,
            None,
            None,
            None,
        )
        .await
        {
            Ok(_) => panic!("LoginResp 写不出去时握手必须超时失败"),
            Err(e) => e,
        };
        assert!(err.to_string().contains("超时"), "应报告写超时：{err:#}");
        assert!(
            started.elapsed() >= CONN_WRITE_TIMEOUT,
            "必须等满 CONN_WRITE_TIMEOUT 才放弃：{:?}",
            started.elapsed()
        );
    }

    // -------------------------------------------------------------------
    // Round 25：贴上限 TCP 代理名的 StartWorkConn 必须装进工作连接上限
    // -------------------------------------------------------------------

    /// 以真实 TCP `NewProxy`（`proxy_type` + `remote_port`）为口径，返回某个
    /// 消息体上限下能被服务端接收的最长代理名。
    fn max_accepted_tcp_proxy_name_len(limit: usize) -> usize {
        let probe = msg::NewProxy {
            proxy_name: "x".into(),
            proxy_type: "tcp".into(),
            remote_port: 7000,
            ..Default::default()
        };
        let one_char_body = serde_json::to_vec(&probe).unwrap().len();
        assert!(
            limit >= one_char_body - 1,
            "limit={limit} 连最小 NewProxy 都放不下"
        );
        limit - (one_char_body - 1)
    }

    fn tcp_new_proxy(name: &str) -> msg::NewProxy {
        msg::NewProxy {
            proxy_name: name.into(),
            proxy_type: "tcp".into(),
            remote_port: 7000,
            ..Default::default()
        }
    }

    fn bridge_style_start(name: &str) -> StartWorkConn {
        StartWorkConn {
            proxy_name: name.into(),
            src_addr: "127.0.0.1".into(),
            src_port: 40000,
            dst_addr: String::new(),
            dst_port: 7000,
            error: String::new(),
        }
    }

    /// Round 25：v1 默认 / v1 udp_large / v2 三条上限下，贴着 `NewProxy`
    /// 帧上限注册成功的代理名都能通过工作连接发送；收缩只动可选地址字段，
    /// `proxy_name` 始终逐字保留。
    #[test]
    fn fit_start_work_conn_贴上限_tcp_名_v1_v1_large_v2() {
        let limits = [
            ("v1 default", v1::DEFAULT_MAX_MSG_LENGTH as usize),
            ("v1 udp_large", v1::LARGE_UDP_MAX_MSG_LENGTH as usize),
            ("v2", wire::MAX_FRAME_PAYLOAD - 2),
        ];
        for (label, limit) in limits {
            let max_name = max_accepted_tcp_proxy_name_len(limit);
            let name = "n".repeat(max_name);
            let np = tcp_new_proxy(&name);
            assert_eq!(
                serde_json::to_vec(&np).unwrap().len(),
                limit,
                "{label}: 最长可接收名必须正好顶到 NewProxy 上限"
            );

            // 整条消息原本放得下的边界：一个可选字段都不应被删。
            let full_overhead = serde_json::to_vec(&bridge_style_start("x")).unwrap().len() - 1;
            let exact_name = "n".repeat(limit - full_overhead);
            let exact = bridge_style_start(&exact_name);
            assert_eq!(serde_json::to_vec(&exact).unwrap().len(), limit, "{label}");
            let fitted = fit_start_work_conn(exact.clone(), limit);
            assert_eq!(fitted.proxy_name, exact_name, "{label}");
            assert_eq!(
                fitted.src_addr, "127.0.0.1",
                "{label}: 未超限不应丢来源地址"
            );
            assert_eq!(fitted.src_port, 40000, "{label}: 未超限不应丢来源端口");
            assert_eq!(fitted.dst_port, 7000, "{label}: 未超限不应丢目的端口");

            // 只多 1 字节：丢 dst_port 就能装下，来源地址 / 端口必须完整保留。
            let one_over_name = "n".repeat(limit - full_overhead + 1);
            let one_over = bridge_style_start(&one_over_name);
            assert_eq!(
                serde_json::to_vec(&one_over).unwrap().len(),
                limit + 1,
                "{label}"
            );
            let fitted = fit_start_work_conn(one_over, limit);
            assert!(start_work_conn_fits(&fitted, limit), "{label}");
            assert_eq!(fitted.proxy_name, one_over_name, "{label}");
            assert_eq!(
                fitted.src_addr, "127.0.0.1",
                "{label}: 只超 1 字节不应丢 IP"
            );
            assert_eq!(fitted.src_port, 40000, "{label}: 只超 1 字节不应丢端口");
            assert_eq!(fitted.dst_port, 0, "{label}: 应优先丢 PROXY 目的端口");

            // 贴 NewProxy 上限：完整 StartWorkConn 超出 18 字节；丢 dst_port 后
            // 仍差 2 字节，再丢 src_port 即可，src_addr 仍保留。
            let max_msg = bridge_style_start(&name);
            assert_eq!(
                serde_json::to_vec(&max_msg).unwrap().len(),
                limit + 18,
                "{label}: 复现 finding 的 +18 字节"
            );
            let fitted = fit_start_work_conn(max_msg, limit);
            assert!(start_work_conn_fits(&fitted, limit), "{label}");
            assert_eq!(fitted.proxy_name, name, "{label}: 代理名必须原样保留");
            assert_eq!(fitted.src_addr, "127.0.0.1", "{label}: 尽量保留来源 IP");
            assert_eq!(fitted.src_port, 0, "{label}: 来源端口被让出");
            assert_eq!(fitted.dst_port, 0, "{label}: 目的端口被让出");

            // FrpX 扩展里 IPv6 来源（最长 39 字符）开销更大：必要时 src_addr
            // 也要让出，仍必须装进上限且保留完整代理名。
            let ipv6 = StartWorkConn {
                proxy_name: name.clone(),
                src_addr: "2001:db8:ffff:ffff:ffff:ffff:ffff:ffff".into(),
                src_port: 40000,
                dst_port: 7000,
                ..Default::default()
            };
            assert!(serde_json::to_vec(&ipv6).unwrap().len() > limit, "{label}");
            let fitted = fit_start_work_conn(ipv6, limit);
            assert!(start_work_conn_fits(&fitted, limit), "{label}");
            assert_eq!(
                fitted.proxy_name, name,
                "{label}: IPv6 来源也必须保留代理名"
            );
            assert!(
                fitted.src_addr.is_empty(),
                "{label}: IPv6 来源在贴上限时应让出"
            );
            assert_eq!(fitted.src_port, 0, "{label}");
            assert_eq!(fitted.dst_port, 0, "{label}");
        }
    }

    /// Round 25：error 超限时只在字符边界截断，且 `proxy_name` 不参与截断。
    #[test]
    fn fit_start_work_conn_超长_error_按_utf8_边界截断() {
        for limit in [64usize, 101, 1024] {
            let full_error = format!("拒绝原因：{}", "错".repeat(limit * 2));
            let msg = StartWorkConn {
                error: full_error.clone(),
                ..Default::default()
            };
            assert!(serde_json::to_vec(&msg).unwrap().len() > limit);
            let fitted = fit_start_work_conn(msg, limit);
            assert!(start_work_conn_fits(&fitted, limit), "limit={limit}");
            assert!(!fitted.error.is_empty(), "limit={limit}: 应保留非空 error");
            assert!(
                full_error.starts_with(&fitted.error),
                "limit={limit}: error 必须是原文的字符边界前缀"
            );
            assert!(fitted.error.len() < full_error.len(), "limit={limit}");
            assert_eq!(
                fitted.error.chars().count() * 3,
                fitted.error.len(),
                "limit={limit}: 不得切出半个 UTF-8 字符"
            );
            assert!(fitted.proxy_name.is_empty());
        }
    }

    /// Round 25：真实 `FrpConn::send_msg` / `recv_msg` 在 v1 默认、v1
    /// `udp_large`、v2 下都能发出贴上限的 StartWorkConn；同时确认只放宽
    /// StartWorkConn —— 同样贴上限的 NewProxy 多 1 字节仍按原逻辑报超限。
    #[tokio::test]
    async fn send_msg_fit_near_limit_start_work_conn_v1_v1_large_v2() {
        for (wire, limit) in [
            (WireVersion::V1, v1::DEFAULT_MAX_MSG_LENGTH as usize),
            (WireVersion::V1, v1::LARGE_UDP_MAX_MSG_LENGTH as usize),
            (WireVersion::V2, wire::MAX_FRAME_PAYLOAD - 2),
        ] {
            let max_name = max_accepted_tcp_proxy_name_len(limit);
            let name = "n".repeat(max_name);
            let start = FrpMessage::StartWorkConn(bridge_style_start(&name));
            assert!(
                start.encode_body().unwrap().len() > limit,
                "{wire:?}: 未收缩的 StartWorkConn 必须复现超限"
            );

            let (server_io, peer_io) = tokio::io::duplex(limit * 4);
            let mut server = FrpConn::new(Box::pin(server_io), wire);
            let mut peer = FrpConn::new(Box::pin(peer_io), wire);
            if wire == WireVersion::V1 {
                server.set_v1_max_msg_len(limit as i64);
                peer.set_v1_max_msg_len(limit as i64);
            }
            assert_eq!(json_message_body_limit(&server), limit, "{wire:?}");

            // 只放宽 StartWorkConn：NewProxy 多 1 字节仍是原来的超限错误。
            let too_long_new_proxy = FrpMessage::NewProxy(tcp_new_proxy(&format!("{name}x")));
            assert!(too_long_new_proxy.encode_body().unwrap().len() > limit);
            let err = server
                .send_msg(&too_long_new_proxy)
                .await
                .expect_err("NewProxy 仍必须按原上限拒绝超限帧");
            assert!(
                err.to_string().contains("超过上限") || err.to_string().contains("上限"),
                "{wire:?}: 超限错误文案异常：{err:#}"
            );

            // 普通小消息原样通过：可选地址字段一个都不丢。
            let small = FrpMessage::StartWorkConn(StartWorkConn {
                proxy_name: "alice.tcp".into(),
                src_addr: "203.0.113.9".into(),
                src_port: 40001,
                dst_port: 7000,
                ..Default::default()
            });
            server
                .send_msg(&small)
                .await
                .expect("普通 StartWorkConn 应正常发送");
            let got = tokio::time::timeout(std::time::Duration::from_secs(5), peer.recv_msg())
                .await
                .expect("等待普通 StartWorkConn 超时")
                .expect("读取普通 StartWorkConn 失败")
                .expect("对端在 StartWorkConn 前关闭");
            match got {
                FrpMessage::StartWorkConn(s) => {
                    assert_eq!(s.proxy_name, "alice.tcp", "{wire:?}");
                    assert_eq!(s.src_addr, "203.0.113.9", "{wire:?}");
                    assert_eq!(s.src_port, 40001, "{wire:?}");
                    assert_eq!(s.dst_port, 7000, "{wire:?}");
                }
                other => panic!("期望 StartWorkConn，收到 {}", other.name()),
            }

            // 贴 NewProxy 上限的长名也必须真正到达对端（修复前 send_msg 报错）。
            server
                .send_msg(&start)
                .await
                .expect("贴上限 StartWorkConn 必须能发送");
            let got = tokio::time::timeout(std::time::Duration::from_secs(5), peer.recv_msg())
                .await
                .expect("等待贴上限 StartWorkConn 超时")
                .expect("读取贴上限 StartWorkConn 失败")
                .expect("对端在贴上限 StartWorkConn 前关闭");
            match got {
                FrpMessage::StartWorkConn(s) => {
                    assert_eq!(s.proxy_name, name, "{wire:?}: proxy_name 必须逐字保留");
                    assert_eq!(s.src_addr, "127.0.0.1", "{wire:?}");
                    assert_eq!(s.src_port, 0, "{wire:?}: dst/src 端口让出后仍应收到帧");
                    assert_eq!(s.dst_port, 0, "{wire:?}");
                }
                other => panic!("期望 StartWorkConn，收到 {}", other.name()),
            }
        }
    }

    /// Round 27：服务端 token 为空时仍按官方 `auth_key("", ts)` 比较登录凭证。
    ///
    /// * 双方都空 token：客户端发 `md5("" + ts)` ⇒ v1/v2 都应登录成功；
    /// * 服务端空 token + 客户端非空 token：官方 frps 会比较
    ///   `md5("" + ts)` 与 `md5(client_token + ts)` ⇒ 拒绝，并在明文
    ///   LoginResp.error 里回官方原句，而不是先“登录成功”再让控制通道
    ///   因两侧密钥不同而解出 `unknown message type byte 0xdc`（v1）。
    #[tokio::test]
    async fn 空_token_握手按官方口径比较并拒绝非空客户端_token() {
        use crate::security::{AuthProvider, Credential, Role};

        for wire in [WireVersion::V1, WireVersion::V2] {
            // 双方都空 token：必须仍可用。
            let (client_io, server_io) = tokio::io::duplex(64 * 1024);
            let client_task = tokio::spawn(async move {
                client_handshake_with_run_id(
                    Box::pin(client_io),
                    wire,
                    &Credential::Token(String::new()),
                    "cid",
                    "alice",
                    &empty_metas(),
                    0,
                    msg::FrpxCaps::default(),
                    None,
                    None,
                )
                .await
            });
            let hs = server_handshake_authz_ext(
                Box::pin(server_io),
                &AuthProvider::Token(String::new()),
                "server-run",
                |_| Ok::<Role, String>(Role::unrestricted()),
                0,
                None,
                None,
                None,
            )
            .await;
            match hs {
                Ok(_) => {}
                Err(e) => {
                    panic!("{wire:?}: 双方空 token 必须仍能按 auth_key(\"\", ts) 登录：{e:#}")
                }
            }
            match client_task.await.unwrap() {
                Ok(_) => {}
                Err(e) => panic!("{wire:?}: 空 token 客户端应登录成功：{e:#}"),
            }

            // 服务端空 token + 客户端非空 token：必须被拒。
            let (client_io, server_io) = tokio::io::duplex(64 * 1024);
            let client_task = tokio::spawn(async move {
                client_handshake_with_run_id(
                    Box::pin(client_io),
                    wire,
                    &Credential::Token("client-only-token".into()),
                    "cid",
                    "alice",
                    &empty_metas(),
                    0,
                    msg::FrpxCaps::default(),
                    None,
                    None,
                )
                .await
            });
            let server_err = match server_handshake_authz_ext(
                Box::pin(server_io),
                &AuthProvider::Token(String::new()),
                "server-run",
                |_| Ok::<Role, String>(Role::unrestricted()),
                0,
                None,
                None,
                None,
            )
            .await
            {
                Ok(_) => panic!("{wire:?}: 非空客户端 token 不应通过空服务端 token 登录"),
                Err(e) => format!("{e:#}"),
            };
            assert!(
                server_err.contains("token in login doesn't match token from configuration"),
                "{wire:?}: 服务端错误必须带官方登录错误文案：{server_err}"
            );
            let client_err = match client_task.await.unwrap() {
                Ok(_) => panic!("{wire:?}: 客户端应收到带错误的 LoginResp"),
                Err(e) => format!("{e:#}"),
            };
            assert!(
                client_err.contains("token in login doesn't match token from configuration"),
                "{wire:?}: 客户端 LoginResp 必须带官方错误文案：{client_err}"
            );
        }
    }
}

/// Round 30：run_id 的"可打印"判定必须对齐官方 `validation.ValidateRunID`
/// 的 Go `unicode.IsPrint` 语义（旧实现只看 `char::is_control`）。
#[cfg(test)]
mod run_id_printability_tests {
    use super::validate_run_id;

    #[test]
    fn run_id_可打印判定对齐官方_unicode_is_print() {
        // 合法：ASCII 可打印 + 中文 / emoji 等 Unicode 可打印字符。
        for ok in [
            "run-1",
            "run-测试",
            "run-🎉",
            "run-中文-ß",
            "run-!~",
            "run-a b",
        ] {
            assert!(validate_run_id(ok).is_ok(), "{ok:?} 应通过");
        }
        // 官方 Go `unicode.IsPrint` 会拒的字符（旧实现放行）。
        for (bad, label) in [
            ("run\u{2028}x", "U+2028 行分隔符"),
            ("run\u{2029}x", "U+2029 段分隔符"),
            ("run\u{00a0}x", "NBSP"),
            ("run\u{200b}x", "ZWSP"),
            ("run\u{200d}x", "ZWJ"),
            ("run\u{feff}x", "BOM"),
            ("run\u{00ad}x", "soft hyphen"),
            ("run\u{3000}x", "ideographic space"),
            ("run\nx", "LF"),
            ("run\tx", "TAB"),
        ] {
            let e = validate_run_id(bad).expect_err(label);
            assert!(e.contains("non-printable"), "{label}: {e}");
        }
        // 空 / 长度（按字节，与官方 `len(value) > 64` 一致）沿用原判据。
        assert!(validate_run_id("").is_err());
        assert!(validate_run_id(&"a".repeat(64)).is_ok());
        assert!(validate_run_id(&"a".repeat(65)).is_err());
        assert!(validate_run_id(&"中".repeat(21)).is_ok(), "63 字节应通过");
        assert!(validate_run_id(&"中".repeat(22)).is_err(), "66 字节应拒绝");
    }
}

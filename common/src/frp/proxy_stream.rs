//! 数据面的逐代理加密与压缩（官方 frp 的 `useEncryption` / `useCompression`）。
//!
//! # 官方语义
//!
//! `client/proxy/proxy.go` 的 `GetRealConn`：
//!
//! ```go
//! if pxy.baseCfg.Transport.UseEncryption {   // baseCfg 是 *v1.ProxyBaseConfig
//!     rwc, err = libio.WithEncryption(rwc, encKey)
//! }
//! if pxy.baseCfg.Transport.UseCompression {
//!     rwc, recycleFn = libio.WithCompressionFromPool(rwc)  // 在加密**外层**
//! }
//! ```
//!
//! 所以写方向是「先压缩、再加密」，读方向反过来。这两个开关在
//! **代理级** `[proxies.transport]`（不是客户端级 `[transport]`，后者官方会
//! 直接报 unknown field）—— 这一点用官方 0.71 二进制实测 + 源码双向确认过。
//!
//! # 格式细节（差一点就静默不兼容）
//!
//! * **加密**：密钥 = `pbkdf2(md5(token), salt="frp", iter=64, 16B)`；每条连接先
//!   明文写 16 字节随机 IV，之后是 AES-128-CFB128 密文，CFB 状态跨 write 保持。
//! * **压缩**：`snappy.NewBufferedWriter` ⇒ Snappy **framing** 格式
//!   （stream identifier + 分块长度/校验），不是裸块格式。
//!
//! # 写路径为什么要 `pending_out`
//!
//! 压缩器是**有缓冲**的：小数据写进去后可能一个字节都不吐，要等到 `flush`
//! 或攒满一块才输出。这意味着两件事：
//!
//! 1. `poll_write` 不能假设「我编码了 N 字节就一定能立刻写出 N 字节」；
//! 2. `poll_flush` **必须**先把压缩器的残余冲刷出来，否则尾部数据永远发不出去
//!    —— 实测表现是「内容大致正确、结尾少一截」，属于最难查的一类。
//!
//! 内层流一旦返回 `Pending`，已编码的字节不能丢（加密流有状态，重来会得到不同
//! 密文），所以统一放进 [`ProxyStream::pending_out`]，下次写/刷先把它送完。

use std::io::{self, Cursor, Write};
use std::mem::MaybeUninit;
use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::frp::v1::{Cfb, IV_LEN, KEY_LEN};

/// 数据面的一条已包装连接：`Compressed(Encrypted(inner))`。
pub struct ProxyStream<S> {
    inner: S,
    enc: Option<EncState>,
    comp: Option<CompState>,
    /// 已编码（压缩/加密完）但还没成功写进内层的字节。
    pending_out: Vec<u8>,
    /// `pending_out` 里已写出去的位置。
    pending_pos: usize,
}

struct EncState {
    /// 写方向的 CFB；`None` 表示 IV 还没写出去。
    write_cfb: Option<Cfb>,
    /// 读方向的 CFB；`None` 表示 IV 还没收全。
    read_cfb: Option<Cfb>,
    key: [u8; KEY_LEN],
    /// 读方向已收到的 IV 字节。
    iv_buf: [u8; IV_LEN],
    iv_len: usize,
}

struct CompState {
    enc: snap::write::FrameEncoder<Cursor<Vec<u8>>>,
    /// 编码器内部输出 Vec 的轮换缓冲：每次取走编码结果后把另一个 Vec 换回去，
    /// 避免 `clone()` 每轮新增一块同尺寸分配。
    enc_spare: Vec<u8>,
    /// 解压器的输入队列（原始 snappy framing 字节，未消费的前缀）。
    inbuf: Vec<u8>,
    /// 解压出来、还没交给调用方的字节。
    out: Vec<u8>,
    out_pos: usize,
    /// 是否已经读到 stream identifier（snappy framing 要求首个 chunk 必须是它）。
    read_header: bool,
    /// 一旦判定输入损坏就固定失败，之后的 poll_read 继续报错而不是重新错位解析。
    failed: bool,
}

impl<S> ProxyStream<S> {
    /// `key = None` 不加密；`compress` 决定是否压缩。
    pub fn new(inner: S, key: Option<[u8; KEY_LEN]>, compress: bool) -> Self {
        let enc = key.map(|key| EncState {
            write_cfb: None,
            read_cfb: None,
            key,
            iv_buf: [0u8; IV_LEN],
            iv_len: 0,
        });
        let comp = compress.then(|| CompState {
            enc: snap::write::FrameEncoder::new(Cursor::new(Vec::new())),
            enc_spare: Vec::new(),
            inbuf: Vec::new(),
            out: Vec::new(),
            out_pos: 0,
            read_header: false,
            failed: false,
        });
        Self {
            inner,
            enc,
            comp,
            pending_out: Vec::new(),
            pending_pos: 0,
        }
    }

    pub fn get_ref(&self) -> &S {
        &self.inner
    }

    pub fn get_mut(&mut self) -> &mut S {
        &mut self.inner
    }

    pub fn into_inner(self) -> S {
        self.inner
    }

    /// 把 `body` 追加到 `pending_out`，必要时在前面补 16 字节 IV，并原地加密。
    fn append_encoded(&mut self, body: &[u8]) {
        if let Some(e) = self.enc.as_mut() {
            let first = e.write_cfb.is_none();
            let extra = if first { IV_LEN } else { 0 } + body.len();
            // 一次预留 IV + body，避免首写时 `push IV` 后再 `extend body`
            // 触发第二次分配/拷贝。已有足够容量时 reserve 是 no-op。
            if self.pending_out.capacity() - self.pending_out.len() < extra {
                self.pending_out.reserve(extra);
            }
            if first {
                // CFB 的 IV 可预测 ⇒ 密钥流可预测，必须真随机。
                let iv = random_iv();
                e.write_cfb = Some(Cfb::new(&e.key, &iv));
                self.pending_out.extend_from_slice(&iv);
            }
            let start = self.pending_out.len();
            self.pending_out.extend_from_slice(body);
            e.write_cfb
                .as_mut()
                .expect("上面已确保 write_cfb 存在")
                .encrypt(&mut self.pending_out[start..]);
        } else {
            if self.pending_out.capacity() - self.pending_out.len() < body.len() {
                self.pending_out.reserve(body.len());
            }
            self.pending_out.extend_from_slice(body);
        }
    }

    /// 把 `plain` 按「压缩 → 加密」编码后压进 `pending_out`（只编码，不碰内层）。
    fn encode_into_pending(&mut self, plain: &[u8]) {
        let plain_len = plain.len();

        // ① 压缩：直接把 FrameEncoder 内部缓冲换出来（不再 clone 整块）。
        //    出错时退化成透传，宁可失去压缩也不能丢数据。
        let produced: Option<Vec<u8>> = self.comp.as_mut().and_then(|c| {
            if c.enc.write_all(plain).and_then(|()| c.enc.flush()).is_err() {
                return None;
            }
            let cur = c.enc.get_mut();
            // Cursor 写的时候 position 会推进到末尾，所以必须取**整个**缓冲
            // （上一次已经 clear + 归零，整个缓冲就是本次新增）。
            // 用 `[position..]` 会永远取到空 —— 那会让压缩一个字节都发不出去。
            let out = std::mem::replace(cur.get_mut(), std::mem::take(&mut c.enc_spare));
            cur.set_position(0);
            Some(out)
        });

        if let Some(mut out) = produced {
            if self.pending_pos == 0 && self.pending_out.is_empty() {
                // 常见路径：pending 为空。把编码结果直接换进 pending_out，
                // 旧的 pending 缓冲交给编码器下一轮复用 —— 整条写路径零拷贝。
                let mut prefix = 0usize;
                if let Some(e) = self.enc.as_mut() {
                    if e.write_cfb.is_none() {
                        let iv = random_iv();
                        e.write_cfb = Some(Cfb::new(&e.key, &iv));
                        let mut with_iv = Vec::with_capacity(IV_LEN + out.len());
                        with_iv.extend_from_slice(&iv);
                        with_iv.extend_from_slice(&out);
                        out = with_iv;
                        prefix = IV_LEN;
                    }
                    e.write_cfb
                        .as_mut()
                        .expect("上面已确保 write_cfb 存在")
                        .encrypt(&mut out[prefix..]);
                }
                let old_pending = std::mem::replace(&mut self.pending_out, out);
                if let Some(c) = self.comp.as_mut() {
                    let mut spare = old_pending;
                    spare.clear();
                    c.enc_spare = spare;
                }
                tracing::trace!(
                    plain = plain_len,
                    encoded = self.pending_out.len(),
                    comp = true,
                    enc = self.enc.is_some(),
                    "ProxyStream 编码（压缩结果换入 pending）"
                );
                return;
            }

            // pending 里还有未送完的字节（例如上一轮 flush 返回了 Pending）：
            // 只能追加到后面。压缩产生的 Vec 随后还给编码器复用。
            self.append_encoded(&out);
            if let Some(c) = self.comp.as_mut() {
                out.clear();
                c.enc_spare = out;
            }
            tracing::trace!(
                plain = plain_len,
                encoded = self.pending_out.len(),
                comp = true,
                enc = self.enc.is_some(),
                "ProxyStream 编码（压缩结果追加）"
            );
            return;
        }

        // ② 无压缩，或压缩器报错后的透传：直接追加到 pending_out 并原地加密。
        //    加密-only 路径只有这一次 body 拷贝，不再经过 `plain.to_vec()` +
        //    `framed` + `pending_out` 三轮分配/拷贝。
        self.append_encoded(plain);
        tracing::trace!(
            plain = plain_len,
            encoded = self.pending_out.len(),
            comp = self.comp.is_some(),
            enc = self.enc.is_some(),
            "ProxyStream 编码（透传/仅加密）"
        );
    }
}

/// 生成 CFB 的随机 16 字节 IV。
fn random_iv() -> [u8; IV_LEN] {
    let mut iv = [0u8; IV_LEN];
    aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut iv)
        .expect("系统随机数不可用");
    iv
}

impl<S: AsyncWrite + Unpin> ProxyStream<S> {
    /// 尽量把 `pending_out` 写进内层流。
    ///
    /// 写空 ⇒ `Ready(Ok(()))`；内层 `Pending` ⇒ `Pending`（**字节留在缓冲里**）。
    fn flush_pending(&mut self, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        while self.pending_pos < self.pending_out.len() {
            let rest = &self.pending_out[self.pending_pos..];
            match Pin::new(&mut self.inner).poll_write(cx, rest) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::WriteZero,
                        "内层流不再接收数据",
                    )));
                }
                Poll::Ready(Ok(n)) => self.pending_pos += n,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        self.pending_out.clear();
        self.pending_pos = 0;
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for ProxyStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let this = self.get_mut();

        // 未加密也未压缩：直接写内层，不经过 pending 缓冲，零中间拷贝。
        // 之前会先 `plain.to_vec()` 再拷进 `pending_out`（多两次分配/拷贝）。
        if this.enc.is_none() && this.comp.is_none() {
            match this.flush_pending(cx) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
            return Pin::new(&mut this.inner).poll_write(cx, buf);
        }

        // 先把上一轮积压写完（否则会乱序）
        match this.flush_pending(cx) {
            Poll::Ready(Ok(())) => {}
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Pending => return Poll::Pending,
        }

        this.encode_into_pending(buf);

        // 立刻尝试送出；送不完就留在 pending 里，对上层报告已消费
        // （数据没丢，下次 poll_write / poll_flush 会继续送）
        match this.flush_pending(cx) {
            Poll::Ready(Ok(())) => Poll::Ready(Ok(buf.len())),
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => Poll::Ready(Ok(buf.len())),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();

        // 关键：先让压缩器把残余冲刷出来（空写 + flush 会输出未满的块），
        //   否则尾部数据永远发不出去。
        this.encode_into_pending(&[]);

        match this.flush_pending(cx) {
            Poll::Ready(Ok(())) => {}
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Pending => return Poll::Pending,
        }
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        this.encode_into_pending(&[]);
        match this.flush_pending(cx) {
            Poll::Ready(Ok(())) => {}
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Pending => return Poll::Pending,
        }
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

/// 单次从内层读多少字节进入解压器输入队列。
///
/// 加密-only 路径已改为直接读进调用方缓冲，不受这个上限影响；解压路径仍用
/// 16 KiB 小块，既能让 `inbuf` 的未完成 chunk 增量增长保持有界，也避免为
/// 每条流常驻一个 `read_scratch`。
const READ_CHUNK: usize = 16 * 1024;

/// 从内层读取到未初始化切片，返回实际初始化（填充）的字节数。
///
/// `0` 表示 EOF。`Err` 语义与 `AsyncRead::poll_read` 相同。
fn poll_read_uninit<S: AsyncRead + Unpin>(
    inner: &mut S,
    cx: &mut Context<'_>,
    dst: &mut [MaybeUninit<u8>],
) -> Poll<io::Result<usize>> {
    let mut rb = ReadBuf::uninit(dst);
    let res = Pin::new(inner).poll_read(cx, &mut rb);
    let n = rb.filled().len();
    match res {
        Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
        Poll::Pending if n == 0 => Poll::Pending,
        // 内层在返回 Pending 前已经填了字节（少见但合法）：先把这些字节交给
        // 调用方，避免丢弃；下次 poll 再继续。
        Poll::Ready(Ok(())) | Poll::Pending => Poll::Ready(Ok(n)),
    }
}

/// 与 [`poll_read_uninit`] 相同，但目标是已初始化的切片（用于固定大小的 IV 缓冲）。
fn poll_read_init<S: AsyncRead + Unpin>(
    inner: &mut S,
    cx: &mut Context<'_>,
    dst: &mut [u8],
) -> Poll<io::Result<usize>> {
    let mut rb = ReadBuf::new(dst);
    let res = Pin::new(inner).poll_read(cx, &mut rb);
    let n = rb.filled().len();
    match res {
        Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
        Poll::Pending if n == 0 => Poll::Pending,
        Poll::Ready(Ok(())) | Poll::Pending => Poll::Ready(Ok(n)),
    }
}

/// CFB IV 没读满 16 字节就遇到内层 EOF：与 Go `io.ReadFull` 的
/// `io.ErrUnexpectedEOF` 对齐，不能当成干净 EOF。
fn truncated_iv_eof(received: usize) -> io::Error {
    io::Error::new(
        io::ErrorKind::UnexpectedEof,
        format!("proxy stream: CFB IV 被截断（已收到 {received}/{IV_LEN} 字节）"),
    )
}

impl<S: AsyncRead + Unpin> AsyncRead for ProxyStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        // 未加密也未压缩是最常见路径：直接读进调用方缓冲，零中间拷贝。
        if this.enc.is_none() && this.comp.is_none() {
            return Pin::new(&mut this.inner).poll_read(cx, buf);
        }

        // 仅加密（最常见的数据面路径）：先收齐 16 字节 IV，然后直接读进
        // 调用方的 unfilled 区域并原地解密 —— 不再经过 `read_scratch`、
        // `to_vec()`、`plain_tail` 三次中间拷贝，也不再被 16 KiB 切碎。
        if this.comp.is_none() {
            loop {
                let e = this.enc.as_mut().expect("上面已排除 enc=None");
                if e.read_cfb.is_none() {
                    let n = match poll_read_init(&mut this.inner, cx, &mut e.iv_buf[e.iv_len..]) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Ok(0)) => {
                            // 空流（一个字节都没读）仍是干净 EOF；只收到半截 IV
                            // 是截断，Go 的 io.ReadFull 会返回 ErrUnexpectedEOF。
                            if e.iv_len == 0 {
                                return Poll::Ready(Ok(()));
                            }
                            return Poll::Ready(Err(truncated_iv_eof(e.iv_len)));
                        }
                        Poll::Ready(Ok(n)) => n,
                        Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                    };
                    e.iv_len += n;
                    if e.iv_len < IV_LEN {
                        continue;
                    }
                    let mut iv = [0u8; IV_LEN];
                    iv.copy_from_slice(&e.iv_buf);
                    e.read_cfb = Some(Cfb::new(&e.key, &iv));
                }

                // safety: `unfilled_mut` 只暴露调用方缓冲里尚未填充的部分，
                // poll_read_uninit 返回的 n 字节由内层初始化；下面只使用这 n 字节。
                let unfilled = unsafe { buf.unfilled_mut() };
                let n = match poll_read_uninit(&mut this.inner, cx, unfilled) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Ok(0)) => return Poll::Ready(Ok(())), // EOF
                    Poll::Ready(Ok(n)) => n,
                    Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                };
                // safety: 前 n 字节刚由内层初始化（见上）。
                let out = unsafe {
                    std::slice::from_raw_parts_mut(unfilled.as_mut_ptr().cast::<u8>(), n)
                };
                e.read_cfb
                    .as_mut()
                    .expect("IV 收齐后已建立 read_cfb")
                    .decrypt(out);
                // safety: 解密只会改写这 n 个已初始化的字节。
                unsafe { buf.assume_init(n) };
                buf.advance(n);
                return Poll::Ready(Ok(()));
            }
        }

        // 解压（可叠加加密）：解密直接发生在 `inbuf` 的 spare capacity 上，
        // 解压结果直接追加进 `c.out`，不再为每次读分配 `read_scratch` /
        // `data` / `decoded` 三块临时 Vec。
        loop {
            // 先把已解压但没交付完的字节交给调用方。
            if let Some(c) = this.comp.as_mut() {
                if c.out_pos < c.out.len() {
                    let n = (c.out.len() - c.out_pos).min(buf.remaining());
                    buf.put_slice(&c.out[c.out_pos..c.out_pos + n]);
                    c.out_pos += n;
                    if c.out_pos >= c.out.len() {
                        c.out.clear();
                        c.out_pos = 0;
                    }
                    return Poll::Ready(Ok(()));
                }
                if c.failed {
                    return Poll::Ready(Err(snappy_corrupt("压缩流已损坏")));
                }
                if !c.out.is_empty() {
                    c.out.clear();
                    c.out_pos = 0;
                }
                // 先把 inbuf 里已经收全的 chunk 解掉再读内层：
                // 一次 decode 最多交付 64 KiB（对齐 golib 的固定块缓冲），
                // 对端可能已经发完并关闭 —— 若先读内层拿到 EOF 就返回，
                // 留在 inbuf 里的完整 chunk 会被漏掉。
                if !c.inbuf.is_empty() {
                    match decode_into_out(c) {
                        Ok(_) => {
                            if !c.out.is_empty() {
                                continue; // 回到循环顶部交付
                            }
                        }
                        Err(e) => {
                            // 损坏的压缩流必须报错并让上层断开：继续跳过坏块只会
                            // 把后续字节按错误的帧边界解析。
                            c.failed = true;
                            c.inbuf.clear();
                            c.out.clear();
                            c.out_pos = 0;
                            tracing::warn!("snappy 解码失败：{e}");
                            return Poll::Ready(Err(e));
                        }
                    }
                }
            }

            // 读方向 IV 还没收齐时，只读 IV 的剩余部分（最多 16 字节）。
            if let Some(e) = this.enc.as_mut() {
                if e.read_cfb.is_none() {
                    let n = match poll_read_init(&mut this.inner, cx, &mut e.iv_buf[e.iv_len..]) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Ok(0)) => {
                            // 与仅加密路径同口径：空流是干净 EOF，半截 IV 是截断。
                            if e.iv_len == 0 {
                                return Poll::Ready(Ok(()));
                            }
                            return Poll::Ready(Err(truncated_iv_eof(e.iv_len)));
                        }
                        Poll::Ready(Ok(n)) => n,
                        Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                    };
                    e.iv_len += n;
                    if e.iv_len < IV_LEN {
                        continue; // IV 没齐，再读一轮
                    }
                    let mut iv = [0u8; IV_LEN];
                    iv.copy_from_slice(&e.iv_buf);
                    e.read_cfb = Some(Cfb::new(&e.key, &iv));
                }
            }

            // 把密文直接读进 `inbuf` 的 spare capacity，再原地解密。
            let c = this.comp.as_mut().expect("上面已确保 comp 存在");
            c.inbuf.reserve(READ_CHUNK);
            let old_len = c.inbuf.len();
            let cap = c.inbuf.spare_capacity_mut().len().min(READ_CHUNK);
            let read_res = {
                let spare = &mut c.inbuf.spare_capacity_mut()[..cap];
                poll_read_uninit(&mut this.inner, cx, spare)
            };
            let n = match read_res {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Ok(0)) => {
                    // 走到这里时循环顶部的 c.out 已经交付完、inbuf 里已收全的
                    // chunk 也解过了；EOF 时若还剩下字节，只能是不完整的
                    // CFB IV 或 Snappy 帧（chunk 头 / 流标识 / payload 被截断）。
                    // 必须报错，不能把半截帧当干净 EOF 静默丢掉。
                    if let Some(e) = this.enc.as_ref() {
                        if e.read_cfb.is_none() && e.iv_len != 0 {
                            return Poll::Ready(Err(truncated_iv_eof(e.iv_len)));
                        }
                    }
                    if !c.inbuf.is_empty() {
                        return Poll::Ready(Err(truncated_snappy_eof(c.inbuf.len())));
                    }
                    tracing::trace!("ProxyStream 读到 EOF");
                    return Poll::Ready(Ok(())); // EOF
                }
                Poll::Ready(Ok(n)) => n,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            };
            // safety: poll_read_uninit 返回的 n 字节已由内层初始化。
            unsafe { c.inbuf.set_len(old_len + n) };
            if let Some(e) = this.enc.as_mut() {
                e.read_cfb
                    .as_mut()
                    .expect("读到密文前 IV 已收齐")
                    .decrypt(&mut c.inbuf[old_len..]);
            }
        }
    }
}

/// Snappy framing 的 stream identifier 固定内容。
const SNAPPY_STREAM_ID: &[u8] = b"sNaPpY";
/// 单个 chunk 解码后的最大字节数 —— 与 golang/snappy 的 `maxBlockSize`（65536）一致。
///
/// 官方 frp 用 `snappy.NewReader`：它只有一块固定的 64 KiB 解码缓冲，任何
/// 解压后超过它的块都按 `ErrCorrupt` 拒绝（`decode.go` 的 `n > len(r.decoded)`）。
const SNAPPY_MAX_DECODED: usize = 65536;
/// 单个 chunk 的最大长度（含 4 字节 CRC）—— 与 golang/snappy 的
/// `maxEncodedLenOfMaxBlockSize + checksumSize`（76490 + 4 = 76494）一致。
///
/// 原先这里是 16 MiB：对端只要发一个没发完的 16 MiB chunk 就能把它整段
/// 堆在 `inbuf` 里，而且解压长度完全不设防。
const SNAPPY_MAX_CHUNK: usize = 76494;

/// 构造 `InvalidData` 错误（对应 Go snappy 的 `ErrCorrupt` / `ErrUnsupported`）。
fn snappy_corrupt(msg: impl Into<String>) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!("snappy: {}", msg.into()),
    )
}

/// Snappy 帧还没收全就遇到内层 EOF：与 Go snappy framing Reader 的
/// `ErrCorrupt` 对齐（`InvalidData`），避免半截 chunk/流标识被当成干净结束。
fn truncated_snappy_eof(remaining: usize) -> io::Error {
    snappy_corrupt(format!(
        "数据流在 chunk/流标识结束前遇到 EOF（仍有 {remaining} 字节未完成）"
    ))
}

/// CRC-32C（Castagnoli）查表。`snap` 1.1.2 的 crc32 模块是私有的，
/// 这里按标准反射多项式实现，避免为几十行代码额外加一个依赖。
const fn crc32c_table() -> [u32; 256] {
    const POLY: u32 = 0x82F6_3B78;
    let mut table = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut c = i as u32;
        let mut k = 0;
        while k < 8 {
            c = if c & 1 != 0 { (c >> 1) ^ POLY } else { c >> 1 };
            k += 1;
        }
        table[i] = c;
        i += 1;
    }
    table
}
const CRC32C_TABLE: [u32; 256] = crc32c_table();

fn crc32c(data: &[u8]) -> u32 {
    let mut crc = !0u32;
    for &b in data {
        crc = CRC32C_TABLE[((crc ^ b as u32) & 0xff) as usize] ^ (crc >> 8);
    }
    !crc
}

/// Snappy framing 规定的 masked CRC-32C：
/// `((crc >> 15) | (crc << 17)) + 0xa282ead8`（wrapping）。
fn masked_crc32c(data: &[u8]) -> u32 {
    crc32c(data).rotate_right(15).wrapping_add(0xa282_ead8)
}

/// 从输入队列里尽可能多地解出明文，直接追加到 `c.out` 尾部（复用其容量）。
///
/// 与 golang/snappy 的 framing Reader 同口径：
/// * 单个 chunk（含 4 字节 CRC）长度上限 [`SNAPPY_MAX_CHUNK`]；
/// * 单个块解压后长度上限 [`SNAPPY_MAX_DECODED`]，且先校验 block 头声明的
///   长度再按这个上界分配 —— 不再用 `decompress_vec` 相信一个 4 GiB 的声明；
/// * 校验 masked CRC-32C（0x00 / 0x01 两种 chunk）；
/// * 格式错误（未知类型 / 超限 / CRC 不符 / 解压失败）一律返回 `InvalidData`
///   让上层断开，而不是记一条 warn 后跳过坏块继续错位解析。
///
/// **不完整就停**：任何"还差几个字节"的情况都直接返回已解出的部分，
/// 把剩余字节留在 `inbuf` 等下次 —— 这样绝不会破坏帧状态。
fn decode_into_out(c: &mut CompState) -> io::Result<usize> {
    if c.failed {
        return Err(snappy_corrupt("压缩流已损坏"));
    }
    let start_out = c.out.len();
    let mut pos = 0usize;

    loop {
        let rest = &c.inbuf[pos..];
        if rest.len() < 4 {
            break; // 连 chunk 头都不够
        }
        let ctype = rest[0];
        let clen = u32::from_le_bytes([rest[1], rest[2], rest[3], 0]) as usize;
        if clen > SNAPPY_MAX_CHUNK {
            return Err(snappy_corrupt(format!(
                "chunk 长度 {clen} 超过上限 {SNAPPY_MAX_CHUNK}"
            )));
        }
        // golang/snappy 要求流的第一个 chunk 必须是 stream identifier；
        // 否则按 ErrCorrupt 拒绝。
        if !c.read_header {
            if ctype != 0xff {
                return Err(snappy_corrupt(format!(
                    "流的第一个 chunk 类型是 0x{ctype:02x}，不是 stream identifier"
                )));
            }
            c.read_header = true;
        }

        match ctype {
            // stream identifier
            0xff => {
                if clen != SNAPPY_STREAM_ID.len() {
                    return Err(snappy_corrupt(format!(
                        "stream identifier 长度为 {clen}（应为 {}）",
                        SNAPPY_STREAM_ID.len()
                    )));
                }
                if rest.len() < 4 + clen {
                    break;
                }
                let payload = &rest[4..4 + clen];
                if payload != SNAPPY_STREAM_ID {
                    return Err(snappy_corrupt("stream identifier 内容不符"));
                }
                pos += 4 + clen;
            }
            // compressed data / uncompressed data
            0x00 | 0x01 => {
                if clen < 4 {
                    return Err(snappy_corrupt(format!(
                        "data chunk 长度 {clen} 装不下 4 字节 CRC"
                    )));
                }
                if rest.len() < 4 + clen {
                    break; // 数据还没收全
                }
                // 规范：data 的前 4 字节是 masked CRC-32C，之后才是 payload。
                //   （不是“负载 + 尾部 crc”，这一点差点就全盘错位。）
                let checksum = u32::from_le_bytes([rest[4], rest[5], rest[6], rest[7]]);
                let payload = &rest[8..4 + clen];
                let start = c.out.len();
                if ctype == 0x00 {
                    // 先读 block 头声明的解压长度并卡住上限，再按它分配：
                    // decompress_vec 会直接 vec![0; decompress_len] —— 一个
                    // 4 GiB 的假声明就能在分配阶段把内存打爆。
                    let n = snap::raw::decompress_len(payload)
                        .map_err(|e| snappy_corrupt(format!("block 头非法：{e}")))?;
                    if n > SNAPPY_MAX_DECODED {
                        return Err(snappy_corrupt(format!(
                            "block 声明的解压长度 {n} 超过上限 {SNAPPY_MAX_DECODED}"
                        )));
                    }
                    // 一次 decode 最多交付 64 KiB 解压结果：数据还没交完就先停，
                    // 剩下的完整 chunk 留在 inbuf，下次 poll_read 再解。
                    if c.out.len() - start_out != 0
                        && c.out.len() - start_out + n > SNAPPY_MAX_DECODED
                    {
                        break;
                    }
                    // 直接解到 c.out 的尾部，省掉 `decoded` 临时 Vec 和一次拷贝。
                    c.out.resize(start + n, 0);
                    snap::raw::Decoder::new()
                        .decompress(payload, &mut c.out[start..])
                        .map_err(|e| snappy_corrupt(format!("block 解压失败：{e}")))?;
                } else {
                    if payload.len() > SNAPPY_MAX_DECODED {
                        return Err(snappy_corrupt(format!(
                            "未压缩 chunk 长度 {} 超过上限 {SNAPPY_MAX_DECODED}",
                            payload.len()
                        )));
                    }
                    if c.out.len() - start_out != 0
                        && c.out.len() - start_out + payload.len() > SNAPPY_MAX_DECODED
                    {
                        break;
                    }
                    // 未压缩 chunk 原样追加到 c.out，同样不再先 `to_vec`。
                    c.out.extend_from_slice(payload);
                }
                // CRC 覆盖的是解压后的明文（c.out 新增的那一段）。
                if masked_crc32c(&c.out[start..]) != checksum {
                    return Err(snappy_corrupt("chunk 的 CRC-32C 校验和不符"));
                }
                pos += 4 + clen;
            }
            // reserved unskippable（golang/snappy：`chunkType <= 0x7f` 且不是
            // 0x00/0x01/0xff ⇒ ErrUnsupported）。
            0x02..=0x7f => {
                return Err(snappy_corrupt(format!(
                    "不支持的保留 chunk 类型 0x{ctype:02x}"
                )));
            }
            // padding（0xfe）与 reserved skippable（0x80..=0xfd）
            0x80..=0xfe => {
                if rest.len() < 4 + clen {
                    break;
                }
                pos += 4 + clen;
            }
        }
    }

    if pos > 0 {
        c.inbuf.drain(..pos);
    }
    Ok(c.out.len() - start_out)
}

/// 测试/直接驱动用包装：把本次调用解出的字节以独立 `Vec` 返回。
///
/// `poll_read` 走 [`decode_into_out`]，结果直接留在 `c.out` 里复用，
/// 不经过这里的 `mem::take`。
#[cfg(test)]
fn decode_available(c: &mut CompState) -> io::Result<Vec<u8>> {
    c.out.clear();
    c.out_pos = 0;
    match decode_into_out(c) {
        Ok(_) => Ok(std::mem::take(&mut c.out)),
        Err(e) => {
            c.failed = true;
            c.inbuf.clear();
            c.out.clear();
            c.out_pos = 0;
            Err(e)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn key_of(token: &str) -> [u8; KEY_LEN] {
        crate::frp::v1::derive_key(token.as_bytes())
    }

    async fn roundtrip(token: &str, compress: bool, payload: &[u8]) -> Vec<u8> {
        let (a, b) = tokio::io::duplex(64 * 1024);
        let mut w = ProxyStream::new(a, Some(key_of(token)), compress);
        let mut r = ProxyStream::new(b, Some(key_of(token)), compress);

        let data = payload.to_vec();
        let want = data.len();
        let handle = tokio::spawn(async move {
            w.write_all(&data).await.expect("写失败");
            w.flush().await.expect("flush");
        });

        let mut got = vec![0u8; want];
        match tokio::time::timeout(std::time::Duration::from_secs(5), r.read_exact(&mut got)).await
        {
            Ok(Ok(_)) => {}
            Ok(Err(e)) => panic!("读失败：{e}"),
            Err(_) => panic!("读超时（5s）—— 解压/解密可能卡住了"),
        }
        handle.await.expect("写任务 panic");
        got
    }

    /// 把一段线上字节喂给 `ProxyStream`，一直读到干净 EOF 或首个错误；
    /// 返回已交付的明文与最终错误（用于同时断言"先交付、后报错"）。
    async fn read_wire_to_end(
        wire: Vec<u8>,
        key: Option<[u8; KEY_LEN]>,
        compress: bool,
    ) -> (Vec<u8>, Option<io::Error>) {
        let (a, mut b) = tokio::io::duplex(64 * 1024);
        let mut r = ProxyStream::new(a, key, compress);
        let writer = tokio::spawn(async move {
            b.write_all(&wire).await.expect("写入测试 wire 失败");
            b.shutdown().await.expect("关闭测试 wire 失败");
        });
        let mut got = Vec::new();
        let err = loop {
            let mut buf = [0u8; 1024];
            match tokio::time::timeout(std::time::Duration::from_secs(5), r.read(&mut buf))
                .await
                .expect("读取不应超时")
            {
                Ok(0) => break None,
                Ok(n) => got.extend_from_slice(&buf[..n]),
                Err(e) => break Some(e),
            }
        };
        writer.await.expect("写任务 panic");
        (got, err)
    }

    /// 手工构造 CFB 加密的线上字节（IV 前缀 + 密文），用于精确控制截断位置。
    fn encrypt_wire_with_iv(key: &[u8; KEY_LEN], iv: &[u8; IV_LEN], plain: &[u8]) -> Vec<u8> {
        let mut wire = iv.to_vec();
        let mut cipher = plain.to_vec();
        Cfb::new(key, iv).encrypt(&mut cipher);
        wire.extend_from_slice(&cipher);
        wire
    }

    #[tokio::test]
    async fn 加密往返一致() {
        let p = b"hello frpx encrypted data plane 1234567890";
        assert_eq!(roundtrip("tok", false, p).await, p);
    }

    /// 测试用：每次 `poll_read` 最多吐 `step` 字节，用来把 IV 和密文切成任意碎片。
    struct StepReader {
        data: Vec<u8>,
        pos: usize,
        step: usize,
    }

    impl StepReader {
        fn new(data: Vec<u8>, step: usize) -> Self {
            Self { data, pos: 0, step }
        }
    }

    impl AsyncRead for StepReader {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let n = (self.data.len() - self.pos)
                .min(self.step)
                .min(buf.remaining());
            if n > 0 {
                let start = self.pos;
                self.pos += n;
                buf.put_slice(&self.data[start..start + n]);
            }
            Poll::Ready(Ok(()))
        }
    }

    /// 加密-only 读路径直接读进调用方缓冲并原地解密：IV 被拆成 1 字节、
    /// 调用方缓冲只有 1..=17 字节时也必须逐字节一致，且常量 EOF 不能提前。
    #[tokio::test]
    async fn 加密只读_iv分片与小缓冲调用方一致() {
        let key = key_of("iv-split");
        let iv = [0x5au8; IV_LEN];
        let mut payload = vec![0u8; 257];
        for (i, b) in payload.iter_mut().enumerate() {
            *b = (i * 37 + 11) as u8;
        }
        let mut cipher = payload.clone();
        Cfb::new(&key, &iv).encrypt(&mut cipher);
        let mut wire = iv.to_vec();
        wire.extend_from_slice(&cipher);

        for step in [1usize, 2, 5, 16] {
            for read_size in [1usize, 2, 7, 16, 17, 64] {
                let mut r = ProxyStream::new(StepReader::new(wire.clone(), step), Some(key), false);
                let mut got = Vec::with_capacity(payload.len());
                let mut small = [0u8; 17];
                loop {
                    let want = read_size.min(payload.len() - got.len()).min(small.len());
                    if want == 0 {
                        break;
                    }
                    let n = tokio::time::timeout(
                        std::time::Duration::from_secs(2),
                        r.read(&mut small[..want]),
                    )
                    .await
                    .expect("读取超时")
                    .expect("读取失败");
                    assert!(n > 0, "step={step} read_size={read_size} 提前 EOF");
                    got.extend_from_slice(&small[..n]);
                }
                assert_eq!(got, payload, "step={step} read_size={read_size}");
            }
        }

        // IV 没到齐就 EOF：Go io.ReadFull 会返回 ErrUnexpectedEOF，不能把半截
        // IV 当成干净 EOF（否则整条加密流会被静默当作 0 字节结束）。
        for partial in [1usize, IV_LEN / 2, IV_LEN - 1] {
            let mut r = ProxyStream::new(
                StepReader::new(wire[..partial].to_vec(), 1),
                Some(key),
                false,
            );
            let mut b = [0u8; 8];
            let e = r
                .read(&mut b)
                .await
                .expect_err("半截 IV 后的 EOF 必须返回截断错误");
            assert_eq!(
                e.kind(),
                io::ErrorKind::UnexpectedEof,
                "partial={partial}: {e}"
            );
        }

        // 空流，以及正好只有完整 IV、没有密文的流，仍然是干净 EOF。
        for clean_wire in [Vec::new(), iv.to_vec()] {
            let mut r = ProxyStream::new(StepReader::new(clean_wire, 1), Some(key), false);
            let mut b = [0u8; 8];
            let n = r.read(&mut b).await.expect("空流 / 仅完整 IV 应干净 EOF");
            assert_eq!(n, 0);
        }
    }

    /// 仅加密 / 加密+压缩两条读路径：半截 IV 必须报 UnexpectedEof；
    /// 空流和"只有完整 IV、没有密文"的流仍是干净 EOF。
    #[tokio::test]
    async fn 数据面_cfb_半截_iv_报错而空流与完整_iv_干净_eof() {
        let key = key_of("partial-iv-paths");
        for compress in [false, true] {
            for partial in [1usize, 7, IV_LEN - 1] {
                let (got, err) = read_wire_to_end(vec![0x5a; partial], Some(key), compress).await;
                assert!(
                    got.is_empty(),
                    "compress={compress} partial={partial}: 半截 IV 不应交付明文"
                );
                let e = err.unwrap_or_else(|| {
                    panic!("compress={compress} partial={partial}: 半截 IV 不能干净 EOF")
                });
                assert_eq!(
                    e.kind(),
                    io::ErrorKind::UnexpectedEof,
                    "compress={compress} partial={partial}: {e}"
                );
            }

            let (got, err) = read_wire_to_end(Vec::new(), Some(key), compress).await;
            assert!(got.is_empty());
            assert!(
                err.is_none(),
                "compress={compress}: 空流必须干净 EOF: {err:?}"
            );

            let (got, err) = read_wire_to_end(vec![0x5a; IV_LEN], Some(key), compress).await;
            assert!(got.is_empty());
            assert!(
                err.is_none(),
                "compress={compress}: 仅完整 IV 必须干净 EOF: {err:?}"
            );
        }
    }

    /// 半截 Snappy 流标识 / chunk 头 / chunk 体 / 可跳过块必须报 InvalidData，
    /// 不能伪装成干净 EOF。
    #[tokio::test]
    async fn snappy_截断帧不能伪装成干净_eof() {
        let id = stream_id();
        let partial_stream_id_header = id[..3].to_vec();
        let mut partial_stream_id_payload = stream_id();
        partial_stream_id_payload.truncate(8);
        let mut partial_chunk_header = id.clone();
        partial_chunk_header.extend_from_slice(&[0x01, 0x10]);
        let mut chunk_header_without_body = id.clone();
        chunk_header_without_body.extend_from_slice(&[0x01, 0x0c, 0x00, 0x00]);
        let mut partial_chunk_body = id.clone();
        partial_chunk_body.extend_from_slice(&[0x01, 0x0c, 0x00, 0x00, 0xaa, 0xbb, 0xcc]);
        let mut partial_skippable = id.clone();
        partial_skippable.extend_from_slice(&[0xfe, 0x20, 0x00, 0x00, 1, 2, 3]);
        let mut partial_compressed = id.clone();
        let plain = b"hello hello hello hello";
        let block = snap::raw::Encoder::new()
            .compress_vec(plain)
            .expect("snappy 原始编码");
        let mut compressed_chunk = data_chunk(0x00, &block, plain);
        compressed_chunk.pop(); // 最后 1 字节被截断
        partial_compressed.extend_from_slice(&compressed_chunk);

        let cases = [
            ("partial stream id header", partial_stream_id_header),
            ("partial stream id payload", partial_stream_id_payload),
            ("partial chunk header", partial_chunk_header),
            ("chunk header without payload", chunk_header_without_body),
            ("partial chunk body", partial_chunk_body),
            ("partial skippable chunk", partial_skippable),
            ("partial compressed payload", partial_compressed),
        ];
        for (name, wire) in cases {
            let (got, err) = read_wire_to_end(wire, None, true).await;
            assert!(got.is_empty(), "{name}: 截断前没有完整块，不应交付数据");
            let e = err.unwrap_or_else(|| panic!("{name}: 截断 Snappy 帧不能干净 EOF"));
            assert_eq!(e.kind(), io::ErrorKind::InvalidData, "{name}: {e}");
        }

        // 只有完整流标识、没有任何数据块，仍是干净 EOF。
        let (got, err) = read_wire_to_end(stream_id(), None, true).await;
        assert!(got.is_empty());
        assert!(err.is_none(), "只有流标识时仍应干净 EOF: {err:?}");
    }

    /// 截断之前已经解出的完整块必须先交付；随后才在 EOF 上返回 InvalidData。
    #[tokio::test]
    async fn snappy_截断流先交付已解出明文再报错() {
        let payload = b"prefix must survive";
        let mut plain_wire = stream_id();
        plain_wire.extend_from_slice(&data_chunk(0x01, payload, payload));
        // 声明 16 字节 chunk、实际只有 1 字节。
        plain_wire.extend_from_slice(&[0x01, 0x10, 0x00, 0x00, 0xaa]);

        for enc in [false, true] {
            let key = enc.then(|| key_of("snappy-prefix"));
            let wire = match key {
                Some(k) => encrypt_wire_with_iv(&k, &[0x33; IV_LEN], &plain_wire),
                None => plain_wire.clone(),
            };
            let (got, err) = read_wire_to_end(wire, key, true).await;
            assert_eq!(
                got, payload,
                "enc={enc}: 截断前的完整块必须先交付，不能被错误吞掉"
            );
            let e = err.unwrap_or_else(|| panic!("enc={enc}: 截断的后续 chunk 必须报错"));
            assert_eq!(e.kind(), io::ErrorKind::InvalidData, "enc={enc}: {e}");
        }
    }

    /// 正常关闭的完整流（明文 / 仅加密 / 仅压缩 / 加密+压缩，含空载荷与跨块
    /// 载荷）读到 EOF 必须是干净的 `Ok(0)`，不能把正常结束误判为截断。
    #[tokio::test]
    async fn 完整数据面流读到_eof_仍是干净结束() {
        for (enc, compress) in [(false, false), (true, false), (false, true), (true, true)] {
            for payload in [
                Vec::new(),
                b"clean eof payload".to_vec(),
                vec![0x5au8; 70 * 1024],
            ] {
                let key = enc.then(|| key_of("clean-eof"));
                let (a, b) = tokio::io::duplex(64 * 1024);
                let mut r = ProxyStream::new(a, key, compress);
                let p = payload.clone();
                let writer = tokio::spawn(async move {
                    let mut w = ProxyStream::new(b, key, compress);
                    w.write_all(&p).await.expect("写失败");
                    w.shutdown().await.expect("shutdown 失败");
                });
                let mut got = Vec::new();
                let res = tokio::time::timeout(
                    std::time::Duration::from_secs(5),
                    r.read_to_end(&mut got),
                )
                .await
                .expect("读取超时");
                res.expect("完整流读到 EOF 不应报错");
                writer.await.expect("写任务 panic");
                assert_eq!(
                    got.len(),
                    payload.len(),
                    "enc={enc} compress={compress}: 明文长度不符"
                );
                assert_eq!(got, payload, "enc={enc} compress={compress}");
            }
        }
    }

    /// 加密-only 多段写入（含交替 flush）必须跨 `pending_out` 复用保持 CFB 状态。
    #[tokio::test]
    async fn 加密分片写入与交替flush往返一致() {
        let (a, b) = tokio::io::duplex(64 * 1024);
        let mut w = ProxyStream::new(a, Some(key_of("tok")), false);
        let mut r = ProxyStream::new(b, Some(key_of("tok")), false);
        let mut want = Vec::new();
        let parts: Vec<Vec<u8>> = (0..17)
            .map(|i| (0..(i * 53 + 7)).map(|j| (i * 31 + j) as u8).collect())
            .collect();
        for p in &parts {
            want.extend_from_slice(p);
        }
        let ps = parts.clone();
        let h = tokio::spawn(async move {
            for (i, p) in ps.into_iter().enumerate() {
                w.write_all(&p).await.unwrap();
                if i % 2 == 0 {
                    w.flush().await.unwrap();
                }
            }
            w.flush().await.unwrap();
        });
        let mut got = vec![0u8; want.len()];
        tokio::time::timeout(std::time::Duration::from_secs(5), r.read_exact(&mut got))
            .await
            .expect("超时")
            .expect("读失败");
        h.await.unwrap();
        assert_eq!(got, want, "加密分片写读必须完全一致");
    }

    /// 加密-only 写入复用 `pending_out` 的容量，不再每轮重新分配。
    #[tokio::test]
    async fn 加密写入复用_pending_out_容量() {
        let key = key_of("reuse");
        let mut w = ProxyStream::new(tokio::io::sink(), Some(key), false);
        let data = vec![0x5au8; 4096];
        w.write_all(&data).await.unwrap();
        w.flush().await.unwrap();
        let cap1 = w.pending_out.capacity();
        assert!(cap1 >= IV_LEN + data.len());
        for _ in 0..4 {
            w.write_all(&data).await.unwrap();
            w.flush().await.unwrap();
        }
        assert_eq!(
            w.pending_out.capacity(),
            cap1,
            "同尺寸加密写入不应反复 realloc pending_out"
        );
    }

    /// 压缩读路径（大 c.out + 小调用方缓冲）逐字节交付，不能丢尾部或错位。
    #[tokio::test]
    async fn 压缩加密读小调用方缓冲一致() {
        let key = key_of("small-read");
        let mut payload = Vec::new();
        for i in 0..5000u32 {
            payload.push((i.wrapping_mul(2654435761) >> 24) as u8);
        }
        // 前半随机、后半可压缩，覆盖 0x00 / 0x01 两种 chunk。
        payload.extend(std::iter::repeat_n(b'q', 5000));

        let (a, b) = tokio::io::duplex(16 * 1024);
        let mut w = ProxyStream::new(a, Some(key), true);
        let mut r = ProxyStream::new(b, Some(key), true);
        let p2 = payload.clone();
        let writer = tokio::spawn(async move {
            w.write_all(&p2).await.unwrap();
            w.flush().await.unwrap();
        });
        let mut got = Vec::with_capacity(payload.len());
        let mut tiny = [0u8; 13];
        while got.len() < payload.len() {
            let want = (payload.len() - got.len()).min(tiny.len());
            let n =
                tokio::time::timeout(std::time::Duration::from_secs(5), r.read(&mut tiny[..want]))
                    .await
                    .expect("压缩读取超时")
                    .expect("压缩读取失败");
            assert!(n > 0, "压缩读取提前 EOF at {}", got.len());
            got.extend_from_slice(&tiny[..n]);
        }
        writer.await.unwrap();
        assert_eq!(got, payload, "小调用方缓冲的压缩解密结果必须一致");
    }

    /// 压缩+加密路径的内层按 3 字节碎片投递时，`inbuf` 原地解密也必须正确。
    #[tokio::test]
    async fn 压缩加密读_inbuf_分片解密一致() {
        let key = key_of("frag-wire");
        let payload: Vec<u8> = b"fragmented compressed ciphertext!".repeat(150);
        // 先用一个内存 sink 捕获正确密文。
        struct Capture(Vec<u8>);
        impl AsyncWrite for Capture {
            fn poll_write(
                mut self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                self.0.extend_from_slice(buf);
                Poll::Ready(Ok(buf.len()))
            }
            fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
            fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }
        let mut w = ProxyStream::new(Capture(Vec::new()), Some(key), true);
        w.write_all(&payload).await.unwrap();
        w.flush().await.unwrap();
        let wire = w.into_inner().0;

        let mut r = ProxyStream::new(StepReader::new(wire, 3), Some(key), true);
        let mut got = Vec::with_capacity(payload.len());
        let mut chunk = [0u8; 23];
        while got.len() < payload.len() {
            let want = (payload.len() - got.len()).min(chunk.len());
            let n = tokio::time::timeout(
                std::time::Duration::from_secs(5),
                r.read(&mut chunk[..want]),
            )
            .await
            .expect("分片压缩读取超时")
            .expect("分片压缩读取失败");
            assert!(n > 0, "分片压缩读取提前 EOF at {}", got.len());
            got.extend_from_slice(&chunk[..n]);
        }
        assert_eq!(got, payload);
    }

    #[tokio::test]
    async fn 压缩往返一致() {
        let p = b"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".repeat(20);
        assert_eq!(roundtrip("tok", true, &p).await, p);
    }

    /// 组合：压缩缓冲 + 加密状态一起跑，尾部必须一个字节都不少。
    #[tokio::test]
    async fn 加密加压缩往返一致() {
        let p = b"FrpX both encryption and compression.".repeat(10);
        assert_eq!(roundtrip("tok", true, &p).await, p);
    }

    /// 小数据 + 压缩：`poll_flush` 漏刷残余会被这条抓到。
    #[tokio::test]
    async fn 压缩小数据不丢尾巴() {
        let p = b"tiny";
        assert_eq!(roundtrip("tok", true, p).await, p);
    }

    /// 多次 write 交替 flush，覆盖 pending 缓冲的续写路径。
    #[tokio::test]
    async fn 分片写入压缩往返一致() {
        let (a, b) = tokio::io::duplex(8 * 1024);
        let mut w = ProxyStream::new(a, Some(key_of("tok")), true);
        let mut r = ProxyStream::new(b, Some(key_of("tok")), true);
        let parts: Vec<Vec<u8>> = (0..12).map(|i| vec![b'a' + i as u8; 300]).collect();
        let want: Vec<u8> = parts.iter().flatten().copied().collect();

        let ps = parts.clone();
        let h = tokio::spawn(async move {
            for p in ps {
                w.write_all(&p).await.unwrap();
                w.flush().await.unwrap();
            }
        });

        let mut got = vec![0u8; want.len()];
        tokio::time::timeout(std::time::Duration::from_secs(5), r.read_exact(&mut got))
            .await
            .expect("超时")
            .expect("读失败");
        h.await.unwrap();
        assert_eq!(got, want, "分片写入后内容必须完全一致");
    }

    #[tokio::test]
    async fn 不加密不压缩是透明的() {
        let (a, b) = tokio::io::duplex(4096);
        let mut w = ProxyStream::new(a, None, false);
        let mut r = ProxyStream::new(b, None, false);
        let p = b"plain bytes";
        let h = tokio::spawn(async move {
            w.write_all(p).await.unwrap();
            w.flush().await.unwrap();
        });
        let mut got = vec![0u8; p.len()];
        tokio::time::timeout(std::time::Duration::from_secs(5), r.read_exact(&mut got))
            .await
            .expect("超时")
            .unwrap();
        h.await.unwrap();
        assert_eq!(&got, p);
    }

    #[tokio::test]
    async fn 错误密钥解出乱码() {
        let p = b"0123456789abcdef0123456789abcdef";
        let (a, b) = tokio::io::duplex(4096);
        let mut w = ProxyStream::new(a, Some(key_of("A")), false);
        let mut r = ProxyStream::new(b, Some(key_of("B")), false);
        let h = tokio::spawn(async move {
            w.write_all(p).await.unwrap();
            w.flush().await.unwrap();
        });
        let mut got = vec![0u8; p.len()];
        tokio::time::timeout(std::time::Duration::from_secs(5), r.read_exact(&mut got))
            .await
            .expect("超时")
            .unwrap();
        h.await.unwrap();
        assert_ne!(&got[..], &p[..], "换密钥必须解出不同内容");
    }

    /// 双向并发：真实 relay 是同一条连接上两个方向同时跑。
    /// 单向测试覆盖不到「写 pending 与读解压互相影响」的情况。
    #[tokio::test]
    async fn 双向并发加解密压缩() {
        let (a, b) = tokio::io::duplex(16 * 1024);
        let client = ProxyStream::new(a, Some(key_of("tok")), true);
        let server = ProxyStream::new(b, Some(key_of("tok")), true);

        // 两端各发一段、各收一段，并且分片写 + 多次 flush
        let c2s: Vec<u8> = (0..40)
            .flat_map(|i| vec![b'A' + (i % 26) as u8; 97])
            .collect();
        let s2c: Vec<u8> = (0..40)
            .flat_map(|i| vec![b'a' + (i % 26) as u8; 89])
            .collect();

        let (mut cr, mut cw) = tokio::io::split(client);
        let (mut sr, mut sw) = tokio::io::split(server);

        let c2s_len = c2s.len();
        let s2c_len = s2c.len();
        let c2s_clone = c2s.clone();
        let s2c_clone = s2c.clone();

        let tc = tokio::spawn(async move {
            for chunk in c2s_clone.chunks(97) {
                cw.write_all(chunk).await.unwrap();
                cw.flush().await.unwrap();
            }
            let mut got = vec![0u8; s2c_len];
            cr.read_exact(&mut got).await.unwrap();
            got
        });
        let ts = tokio::spawn(async move {
            for chunk in s2c_clone.chunks(89) {
                sw.write_all(chunk).await.unwrap();
                sw.flush().await.unwrap();
            }
            let mut got = vec![0u8; c2s_len];
            sr.read_exact(&mut got).await.unwrap();
            got
        });

        let (got_at_server, got_at_client) =
            tokio::time::timeout(std::time::Duration::from_secs(10), async {
                (ts.await.unwrap(), tc.await.unwrap())
            })
            .await
            .expect("双向传输超时（10s）");

        assert_eq!(got_at_server, c2s, "服务端收到的必须与客户端发出的完全一致");
        assert_eq!(got_at_client, s2c, "客户端收到的必须与服务端发出的完全一致");
    }

    #[test]
    fn 密文不含明文() {
        let mut b = b"PLAINTEXT-MARKER".to_vec();
        Cfb::new(&key_of("t"), &[7u8; IV_LEN]).encrypt(&mut b);
        assert!(
            !b.windows(9).any(|w| w == b"PLAINTEXT"),
            "密文里不该出现明文"
        );
    }

    // ---- Snappy framing 上限 / CRC 校验（round 6） ----

    fn stream_id() -> Vec<u8> {
        let mut v = vec![0xff, 0x06, 0x00, 0x00];
        v.extend_from_slice(SNAPPY_STREAM_ID);
        v
    }

    /// 构造一个 data chunk；`crc_of` 是解压后的明文（CRC 覆盖它）。
    fn data_chunk(ctype: u8, payload: &[u8], crc_of: &[u8]) -> Vec<u8> {
        let clen = payload.len() + 4;
        let mut v = vec![
            ctype,
            (clen & 0xff) as u8,
            ((clen >> 8) & 0xff) as u8,
            ((clen >> 16) & 0xff) as u8,
        ];
        v.extend_from_slice(&masked_crc32c(crc_of).to_le_bytes());
        v.extend_from_slice(payload);
        v
    }

    /// 直接驱动解压器（不经过 async 读写），把能解出的内容全部取出。
    fn decode_framed(wire: &[u8]) -> io::Result<Vec<u8>> {
        let mut ps = ProxyStream::new(tokio::io::empty(), None, true);
        let c = ps.comp.as_mut().expect("应构造了压缩器");
        c.inbuf.extend_from_slice(wire);
        let mut out = Vec::new();
        loop {
            let v = decode_available(c)?;
            if v.is_empty() {
                break;
            }
            out.extend_from_slice(&v);
        }
        Ok(out)
    }

    fn varint(mut v: u64) -> Vec<u8> {
        let mut out = Vec::new();
        loop {
            let mut b = (v & 0x7f) as u8;
            v >>= 7;
            if v != 0 {
                b |= 0x80;
            }
            out.push(b);
            if v == 0 {
                break;
            }
        }
        out
    }

    #[test]
    fn snappy_crc32c_测试向量() {
        // 标准 CRC-32C 向量 + Snappy framing 对空数据的 masked 值。
        assert_eq!(crc32c(b"123456789"), 0xE306_9283);
        assert_eq!(masked_crc32c(b""), 0xa282_ead8);
    }

    /// 超过 64 KiB 的正常写入必须被拆成多个块并原样往返；顺带验证 CRC 实现
    /// 与 snap 的 `FrameEncoder` 一致（否则每个块都会校验失败）。
    #[tokio::test]
    async fn 压缩大块往返一致() {
        // 一半可压缩、一半近似随机：同时覆盖 0x00 与 0x01 两种 chunk。
        let mut payload = vec![b'Z'; 100_000];
        let mut x = 0x1234_5678_9abc_def0u64;
        for i in 0..100_000u64 {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            payload.push((x & 0xff) as u8 ^ i as u8);
        }
        assert_eq!(roundtrip("tok", true, &payload).await, payload);
    }

    #[test]
    fn snappy_大块编码器输出可直接解码() {
        let mut payload = vec![b'Z'; 100_000];
        let mut x = 0x1234_5678_9abc_def0u64;
        for i in 0..100_000u64 {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            payload.push((x & 0xff) as u8 ^ i as u8);
        }
        let mut enc = snap::write::FrameEncoder::new(Cursor::new(Vec::new()));
        enc.write_all(&payload).unwrap();
        enc.flush().unwrap();
        let wire = enc.into_inner().unwrap().into_inner();
        let got = decode_framed(&wire).expect("解码不应出错");
        assert_eq!(got.len(), payload.len(), "解码长度不符");
        assert_eq!(got, payload);
    }

    #[test]
    fn snappy_未压缩块超过64k必须报错() {
        // 65_537 字节 > golang/snappy 的 maxBlockSize(65536)。
        let payload = vec![7u8; SNAPPY_MAX_DECODED + 1];
        let mut wire = stream_id();
        wire.extend_from_slice(&data_chunk(0x01, &payload, &payload));
        let e = decode_framed(&wire).expect_err("解码后超过 64 KiB 的未压缩块必须报错");
        assert_eq!(e.kind(), io::ErrorKind::InvalidData);

        // 边界：正好 65536 字节仍然放行。
        let payload = vec![7u8; SNAPPY_MAX_DECODED];
        let mut wire = stream_id();
        wire.extend_from_slice(&data_chunk(0x01, &payload, &payload));
        assert_eq!(decode_framed(&wire).expect("64 KiB 边界必须通过"), payload);
    }

    #[test]
    fn snappy_压缩块解压后超过64k必须报错() {
        // 100_000 个 'a'：压缩后 wire 很小，但解压长度超过 65536。
        let payload = vec![b'a'; 100_000];
        let block = snap::raw::Encoder::new()
            .compress_vec(&payload)
            .expect("snappy 原始编码");
        let mut wire = stream_id();
        wire.extend_from_slice(&data_chunk(0x00, &block, &payload));
        let e = decode_framed(&wire).expect_err("解压后超过 64 KiB 的压缩块必须报错");
        assert_eq!(e.kind(), io::ErrorKind::InvalidData);
        assert!(e.to_string().contains("65536"), "错误里应写出上限：{e}");
    }

    #[test]
    fn snappy_声明的解压长度离谱时按上限拒绝而不是先分配() {
        // 一个字节的字面量却声称解压出 64 MiB：旧实现会先 vec![0; 64MiB]。
        let mut claim = varint(64 * 1024 * 1024);
        claim.push(0x00);
        claim.push(b'A');
        assert_eq!(
            snap::raw::decompress_len(&claim).expect("block 头可解析"),
            64 * 1024 * 1024
        );
        let mut wire = stream_id();
        wire.extend_from_slice(&data_chunk(0x00, &claim, b"A"));
        let e = decode_framed(&wire).expect_err("声明 64 MiB 的块必须被 64 KiB 上限拒绝");
        assert_eq!(e.kind(), io::ErrorKind::InvalidData);
        assert!(
            e.to_string().contains("67108864") || e.to_string().contains("65536"),
            "错误里应说明声明长度 / 上限：{e}"
        );
    }

    #[test]
    fn snappy_chunk长度超上限必须立即报错() {
        // 旧的 16 MiB 上限：只有 4 字节头、声称 ~16 MiB（3 字节长度域上限），
        // 也必须马上拒绝（不能等它慢慢收满）。
        let mut wire = stream_id();
        wire.extend_from_slice(&[0x00, 0xff, 0xff, 0xff]); // clen = 0xFFFFFF ≈ 16 MiB
        let e = decode_framed(&wire).expect_err("16 MiB chunk 头必须被拒绝");
        assert_eq!(e.kind(), io::ErrorKind::InvalidData);
        assert!(e.to_string().contains("76494"), "{e}");

        // 刚过 76494 的也拒绝。
        let mut wire = stream_id();
        let clen = SNAPPY_MAX_CHUNK + 1;
        wire.extend_from_slice(&[
            0x00,
            (clen & 0xff) as u8,
            ((clen >> 8) & 0xff) as u8,
            ((clen >> 16) & 0xff) as u8,
        ]);
        let e = decode_framed(&wire).expect_err("76495 字节 chunk 必须被拒绝");
        assert_eq!(e.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn snappy_crc不符必须报错() {
        // 未压缩块：内容与 CRC 对不上。
        let payload = b"hello snappy crc";
        let mut wire = stream_id();
        let mut chunk = data_chunk(0x01, payload, payload);
        // 篡改校验和字节（chunk 内偏移 4..8）。
        chunk[4] ^= 0xff;
        wire.extend_from_slice(&chunk);
        let e = decode_framed(&wire).expect_err("CRC 不符必须报错");
        assert_eq!(e.kind(), io::ErrorKind::InvalidData);
        assert!(e.to_string().contains("CRC"), "{e}");

        // 压缩块：CRC 校验的是解压后的明文，不是压缩字节。
        let plain = b"compressed payload for crc".repeat(8);
        let block = snap::raw::Encoder::new()
            .compress_vec(&plain)
            .expect("snappy 原始编码");
        let mut wire = stream_id();
        let mut chunk = data_chunk(0x00, &block, &plain);
        chunk[5] ^= 0x01;
        wire.extend_from_slice(&chunk);
        let e = decode_framed(&wire).expect_err("压缩块 CRC 不符必须报错");
        assert_eq!(e.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn snappy_首个chunk不是流标识时报错() {
        let payload = b"abc";
        let mut wire = data_chunk(0x01, payload, payload);
        wire.extend_from_slice(&data_chunk(0x01, payload, payload));
        let e = decode_framed(&wire).expect_err("首个 chunk 不是 stream identifier 必须报错");
        assert_eq!(e.kind(), io::ErrorKind::InvalidData);
    }

    /// 损坏帧必须通过 `poll_read` 传到调用方（不能只 log 后继续）。
    #[tokio::test]
    async fn snappy_损坏输入在_poll_read_上返回错误() {
        let mut wire = stream_id();
        let payload = b"bad crc";
        let mut chunk = data_chunk(0x01, payload, payload);
        chunk[4] ^= 0xff;
        wire.extend_from_slice(&chunk);
        let (a, mut b) = tokio::io::duplex(4096);
        let mut r = ProxyStream::new(a, None, true);
        let w = tokio::spawn(async move {
            b.write_all(&wire).await.unwrap();
            b.shutdown().await.unwrap();
        });
        let mut buf = [0u8; 64];
        let res = tokio::time::timeout(std::time::Duration::from_secs(5), r.read(&mut buf))
            .await
            .expect("读取不应超时");
        let e = res.expect_err("CRC 不符必须让 poll_read 返回 Err");
        assert_eq!(e.kind(), io::ErrorKind::InvalidData);
        w.await.unwrap();
    }
}

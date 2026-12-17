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
    /// 解密/解压路径复用的读缓冲，避免每次 poll_read 分配 16 KiB。
    read_scratch: Vec<u8>,
    /// 仅加密路径：调用方缓冲装不下的已解密尾部，留待下次 poll_read。
    plain_tail: Vec<u8>,
    plain_pos: usize,
}

struct EncState {
    /// 写方向的 CFB；`None` 表示 IV 还没写出去。
    write_cfb: Option<Cfb>,
    /// 读方向的 CFB；`None` 表示 IV 还没收全。
    read_cfb: Option<Cfb>,
    key: [u8; KEY_LEN],
    /// 读方向已收到的 IV 字节。
    iv_buf: Vec<u8>,
}

struct CompState {
    enc: snap::write::FrameEncoder<Cursor<Vec<u8>>>,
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

impl CompState {
    /// 尝试解出当前 `inbuf` 里所有能解出的字节并交给 `buf`。
    ///
    /// 返回 `Ok(true)` 表示已交付至少一个字节（调用方应立即返回 `Ready`）；
    /// `Ok(false)` 表示当前缓冲里只有不完整的帧，还需要继续读内层。
    fn take_decoded(&mut self, buf: &mut ReadBuf<'_>) -> io::Result<bool> {
        match decode_available(self) {
            Ok(v) if !v.is_empty() => {
                let k = v.len().min(buf.remaining());
                buf.put_slice(&v[..k]);
                if k < v.len() {
                    self.out = v;
                    self.out_pos = k;
                }
                Ok(true)
            }
            Ok(_) => Ok(false),
            Err(e) => {
                // 损坏的压缩流必须报错并让上层断开：继续跳过坏块只会把
                // 后续字节按错误的帧边界解析。
                self.failed = true;
                self.inbuf.clear();
                Err(e)
            }
        }
    }
}

impl<S> ProxyStream<S> {
    /// `key = None` 不加密；`compress` 决定是否压缩。
    pub fn new(inner: S, key: Option<[u8; KEY_LEN]>, compress: bool) -> Self {
        let enc = key.map(|key| EncState {
            write_cfb: None,
            read_cfb: None,
            key,
            iv_buf: Vec::with_capacity(IV_LEN),
        });
        let comp = compress.then(|| CompState {
            enc: snap::write::FrameEncoder::new(Cursor::new(Vec::new())),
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
            read_scratch: vec![0u8; 16 * 1024],
            plain_tail: Vec::new(),
            plain_pos: 0,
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

    /// 把 `plain` 按「压缩 → 加密」编码后压进 `pending_out`（只编码，不碰内层）。
    fn encode_into_pending(&mut self, plain: &[u8]) {
        // ① 压缩
        let mut body: Vec<u8> = match self.comp.as_mut() {
            Some(c) => {
                if c.enc.write_all(plain).and_then(|()| c.enc.flush()).is_err() {
                    // 压缩器出错时退化成透传：宁可失去压缩也不能丢数据
                    plain.to_vec()
                } else {
                    let cur = c.enc.get_mut();
                    // Cursor 写的时候 position 会推进到末尾，所以必须取**整个**缓冲
                    // （上一次已经 clear + 归零，整个缓冲就是本次新增）。
                    // 用 `[position..]` 会永远取到空 —— 那会让压缩一个字节都发不出去。
                    let produced = cur.get_ref().clone();
                    cur.get_mut().clear();
                    cur.set_position(0);
                    produced
                }
            }
            None => plain.to_vec(),
        };

        // ② 加密（首写先明文发 16 字节 IV）
        if let Some(e) = self.enc.as_mut() {
            let first = e.write_cfb.is_none();
            let mut framed = Vec::with_capacity(IV_LEN + body.len());
            if first {
                let mut iv = [0u8; IV_LEN];
                // CFB 的 IV 可预测 ⇒ 密钥流可预测，必须真随机
                ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut iv)
                    .expect("系统随机数不可用");
                e.write_cfb = Some(Cfb::new(&e.key, &iv));
                framed.extend_from_slice(&iv);
            }
            e.write_cfb
                .as_mut()
                .expect("上面已确保 write_cfb 存在")
                .encrypt(&mut body);
            framed.extend_from_slice(&body);
            body = framed;
        }

        tracing::trace!(
            plain = plain.len(),
            encoded = body.len(),
            comp = self.comp.is_some(),
            enc = self.enc.is_some(),
            "ProxyStream 编码"
        );
        if !body.is_empty() {
            self.pending_out.extend_from_slice(&body);
        }
    }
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

        loop {
            if this.comp.is_none() && this.plain_pos < this.plain_tail.len() {
                let n = (this.plain_tail.len() - this.plain_pos).min(buf.remaining());
                buf.put_slice(&this.plain_tail[this.plain_pos..this.plain_pos + n]);
                this.plain_pos += n;
                if this.plain_pos >= this.plain_tail.len() {
                    this.plain_tail.clear();
                    this.plain_pos = 0;
                }
                return Poll::Ready(Ok(()));
            }
            // 已解压但没交付完的，先交付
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
            }
            // 先把 inbuf 里已经收全的 chunk 解掉再读内层：
            // 一次 decode 最多交付 64 KiB（对齐 golib 的固定块缓冲），
            // 对端可能已经发完并关闭 —— 若先读内层拿到 EOF 就返回，
            // 留在 inbuf 里的完整 chunk 会被漏掉。
            if let Some(c) = this.comp.as_mut() {
                if !c.inbuf.is_empty() {
                    match c.take_decoded(buf) {
                        Ok(true) => return Poll::Ready(Ok(())),
                        Ok(false) => {}
                        Err(e) => {
                            tracing::warn!("snappy 解码失败：{e}");
                            return Poll::Ready(Err(e));
                        }
                    }
                }
            }

            // 读内层
            let mut tmp = ReadBuf::new(&mut this.read_scratch);
            match Pin::new(&mut this.inner).poll_read(cx, &mut tmp) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
            let n = tmp.filled().len();
            if n == 0 {
                tracing::trace!("ProxyStream 读到 EOF");
                return Poll::Ready(Ok(())); // EOF
            }
            let mut data = tmp.filled().to_vec();

            // 解密：可能要先攒够 IV
            if let Some(e) = this.enc.as_mut() {
                if e.read_cfb.is_none() {
                    let need = IV_LEN - e.iv_buf.len();
                    let take = need.min(data.len());
                    e.iv_buf.extend_from_slice(&data[..take]);
                    data.drain(..take);
                    if e.iv_buf.len() < IV_LEN {
                        continue; // IV 没齐，再读一轮
                    }
                    let mut iv = [0u8; IV_LEN];
                    iv.copy_from_slice(&e.iv_buf);
                    e.read_cfb = Some(Cfb::new(&e.key, &iv));
                }
                e.read_cfb
                    .as_mut()
                    .expect("上面已建立 read_cfb")
                    .decrypt(&mut data);
            }
            if data.is_empty() {
                continue;
            }

            // 解压
            match this.comp.as_mut() {
                Some(c) => {
                    c.inbuf.extend_from_slice(&data);
                    match c.take_decoded(buf) {
                        Ok(true) => return Poll::Ready(Ok(())),
                        Ok(false) => continue, // 帧还没收全
                        Err(e) => {
                            tracing::warn!("snappy 解码失败：{e}");
                            return Poll::Ready(Err(e));
                        }
                    }
                }
                None => {
                    let k = data.len().min(buf.remaining());
                    buf.put_slice(&data[..k]);
                    if k < data.len() {
                        this.plain_tail = data;
                        this.plain_pos = k;
                    }
                    return Poll::Ready(Ok(()));
                }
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

/// 从输入队列里尽可能多地解出明文。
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
fn decode_available(c: &mut CompState) -> io::Result<Vec<u8>> {
    if c.failed {
        return Err(snappy_corrupt("压缩流已损坏"));
    }
    let mut out = Vec::new();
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
                let decoded: Vec<u8> = if ctype == 0x00 {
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
                    let mut buf = vec![0u8; n];
                    snap::raw::Decoder::new()
                        .decompress(payload, &mut buf)
                        .map_err(|e| snappy_corrupt(format!("block 解压失败：{e}")))?;
                    buf
                } else {
                    if payload.len() > SNAPPY_MAX_DECODED {
                        return Err(snappy_corrupt(format!(
                            "未压缩 chunk 长度 {} 超过上限 {SNAPPY_MAX_DECODED}",
                            payload.len()
                        )));
                    }
                    payload.to_vec()
                };
                if masked_crc32c(&decoded) != checksum {
                    return Err(snappy_corrupt("chunk 的 CRC-32C 校验和不符"));
                }
                // 一次 decode 最多交付 64 KiB 解压结果：数据还没交完就先停，
                // 剩下的完整 chunk 留在 inbuf，下次 poll_read 再解。
                if !out.is_empty() && out.len() + decoded.len() > SNAPPY_MAX_DECODED {
                    break;
                }
                out.extend_from_slice(&decoded);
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
            0x80..=0xfd | 0xfe => {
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
    Ok(out)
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

    #[tokio::test]
    async fn 加密往返一致() {
        let p = b"hello nfrp encrypted data plane 1234567890";
        assert_eq!(roundtrip("tok", false, p).await, p);
    }

    #[tokio::test]
    async fn 压缩往返一致() {
        let p = b"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".repeat(20);
        assert_eq!(roundtrip("tok", true, &p).await, p);
    }

    /// 组合：压缩缓冲 + 加密状态一起跑，尾部必须一个字节都不少。
    #[tokio::test]
    async fn 加密加压缩往返一致() {
        let p = b"NFRP both encryption and compression.".repeat(10);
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

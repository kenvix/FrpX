//! 带缓冲的 HTTP/1.1 中继原语：读头、按框架读体、原样转发。
//!
//! # 为什么在 common 里而不是 `server/src/vhost.rs`
//!
//! 这套东西原先只长在服务端的虚拟主机里（服务端要解析 `Host` 才能路由）。
//! 后来客户端的 `http2http / http2https / https2http / https2https` 四个插件也需要
//! **一模一样的**能力：读一条请求 → 改头 → 转发 → 把响应搬回来。
//!
//! 复制一份的代价不是这 200 行代码，而是**以后修 HTTP 解析 bug 要修两遍**——
//! 而这里的 bug 全都不会崩，只会悄悄把请求转错（分块解析错、`Content-Length`
//! 少读一位、keep-alive 判反），是最不容易发现的一类。所以抽到公共层。
//!
//! # 与 [`crate::http1`] 的区别
//!
//! [`crate::http1`] 是**面板专用**的：它把请求体整个读进 `String`，够用就行。
//! 这里要转发**任意**流量（含二进制、含 chunked），所以按框架读、原样搬，
//! 不解释内容。
//!
//! # 缓冲与流式
//!
//! 转发路径使用 [`relay_request_body`] / [`relay_body`] / [`relay_chunked_stream`]
//! **流式**搬运，不把整条报文攒在内存里，也没有 32 MiB 的报文体上限；每读完
//! 一块就立刻写出并 flush，SSE 之类的低延迟响应不会被攒到结尾才发给访客。
//! 只有需要把整条报文拿在手里的便利 API（[`HttpIo::read_n`] /
//! [`HttpIo::read_chunked`]）仍然受 [`MAX_BODY`] 约束，用来兜住调用方的内存。
//! 流式路径不再每块 `to_vec()` / `read_line()` 分配一次：定长 / EOF 直接
//! 把 `HttpIo` 缓冲里的切片写给下游（[`HttpIo::write_buffered_to`]，零分配
//! 零额外拷贝）；chunked 的 body 复用一块 scratch，chunk-size / trailer 行
//! 复用行缓冲（[`HttpIo::read_line_into`]）。需要独立所有权的旧 API
//! [`HttpIo::take`] / [`HttpIo::read_line`] 保留；需要自己持有副本并复用
//! 缓冲时可用 [`HttpIo::take_into`]。
//!
//! * `HttpIo` 的 `stream` 是 `pub` 的：调用方需要直接往上写响应
//!   （比如"找不到代理"时回一个 404），也需要拿它做 TLS 握手。

use anyhow::{anyhow, bail, Result};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// 单条请求头 / 响应头允许的最大字节数。
pub const MAX_HEAD: usize = 64 * 1024;
/// **整条缓存在内存里**的便利 API（`read_n` / `read_chunked`）的单体上限。
///
/// 注意：流式中继（`relay_*`）不经过这个上限 —— 它们按 64 KiB 一块搬运，
/// 超过 32 MiB 的上传 / 下载照常转发。
pub const MAX_BODY: usize = 32 * 1024 * 1024;

/// 带缓冲的 HTTP 读写器（over 任意 AsyncRead/AsyncWrite）。
pub struct HttpIo<S> {
    /// 底层流。**故意公开**：调用方要直接写响应头、或拿它做 TLS 握手。
    pub stream: S,
    buf: Vec<u8>,
    pos: usize,
}

impl<S: AsyncRead + Unpin> HttpIo<S> {
    pub fn new(stream: S) -> Self {
        Self {
            stream,
            buf: Vec::new(),
            pos: 0,
        }
    }

    /// 用一段**已经读出来的**字节做缓冲前缀。
    ///
    /// 用途：工作连接握手后可能已经把紧随其后的业务数据读进了自己的缓冲区
    /// （`leftover`），丢掉它就会让第一条请求神秘地少一截。
    pub fn with_prefill(stream: S, prefill: Vec<u8>) -> Self {
        Self {
            stream,
            buf: prefill,
            pos: 0,
        }
    }

    /// 缓冲区里还没被取走的字节数。
    pub fn available(&self) -> usize {
        self.buf.len() - self.pos
    }

    /// 取走 n 字节（调用方保证 `n <= available()`）。
    pub fn take(&mut self, n: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(n);
        self.take_into(n, &mut out);
        out
    }

    /// 取走 n 字节并写入调用方复用的 `out`（先 `clear`，保留其容量）。
    ///
    /// 需要持有字节副本（不能像 [`Self::write_buffered_to`] 那样借用内部缓冲）
    /// 又在多块间复用同一块 `Vec` 时用它，避免 [`Self::take`] 每块都 `to_vec()`
    /// 分配一次。语义与 `take(n)` 完全一致：同样在写下游**之前**就消费掉这 n
    /// 字节，所以下游写失败 / future 被取消时的行为不变。
    pub fn take_into(&mut self, n: usize, out: &mut Vec<u8>) {
        debug_assert!(n <= self.available(), "take_into 超出可用字节");
        let end = self.pos + n;
        out.clear();
        out.extend_from_slice(&self.buf[self.pos..end]);
        self.pos = end;
        self.compact();
    }

    /// 把缓冲里最多 `n` 字节**直接**写给 `down`（不分配、不拷贝），消费这 n
    /// 字节并 flush 下游（调用方保证 `n <= available()`）。
    ///
    /// 消费在第一次 `.await` 之前完成（与 [`Self::take`] 相同）：下游写失败 /
    /// future 被取消时这 n 字节同样视为已消费，不会重复发送。借用的切片在
    /// `write_all` 期间一直指向 `self.buf`；写完才 `compact()`，期间不会再
    /// `fill()` / 移动缓冲。
    pub async fn write_buffered_to<W: AsyncWrite + Unpin>(
        &mut self,
        n: usize,
        down: &mut W,
    ) -> Result<()> {
        debug_assert!(n <= self.available(), "write_buffered_to 超出可用字节");
        let start = self.pos;
        let end = start + n;
        self.pos = end;
        let written = down.write_all(&self.buf[start..end]).await;
        self.compact();
        written?;
        down.flush().await?;
        Ok(())
    }

    fn compact(&mut self) {
        if self.pos > 0 && self.pos == self.buf.len() {
            self.buf.clear();
            self.pos = 0;
        } else if self.pos > 64 * 1024 {
            self.buf.drain(..self.pos);
            self.pos = 0;
        }
    }

    /// 再读一段进缓冲，返回读到的字节数（0 = 对端关闭）。
    ///
    /// # 取消安全
    ///
    /// 用 [`AsyncReadExt::read_buf`] **直接读进 `self.buf`**，而不是
    /// `read(&mut 局部数组)` 再 `extend_from_slice`。区别在于：
    ///
    /// * 局部数组版：`poll_read` 已经把字节取走、`extend` 还没执行时 future 被
    ///   `select!` 取消 ⇒ **这批字节凭空消失**；
    /// * `read_buf` 版：字节落在**属于 `self` 的缓冲**里，future 被取消也还在。
    ///
    /// 这正是 `plugin_bridge` 那个"Linux 上 5/10 超时、请求从未转给上游"
    /// 的根因。现在补上。
    pub async fn fill(&mut self) -> Result<usize> {
        // 预留一次读取的空间：`read_buf` 只在**预留容量**里写，不会无限膨胀。
        self.buf.reserve(16 * 1024);
        let n = self.stream.read_buf(&mut self.buf).await?;
        Ok(n)
    }

    /// 边等别的事边盯着**本端是否已被对端关闭**：读到 EOF 返回 `Ok(true)`。
    ///
    /// 读到数据时存进缓冲（返回 `Ok(false)`）—— 管道化/续传的字节不会丢，
    /// 后续 `read_head` / `read_n` 会照常消费它们；读出错则照常 `Err` 上抛
    /// （调用方一律在收尾路径里释放资源，等价于"对端没了"）。
    ///
    /// 用途：等待上游（响应头、上游 TLS 握手）时用 `tokio::select!` 同时轮询
    /// 这里 —— 对端撤离后立刻结束等待，别替一个已经离开的访问者继续等
    /// （`https2*` 悬挂上游 + 访问方撤离，
    /// 上游连接原先永不释放）。
    ///
    /// # 取消安全
    ///
    /// 实测：同一测试在 Linux 上 10 次里 5 次 5 秒超时，表现是
    /// "插件收到连接却从未把请求转给上游"。根因是旧实现 `read(&mut chunk)`
    /// 读进**局部数组**，future 被 `select!` 取消时那批字节随局部变量一起消失。
    ///
    /// 旧的两版修法都不对（都引入 100% CPU 忙等）：
    /// 1. `read_buf` + "缓冲非空就立即返回 `Ok(false)`" ⇒ 调用方
    ///    `loop { select! }` 每轮都被立刻叫醒 ⇒ 忙等；
    /// 2. 在循环里加 `if io.available() > 0 { return Ok(fut.await) }` 只治了
    ///    一半 —— 判断放在了 `watch_closed` **返回之后**，那一轮已经空转了。
    ///
    /// 的修法（两处一起改才成立）：
    /// * 本函数改用 [`Self::fill`]（`read_buf` 写进 `self.buf`）⇒ 取消不丢字节；
    /// * **调用方**在 `select!` **之前**先看 `available()`：缓冲里有字节就直接
    ///   `fut.await`，不再进 `select!` ⇒ 没有任何一路会"永远就绪"。
    ///
    /// 使用约束（别写回旧形状）：本函数在缓冲非空时会**立即**返回
    ///   `Ok(false)`。调用方必须保证"返回 false 之后不会再次立刻调用它"，
    ///   否则就是忙等。`wait_upstream` 已按这个约束写，并有
    ///   `wait_upstream_不许忙等` 回归测试盯着。
    pub async fn watch_closed(&mut self) -> Result<bool> {
        if self.available() > 0 {
            // 缓冲里已经有数据 ⇒ 对端至少到那时还活着；并且"关闭"要靠下一次
            // read 才能观测，而这里不能读（读了就丢进缓冲、又不敢保证调用方消费）。
            return Ok(false);
        }
        Ok(self.fill().await? == 0)
    }

    /// 读出一个 `\r\n\r\n` 结尾的头部块，返回行列表（不含结尾空行）。
    ///
    /// `Ok(None)` 表示还没读到任何字节对端就关了（干净的连接结束），
    /// 调用方据此安静收尾而不是报错。
    pub async fn read_head(&mut self) -> Result<Option<Vec<String>>> {
        Ok(self.read_head_raw().await?.map(|(_, lines)| lines))
    }

    /// 与 [`Self::read_head`] 相同，但**连原始字节一起给出来**。
    ///
    /// 需要原始字节的场合：tcpmux 的 `tcpmuxPassthrough` 要把 CONNECT 请求
    /// **原样**转给内网服务（由内网服务自己回应答）。用解析后的结构重新序列化
    /// 过一遍虽然语义等价，但会改掉头字段的原始间距 —— 对一个"我自己就是 HTTP
    /// 代理"的后端来说，没必要冒这个险。
    /// 读出**原始**头部字节与行列表（到 `\r\n\r\n` 为止，含空行）。
    ///
    /// **上限必须真的生效**。
    ///
    /// 原先的检查顺序是：
    ///
    /// ```ignore
    /// loop {
    ///     if let Some(idx) = find_subslice(...) { return Ok(...); }  // ← 先找结束符
    ///     if self.available() > MAX_HEAD { bail!(...); }             // ← 再查大小
    ///     if self.fill().await? == 0 { return Ok(None); }
    /// }
    /// ```
    ///
    /// 两个问题叠在一起：
    ///
    /// 1. **找到结束符就直接返回**，尺寸检查只在"没找到"时才执行 ——
    ///    于是只要结束符出现在某一批数据里，那批数据就绕过了检查；
    /// 2. `>` 是**严格大于**，`available == MAX_HEAD`（正好 65536）**恰好通过**，
    ///    再 `fill()` 一次（每次最多 16 KiB）就能到约 80 KiB。
    ///
    /// 实测（C 组）：**70048 字节的请求头被完整转发**，与注释声称的 64 KiB 不符。
    /// 内存没被吃穿（`MAX_BODY` 兜着），但"声称的限制"没落实本身就是缺陷 ——
    /// 而且它是按 `Content-Length` 之外的路径进来的，会算错缓冲预算。
    ///
    /// 修法：在**返回分支**里按实际头部长度判定（`end - self.pos`），
    /// 这样无论数据是一次到齐还是分多次到，上限都严格成立。
    pub async fn read_head_raw(&mut self) -> Result<Option<(Vec<u8>, Vec<String>)>> {
        let mut scan = self.pos;
        loop {
            if let Some(idx) = find_subslice(&self.buf[scan..], b"\r\n\r\n") {
                let end = scan + idx + 4;
                // 真正的上限判定：**这一段头的长度**（不是缓冲区大小）。
                let head_len = end - self.pos;
                if head_len > MAX_HEAD {
                    bail!("HTTP 头部 {head_len} 字节，超过上限 {MAX_HEAD}");
                }
                let raw = self.buf[self.pos..end].to_vec();
                self.pos = end;
                self.compact();
                let text = String::from_utf8_lossy(&raw);
                let lines: Vec<String> = text
                    .split("\r\n")
                    .filter(|l| !l.is_empty())
                    .map(|l| l.to_string())
                    .collect();
                return Ok(Some((raw, lines)));
            }
            // 没找到结束符：缓冲区已经超限 ⇒ 不可能再凑出一个合法的头了。
            // 用 `>=` 而不是 `>`：正好等于上限时再多一个字节就越界，
            //   而 `fill()` 一次至少读 1 字节。
            if self.available() >= MAX_HEAD {
                bail!("HTTP 头部超过 {MAX_HEAD} 字节（未见到结束符）");
            }
            // A four-byte delimiter may straddle two reads.
            scan = self.pos.max(self.buf.len().saturating_sub(3));
            if self.fill().await? == 0 {
                return Ok(None);
            }
        }
    }

    /// 取走缓冲里**剩下的全部**字节并清空缓冲。
    ///
    /// 用途：中继阶段要直接对着底层流做双向对拷（那里不会再经过本缓冲），
    /// 所以之前预读进来的字节必须**显式**交给上游，否则第一条报文会缺开头。
    pub fn take_buffered(&mut self) -> Vec<u8> {
        let n = self.available();
        if n == 0 {
            return Vec::new();
        }
        self.take(n)
    }

    /// 精确读取 n 字节。
    pub async fn read_n(&mut self, n: usize) -> Result<Vec<u8>> {
        if n > MAX_BODY {
            bail!("请求体过大：{n} 字节");
        }
        while self.available() < n {
            if self.fill().await? == 0 {
                bail!(
                    "连接在读取 {} 字节时提前结束（已有 {}）",
                    n,
                    self.available()
                );
            }
        }
        Ok(self.take(n))
    }

    /// 精确读取 `n` 字节并直接追加到调用方已有的 `out`（避免 `read_n`
    /// 返回临时 Vec 再 extend 的整块拷贝）。
    pub async fn read_n_into(&mut self, n: usize, out: &mut Vec<u8>) -> Result<()> {
        if n > MAX_BODY {
            bail!("请求体过大：{n} 字节");
        }
        while self.available() < n {
            if self.fill().await? == 0 {
                bail!(
                    "连接在读取 {} 字节时提前结束（已有 {}）",
                    n,
                    self.available()
                );
            }
        }
        let end = self.pos + n;
        out.extend_from_slice(&self.buf[self.pos..end]);
        self.pos = end;
        self.compact();
        Ok(())
    }

    /// 按 chunked 编码读取完整报文体（**保留原始分块格式**，便于原样转发）。
    ///
    /// 保留原始格式很重要：自己重新分块就得处理 trailer 和分块扩展，
    /// 而下游服务对分块边界的假设五花八门。原样搬最安全。
    pub async fn read_chunked(&mut self) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        let mut line_buf: Vec<u8> = Vec::with_capacity(64);
        loop {
            self.read_line_into(&mut line_buf).await?;
            let size = {
                let line = String::from_utf8_lossy(&line_buf);
                let size_part = line.split(';').next().unwrap_or("").trim();
                usize::from_str_radix(size_part, 16)
                    .map_err(|_| anyhow!("chunk 长度非法：{size_part:?}"))?
            };
            out.extend_from_slice(&line_buf);
            out.extend_from_slice(b"\r\n");
            if size == 0 {
                // 结尾的 trailer（可能为空行）
                loop {
                    self.read_line_into(&mut line_buf).await?;
                    if out.len().saturating_add(line_buf.len()).saturating_add(2) > MAX_BODY {
                        bail!("chunked trailer 超过 {MAX_BODY} 字节");
                    }
                    out.extend_from_slice(&line_buf);
                    out.extend_from_slice(b"\r\n");
                    if line_buf.is_empty() {
                        break;
                    }
                }
                return Ok(out);
            }
            // 必须用 `saturating_add`。
            //
            // `out.len() + size` 里 `size` 是**攻击者可控**的：它直接来自报文中的
            // chunk 长度（十六进制解析，最大可达 `usize::MAX`）。release profile
            // 没开 `overflow-checks`（见 Cargo.toml 的 `[profile.release]`），
            // 裸 `+` 会**静默回绕**成一个很小的值，于是这条 32 MiB 的 ACL 被判为
            // "通过"。后面 `read_n(size)` 里还有一道独立 ACL 兜着（所以实际不是
            // 无限内存增长），但纵深防御不该指望下游 —— 这里当场判死。
            if out.len().saturating_add(size) > MAX_BODY {
                bail!("chunked 报文超过 {MAX_BODY} 字节");
            }
            self.read_n_into(size, &mut out).await?;
            self.read_n_into(2, &mut out).await?;
        }
    }

    /// 读一行（不含 `\r\n`），写入调用方复用的 `out`（先 `clear`，保留容量）。
    ///
    /// 与 [`Self::read_line`] 完全同口径：非法 UTF-8 按 `from_utf8_lossy`
    /// 替换后存入 `out`，因此流式中继写出的分块行与旧实现的字节完全一致。
    /// 复用同一个 `out` 后，chunked 中继的每条 chunk-size / trailer 行不再
    /// 各分配一个 `String`（再加一个 `size_str.to_string()`）。
    pub async fn read_line_into(&mut self, out: &mut Vec<u8>) -> Result<()> {
        loop {
            if let Some(idx) = find_subslice(&self.buf[self.pos..], b"\r\n") {
                let end = self.pos + idx;
                out.clear();
                out.extend_from_slice(String::from_utf8_lossy(&self.buf[self.pos..end]).as_bytes());
                self.pos = end + 2;
                self.compact();
                return Ok(());
            }
            if self.available() > MAX_HEAD {
                bail!("HTTP 行超长");
            }
            if self.fill().await? == 0 {
                bail!("连接在读取行时结束");
            }
        }
    }

    /// 读一行（不含 `\r\n`）。
    pub async fn read_line(&mut self) -> Result<String> {
        let mut raw = Vec::new();
        self.read_line_into(&mut raw).await?;
        // `read_line_into` 已按 lossy 转成合法 UTF-8，正常情况下直接接管 raw 的
        // 缓冲区（旧实现 from_utf8_lossy(..).to_string() 还要再拷贝一次）。
        Ok(String::from_utf8(raw)
            .unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned()))
    }
}

/// 在 `hay` 里找 `needle` 第一次出现的位置。
pub fn find_subslice(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || hay.len() < needle.len() {
        return None;
    }
    hay.windows(needle.len()).position(|w| w == needle)
}

/// 解析后的请求 / 响应头。
#[derive(Debug)]
pub struct HeadParts {
    /// 起始行（请求行或状态行）。
    pub start_line: String,
    /// 头字段，**保留原有顺序**（顺序不敏感但保序能让 diff 好看、也少一层意外）。
    pub headers: Vec<(String, String)>,
}

impl HeadParts {
    pub fn parse(lines: &[String]) -> Result<Self> {
        let mut it = lines.iter();
        let start_line = canonical_start_line(it.next().ok_or_else(|| anyhow!("空头部"))?)?;
        let mut headers = Vec::new();
        for line in it {
            // `read_head_raw` 只按 `\r\n` 切行。裸 CR / LF / NUL 会原样留在
            // 行里：`get()` 等校验函数看得到它们，而 `to_bytes()` 又会把
            // 这些字节**删掉** —— "校验时一个值、转发时另一个值"的口径差
            // 正是请求走私/绕过路由的温床。这里直接拒绝，保证解析出的每一行
            // 都已经是规范化后的值。
            if line.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0) {
                bail!("HTTP 头字段行含裸 CR/LF/NUL: {line:?}");
            }
            if let Some((k, v)) = line.split_once(':') {
                headers.push((k.trim().to_string(), v.trim().to_string()));
            }
        }
        Ok(Self {
            start_line,
            headers,
        })
    }

    pub fn get(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    /// 取同名头的**全部**值（保序）。
    ///
    /// 为什么必须有它：`get()` 只返回**第一个**，
    /// 而 `to_bytes()` 会把 `headers` 里的**所有**同名头都序列化出去 ——
    /// "读只读第一个、写却写出去两个"正是 CL.CL 请求走私的温床。
    /// 任何需要判断"这个头出现了几次"的地方都要用它，不要用 `get().is_some()`。
    pub fn get_all(&self, name: &str) -> Vec<&str> {
        self.headers
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
            .collect()
    }

    /// 同名头出现了几次（大小写不敏感）。用于重复头检测。
    pub fn count(&self, name: &str) -> usize {
        self.headers
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case(name))
            .count()
    }

    /// 写一个头（同名则替换）。
    ///
    /// 名字和值里的 **CR / LF 会被就地剥掉**。
    ///
    /// 这不是洁癖：`plugin_request_headers`（插件自定义请求头）能由**服务端
    /// 经 `ServerCmd` 下发**，`set()` 又直接 `push_str` 到报文里 —— 值里塞一个
    /// `"\r\nX-Admin: 1"` 就能往用户**内网服务**的请求里插任意头，甚至借
    /// `Content-Length` 做请求走私。配置文件的路径上这是用户自己的输入，
    /// 但远程下发之后就变成不可信数据了。
    ///
    /// 剥掉而不是报错：调用方遍布转发热路径，逐处处理 `Result` 不值得；
    /// 而且 HTTP 头的名字/值本来就不允许含 CRLF，剥掉等于"按规范收敛"。
    /// 严格解析 `Content-Length`。
    ///
    /// 返回 `Ok(0)` 表示"没有这个头"（合法，等价于没有请求体）。
    ///
    /// 拒绝的情况：
    /// * **出现多次** —— 哪怕是两个相同的值也拒绝。RFC 7230 §3.3.2 允许
    ///   "值完全相同则合并"，但真正安全的做法是拒绝：不同实现合并策略不一致，
    ///   而"读一个、转发两个"正是 CL.CL 走私的成因。
    /// * 含非纯数字字符 —— 包括 `+5` / `-1` / 前后夹杂空白。`usize::from_str`
    ///   会接受 `+5` 这种带符号写法，那属于"解析成功但语义可疑"。
    /// * 数字溢出 `u64`。
    ///
    /// 早先的写法是 `cl.trim().parse().unwrap_or(0)` —— **垃圾值静默变 0**，
    /// 于是 `Content-Length: abc` 会被当成"没有请求体"，而同一个头又被原样
    /// 转发给上游（上游可能按 abc 报错、也可能按别的规则解读）。
    pub fn content_length_strict(&self) -> Result<u64> {
        let vals = self.get_all("content-length");
        if vals.is_empty() {
            return Ok(0);
        }
        if vals.len() > 1 {
            bail!(
                "重复的 Content-Length 头（出现 {} 次）：按 RFC 7230 §3.3.2 拒绝，\
                 避免读写口径不一致造成请求走私",
                vals.len()
            );
        }
        let s = vals[0].trim();
        if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
            bail!("非法的 Content-Length: {:?}（只接受纯十进制数字）", vals[0]);
        }
        s.parse::<u64>()
            .map_err(|_| anyhow!("Content-Length 数值溢出: {s:?}"))
    }

    /// 同名头去重。
    ///
    /// 调用点：转发前。确保"读到的"与"写出去的"永远一致 ——
    /// 即便上游某个环节漏了检查，也不会把重复头原样送到下游。
    ///
    /// 策略：**除少数允许重复的头外，同名头只保留第一个**。
    /// 允许重复的是 RFC 明确可合并的列表型头（`set-cookie` 不能合并，
    /// 但它本来就要全部保留；其余列表型的 `,` 合并语义由下游处理）。
    pub fn dedup_headers(&mut self) -> usize {
        // 多个 Transfer-Encoding 字段按 HTTP 规则等价于逗号合并后的一个值；
        // 若按普通重复头丢掉后续字段，校验时看的是合并值、转发时只剩第一段，
        // chunked 体的 framing 会与头不一致。
        let te = self.get_all("transfer-encoding");
        if te.len() > 1 {
            let merged = te.join(", ");
            self.remove("transfer-encoding");
            self.headers.push(("Transfer-Encoding".to_string(), merged));
        }
        // 这些头**允许多次出现**（语义上就是列表，或必须逐个保留）
        const ALLOW_MULTI: &[&str] = &[
            "set-cookie",
            "www-authenticate",
            "proxy-authenticate",
            "warning",
        ];
        let mut seen: Vec<String> = Vec::new();
        let before = self.headers.len();
        self.headers.retain(|(k, _)| {
            let lk = k.to_ascii_lowercase();
            if ALLOW_MULTI.contains(&lk.as_str()) {
                return true;
            }
            if seen.contains(&lk) {
                return false; // 重复：丢掉后来的
            }
            seen.push(lk);
            true
        });
        before - self.headers.len()
    }

    /// 写一个头（同名则替换）。
    ///
    /// 名字和值里的 **CR / LF 会被就地剥掉**。
    ///
    /// 这不是洁癖：`plugin_request_headers`（插件自定义请求头）能由**服务端
    /// 经 `ServerCmd` 下发**，`set()` 又直接 `push_str` 到报文里 —— 值里塞一个
    /// `"\r\nX-Admin: 1"` 就能往用户**内网服务**的请求里插任意头，甚至借
    /// `Content-Length` 做请求走私。配置文件的路径上这是用户自己的输入，
    /// 但远程下发之后就变成不可信数据了。
    ///
    /// 剥掉而不是报错：调用方遍布转发热路径，逐处处理 `Result` 不值得；
    /// 而且 HTTP 头的名字/值本来就不允许含 CRLF，剥掉等于"按规范收敛"。
    pub fn set(&mut self, name: &str, value: &str) {
        let name = strip_crlf(name);
        let value = strip_crlf(value);
        for (k, v) in self.headers.iter_mut() {
            if k.eq_ignore_ascii_case(&name) {
                *v = value;
                return;
            }
        }
        self.headers.push((name, value));
    }

    pub fn remove(&mut self, name: &str) {
        self.headers.retain(|(k, _)| !k.eq_ignore_ascii_case(name));
    }

    /// 起始行按 **ASCII 空白** 切出来的第 n 段（请求行是 方法 目标 版本）。
    ///
    /// [`Self::parse`] 已把请求行规范化为**单个 ASCII 空格**分隔的三段，且
    /// 请求目标里不允许 ASCII 控制字符，所以这里只按 ASCII 空白切分：Unicode
    /// `White_Space`（U+00A0 NBSP、U+2003、U+2028、U+3000 等）属于请求目标，
    /// 不能当分隔符。否则路由/守卫只看到 `/public`，而 [`Self::to_bytes`]
    /// 原样转发的却是 `/public<U+00A0>/../admin`，dot-segment 守卫会被绕过。
    /// 切分结果与 [`Self::to_bytes`] 写出去的起始行逐 token 一致。
    pub fn start_token(&self, n: usize) -> Option<&str> {
        self.start_line.split_ascii_whitespace().nth(n)
    }

    /// 序列化回字节（保留原有头顺序）。
    ///
    /// 这里是**最后一道防线**：即便某个头绕过了 [`Self::set`] 直接塞进
    /// `headers`（比如调用方手工构造的 `HeadParts`），序列化时也会把 CRLF
    /// 剥掉，绝不让报文结构被撑开。
    ///
    /// 从线路读进来的头已经由 [`Self::parse`] 拒绝裸 CR/LF 并规范化起始行，
    /// 正常路径上这里的剥离是幂等的；它只兜手工构造 / 改写后的值。
    ///
    /// 性能：不为每个干净的头名/头值各分配一个 `String`，而是在输出缓冲上
    /// 直接追加（`push_crlf_stripped`）。vhost/HTTP.sys 每个请求都会走这里，
    /// 12 个头的请求从 ~25 次分配降到 1 次，且仍做同样的 CR/LF/NUL 防护。
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut cap = self.start_line.len() + 4;
        for (k, v) in &self.headers {
            cap += k.len() + v.len() + 4;
        }
        let mut s = String::with_capacity(cap);
        push_crlf_stripped(&mut s, &self.start_line);
        s.push_str("\r\n");
        for (k, v) in &self.headers {
            push_crlf_stripped(&mut s, k);
            s.push_str(": ");
            push_crlf_stripped(&mut s, v);
            s.push_str("\r\n");
        }
        s.push_str("\r\n");
        s.into_bytes()
    }
}

/// 把去掉 CR / LF / NUL 的 `s` 直接追加到 `out`，干净输入零分配。
fn push_crlf_stripped(out: &mut String, s: &str) {
    if !s.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0) {
        out.push_str(s);
        return;
    }
    out.extend(s.chars().filter(|c| *c != '\r' && *c != '\n' && *c != '\0'));
}

/// 去掉 CR / LF / NUL。
///
/// HTTP 头的名字与值都不允许出现这些字符；放进去就等于能伪造报文边界
/// （头注入 / 请求走私）。见 [`HeadParts::set`] 的说明。
fn strip_crlf(s: &str) -> String {
    if !s.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0) {
        return s.to_string();
    }
    s.chars()
        .filter(|c| *c != '\r' && *c != '\n' && *c != '\0')
        .collect()
}

/// RFC 7230 的 token 字符（method / header 名）。
fn is_tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
}

/// 形如 `HTTP/1.1` 的版本串（数字.数字；与 Go `net/http` 的宽松口径一致）。
fn is_http_version(s: &str) -> bool {
    let Some(rest) = s.strip_prefix("HTTP/") else {
        return false;
    };
    let Some((major, minor)) = rest.split_once('.') else {
        return false;
    };
    !major.is_empty()
        && !minor.is_empty()
        && major.bytes().all(|b| b.is_ascii_digit())
        && minor.bytes().all(|b| b.is_ascii_digit())
}

/// 状态行里的三位状态码。
fn is_status_code(s: &str) -> bool {
    s.len() == 3 && s.bytes().all(|b| b.is_ascii_digit())
}

/// 校验并规范化 HTTP 起始行。
///
/// 除代理路径的 [`HeadParts::parse`] 外，管理面板的
/// [`crate::http1::read_request`] 也调用本函数：代理与管理两条 HTTP 入口
/// 共用同一套 ASCII 空格 token 规则，Unicode 空白不会在一边被当成分隔符、
/// 在另一边又被当成目标的一部分。
///
/// # 为什么要做
///
/// `read_head_raw` 只按 `\r\n` 切行，于是 `GET /public<LF>/../admin HTTP/1.1`
/// 的裸 LF 会留在起始行里。旧代码里：
///
/// * 服务端用 Unicode `split_whitespace()` 取路由路径 ⇒ 对裸 LF 只看到
///   `/public`，对留在目标里的 U+00A0 等 Unicode 空白也只看到 `/public`
///   （dot-segment 守卫通过、`locations=["/public"]` 命中）；
/// * `to_bytes()` 只是把起始行里的 CR/LF **删掉**，Unicode 空白则原样写出
///   ⇒ 后端收到 `/public/../admin` 或 `/public<U+00A0>/../admin`，归一化后
///   变成 `/admin`，绕过路由。
///
/// 修法与 Go `net/http` 的 `parseRequestLine` 对齐：请求行必须是
/// `方法 SP 请求目标 SP HTTP 版本`（**单个**空格分隔，多段即 400），目标里
/// 不能有控制字符；状态行（`HTTP/1.1 200 OK`）允许 reason-phrase 含空格，
/// 原样保留。校验通过后重写为规范形式，让路由判断与 `to_bytes` 转发看到
/// 的是同一串字节。路由侧取 token 同样只按 ASCII 空白切（见
/// [`HeadParts::start_token`]），非 ASCII 空白不会被当成 guard/forward 的
/// 分隔符，两侧口径一致。
pub fn canonical_start_line(raw: &str) -> Result<String> {
    // 起始行本身不能含裸 CR/LF/NUL：它们不是合法字符，且会被 `to_bytes`
    // 悄悄删掉，导致"校验的"和"转发的"不是同一行。
    if raw.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0) {
        bail!("HTTP 起始行含裸 CR/LF/NUL: {raw:?}");
    }
    let mut parts = raw.split(' ');
    let first = parts.next().unwrap_or("");
    let second = parts.next();
    // 响应状态行：`HTTP/1.1 200 OK` / `HTTP/1.1 204`。reason-phrase 可以含
    // 空格与 HTAB，保持原样（不重排、不 trim），避免改动上游响应。
    if is_http_version(first) && second.is_some_and(is_status_code) {
        return Ok(raw.to_string());
    }
    let target = second.ok_or_else(|| anyhow!("HTTP 请求行缺少请求目标: {raw:?}"))?;
    let version = parts
        .next()
        .ok_or_else(|| anyhow!("HTTP 请求行缺少 HTTP 版本: {raw:?}"))?;
    if parts.next().is_some() {
        bail!("HTTP 请求行必须恰好由单个空格分成 方法 目标 版本 三段: {raw:?}");
    }
    if first.is_empty() || !first.bytes().all(is_tchar) {
        bail!("HTTP 方法非法: {first:?}");
    }
    // 请求目标不能为空，也不能含控制字符（官方 frp 的 Go net/http 会经
    // `url.ParseRequestURI` 以 400 拒绝；裸 CR/LF/TAB 都在此列）。
    if target.is_empty() || target.bytes().any(|b| b < 0x20 || b == 0x7f) {
        bail!("HTTP 请求目标为空或含控制字符: {target:?}");
    }
    if !is_http_version(version) {
        bail!("HTTP 版本非法: {version:?}");
    }
    Ok(format!("{first} {target} {version}"))
}

/// 这条请求/响应还打算复用连接吗（HTTP/1.1 默认复用，1.0 要显式 `keep-alive`）。
pub fn wants_keep_alive(parts: &HeadParts) -> bool {
    let conn = parts
        .get("connection")
        .map(|v| v.to_ascii_lowercase())
        .unwrap_or_default();
    if conn.split(',').any(|t| t.trim() == "close") {
        return false;
    }
    // 用规范化后的版本 token 判断，别对整条起始行做 `contains`：请求目标里的
    // `?v=HTTP/1.0` 不该把一个 HTTP/1.1 请求当成 1.0（与 Go 按 `req.Proto`
    // 判定一致）。
    let version = if parts.start_line.to_ascii_uppercase().starts_with("HTTP/") {
        parts.start_token(0) // 响应：`HTTP/1.1 200 OK`
    } else {
        parts.start_token(2) // 请求：`GET / HTTP/1.1`
    };
    if version.is_some_and(|v| v.eq_ignore_ascii_case("HTTP/1.0")) {
        return conn.split(',').any(|t| t.trim() == "keep-alive");
    }
    true
}

/// 报文体长度。
///
/// * `Some(n)` —— 有 `Content-Length`，正好 n 字节；
/// * `None` —— 没有长度信息（读法由调用方按 chunked / 读到 EOF 决定）。
pub fn body_length(parts: &HeadParts) -> Option<usize> {
    parts.get("content-length")?.trim().parse().ok()
}

/// 这条报文用的是 chunked 传输编码吗。
///
/// 按 **RFC 7230 §3.3.3** 判定 ——
/// 传输编码是一串**按顺序应用**的编码，`chunked` 必须是**最后一个**令牌
/// 才算"按 chunked 分帧"。
///
/// 原先的实现是 `to_ascii_lowercase().contains("chunked")` ——
/// **只要串里出现 `chunked` 就按 chunked 解帧**。而转发时
/// `Transfer-Encoding` 又**原样**搬给后端，两边口径不一致 ⇒ 请求走私：
///
/// | 报头 | FrpX（旧） | RFC 正确的后端 | 结果 |
/// |---|---|---|---|
/// | `chunked` | chunked | chunked | 一致 |
/// | `identity, chunked` | chunked | chunked | 一致 |
/// | **`chunked, identity`** | chunked | **不是**（看最后一个 token） | **走私** |
/// | **`xchunked`** | chunked | 不是 | **走私** |
/// | **`chunked, gzip`** | chunked | 不是 | **走私** |
///
/// 实弹（`tmp/c6_desync_proof.py`）：`chunked, identity` 下发后，RFC 正确的
/// 后端解析出 **2 个**请求，第二个是攻击者注入的。
///
/// ⇒ 现在按 RFC 判定：**最后一个 token 必须是 `chunked`**，
/// 且它之前的 token 只允许 `identity`（等价于"没有额外编码"，RFC 7230
/// 也把它视为可忽略）。其余形态（未知编码、`chunked` 后面还有别的编码、
/// 多个 `chunked`）一律返回 `false`，由调用方**拒绝**
/// （见 [`transfer_encoding_is_unsupported`]）—— 与"读一个口径、写另一个口径"
/// 这类走私的通用修法一致：**双方口径必须完全一致**。
///
/// 第一版修得过头了：要求"恰好一个 `chunked`"，把 RFC 合法的
///   `identity, chunked` 也 400 了（C 组脚本里的对照组立刻变红）。
///   合法的东西不能被拒 —— 那会把"修漏洞"变成"制造不兼容"。
pub fn is_chunked(parts: &HeadParts) -> bool {
    match transfer_encoding_tokens(parts) {
        Some(t) => {
            // 最后一个必须是 chunked，且前面只能有 identity
            t.last().map(|s| s == "chunked").unwrap_or(false)
                && t[..t.len() - 1].iter().all(|s| s == "identity")
        }
        None => false,
    }
}

/// 把 `Transfer-Encoding` 拆成规范化的小写 token 列表（按 `,` 拆分并 trim）。
///
/// 返回 `None` 表示"没有这个头或全空"。
pub fn transfer_encoding_tokens(parts: &HeadParts) -> Option<Vec<String>> {
    let mut toks: Vec<String> = Vec::new();
    for raw in parts.get_all("transfer-encoding") {
        toks.extend(
            raw.split(',')
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty()),
        );
    }
    if toks.is_empty() {
        None
    } else {
        Some(toks)
    }
}

/// `Transfer-Encoding` 里有 FrpX **不支持**的形态吗（有则必须 400）。
///
/// 为什么要拒绝而不是"尽力处理"：只要两边对同一个报头的理解有分歧，
/// 就是走私。FrpX 支持的形态只有一种：**末尾是 `chunked`，且前面只出现
/// `identity`**（后者等价于"无额外编码"）。其余（未知编码、`chunked`
/// 之后还有编码、重复 `chunked`）一律拒绝 —— 而不是猜，**猜错就是漏洞**。
pub fn transfer_encoding_is_unsupported(parts: &HeadParts) -> bool {
    match transfer_encoding_tokens(parts) {
        None => false, // 没有这个头，不关它的事
        Some(toks) => {
            let last_is_chunked = toks.last().map(|s| s == "chunked").unwrap_or(false);
            let prefix_ok = toks[..toks.len() - 1].iter().all(|s| s == "identity");
            !(last_is_chunked && prefix_ok)
        }
    }
}

/// 这个状态码/方法**不允许**有报文体（即使有 `Content-Length` 也不能读）。
///
/// 判错会怎样：`204` 后面跟的是下一条响应，把它当正文读走 = 整个连接错位。
pub fn has_no_body(parts: &HeadParts) -> bool {
    let line = parts.start_line.to_ascii_uppercase();
    if line.starts_with("HTTP/") {
        // 响应：1xx / 204 / 304 无正文
        let code = parts.start_token(1).and_then(|c| c.parse::<u16>().ok());
        return matches!(code, Some(c) if (100..200).contains(&c) || c == 204 || c == 304);
    }
    false
}

/// 从 `up` 精确搬 n 字节到 `down`。
///
/// 每块（最多 64 KiB）直接借用 `HttpIo` 的缓冲写给 `down`
/// （[`HttpIo::write_buffered_to`]），整条报文体**零分配、零额外拷贝**；旧实现
/// 每读一块都 `HttpIo::take` → `to_vec()`，真实流上 `fill()` 一次最多 16 KiB，
/// 一条大响应会按块数分配大量临时 `Vec`。每块仍写完就 flush：定长也可以是
/// 一个持续推送的响应（SSE 的另一种写法），不能等整条搬完才让下游看见。
pub async fn relay_fixed<S: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    up: &mut HttpIo<S>,
    down: &mut W,
    n: usize,
) -> Result<()> {
    let mut remaining = n;
    while remaining > 0 {
        let want = remaining.min(64 * 1024);
        if up.available() == 0 && up.fill().await? == 0 {
            bail!("上游提前结束（还差 {remaining} 字节）");
        }
        let take = up.available().min(want);
        // 内部写完每块都会 flush：固定长度也可以是一个持续推送的响应
        // （SSE 的另一种写法），不能等整条搬完才让下游看见。
        up.write_buffered_to(take, down).await?;
        remaining -= take;
    }
    Ok(())
}

/// 把 `up` 一直搬到 EOF。
///
/// 与 [`relay_fixed`] 一样直接借用内部缓冲写给下游（单次最多搬 64 KiB），
/// 不再每读一段就 `take()` 分配一次。
pub async fn relay_until_eof<S: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    up: &mut HttpIo<S>,
    down: &mut W,
) -> Result<()> {
    loop {
        if up.available() > 0 {
            let take = up.available().min(64 * 1024);
            up.write_buffered_to(take, down).await?;
            continue;
        }
        if up.fill().await? == 0 {
            return Ok(());
        }
    }
}

/// 把一条报文（请求或响应）的**体**按它的框架从 `up` 搬到 `down`。
///
/// 三种读法都在这里收口，省得每个调用方各写一遍、各漏一种：
/// 无正文（1xx/204/304）→ chunked → 定长 → 读到 EOF。
///
/// 只适合**响应**。请求请用 [`relay_request_body`] —— 两者在"没有框架信息"
/// 时的语义**相反**，混用会死锁。
pub async fn relay_body<S: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    up: &mut HttpIo<S>,
    down: &mut W,
    head: &HeadParts,
) -> Result<()> {
    if has_no_body(head) {
        return Ok(());
    }
    if is_chunked(head) {
        relay_chunked_stream(up, down).await?;
        return Ok(());
    }
    if let Some(n) = body_length(head) {
        if n > 0 {
            relay_fixed(up, down, n).await?;
        }
        return Ok(());
    }
    // 既没长度也不是 chunked：按"读到对端关闭"处理（HTTP/1.0 的老写法）。
    relay_until_eof(up, down).await
}

// ---------------------------------------------------------------------------
// 自动 gzip 透明解压（对齐 Go `http.Transport` 的 gzip 自动协商）
// ---------------------------------------------------------------------------
//
// 官方 frp v0.72.1 的 `httputil.ReverseProxy.Transport` 是默认 `http.Transport`
// （`DisableCompression=false`）：请求没带 `Accept-Encoding`、没有 `Range` 且不是
// HEAD 时，它给上游加 `Accept-Encoding: gzip`；若上游回 `Content-Encoding: gzip`
// 且这个头是 Transport 自己加的，就把 body 透明解压并把 CE/CL 删掉（随后 Go
// server 以 chunked 回给访客）。
//
// 这里只实现"自动协商"需要的 gzip 解码：一个 `GzipDecoder` 状态机处理 gzip
// 头（含 FEXTRA / FNAME / FCOMMENT / FHCRC）、raw DEFLATE（miniz_oxide 流式
// inflate，不整条攒内存）、trailer（CRC32 + ISIZE 校验）以及多 member gzip。

/// IEEE 802.3 CRC-32 表（gzip trailer / FHCRC 用）。
const fn gzip_crc32_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut c = i as u32;
        let mut k = 0;
        while k < 8 {
            c = if c & 1 != 0 {
                0xedb8_8320 ^ (c >> 1)
            } else {
                c >> 1
            };
            k += 1;
        }
        table[i] = c;
        i += 1;
    }
    table
}

static GZIP_CRC32_TABLE: [u32; 256] = gzip_crc32_table();

fn gzip_crc32_update(crc: u32, data: &[u8]) -> u32 {
    let mut c = !crc;
    for &b in data {
        c = GZIP_CRC32_TABLE[((c ^ b as u32) & 0xff) as usize] ^ (c >> 8);
    }
    !c
}

/// gzip 头允许的最大字节数（固定头 + FEXTRA + FNAME + FCOMMENT + FHCRC 的总和）。
///
/// 防恶意上游：FNAME/FCOMMENT 可以一直没有 NUL，FEXTRA 最大 64 KiB；旧实现
/// 每轮 `feed` 都把整个 `pending` 追加到无上限的 `header` 再从头解析（大字段
/// 时既会无限涨内存，又是 O(n²) 重扫）。现在用增量状态机按块消费，只保留
/// O(1) 状态与未消费的 `pending`；超过本上限立即返回错误，由调用方关连接。
const GZIP_MAX_HEADER: usize = 64 * 1024;

/// 单次 `feed`/`pump` 最多向 `out` 追加的解压输出字节数（硬预算）。
///
/// 防"压缩炸弹"：64 KiB 全零可以压缩到只有几十字节，一次 feed 若不设限会
/// 在 `out` 里先膨胀出几十 MiB 才被 `emit`/flush。达到预算就停下并返回
/// "还有输出待排空"，调用方先 emit+clear，再用 `feed(&[], out)` 从保留的
/// inflate 状态继续（不会丢 `pending`、chunk 边界或字典状态）。
const GZIP_MAX_OUTPUT_PER_PUMP: usize = 256 * 1024;

/// 增量解析 gzip 头当前所处的阶段（RFC 1952）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GzipHeaderStep {
    /// 10 字节固定头：magic / CM / FLG / MTIME / XFL / OS。
    Fixed,
    /// FEXTRA 的 2 字节 XLEN。
    ExtraLen,
    /// FEXTRA 剩余 `n` 字节。
    Extra(usize),
    /// FNAME（到 NUL 为止）。
    Name,
    /// FCOMMENT（到 NUL 为止）。
    Comment,
    /// FHCRC 的 2 字节 CRC16。
    HeaderCrc,
    /// 当前 member 的头解析完成。
    Done,
}

fn gzip_header_step_after_fixed(flg: u8) -> GzipHeaderStep {
    if flg & 0x04 != 0 {
        GzipHeaderStep::ExtraLen
    } else {
        gzip_header_step_after_extra(flg)
    }
}

fn gzip_header_step_after_extra(flg: u8) -> GzipHeaderStep {
    if flg & 0x08 != 0 {
        GzipHeaderStep::Name
    } else {
        gzip_header_step_after_name(flg)
    }
}

fn gzip_header_step_after_name(flg: u8) -> GzipHeaderStep {
    if flg & 0x10 != 0 {
        GzipHeaderStep::Comment
    } else {
        gzip_header_step_after_comment(flg)
    }
}

fn gzip_header_step_after_comment(flg: u8) -> GzipHeaderStep {
    if flg & 0x02 != 0 {
        GzipHeaderStep::HeaderCrc
    } else {
        GzipHeaderStep::Done
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GzipPhase {
    Header,
    Body,
    Trailer,
}

/// 流式 gzip 解码器：`feed` 喂压缩字节、追加解压结果；`finish` 校验流完整。
///
/// 一个典型调用序列：`feed` 多次 → `finish`。任何截断、CRC/ISIZE 不匹配、
/// 非法头 / deflate 都会返回 `Err`（对齐 Go `gzip.Reader` 的错误语义）。
pub struct GzipDecoder {
    phase: GzipPhase,
    header_step: GzipHeaderStep,
    header_flg: u8,
    /// 当前 member 头部已消费的字节数（用于 64 KiB 上限）。
    header_bytes: usize,
    /// 当前 member 头部已消费字节的 CRC32 累计（FHCRC 校验用）。
    header_crc: u32,
    pending: Vec<u8>,
    trailer: [u8; 8],
    trailer_len: usize,
    inflate: Option<miniz_oxide::inflate::stream::InflateState>,
    /// 上一次 `pump` 是否因输出预算而提前返回、inflate 内部可能仍有输出；
    /// 此时即使 `pending` 为空也要继续给它输出缓冲。
    output_blocked: bool,
    crc: u32,
    isize: u32,
    members: usize,
}

impl Default for GzipDecoder {
    fn default() -> Self {
        Self::new()
    }
}

impl GzipDecoder {
    pub fn new() -> Self {
        Self {
            phase: GzipPhase::Header,
            header_step: GzipHeaderStep::Fixed,
            header_flg: 0,
            header_bytes: 0,
            header_crc: 0,
            pending: Vec::new(),
            trailer: [0u8; 8],
            trailer_len: 0,
            inflate: None,
            output_blocked: false,
            crc: 0,
            isize: 0,
            members: 0,
        }
    }

    /// 喂一段压缩数据，把本次能解出的明文追加到 `out`。
    ///
    /// 单次最多追加 `GZIP_MAX_OUTPUT_PER_PUMP` 字节；返回 `true` 表示预算
    /// 用尽、`pending`/inflate 状态仍可继续产出：调用方应先消费并清空 `out`，
    /// 再调用 `feed(&[], out)` 直到返回 `false`。
    pub fn feed(&mut self, input: &[u8], out: &mut Vec<u8>) -> Result<bool> {
        self.pending.extend_from_slice(input);
        self.pump(out)
    }

    /// 断言流已经完整（结尾在 member 边界，且至少解过一个 member）。
    pub fn finish(&mut self) -> Result<()> {
        let mut sink = Vec::new();
        while self.pump(&mut sink)? {}
        if self.members == 0 {
            bail!("gzip 响应体为空或不完整");
        }
        if self.phase != GzipPhase::Header
            || !self.pending.is_empty()
            || self.header_step != GzipHeaderStep::Fixed
            || self.header_bytes != 0
            || self.trailer_len != 0
        {
            bail!("gzip 响应体不完整（缺少 deflate 结束符或 8 字节 trailer）");
        }
        Ok(())
    }

    /// 返回 `true` 表示因单次输出预算达到上限而停下（还有输出/输入待处理）。
    fn pump(&mut self, out: &mut Vec<u8>) -> Result<bool> {
        loop {
            match self.phase {
                GzipPhase::Header => {
                    if self.pending.is_empty() {
                        return Ok(false);
                    }
                    // 增量解析：每次只看 `pending` 里尚未消费的字节，已消费的
                    // 立刻 drain（不再整段留在 `header` 里反复从头扫描）。
                    let mut used = 0usize;
                    let mut done = false;
                    loop {
                        let avail = self.pending.len() - used;
                        match self.header_step {
                            GzipHeaderStep::Fixed => {
                                if avail < 10 {
                                    break;
                                }
                                let h = &self.pending[used..used + 10];
                                if h[0] != 0x1f || h[1] != 0x8b {
                                    bail!("gzip 头 magic 非法: {:02x} {:02x}", h[0], h[1]);
                                }
                                if h[2] != 8 {
                                    bail!("gzip 压缩方法不是 deflate: {}", h[2]);
                                }
                                let flg = h[3];
                                if flg & 0xe0 != 0 {
                                    bail!("gzip 头保留标志位非零: {flg:#x}");
                                }
                                self.header_flg = flg;
                                self.header_crc = gzip_crc32_update(0, h);
                                self.header_bytes = 10;
                                used += 10;
                                self.header_step = gzip_header_step_after_fixed(flg);
                            }
                            GzipHeaderStep::ExtraLen => {
                                if avail < 2 {
                                    break;
                                }
                                let xlen = u16::from_le_bytes([
                                    self.pending[used],
                                    self.pending[used + 1],
                                ]) as usize;
                                self.header_bytes += 2;
                                if self.header_bytes > GZIP_MAX_HEADER {
                                    bail!("gzip 头超过 {GZIP_MAX_HEADER} 字节上限");
                                }
                                self.header_crc = gzip_crc32_update(
                                    self.header_crc,
                                    &self.pending[used..used + 2],
                                );
                                used += 2;
                                self.header_step = if xlen == 0 {
                                    gzip_header_step_after_extra(self.header_flg)
                                } else {
                                    GzipHeaderStep::Extra(xlen)
                                };
                            }
                            GzipHeaderStep::Extra(remaining) => {
                                if remaining == 0 {
                                    self.header_step =
                                        gzip_header_step_after_extra(self.header_flg);
                                    continue;
                                }
                                if avail == 0 {
                                    break;
                                }
                                let take = remaining.min(avail);
                                if self.header_bytes + take > GZIP_MAX_HEADER {
                                    bail!("gzip 头超过 {GZIP_MAX_HEADER} 字节上限");
                                }
                                self.header_crc = gzip_crc32_update(
                                    self.header_crc,
                                    &self.pending[used..used + take],
                                );
                                self.header_bytes += take;
                                used += take;
                                let left = remaining - take;
                                self.header_step = if left == 0 {
                                    gzip_header_step_after_extra(self.header_flg)
                                } else {
                                    GzipHeaderStep::Extra(left)
                                };
                            }
                            GzipHeaderStep::Name | GzipHeaderStep::Comment => {
                                let is_name = self.header_step == GzipHeaderStep::Name;
                                if avail == 0 {
                                    break;
                                }
                                match self.pending[used..].iter().position(|&b| b == 0) {
                                    Some(pos) => {
                                        let take = pos + 1;
                                        if self.header_bytes + take > GZIP_MAX_HEADER {
                                            bail!("gzip 头超过 {GZIP_MAX_HEADER} 字节上限");
                                        }
                                        self.header_crc = gzip_crc32_update(
                                            self.header_crc,
                                            &self.pending[used..used + take],
                                        );
                                        self.header_bytes += take;
                                        used += take;
                                        self.header_step = if is_name {
                                            gzip_header_step_after_name(self.header_flg)
                                        } else {
                                            gzip_header_step_after_comment(self.header_flg)
                                        };
                                    }
                                    None => {
                                        // 这一段没有 NUL：整段消费掉（不留在缓冲里
                                        // 等下次重扫），只把已扫描字节数/crc 累积起来。
                                        if self.header_bytes + avail > GZIP_MAX_HEADER {
                                            bail!("gzip 头超过 {GZIP_MAX_HEADER} 字节上限");
                                        }
                                        self.header_crc = gzip_crc32_update(
                                            self.header_crc,
                                            &self.pending[used..],
                                        );
                                        self.header_bytes += avail;
                                        used += avail;
                                        break;
                                    }
                                }
                            }
                            GzipHeaderStep::HeaderCrc => {
                                if avail < 2 {
                                    break;
                                }
                                let expect = u16::from_le_bytes([
                                    self.pending[used],
                                    self.pending[used + 1],
                                ]);
                                let actual = (self.header_crc & 0xffff) as u16;
                                if expect != actual {
                                    bail!("gzip 头 CRC16 不匹配");
                                }
                                self.header_bytes += 2;
                                if self.header_bytes > GZIP_MAX_HEADER {
                                    bail!("gzip 头超过 {GZIP_MAX_HEADER} 字节上限");
                                }
                                used += 2;
                                self.header_step = GzipHeaderStep::Done;
                            }
                            GzipHeaderStep::Done => {
                                done = true;
                                break;
                            }
                        }
                    }
                    if used > 0 {
                        self.pending.drain(..used);
                    }
                    if !done {
                        return Ok(false);
                    }
                    self.phase = GzipPhase::Body;
                    self.inflate = Some(miniz_oxide::inflate::stream::InflateState::new(
                        miniz_oxide::DataFormat::Raw,
                    ));
                    self.crc = 0;
                    self.isize = 0;
                    // 为可能到来的下一个 member 重置 O(1) 头状态（下一轮
                    // Trailer 完成后 phase 会回到 Header）。
                    self.header_step = GzipHeaderStep::Fixed;
                    self.header_flg = 0;
                    self.header_bytes = 0;
                    self.header_crc = 0;
                }
                GzipPhase::Body => {
                    if self.pending.is_empty() && !self.output_blocked {
                        return Ok(false);
                    }
                    let state = self.inflate.as_mut().expect("gzip inflate state");
                    let mut consumed_total = 0usize;
                    let mut scratch = [0u8; 32 * 1024];
                    let mut stream_end = false;
                    let mut produced = 0usize;
                    let mut budget_hit = false;
                    loop {
                        // 只给剩余预算大小的输出缓冲：单次 pump 向 `out` 追加的
                        // 字节数严格 ≤ GZIP_MAX_OUTPUT_PER_PUMP。达到预算就停，
                        // 保留 inflate 状态/pending，由调用方 emit+clear 后继续。
                        let out_cap = (GZIP_MAX_OUTPUT_PER_PUMP - produced).min(scratch.len());
                        let res = miniz_oxide::inflate::stream::inflate(
                            state,
                            &self.pending[consumed_total..],
                            &mut scratch[..out_cap],
                            miniz_oxide::MZFlush::None,
                        );
                        let consumed = res.bytes_consumed;
                        let written = res.bytes_written;
                        if written > 0 {
                            self.crc = gzip_crc32_update(self.crc, &scratch[..written]);
                            self.isize = self.isize.wrapping_add(written as u32);
                            out.extend_from_slice(&scratch[..written]);
                            produced += written;
                            if produced >= GZIP_MAX_OUTPUT_PER_PUMP {
                                budget_hit = true;
                            }
                        }
                        consumed_total += consumed;
                        match res.status {
                            Ok(miniz_oxide::MZStatus::StreamEnd) => {
                                stream_end = true;
                                break;
                            }
                            Ok(miniz_oxide::MZStatus::Ok) => {
                                if budget_hit {
                                    break;
                                }
                                if written == out_cap && out_cap == scratch.len() {
                                    // 输出缓冲写满：即使输入已耗尽，inflater 内部
                                    // 仍可能有待输出的数据，用剩余输入（可为空）继续。
                                    continue;
                                }
                                if consumed == 0 {
                                    break; // 需要更多输入
                                }
                                if consumed_total >= self.pending.len() {
                                    break;
                                }
                            }
                            // `Buf` 表示需要更多输入/输出：等下一次 feed 继续。
                            Err(miniz_oxide::MZError::Buf) => break,
                            Err(e) => bail!("gzip deflate 解压失败: {e:?}"),
                            Ok(_) => break,
                        }
                    }
                    self.pending.drain(..consumed_total);
                    if stream_end {
                        self.phase = GzipPhase::Trailer;
                        self.trailer_len = 0;
                        self.inflate = None;
                        self.output_blocked = false;
                        if budget_hit {
                            // 预算恰好和 deflate 结束撞在一起：`pending` 里可能还有
                            // trailer / 下一个 member，emit 后继续喂空输入处理。
                            return Ok(true);
                        }
                    } else if budget_hit {
                        // 保留 pending 与 inflate 状态；下次 feed(&[]) 继续解压。
                        self.output_blocked = true;
                        return Ok(true);
                    } else {
                        self.output_blocked = false;
                        return Ok(false);
                    }
                }
                GzipPhase::Trailer => {
                    let need = 8 - self.trailer_len;
                    let take = need.min(self.pending.len());
                    if take > 0 {
                        self.trailer[self.trailer_len..self.trailer_len + take]
                            .copy_from_slice(&self.pending[..take]);
                        self.trailer_len += take;
                        self.pending.drain(..take);
                    }
                    if self.trailer_len < 8 {
                        return Ok(false);
                    }
                    let expect_crc = u32::from_le_bytes(self.trailer[0..4].try_into().unwrap());
                    let expect_isize = u32::from_le_bytes(self.trailer[4..8].try_into().unwrap());
                    if expect_crc != self.crc {
                        bail!(
                            "gzip CRC32 不匹配：期望 {expect_crc:#010x}，实际 {:#010x}",
                            self.crc
                        );
                    }
                    if expect_isize != self.isize {
                        bail!(
                            "gzip ISIZE 不匹配：期望 {expect_isize}，实际 {}",
                            self.isize
                        );
                    }
                    self.trailer_len = 0;
                    self.members += 1;
                    // 支持多 member gzip（Go gzip.Reader 默认 Multistream=true）
                    self.phase = GzipPhase::Header;
                }
            }
        }
    }
}

/// 把上游响应体按 gzip 解压后写给访客（对应官方 Transport 的自动解压）。
///
/// * `upstream_chunked` / `upstream_len` 是**解压前**上游报文的 framing（调用方
///   在改写响应头之前记下；`None` 且非 chunked 表示读到 EOF）；
/// * `out_chunked`：访客是 HTTP/1.1 → 解压后长度未知，用 chunked 重分块；访客
///   是 HTTP/1.0 → 原始写出、由调用方关闭连接定界。
///
/// 读取路径不保留上游 chunk 边界（解压后边界本来就没意义），每次最多解 64 KiB
/// 输入并立即 flush 输出，SSE / 大响应照常流式。解压或截断错误返回 `Err`，由
/// 调用方直接关连接（官方 `ReverseProxy` 对 copy 错误 `panic(http.ErrAbortHandler)`
/// 也是不写终止块就断，行为一致）。
///
/// 内存上界：`GzipDecoder::pending` 至多保留一次 `feed` 的输入（本函数 ≤64 KiB），
/// gzip 头用 O(1) 状态增量解析且有 `GZIP_MAX_HEADER`（64 KiB）硬上限，trailer
/// 固定 8 字节、inflate scratch 32 KiB；`out` 单次最多追加
/// `GZIP_MAX_OUTPUT_PER_PUMP`（256 KiB），达到预算即 `emit`+`clear`，再用
/// `feed(&[])` 从保留的 inflate 状态续解，极端压缩炸弹也不会一次膨胀进内存。
pub async fn relay_gzip_body<S, W>(
    up: &mut HttpIo<S>,
    down: &mut W,
    upstream_chunked: bool,
    upstream_len: Option<usize>,
    out_chunked: bool,
) -> Result<()>
where
    S: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    async fn emit<W: AsyncWrite + Unpin>(
        down: &mut W,
        out: &mut Vec<u8>,
        chunked: bool,
    ) -> Result<()> {
        if out.is_empty() {
            return Ok(());
        }
        if chunked {
            let size = format!("{:x}\r\n", out.len());
            down.write_all(size.as_bytes()).await?;
            down.write_all(out).await?;
            down.write_all(b"\r\n").await?;
        } else {
            down.write_all(out).await?;
        }
        down.flush().await?;
        out.clear();
        Ok(())
    }

    /// 喂一次数据并把解压结果全部写出去；若触发输出预算，循环 `feed(&[])`
    /// 直到 `GzipDecoder` 表示 "暂不需要输出/需要新输入"。
    async fn feed_and_emit<W: AsyncWrite + Unpin>(
        decoder: &mut GzipDecoder,
        input: &[u8],
        out: &mut Vec<u8>,
        down: &mut W,
        chunked: bool,
    ) -> Result<()> {
        let mut more = decoder.feed(input, out)?;
        emit(down, out, chunked).await?;
        while more {
            more = decoder.feed(&[], out)?;
            emit(down, out, chunked).await?;
        }
        Ok(())
    }

    let mut decoder = GzipDecoder::new();
    let mut raw: Vec<u8> = Vec::with_capacity(64 * 1024);
    let mut out: Vec<u8> = Vec::with_capacity(64 * 1024);

    if upstream_chunked {
        let mut line_buf: Vec<u8> = Vec::with_capacity(64);
        loop {
            up.read_line_into(&mut line_buf).await?;
            let size = {
                let line = String::from_utf8_lossy(&line_buf);
                let size_part = line.split(';').next().unwrap_or("").trim();
                usize::from_str_radix(size_part, 16)
                    .map_err(|_| anyhow!("chunk 长度非法：{size_part:?}"))?
            };
            if size == 0 {
                loop {
                    up.read_line_into(&mut line_buf).await?;
                    if line_buf.is_empty() {
                        break;
                    }
                }
                break;
            }
            let mut remaining = size;
            while remaining > 0 {
                let take = remaining.min(64 * 1024);
                raw.clear();
                up.read_n_into(take, &mut raw).await?;
                feed_and_emit(&mut decoder, &raw, &mut out, down, out_chunked).await?;
                remaining -= take;
            }
            raw.clear();
            up.read_n_into(2, &mut raw).await?; // chunk 尾部 CRLF
        }
    } else if let Some(mut remaining) = upstream_len {
        while remaining > 0 {
            let take = remaining.min(64 * 1024);
            raw.clear();
            up.read_n_into(take, &mut raw).await?;
            feed_and_emit(&mut decoder, &raw, &mut out, down, out_chunked).await?;
            remaining -= take;
        }
    } else {
        loop {
            if up.available() == 0 && up.fill().await? == 0 {
                break;
            }
            let take = up.available().min(64 * 1024);
            up.take_into(take, &mut raw);
            feed_and_emit(&mut decoder, &raw, &mut out, down, out_chunked).await?;
        }
    }

    decoder.finish()?;
    emit(down, &mut out, out_chunked).await?;
    if out_chunked {
        down.write_all(b"0\r\n\r\n").await?;
    }
    down.flush().await?;
    Ok(())
}

/// 转发**请求**体。
///
/// 与 [`relay_body`] 的唯一区别，也是必须分开的原因：请求没有
/// "读到 EOF" 这种形态。一个请求既没有 `Content-Length` 也没有
/// `Transfer-Encoding: chunked`，就是**没有请求体**。
///
/// 如果这里误用 [`relay_body`] 的 EOF 分支，就会变成"等客户端把连接关了"，
/// 而客户端正等着我们的响应 —— 双方各等各的，直接死锁。
/// 这类 bug 的表现是"某些请求永远挂住"，加了 `Content-Length` 又好了，
/// 排查起来非常费劲。
pub async fn relay_request_body<S: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    up: &mut HttpIo<S>,
    down: &mut W,
    head: &HeadParts,
) -> Result<()> {
    if is_chunked(head) {
        relay_chunked_stream(up, down).await?;
        return Ok(());
    }
    if let Some(n) = body_length(head) {
        if n > 0 {
            relay_fixed(up, down, n).await?;
        }
    }
    Ok(())
}

/// 按 chunked 线格式流式搬运：不把整条报文缓冲在内存里，也不改变分块边界。
///
/// **没有总量上限**（不像 [`HttpIo::read_chunked`] 那样攒满 32 MiB 就拒绝）：
/// 每块最多 64 KiB 在 `scratch` 里过一遍，读完就写、写完就 flush。因此
/// 33 MiB 以上的 chunked 上传 / 下载和 SSE 都能流过去，内存占用与报文总长无关。
///
/// flush 放在**每一块数据写完之后**（而不是只等终止块）：下游若用了
/// `BufWriter` 之类的缓冲写入器，SSE 的首个事件也能立刻送达，不会卡在缓冲区里
/// 直到整条响应结束。
///
/// 一次调用只分配一次 body `scratch` 与一次行缓冲 `line_buf`，之后每个
/// chunk-size / trailer 行和每块 body 都复用它们；旧实现每个 chunk 行都要
/// `read_line()` 分配 `String`，再加 `size_str.to_string()`。
pub async fn relay_chunked_stream<S: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    up: &mut HttpIo<S>,
    down: &mut W,
) -> Result<()> {
    let mut scratch: Vec<u8> = Vec::with_capacity(16 * 1024);
    let mut line_buf: Vec<u8> = Vec::with_capacity(64);
    loop {
        up.read_line_into(&mut line_buf).await?;
        let size = {
            let line = String::from_utf8_lossy(&line_buf);
            let size_part = line.split(';').next().unwrap_or("").trim();
            usize::from_str_radix(size_part, 16)
                .map_err(|_| anyhow!("chunk 长度非法：{size_part:?}"))?
        };
        down.write_all(&line_buf).await?;
        down.write_all(b"\r\n").await?;
        if size == 0 {
            loop {
                up.read_line_into(&mut line_buf).await?;
                down.write_all(&line_buf).await?;
                down.write_all(b"\r\n").await?;
                if line_buf.is_empty() {
                    down.flush().await?;
                    return Ok(());
                }
            }
        }
        let mut remaining = size;
        while remaining > 0 {
            let take = remaining.min(64 * 1024);
            scratch.clear();
            up.read_n_into(take, &mut scratch).await?;
            down.write_all(&scratch).await?;
            // 大 chunk 也按 64 KiB 逐块 flush（大块 SSE 不必等整块结束）。
            down.flush().await?;
            remaining -= take;
        }
        scratch.clear();
        up.read_n_into(2, &mut scratch).await?;
        down.write_all(&scratch).await?;
        down.flush().await?;
    }
}

/// 这条请求是不是在请求协议升级（WebSocket 等）。
///
/// `Upgrade: xxx` 必须配 `Connection: upgrade` 才作数 —— 只看 `Upgrade`
/// 会被随手的 `Upgrade` 头带偏。
pub fn wants_upgrade(parts: &HeadParts) -> bool {
    if parts.get("upgrade").is_none() {
        return false;
    }
    parts
        .get("connection")
        .map(|v| {
            v.split(',')
                .any(|t| t.trim().eq_ignore_ascii_case("upgrade"))
        })
        .unwrap_or(false)
}

/// 逐跳（hop-by-hop）头：只对**这一段连接**有意义，转发时必须摘掉。
///
/// `Transfer-Encoding` **不在此列**。转发时我们是把 chunked 的分块格式
/// 原样搬过去的，摘掉它下游就不知道该怎么解帧了。
///
/// 加入 `proxy-connection`。
///
/// 它**不在** RFC 7230 的逐跳头清单里 —— 那是 Netscape 时代的老写法，
/// 但现实里大量反代（nginx 的部分配置、老 IIS、各类中间盒）**仍在收发它**。
/// 语义上它就是一个 `Connection` 的变体（"这一跳的连接怎么处理"），
/// 跨段转发本身就是错的；更实际的风险是它与 `Connection` **同时出现且取值不同**时，
/// 不同实现会挑不同的那一个 ⇒ 又一处"两方口径分歧"（走私的通用成因）。
///
/// 实测（D 组）：其余 6 个头（含 `Connection` 里点名的）都正确剥掉了，
/// **只有它被原样透传**。
pub const HOP_BY_HOP: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "proxy-connection",
    "te",
    "trailer",
    "upgrade",
];

/// `Connection: a, b` 里额外点名的字段同样是逐跳的。
pub fn connection_tokens(parts: &HeadParts) -> Vec<String> {
    parts
        .get("connection")
        .map(|v| {
            v.split(',')
                .map(|t| t.trim().to_string())
                .filter(|t| !t.is_empty())
                .collect()
        })
        .unwrap_or_default()
}

/// **请求 framing 校验**。
///
/// 服务端 `vhost.rs` 早就做了这三项检查，客户端 `plugin_bridge.rs`
/// **一项都没有** —— 于是"同一语义写了两遍、只加固了一遍"。
/// 现在抽到这里，服务端与客户端**共用同一份判据**。
///
/// 三项检查（都是请求走私的经典入口）：
///
/// 1. `Transfer-Encoding` 与 `Content-Length` **同时出现** ⇒ 拒绝
///    （RFC 7230 §3.3.3 要求二选一，两边解读不一致就是走私）；
/// 2. **重复的 `Content-Length`** ⇒ 拒绝（不同实现合并策略不一致）；
/// 3. `Transfer-Encoding` 不是"末尾唯一的 chunked" ⇒ 拒绝
///    （见 [`transfer_encoding_is_unsupported`]）。
///
/// 返回 `Err(原因)`，调用方负责回 400。
pub fn validate_request_framing(req: &HeadParts) -> Result<(), String> {
    let has_te = req.get("transfer-encoding").is_some();
    let cl_count = req.count("content-length");
    if has_te && cl_count > 0 {
        return Err("Transfer-Encoding 与 Content-Length 不能同时出现".to_string());
    }
    if cl_count > 1 {
        return Err("重复的 Content-Length 头".to_string());
    }
    if cl_count == 1 && req.content_length_strict().is_err() {
        return Err("Content-Length 语法非法".to_string());
    }
    if transfer_encoding_is_unsupported(req) {
        return Err("Transfer-Encoding 只支持唯一的 chunked".to_string());
    }
    Ok(())
}

/// **响应侧的 framing 校验**。
///
/// # 为什么需要它
///
/// 请求侧早就有 [`validate_request_framing`]（三项：TE+CL 并存 / 重复 CL /
/// 不支持的 TE），而**响应侧一项都没有** —— 内网服务（或一个被攻陷的后端）
/// 回什么 framing，FrpX 就原样转发给公网访客。
///
/// 这正是同一条链路上的第二个洞：
/// D7-1 修的是"响应侧**判定口径**与请求侧不一致"，
/// 这一条修的是"响应侧**根本没有校验**"。
///
/// 实测（D 组 `d2_resp_framing.py`，主审已复核其口径）：
/// 重复 `Content-Length`、`CL + TE`、`xchunked` 全部**原样透传**。
///
/// # 为什么"透传"是危险的
///
/// 响应侧的 framing 分歧同样会**去同步**下游连接：
/// * 重复 CL ⇒ 下游取哪一个？与 FrpX 取的那个不同就是走私；
/// * CL + TE ⇒ RFC 7230 §3.3.3 规定应以 TE 为准并**忽略 CL**，
///   而 FrpX 若按 CL 读、下游按 TE 读，两者对"响应边界"的判断就分叉；
/// * 不支持的 TE ⇒ 谁也不知道边界在哪。
///
/// ⇒ 与请求侧采取**同一策略：失败关闭**（回 502，而不是猜）。
///
/// # 与 D7-1 修复的关系
///
/// D7-1 让"不支持的 TE"不再被误判成 chunked（`is_chunked` 返回 false），
/// 从而走 `Connection: close` 安全失败。本函数把它**提前**成显式拒绝，
/// 并把"重复 CL / CL+TE"这两项也纳入 —— 两者的口径完全一致，不冲突。
pub fn validate_response_framing(resp: &HeadParts) -> Result<(), String> {
    // 口径对齐官方 frp v0.72.1 使用的 Go net/http（`transfer.go`）：
    //
    // 1. `parseTransferEncoding`：**只接受一个** `Transfer-Encoding` 头，且值
    //    （去空白后）必须正好是 `chunked`。`identity, chunked` / 多个 TE 头 /
    //    `chunked, gzip` 在 Go 侧都会让 Transport 报错 → ReverseProxy 走
    //    `ErrorHandler` 回 404（本函数返回 Err，调用方当前同样回 404）。
    // 2. `fixLength`：**先**校验 `Content-Length`（重复值必须完全相等；语法必须
    //    是纯十进制且不溢出），**再**看 `chunked` 分支。所以：
    //    * `CL + TE: chunked` 是官方接受的（TE 覆盖 CL，`fixLength` 会删掉 CL）；
    //    * 两个取值相同的 CL 也接受并合并成一个；
    //    * 两个取值不同的 CL、非法 CL（即使有 TE）仍然拒绝。
    // 3. 无正文状态（1xx/204/304）前两步照样发生（Go 也是先解析再按状态码返回
    //    0 长度）；这里不再提前放行，保证状态码不再成为坏 framing 的绕过口。
    //
    // 安全性：接受 `CL + TE` 的前提是调用方在转发前**删掉 CL**（见
    // `normalize_framing_headers`，由 `strip_hop_by_hop` 末尾统一调用），
    // 否则下游会同时看到一个被 TE 覆盖的 CL，留下走私面。
    response_transfer_encoding_chunked(resp)?;
    validate_response_content_lengths(resp)?;
    Ok(())
}

/// Go `parseTransferEncoding` 的响应侧口径：只能有一个 `Transfer-Encoding: chunked`。
///
/// 返回 `Ok(true)` 表示按 chunked 定界，`Ok(false)` 表示没有 TE。
fn response_transfer_encoding_chunked(resp: &HeadParts) -> Result<bool, String> {
    let te = resp.get_all("transfer-encoding");
    if te.is_empty() {
        return Ok(false);
    }
    if te.len() != 1 {
        return Err(format!(
            "响应的 Transfer-Encoding 不是受支持的形态（只能有一个 chunked 头）: {te:?}"
        ));
    }
    if !te[0].trim().eq_ignore_ascii_case("chunked") {
        return Err(format!(
            "响应的 Transfer-Encoding 不是受支持的形态（只接受唯一的 chunked）: {:?}",
            te[0]
        ));
    }
    Ok(true)
}

/// Go `fixLength` 的响应侧 Content-Length 校验：重复值必须相等，值必须是纯十进制。
fn validate_response_content_lengths(resp: &HeadParts) -> Result<(), String> {
    let vals = resp.get_all("content-length");
    let Some(first) = vals.first() else {
        return Ok(());
    };
    let first = first.trim();
    if vals.iter().any(|v| v.trim() != first) {
        return Err(format!(
            "响应带多个取值不同的 Content-Length 头（走私风险）: {vals:?}"
        ));
    }
    if first.is_empty() || !first.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("响应的 Content-Length 语法非法: {first:?}"));
    }
    if first.parse::<u64>().is_err() {
        return Err(format!("响应的 Content-Length 数值溢出: {first:?}"));
    }
    Ok(())
}

/// 按 Go `net/http` 的 `fixLength` / `writeHeader` 口径规范化 framing 头。
///
/// **调用前提**：`validate_response_framing` 已放行（本函数只做收敛，不负责
/// 报错）。`strip_hop_by_hop` 末尾会调用它，于是 raw vhost 与 HTTP.sys 桥
/// （以及客户端插件桥）拿到的都是"已经被 Go 口径收敛过"的头：
/// * `TE: chunked` 存在时删掉所有 `Content-Length`（RFC 9112 / Go `fixLength`：
///   TE 覆盖 CL，转发前必须先移除 CL — 这是接受 CL+TE 而不引入走私的关键）；
/// * 多个**取值相同**的 `Content-Length` 合并为一个（Go `fixLength` 会 dedup）；
/// * 1xx/204/304 不写 CL/TE；304 还要去掉 `Content-Type`（Go `writeHeader` 的
///   `suppressedHeaders304`；204 只压制 CL/TE）。
fn normalize_framing_headers(head: &mut HeadParts) {
    if is_chunked(head) {
        head.remove("content-length");
    } else {
        let vals = head.get_all("content-length");
        if vals.len() > 1 {
            let first = vals[0].trim().to_string();
            if vals.iter().all(|v| v.trim() == first) {
                head.remove("content-length");
                head.set("content-length", &first);
            }
        }
    }
    if has_no_body(head) {
        head.remove("content-length");
        head.remove("transfer-encoding");
        if head.start_token(1) == Some("304") {
            head.remove("content-type");
        }
    }
}

/// **剥掉逐跳头**。
///
/// 常驻的 [`HOP_BY_HOP`] 加上 `Connection` 里点名的那批。
/// 服务端 `vhost.rs` 的请求侧与响应侧都做了，客户端 `plugin_bridge.rs`
/// **只在响应侧处理了 `connection` 单个头** ⇒ 内网服务回的
/// `Connection: keep-alive, X-Secret` 会让 `X-Secret`、`Upgrade`、
/// `Keep-Alive` 等**原样泄漏给公网访客**（已实测复现）。
///
/// 调用顺序要紧：**先剥再写自己的 `Connection`**，
///   否则刚写的那条会被自己剥掉。
pub fn strip_hop_by_hop(head: &mut HeadParts) {
    let mut hop: Vec<String> = HOP_BY_HOP.iter().map(|s| (*s).to_string()).collect();
    hop.extend(connection_tokens(head));
    for k in hop {
        head.remove(&k);
    }
    // 注意：HTTP.sys 桥（`serve/http_sys.rs` 不可改）在 `validate_response_framing`
    // 之后只调用本函数来收敛响应头。把 framing 规范化放在这里，raw 与 HTTP.sys
    // 两条路径转发出去的 CL/TE 才完全一致：接受 `CL + TE` 后 CL 一定已被摘掉，
    // 值相同的重复 CL 也一定只剩一个。
    normalize_framing_headers(head);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use tokio::io::duplex;

    fn lines(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn 头部解析保留顺序并能读写字段() {
        let mut h = HeadParts::parse(&lines(&["GET /a HTTP/1.1", "Host: old", "X-A: 1"])).unwrap();
        assert_eq!(h.get("host"), Some("old"));
        h.set("Host", "new");
        assert_eq!(h.get("HOST"), Some("new"));
        h.set("X-B", "2");
        h.remove("x-a");
        let text = String::from_utf8(h.to_bytes()).unwrap();
        assert_eq!(text, "GET /a HTTP/1.1\r\nHost: new\r\nX-B: 2\r\n\r\n");
    }

    /// 回归测试：头的名字/值里塞 CRLF 必须被剥掉，不能让报文被撑开。
    ///
    /// `plugin_request_headers` 能被**服务端经 `ServerCmd` 下发**，而 `set()`
    /// 直接拼进报文 —— 值里一个 `"\r\nX-Admin: 1"` 就能往用户内网服务的请求里
    /// 插任意头，甚至借 `Content-Length` 做请求走私。
    #[test]
    fn 头注入的_crlf_必须被剥掉() {
        let mut h = HeadParts::parse(&lines(&["GET / HTTP/1.1", "Host: a"])).unwrap();

        // 值里注入一个头（经典手法）
        h.set("X-Evil", "1\r\nX-Admin: 1");
        let text = String::from_utf8(h.to_bytes()).unwrap();

        // 判据不是"不含 X-Admin 字面量"—— CRLF 被剥掉后那几个字符会留在**同一个
        // 值**里，作为普通文本完全无害。真正的判据是**报文结构**：
        // 注入失败时 `X-Admin: 1` 会自成一行；这里它必须还粘在 X-Evil 的值里。
        assert!(
            text.contains("X-Evil: 1X-Admin: 1"),
            "CRLF 该被剥掉、内容并入同一个值：{text:?}"
        );
        assert!(
            !text.contains("\r\nX-Admin"),
            "不该多出一行 X-Admin 头：{text:?}"
        );
        // 起始行 1 个 + 两个头各 1 个 + 结尾空行 1 个 = 4
        assert_eq!(text.matches("\r\n").count(), 4, "头数量不能变多：{text:?}");

        // 名字里注入
        let mut h2 = HeadParts::parse(&lines(&["GET / HTTP/1.1"])).unwrap();
        h2.set("X-A\r\nX-B", "v");
        let text2 = String::from_utf8(h2.to_bytes()).unwrap();
        assert!(
            !text2.contains("\r\nX-B: v"),
            "名字里的注入也要挡住：{text2:?}"
        );

        // 裸 LF 同样挡（有些服务端只按 LF 断行）
        let mut h3 = HeadParts::parse(&lines(&["GET / HTTP/1.1"])).unwrap();
        h3.set("X-C", "a\nX-D: b");
        let text3 = String::from_utf8(h3.to_bytes()).unwrap();
        assert!(!text3.contains("\nX-D"), "裸 LF 注入也要挡住：{text3:?}");

        // 正常值不受影响
        let mut h4 = HeadParts::parse(&lines(&["GET / HTTP/1.1"])).unwrap();
        h4.set("X-Ok", "normal-value");
        assert_eq!(h4.get("x-ok"), Some("normal-value"));
    }

    #[test]
    fn 起始行的第_n_段() {
        let h = HeadParts::parse(&lines(&["POST /x?y=1 HTTP/1.1", "Host: a"])).unwrap();
        assert_eq!(h.start_token(0), Some("POST"));
        assert_eq!(h.start_token(1), Some("/x?y=1"));
        assert_eq!(h.start_token(2), Some("HTTP/1.1"));
        assert_eq!(h.start_token(9), None);
    }

    // ------------------------------------------------------------------
    // Round 21：起始行里的裸 CR/LF / 控制字符
    //
    // `read_head_raw` 只按 `\r\n` 切行，`GET /public<LF>/../admin HTTP/1.1`
    // 的裸 LF 会留在 start_line 里。旧代码路由用 `split_whitespace()` 只看
    // 到 `/public`，而 `to_bytes()` 把 LF 删掉后后端收到
    // `/public/../admin` ⇒ dot-segment 守卫被绕过。
    // ------------------------------------------------------------------

    /// 请求目标里的裸 CR/LF（及其他控制字符）必须整条拒绝，不能等到
    /// `to_bytes` 时悄悄删掉再转发。
    #[test]
    fn 请求目标里的裸_cr_lf_和控制字符必须被拒() {
        for bad in [
            "GET /public\n/../admin HTTP/1.1",
            "GET /public\r/../admin HTTP/1.1",
            "GET /public\r\n/../admin HTTP/1.1",
            "GET /public\t/../admin HTTP/1.1",
            "GET /public\x0b/../admin HTTP/1.1",
            "GET /public\x00/../admin HTTP/1.1",
            "GET /public\x7f/../admin HTTP/1.1",
            // 单个空格分隔的三段，多了/少了都不行（与 Go net/http 一致）
            "GET /public /../admin HTTP/1.1",
            "GET  /public HTTP/1.1",
            "GET /public HTTP/1.1 extra",
            "GET /public",
            "/public HTTP/1.1",
            "GET  HTTP/1.1",
            "GET /public HTTP/1.1 ",
        ] {
            let err = HeadParts::parse(&lines(&[bad])).unwrap_err();
            assert!(
                !err.to_string().is_empty(),
                "非法起始行 {bad:?} 必须被拒绝且给出原因"
            );
        }

        // 对照：合法请求行原样通过，规范化后 start_token 与 to_bytes 一致。
        let ok = HeadParts::parse(&lines(&[
            "GET /public/hello?x=../admin HTTP/1.1",
            "Host: a.example.com",
        ]))
        .unwrap();
        assert_eq!(ok.start_token(0), Some("GET"));
        assert_eq!(ok.start_token(1), Some("/public/hello?x=../admin"));
        assert_eq!(ok.start_token(2), Some("HTTP/1.1"));
        let bytes = String::from_utf8(ok.to_bytes()).unwrap();
        assert!(
            bytes.starts_with("GET /public/hello?x=../admin HTTP/1.1\r\n"),
            "起始行必须保持与 start_token 相同的目标：{bytes:?}"
        );
    }

    /// Round 21 残留（v18-http-target）：`start_token` 曾用 Unicode
    /// `split_whitespace()`，而 `canonical_start_line` 只按 ASCII 空格分段。
    /// U+00A0/U+2003/U+2028/U+3000 等 Unicode `White_Space` 因此会把
    /// 守卫/路由看到的路径截成 `/public`，`to_bytes()` 却原样转发带
    /// `/../admin` 的完整目标。`start_token` 只按 ASCII 空白切分后，
    /// 非 ASCII 空白留在目标里，两侧看到的是同一串字节。
    #[test]
    fn 非_ascii_空白不能把请求目标拆成多个_start_token() {
        for ws in [
            '\u{00A0}', '\u{0085}', '\u{2003}', '\u{2028}', '\u{202F}', '\u{3000}',
        ] {
            let target = format!("/public{ws}/../admin");
            let line = format!("GET {target} HTTP/1.1");
            let h = HeadParts::parse(&lines(&[line.as_str(), "Host: a.example.com"]))
                .unwrap_or_else(|e| panic!("含 U+{:04X} 的合法目标不应被拒：{e}", ws as u32));

            assert_eq!(
                h.start_token(0),
                Some("GET"),
                "U+{:04X} 不应影响方法 token",
                ws as u32
            );
            assert_eq!(
                h.start_token(1),
                Some(target.as_str()),
                "U+{:04X} 必须留在目标里，守卫才能看到 `..` 段",
                ws as u32
            );
            assert_eq!(
                h.start_token(2),
                Some("HTTP/1.1"),
                "U+{:04X} 不应吞掉版本 token",
                ws as u32
            );
            assert_eq!(h.start_token(3), None);

            // 与真正转发出去的起始行逐字节一致：目标不能被截断、重写或规范化。
            let bytes = String::from_utf8(h.to_bytes()).unwrap();
            assert!(
                bytes.starts_with(&format!("GET {target} HTTP/1.1\r\n")),
                "U+{:04X}：起始行必须原样转发完整目标：{bytes:?}",
                ws as u32
            );
        }
    }

    /// 从 `read_head_raw` 的切行方式出发的回归：
    /// 裸 LF 不会切开起始行；解析必须拒绝，而不是留下一个"路由看到 /public、
    /// 转发出去是 /public/../admin"的起始行。
    #[tokio::test]
    async fn 裸_lf_目标经_read_head_后仍被拒绝() {
        let (mut a, b) = duplex(256);
        a.write_all(b"GET /public\n/../admin HTTP/1.1\r\nHost: x\r\n\r\n")
            .await
            .unwrap();
        let mut io = HttpIo::new(b);
        let lines = io.read_head().await.unwrap().unwrap();
        assert_eq!(lines.len(), 2, "裸 LF 不是行分隔符：{lines:?}");
        assert!(lines[0].contains('\n'), "{lines:?}");
        assert!(
            HeadParts::parse(&lines).is_err(),
            "带裸 LF 的起始行必须被拒绝，否则路由/转发会各看一半"
        );
    }

    /// 嵌入的 CRLF 按 `read_head_raw` 的切行规则会拆成两行：第一行缺版本，
    /// 必须拒绝；不能拿第一行去路由。
    #[test]
    fn 目标里的_crlf_被拆成两行后也必须被拒() {
        let split = lines(&["GET /public", "/../admin HTTP/1.1", "Host: x"]);
        assert!(HeadParts::parse(&split).is_err());
    }

    /// 头字段行里的裸 CR/LF/NUL 同样必须拒绝：旧行为是校验看到带 LF 的值、
    /// 转发时又删掉 LF，两个值不一致。
    #[test]
    fn 头字段行里的裸_cr_lf_必须被拒() {
        for bad in [
            "X-Note: a\nb",
            "X-Note: a\rb",
            "X-Note: a\0b",
            "X-Note: a\r\nX-Injected: 1",
        ] {
            assert!(
                HeadParts::parse(&lines(&["GET / HTTP/1.1", bad])).is_err(),
                "含裸 CR/LF/NUL 的头字段行必须被拒：{bad:?}"
            );
        }
        // 正常值（含 HTAB）不受影响
        let ok = HeadParts::parse(&lines(&["GET / HTTP/1.1", "X-Note: a\tb"])).unwrap();
        assert_eq!(ok.get("x-note"), Some("a\tb"));
    }

    /// 响应状态行允许 reason-phrase 带空格，原样保留；请求行严格三段。
    #[test]
    fn 状态行原样保留_请求行的绝对形式与星号形式合法() {
        let resp =
            HeadParts::parse(&lines(&["HTTP/1.1 404 Not Found", "Content-Length: 0"])).unwrap();
        assert_eq!(resp.start_line, "HTTP/1.1 404 Not Found");
        assert_eq!(
            String::from_utf8(resp.to_bytes()).unwrap(),
            "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n"
        );
        let no_reason = HeadParts::parse(&lines(&["HTTP/1.1 204"])).unwrap();
        assert_eq!(no_reason.start_line, "HTTP/1.1 204");

        // 代理模式绝对形式、OPTIONS *、CONNECT authority 都是合法目标。
        for line in [
            "GET http://a.example.com/public?x=1 HTTP/1.1",
            "OPTIONS * HTTP/1.1",
            "CONNECT a.example.com:443 HTTP/1.1",
        ] {
            assert!(
                HeadParts::parse(&lines(&[line])).is_ok(),
                "合法请求行不应被误拒：{line:?}"
            );
        }
    }

    // ------------------------------------------------------------------
    // H2：重复 Content-Length / 同名头去重
    // ------------------------------------------------------------------

    /// `get_all` / `count` 必须能看到**全部**同名头 —— 这是 H2 的地基。
    ///
    /// `get()` 只看第一个，而 `to_bytes()` 会把所有同名头都写出去。
    /// 如果只有 `get()`，"读一个、写两个"的走私面就无法被检测。
    #[test]
    fn 同名头必须能被完整枚举() {
        let h = HeadParts::parse(&lines(&[
            "POST / HTTP/1.1",
            "Content-Length: 5",
            "Content-Length: 6",
            "X-Other: 1",
        ]))
        .unwrap();

        assert_eq!(h.get("content-length"), Some("5"), "get 只返回第一个");
        assert_eq!(h.get_all("content-length"), vec!["5", "6"]);
        assert_eq!(h.count("content-length"), 2);
        assert_eq!(h.count("CONTENT-LENGTH"), 2, "大小写不敏感");
        assert_eq!(h.count("x-missing"), 0);

        // 序列化时两个都会出去 —— 这正是必须在上游拦住的理由
        let bytes = String::from_utf8(h.to_bytes()).unwrap();
        assert_eq!(
            bytes.matches("Content-Length").count(),
            2,
            "to_bytes 会写出全部同名头"
        );
    }

    /// 严格解析 Content-Length。
    #[test]
    fn content_length_严格解析() {
        let p = |v: &[&str]| HeadParts::parse(&lines(v)).unwrap();

        // 正常
        assert_eq!(
            p(&["POST / HTTP/1.1", "Content-Length: 0"])
                .content_length_strict()
                .unwrap(),
            0
        );
        assert_eq!(
            p(&["POST / HTTP/1.1", "Content-Length: 42"])
                .content_length_strict()
                .unwrap(),
            42
        );
        assert_eq!(
            p(&["POST / HTTP/1.1", "Content-Length:  7  "])
                .content_length_strict()
                .unwrap(),
            7
        );
        // 没有这个头 ⇒ 0
        assert_eq!(p(&["POST / HTTP/1.1"]).content_length_strict().unwrap(), 0);

        // 重复 —— 哪怕值相同也拒绝（CL.CL 走私面）
        let dup_same = p(&["POST / HTTP/1.1", "Content-Length: 5", "Content-Length: 5"]);
        assert!(
            dup_same.content_length_strict().is_err(),
            "重复且值相同也要拒绝"
        );
        let dup_diff = p(&["POST / HTTP/1.1", "Content-Length: 5", "Content-Length: 6"]);
        let e = dup_diff.content_length_strict().unwrap_err().to_string();
        assert!(e.contains("重复"), "{e}");

        // 带符号 / 非数字 —— 旧实现 `unwrap_or(0)` 会静默当成 0
        for bad in ["+5", "-1", "abc", "5x", "", "0x10", "1 2"] {
            let h = p(&["POST / HTTP/1.1", &format!("Content-Length: {bad}")]);
            assert!(
                h.content_length_strict().is_err(),
                "Content-Length: {bad:?} 必须被拒绝，而不是当成 0"
            );
        }

        // 溢出
        let huge = p(&[
            "POST / HTTP/1.1",
            "Content-Length: 99999999999999999999999999",
        ]);
        assert!(huge.content_length_strict().is_err());
    }

    /// H2 第三层：转发前同名头去重（纵深防御）。
    #[test]
    fn 转发前同名头去重() {
        let mut h = HeadParts::parse(&lines(&[
            "POST / HTTP/1.1",
            "X-Dup: a",
            "X-Dup: b",
            "x-dup: c",
            "Content-Length: 1",
            "Content-Length: 2",
            "Set-Cookie: s1=1",
            "Set-Cookie: s2=2",
        ]))
        .unwrap();

        let dropped = h.dedup_headers();
        assert_eq!(dropped, 3, "X-Dup 两个 + Content-Length 一个应被丢掉");

        // 普通头只留第一个
        assert_eq!(h.get_all("x-dup"), vec!["a"]);
        assert_eq!(h.count("content-length"), 1);
        // set-cookie 必须逐个保留（合并会破坏语义）
        assert_eq!(
            h.get_all("set-cookie"),
            vec!["s1=1", "s2=2"],
            "set-cookie 不能去重"
        );
    }

    #[test]
    fn keep_alive_的判定() {
        let ka = |v: &[&str]| HeadParts::parse(&lines(v)).unwrap();
        assert!(wants_keep_alive(&ka(&["GET / HTTP/1.1"])));
        assert!(!wants_keep_alive(&ka(&[
            "GET / HTTP/1.1",
            "Connection: close"
        ])));
        // 1.0 默认不复用
        assert!(!wants_keep_alive(&ka(&["GET / HTTP/1.0"])));
        assert!(wants_keep_alive(&ka(&[
            "GET / HTTP/1.0",
            "Connection: keep-alive"
        ])));
        // 大小写与逗号列表都要认
        assert!(!wants_keep_alive(&ka(&[
            "GET / HTTP/1.1",
            "Connection: TE, CLOSE"
        ])));
        // 请求目标（query）里出现 `HTTP/1.0` 不改变版本判定：与 Go 按 Proto 判定一致。
        assert!(wants_keep_alive(&ka(&["GET /x?v=HTTP/1.0 HTTP/1.1"])));
        // 响应侧仍按状态行版本判定。
        assert!(!wants_keep_alive(&ka(&["HTTP/1.0 200 OK"])));
        assert!(wants_keep_alive(&ka(&[
            "HTTP/1.0 200 OK",
            "Connection: keep-alive"
        ])));
    }

    #[test]
    fn 无正文的状态码不能当有正文读() {
        let p = |s: &str| HeadParts::parse(&lines(&[s])).unwrap();
        assert!(has_no_body(&p("HTTP/1.1 100 Continue")));
        assert!(has_no_body(&p("HTTP/1.1 204 No Content")));
        assert!(has_no_body(&p("HTTP/1.1 304 Not Modified")));
        assert!(!has_no_body(&p("HTTP/1.1 200 OK")));
        // 请求行不该被误判成响应
        assert!(!has_no_body(&p("GET / HTTP/1.1")));
    }

    #[test]
    fn 体长与_chunked_的识别() {
        let p = HeadParts::parse(&lines(&[
            "POST / HTTP/1.1",
            "Content-Length: 12",
            "Transfer-Encoding: chunked",
        ]))
        .unwrap();
        assert_eq!(body_length(&p), Some(12));
        assert!(is_chunked(&p));
        assert_eq!(
            body_length(&HeadParts::parse(&lines(&["GET / HTTP/1.1"])).unwrap()),
            None
        );
    }

    #[tokio::test]
    async fn read_head_在空行处收手() {
        let (mut a, b) = duplex(256);
        a.write_all(b"GET / HTTP/1.1\r\nHost: x\r\n\r\nBODY")
            .await
            .unwrap();
        let mut io = HttpIo::new(b);
        let head = io.read_head().await.unwrap().unwrap();
        assert_eq!(head, lines(&["GET / HTTP/1.1", "Host: x"]));
        // 空行之后的字节必须留在缓冲里，不能被吃掉
        assert_eq!(io.available(), 4);
        assert_eq!(io.take(4), b"BODY".to_vec());
    }

    #[tokio::test]
    async fn read_head_对端直接关闭返回_none() {
        let (a, b) = duplex(64);
        drop(a);
        let mut io = HttpIo::new(b);
        assert!(io.read_head().await.unwrap().is_none());
    }

    /// 配套：`watch_closed` 要能识别 EOF，
    /// 且**读到的字节不会丢**（存进缓冲，后续照常消费）。
    ///
    /// 语义补一条：**缓冲里还有数据时返回 `Ok(false)`** ——
    /// 不读就无法观测 EOF，硬读又会把字节藏进缓冲。调用方契约是
    /// "先看 `available()`、有数据就先消费"，`wait_upstream` 已按此写。
    ///
    /// 这一调用必须**立刻**返回：老实现（无条件 `read`）在缓冲非空时仍会去读，
    /// 而对端此时沉默 ⇒ 永久挂起。用 `timeout` 兜住，让这种回退**快速失败**
    /// 而不是把整个测试进程挂死（挂死看起来只是"CI 超时"，查不出原因）。
    #[tokio::test]
    async fn watch_closed_识别_eof_且不丢字节() {
        let (mut a, b) = duplex(64);
        let mut io = HttpIo::new(b);
        // 先来一段数据：不能算"关闭"，且字节要留在缓冲里
        a.write_all(b"hello").await.unwrap();
        assert!(!io.watch_closed().await.unwrap(), "收到数据不算关闭");
        let again = tokio::time::timeout(Duration::from_millis(500), io.watch_closed()).await;
        assert!(
            again.is_ok(),
            "缓冲非空时必须立刻返回 false，不许再去 read（会永久挂起）"
        );
        assert!(!again.unwrap().unwrap(), "缓冲非空时保守返回 false");
        assert_eq!(io.available(), 5, "返回 false 不能顺手把字节消费掉");
        assert_eq!(
            io.read_n(5).await.unwrap(),
            b"hello".to_vec(),
            "之前读到的 5 字节一个都不能少"
        );
        // 对端关闭：必须识别为关闭
        drop(a);
        assert!(io.watch_closed().await.unwrap(), "EOF 必须被识别");
    }

    /// `watch_closed` 被 `select!` 取消后，字节必须还在。
    ///
    /// 锁住的不变式：读取结果落在 **`self.buf`**（`read_buf`）而不是某个局部
    /// 数组里，所以 future 被 drop 不会带走数据。
    ///
    /// 如实标注这条测试的边界：它**证明不了**那个 Linux 竞态已经消失
    /// —— 那是时序相关的，Windows 上 21/21 都复现不出来。这里能做的是
    /// "取消一次 → 字节一个不少 → 之后再读还能读全"这条确定性检查；
    /// 真正盯住 Linux 的闸门是 CI 上 `http2*` / `https2*` 用例连跑，
    /// 以及同一文件里的 `wait_upstream_不许忙等`（防第三次忙等回滚）。
    #[tokio::test]
    async fn watch_closed_被取消时不丢字节() {
        let (mut a, b) = duplex(4096);
        let mut io = HttpIo::new(b);

        // 第一阶段：对端还没发数据，watch_closed 必然挂起；这里把它取消掉。
        {
            let fut = io.watch_closed();
            tokio::pin!(fut);
            tokio::select! {
                r = &mut fut => panic!("对端沉默时 watch_closed 不该就绪：{r:?}"),
                _ = tokio::task::yield_now() => {}
            }
        }
        assert_eq!(io.available(), 0, "取消之后缓冲里不该凭空多出字节");

        // 第二阶段：数据到了，照常读全 —— 一个字节都不能少。
        a.write_all(b"hello").await.unwrap();
        assert_eq!(
            io.read_n(5).await.unwrap(),
            b"hello".to_vec(),
            "取消过一次 watch_closed 之后，后续读取仍然必须拿到完整字节"
        );

        // 第三阶段：再来一轮"数据在途 + 与另一支一起 select"，模拟管道化请求。
        a.write_all(b"world").await.unwrap();
        for _ in 0..64 {
            tokio::select! {
                _ = io.watch_closed() => {}
                _ = tokio::task::yield_now() => {}
            }
            if io.available() > 0 {
                break;
            }
        }
        assert_eq!(
            io.take_buffered(),
            b"world".to_vec(),
            "watch_closed 被取消时不能吃掉字节"
        );
    }

    #[tokio::test]
    async fn chunked_原样保留分块与_trailer() {
        let (mut a, b) = duplex(256);
        let raw = b"4;ext=1\r\nWiki\r\n5\r\npedia\r\n0\r\nX-T: 1\r\n\r\n";
        a.write_all(raw).await.unwrap();
        let mut io = HttpIo::new(b);
        assert_eq!(io.read_chunked().await.unwrap(), raw.to_vec());
    }

    /// chunk 长度大到能让 `len + size` **算术回绕**时，
    /// ACL 必须照常拒绝（而不是因为回绕成小值而"通过"）。
    ///
    /// release profile 没开 `overflow-checks`，裸 `+` 会静默回绕 ——
    /// 这是本轮审计抓到的真实缺陷（虽然下游 `read_n` 还有一道 ACL 兜着）。
    #[tokio::test]
    async fn chunked_长度回绕不能绕过体积上限() {
        // 先塞入接近 MAX_BODY 的数据不现实（32 MiB），所以直接用一个
        // "只要发生回绕就必然变成小值"的巨大 chunk 长度来验判据本身。
        // usize::MAX 会让 out.len() + size 回绕成 out.len() - 1（小值），
        // 于是旧代码会放行。
        let (mut a, b) = duplex(1024);
        let huge = format!("{:x}", usize::MAX);
        a.write_all(format!("{huge}\r\n").as_bytes()).await.unwrap();
        let mut io = HttpIo::new(b);
        let r = io.read_chunked().await;
        assert!(
            r.is_err(),
            "usize::MAX 的 chunk 长度必须被拒绝，实际拿到 {:?}",
            r.map(|v| v.len())
        );
    }

    #[tokio::test]
    async fn with_prefill_不会丢掉握手后残留的字节() {
        let (mut a, b) = duplex(256);
        a.write_all(b"Host: x\r\n\r\n").await.unwrap();
        let mut io = HttpIo::with_prefill(b, b"GET / HTTP/1.1\r\n".to_vec());
        let head = io.read_head().await.unwrap().unwrap();
        assert_eq!(head, lines(&["GET / HTTP/1.1", "Host: x"]));
    }

    #[tokio::test]
    async fn relay_body_按_content_length_精确搬运() {
        let (mut a, b) = duplex(256);
        a.write_all(b"hello worldNEXT").await.unwrap();
        let (mut out, mut sink) = duplex(256);
        let head = HeadParts::parse(&lines(&["POST / HTTP/1.1", "Content-Length: 11"])).unwrap();
        let mut up = HttpIo::new(b);
        relay_body(&mut up, &mut sink, &head).await.unwrap();
        drop(sink);
        let mut got = Vec::new();
        out.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, b"hello world".to_vec(), "不能多搬 NEXT");
    }

    #[test]
    fn take_into_复用缓冲并精确搬运() {
        let mut io = HttpIo::with_prefill(tokio::io::empty(), b"abcdef".to_vec());
        let mut out: Vec<u8> = Vec::with_capacity(8);
        let cap = out.capacity();
        io.take_into(2, &mut out);
        assert_eq!(out, b"ab");
        assert_eq!(out.capacity(), cap, "取数不能重新分配 out");
        io.take_into(3, &mut out);
        assert_eq!(out, b"cde");
        assert_eq!(out.capacity(), cap, "第二次取数仍复用同一块缓冲");
        assert_eq!(io.available(), 1);
        io.take_into(1, &mut out);
        assert_eq!(out, b"f");
        assert_eq!(io.available(), 0);
        // n=0 也要把 out 清空（中继不会用空块，但语义要一致）
        out.extend_from_slice(b"junk");
        io.take_into(0, &mut out);
        assert!(out.is_empty());
        assert_eq!(out.capacity(), cap);
    }

    #[tokio::test]
    async fn read_line_into_复用缓冲且与_read_line_同口径() {
        let raw = b"first\r\nsecond;ext=1\r\nbad\xffline\r\n";
        let mut io = HttpIo::with_prefill(tokio::io::empty(), raw.to_vec());
        let mut line = Vec::with_capacity(32);
        let cap = line.capacity();
        io.read_line_into(&mut line).await.unwrap();
        assert_eq!(line, b"first");
        assert_eq!(line.capacity(), cap);
        io.read_line_into(&mut line).await.unwrap();
        assert_eq!(line, b"second;ext=1");
        assert_eq!(line.capacity(), cap);
        io.read_line_into(&mut line).await.unwrap();
        assert_eq!(String::from_utf8_lossy(&line), "bad\u{fffd}line");

        // 旧 API 必须与 read_line_into 同口径（非法 UTF-8 同样按 lossy 替换），
        // 流式中继写出的分块行才与旧实现逐字节一致。
        let mut legacy = HttpIo::with_prefill(tokio::io::empty(), raw.to_vec());
        assert_eq!(legacy.read_line().await.unwrap(), "first");
        assert_eq!(legacy.read_line().await.unwrap(), "second;ext=1");
        assert_eq!(legacy.read_line().await.unwrap(), "bad\u{fffd}line");
    }

    /// Round 23 性能回归：定长中继必须逐块复用同一块 scratch（旧实现每块
    /// `take()` 都 `to_vec()` 分配一次），同时保持只取 n 字节、不吞后续数据。
    #[tokio::test]
    async fn relay_fixed_精确搬运并保留缓冲里的后续字节() {
        let expected: Vec<u8> = (0..200_000).map(|i| (i % 251) as u8).collect();
        let mut input = expected.clone();
        input.extend_from_slice(b"NEXT");
        let mut up = HttpIo::with_prefill(tokio::io::empty(), input);
        let (mut out, mut sink) = duplex(256 * 1024);
        relay_fixed(&mut up, &mut sink, expected.len())
            .await
            .unwrap();
        drop(sink);
        let mut got = Vec::new();
        out.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, expected, "跨多个 64 KiB 块的内容必须逐字节一致");
        assert_eq!(
            up.available(),
            4,
            "只能取走 n 字节，后续请求/响应留在缓冲里"
        );
        assert_eq!(up.take(4), b"NEXT".to_vec());
    }

    #[tokio::test]
    async fn relay_fixed_上游提前结束报错() {
        let mut up = HttpIo::with_prefill(tokio::io::empty(), b"0123456789".to_vec());
        let mut sink = tokio::io::sink();
        let e = relay_fixed(&mut up, &mut sink, 11)
            .await
            .unwrap_err()
            .to_string();
        assert!(e.contains("还差 1 字节"), "{e}");
    }

    /// 固定长度也必须逐块 flush：SSE 等持续推送的响应不能等整条搬完才让
    /// 下游看见（与 chunked 的 flush 测试对称）。
    #[tokio::test]
    async fn relay_fixed_逐块_flush() {
        use tokio::io::BufWriter;
        use tokio::sync::oneshot;

        let (mut src, rd) = duplex(64 * 1024);
        let (mut out, wr) = duplex(64 * 1024);
        let (release_tx, release_rx) = oneshot::channel::<()>();

        let producer = tokio::spawn(async move {
            src.write_all(b"abcd").await.unwrap();
            release_rx.await.unwrap();
            src.write_all(b"efgh").await.unwrap();
        });
        let relay = tokio::spawn(async move {
            let mut up = HttpIo::new(rd);
            let mut down = BufWriter::with_capacity(64 * 1024, wr);
            relay_fixed(&mut up, &mut down, 8).await.unwrap();
            down.flush().await.unwrap();
        });

        let mut got = Vec::new();
        let mut buf = [0u8; 16];
        while got.len() < 4 {
            let n = tokio::time::timeout(Duration::from_secs(1), out.read(&mut buf))
                .await
                .expect("固定长度流也必须每块 flush，不能等整条搬完")
                .unwrap();
            assert!(n > 0, "下游提前 EOF");
            got.extend_from_slice(&buf[..n]);
        }
        assert_eq!(got, b"abcd".to_vec());

        release_tx.send(()).unwrap();
        let mut rest = Vec::new();
        tokio::time::timeout(Duration::from_secs(2), out.read_to_end(&mut rest))
            .await
            .expect("剩余定长字节必须继续转发")
            .unwrap();
        assert_eq!(rest, b"efgh".to_vec());
        producer.await.unwrap();
        relay.await.unwrap();
    }

    #[tokio::test]
    async fn relay_chunked_stream_原样保留扩展与_trailer() {
        let raw: &[u8] = b"5;ext=1\r\nhello\r\n6\r\n world\r\n0\r\nX-T: 1\r\n\r\n";
        let mut up = HttpIo::with_prefill(tokio::io::empty(), raw.to_vec());
        let (mut out, mut sink) = duplex(1024);
        relay_chunked_stream(&mut up, &mut sink).await.unwrap();
        drop(sink);
        let mut got = Vec::new();
        out.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, raw.to_vec());
    }

    #[tokio::test]
    async fn relay_body_无长度响应按_eof_搬完() {
        let (mut a, b) = duplex(1024);
        a.write_all(b"chunk-one-chunk-two").await.unwrap();
        drop(a);
        let (mut out, mut sink) = duplex(1024);
        let head = HeadParts::parse(&lines(&["HTTP/1.0 200 OK"])).unwrap();
        let mut up = HttpIo::new(b);
        relay_body(&mut up, &mut sink, &head).await.unwrap();
        drop(sink);
        let mut got = Vec::new();
        out.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, b"chunk-one-chunk-two".to_vec());
    }

    /// 微基准（默认忽略）：定长中继旧形状（每块 `take()` → `to_vec()`）与
    /// 直接借用内部缓冲的 `relay_fixed` 对比。
    ///
    /// 运行：
    /// `cargo test -p frpx-common --release --lib 微基准_定长中继 -- --ignored --nocapture`
    #[test]
    #[ignore = "perf microbench：需 --release --ignored --nocapture"]
    fn 微基准_定长中继_scratch_与_take() {
        use std::hint::black_box;
        use std::time::Instant;

        const BODY: usize = 32 * 1024 * 1024;
        const ROUNDS: usize = 8;

        // 模拟真实流：每次 `fill()` 最多给 16 KiB（与 `HttpIo::fill` 的预留一致），
        // 避免 `with_prefill` 塞进 32 MiB 后 `compact()` 在每次 take 后大段
        // `drain`（那是另一条路径的既有行为，会淹没本微基准要看的差异）。
        struct ChunkReader<'a> {
            data: &'a [u8],
            pos: usize,
        }
        impl AsyncRead for ChunkReader<'_> {
            fn poll_read(
                mut self: std::pin::Pin<&mut Self>,
                _cx: &mut std::task::Context<'_>,
                buf: &mut tokio::io::ReadBuf<'_>,
            ) -> std::task::Poll<std::io::Result<()>> {
                let remain = &self.data[self.pos..];
                let n = remain.len().min(16 * 1024).min(buf.remaining());
                buf.put_slice(&remain[..n]);
                self.pos += n;
                std::task::Poll::Ready(Ok(()))
            }
        }

        // 读取每个字节并累加的 sink，防止优化器把「写进缓冲又没人读」的
        // 拷贝消掉；两臂用同一个 sink，成本一致。
        struct SumSink(u64);
        impl AsyncWrite for SumSink {
            fn poll_write(
                mut self: std::pin::Pin<&mut Self>,
                _cx: &mut std::task::Context<'_>,
                buf: &[u8],
            ) -> std::task::Poll<std::io::Result<usize>> {
                let mut sum = self.0;
                for &b in buf {
                    sum = sum.wrapping_add(b as u64);
                }
                self.0 = sum;
                std::task::Poll::Ready(Ok(buf.len()))
            }

            fn poll_flush(
                self: std::pin::Pin<&mut Self>,
                _cx: &mut std::task::Context<'_>,
            ) -> std::task::Poll<std::io::Result<()>> {
                std::task::Poll::Ready(Ok(()))
            }

            fn poll_shutdown(
                self: std::pin::Pin<&mut Self>,
                _cx: &mut std::task::Context<'_>,
            ) -> std::task::Poll<std::io::Result<()>> {
                std::task::Poll::Ready(Ok(()))
            }
        }

        let body = vec![0xA5u8; BODY];
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("build current-thread runtime");

        // 旧形状：每 64 KiB `take()` 分配一块 Vec。
        let mut legacy_total = Duration::ZERO;
        let mut legacy_sum = 0u64;
        for _ in 0..ROUNDS {
            let mut up = HttpIo::new(ChunkReader {
                data: &body,
                pos: 0,
            });
            let mut sink = SumSink(0);
            let t = Instant::now();
            rt.block_on(async {
                let mut remaining = BODY;
                while remaining > 0 {
                    let want = remaining.min(64 * 1024);
                    if up.available() == 0 {
                        assert_ne!(up.fill().await.unwrap(), 0);
                    }
                    let take = up.available().min(want);
                    let chunk = up.take(take);
                    sink.write_all(&chunk).await.unwrap();
                    sink.flush().await.unwrap();
                    remaining -= chunk.len();
                }
            });
            legacy_total += t.elapsed();
            legacy_sum = black_box(legacy_sum ^ sink.0);
        }

        // 新形状：`relay_fixed` 直接借用内部缓冲，整条零分配零额外拷贝。
        let mut scratch_total = Duration::ZERO;
        let mut scratch_sum = 0u64;
        for _ in 0..ROUNDS {
            let mut up = HttpIo::new(ChunkReader {
                data: &body,
                pos: 0,
            });
            let mut sink = SumSink(0);
            let t = Instant::now();
            rt.block_on(relay_fixed(&mut up, &mut sink, BODY)).unwrap();
            scratch_total += t.elapsed();
            scratch_sum = black_box(scratch_sum ^ sink.0);
        }
        assert_eq!(legacy_sum, scratch_sum, "两臂必须搬运同样的字节");

        let bytes = (BODY * ROUNDS) as f64;
        let chunks_per_round = BODY.div_ceil(16 * 1024);
        eprintln!(
            "legacy take (Vec per 16 KiB chunk): {legacy_total:?} ({:.1} MiB/s, {} allocs)",
            bytes / legacy_total.as_secs_f64() / (1024.0 * 1024.0),
            ROUNDS * chunks_per_round
        );
        eprintln!(
            "borrowed write (zero-alloc):       {scratch_total:?} ({:.1} MiB/s, {} allocs)",
            bytes / scratch_total.as_secs_f64() / (1024.0 * 1024.0),
            0
        );
    }

    #[tokio::test]
    async fn relay_body_遇到_204_一个字节都不读() {
        let (mut a, b) = duplex(256);
        a.write_all(b"garbage").await.unwrap();
        let (mut out, mut sink) = duplex(256);
        let head = HeadParts::parse(&lines(&["HTTP/1.1 204 No Content"])).unwrap();
        let mut up = HttpIo::new(b);
        relay_body(&mut up, &mut sink, &head).await.unwrap();
        drop(sink);
        let mut got = Vec::new();
        out.read_to_end(&mut got).await.unwrap();
        assert!(got.is_empty(), "204 不能有正文");
        // 关键：后面的字节必须**原封不动留在流里** —— 当成正文读走会让整个连接错位，
        // 表现是"204 之后的下一条响应神秘消失"，极难排查。
        let mut rest = [0u8; 7];
        up.stream.read_exact(&mut rest).await.unwrap();
        assert_eq!(&rest, b"garbage");
    }

    /// 流式 chunked 必须**每块 flush**：下游是 `BufWriter` 时，第一块不能
    /// 被缓冲到整条响应结束才送到客户端（SSE 首字节延迟的根因）。
    #[tokio::test]
    async fn relay_chunked_stream_逐块_flush() {
        use tokio::io::BufWriter;
        use tokio::sync::oneshot;

        let (mut src, rd) = duplex(64 * 1024);
        let (mut out, wr) = duplex(64 * 1024);
        let (release_tx, release_rx) = oneshot::channel::<()>();

        let producer = tokio::spawn(async move {
            src.write_all(b"4\r\nWiki\r\n").await.unwrap();
            // 等测试从下游读到第一块之后，才发剩余部分 —— 如果 relay 把第一块
            // 留在 BufWriter 里没 flush，下面的读取就会超时。
            release_rx.await.unwrap();
            src.write_all(b"5\r\npedia\r\n0\r\n\r\n").await.unwrap();
        });
        let relay = tokio::spawn(async move {
            let mut up = HttpIo::new(rd);
            let mut down = BufWriter::with_capacity(64 * 1024, wr);
            relay_chunked_stream(&mut up, &mut down).await.unwrap();
            down.flush().await.unwrap();
        });

        let mut got = Vec::new();
        let mut buf = [0u8; 64];
        while got.len() < b"4\r\nWiki\r\n".len() {
            let n = tokio::time::timeout(Duration::from_secs(1), out.read(&mut buf))
                .await
                .expect("第一块必须在上游发完整个响应之前就被 flush 出来")
                .unwrap();
            assert!(n > 0, "下游提前 EOF");
            got.extend_from_slice(&buf[..n]);
        }
        assert_eq!(got, b"4\r\nWiki\r\n".to_vec());

        release_tx.send(()).unwrap();
        let mut rest = Vec::new();
        tokio::time::timeout(Duration::from_secs(2), out.read_to_end(&mut rest))
            .await
            .expect("剩余分块必须继续转发")
            .unwrap();
        assert_eq!(rest, b"5\r\npedia\r\n0\r\n\r\n".to_vec());
        producer.await.unwrap();
        relay.await.unwrap();
    }

    /// 流式 chunked **不受 `MAX_BODY`（32 MiB）限制**：33 MiB 的响应/请求
    /// 不攒整条报文，按 64 KiB 一块搬完即可。
    #[tokio::test]
    async fn relay_chunked_stream_超过_32mib_也照常流式转发() {
        let (mut src, rd) = duplex(64 * 1024);
        let producer = tokio::spawn(async move {
            let chunk = vec![b'x'; 1024 * 1024];
            for _ in 0..33 {
                src.write_all(b"100000\r\n").await.unwrap();
                src.write_all(&chunk).await.unwrap();
                src.write_all(b"\r\n").await.unwrap();
            }
            src.write_all(b"0\r\n\r\n").await.unwrap();
        });
        let mut up = HttpIo::new(rd);
        let mut sink = tokio::io::sink();
        let result = tokio::time::timeout(
            Duration::from_secs(30),
            relay_chunked_stream(&mut up, &mut sink),
        )
        .await
        .expect("33 MiB chunked 流式转发不能挂住");
        result.expect("流式 chunked 不应被 32 MiB 上限拒绝");
        producer.await.unwrap();
    }

    /// **响应侧也要做 framing 校验**。
    ///
    /// # 原先的洞
    ///
    /// 请求侧早有 `validate_request_framing`（TE+CL / 重复 CL / 不支持的 TE
    /// 三项全 400），而**响应侧一项都没有** —— 内网服务回什么就转发什么。
    /// 实测（D 组 `d2_resp_framing.py`）：重复 CL、CL+TE、`xchunked` 全部原样透传。
    ///
    /// # 为什么必须失败关闭
    ///
    /// 响应侧的 framing 分歧同样会让下游**去同步**：
    /// 不同实现取不同的响应边界 ⇒ 一个访客读到另一个访客的响应（跨用户投毒）。
    /// 与请求侧采取同一策略：**拒绝**，而不是猜。
    #[test]
    fn 响应侧_framing_校验必须与请求侧同样严格() {
        let resp = |v: &[&str]| HeadParts::parse(&lines(v)).expect("合法响应头");
        let normalized = |v: &[&str]| {
            let mut h = resp(v);
            validate_response_framing(&h).expect("应放行");
            strip_hop_by_hop(&mut h);
            h
        };

        // ---- 必须**拒绝**的形态 ----
        // ① 取值不同的重复 Content-Length：Go `fixLength` 也拒绝（400/404）
        assert!(
            validate_response_framing(&resp(&[
                "HTTP/1.1 200 OK",
                "Content-Length: 5",
                "Content-Length: 6"
            ]))
            .is_err(),
            "响应带重复 Content-Length 必须被拒绝（走私风险）"
        );
        // ② 非法 Content-Length（哪怕有 TE 覆盖，Go 也先校验 CL）
        assert!(
            validate_response_framing(&resp(&[
                "HTTP/1.1 200 OK",
                "Content-Length: abc",
                "Transfer-Encoding: chunked"
            ]))
            .is_err(),
            "非法 Content-Length（即使有 TE）必须被拒绝"
        );
        // ③ 不支持的 TE 形态：Go `parseTransferEncoding` 只接受唯一一个 `chunked`
        //    （`identity, chunked` 也不行；官方 v0.72.1 探针 404）
        for te in [
            "xchunked",
            "chunked, gzip",
            "chunked, chunked",
            "identity, chunked",
            "gzip, chunked",
        ] {
            assert!(
                validate_response_framing(&resp(&[
                    "HTTP/1.1 200 OK",
                    &format!("Transfer-Encoding: {te}")
                ]))
                .is_err(),
                "响应的 Transfer-Encoding: {te} 必须被拒绝"
            );
        }
        assert!(
            validate_response_framing(&resp(&[
                "HTTP/1.1 200 OK",
                "Transfer-Encoding: chunked",
                "Transfer-Encoding: chunked"
            ]))
            .is_err(),
            "两个 Transfer-Encoding 头（哪怕都是 chunked）也必须拒绝"
        );
        // TE 覆盖 CL，但重复的 CL 仍要相等：不同值同样 404（Go fixLength 先校验）
        assert!(
            validate_response_framing(&resp(&[
                "HTTP/1.1 200 OK",
                "Content-Length: 5",
                "Content-Length: 6",
                "Transfer-Encoding: chunked"
            ]))
            .is_err(),
            "TE+不同的重复 CL 必须拒绝"
        );

        // ---- 必须**放行**的形态（不能修得过头）----
        assert!(
            validate_response_framing(&resp(&["HTTP/1.1 200 OK", "Content-Length: 5"])).is_ok(),
            "普通的 Content-Length 响应必须放行"
        );
        assert!(
            validate_response_framing(&resp(&["HTTP/1.1 200 OK", "Transfer-Encoding: chunked"]))
                .is_ok(),
            "唯一 chunked 是 RFC 支持形态，必须放行"
        );
        // 官方接受 CL+TE：Go `fixLength` 在 chunked 分支删掉 CL；转发前必须也删掉。
        let h = normalized(&[
            "HTTP/1.1 200 OK",
            "Content-Length: 5",
            "Transfer-Encoding: chunked",
        ]);
        assert!(is_chunked(&h));
        assert!(
            h.get("content-length").is_none(),
            "TE 覆盖 CL：放行后必须删掉 Content-Length，否则下游看到两个 framing 头"
        );
        // 值相同的重复 CL：Go `fixLength` 会 dedup，转发时也只能剩一个。
        let h = normalized(&["HTTP/1.1 200 OK", "Content-Length: 5", "Content-Length: 5"]);
        assert_eq!(h.get_all("content-length"), vec!["5"]);
        // 无正文响应：1xx/204/304 不写 CL/TE；304 还去掉 Content-Type
        let h = normalized(&[
            "HTTP/1.1 204 No Content",
            "Content-Length: 0",
            "Content-Length: 0",
        ]);
        assert!(h.get("content-length").is_none());
        let h = normalized(&[
            "HTTP/1.1 304 Not Modified",
            "Content-Length: 9",
            "Content-Type: text/html",
        ]);
        assert!(h.get("content-length").is_none());
        assert!(h.get("content-type").is_none());
        // 204 无正文，重复的相同 CL 仍按 Go 口径放行（随后被 suppression 删掉）
        assert!(
            validate_response_framing(&resp(&[
                "HTTP/1.1 204 No Content",
                "Content-Length: 0",
                "Content-Length: 0"
            ]))
            .is_ok(),
            "204 无正文，重复的相同 CL 应放行"
        );
    }

    // -----------------------------------------------------------------------
    // 自动 gzip 解压（对齐 Go http.Transport）
    // -----------------------------------------------------------------------

    fn hex(s: &str) -> Vec<u8> {
        let b = s.as_bytes();
        assert_eq!(b.len() % 2, 0);
        (0..b.len() / 2)
            .map(|i| u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).unwrap())
            .collect()
    }

    /// 独立（逐 bit）实现的 CRC-32，避免测试与被测的查表实现互相背书。
    fn crc32_bitwise(data: &[u8]) -> u32 {
        let mut crc = 0xffff_ffffu32;
        for &b in data {
            crc ^= b as u32;
            for _ in 0..8 {
                crc = if crc & 1 != 0 {
                    0xedb8_8320 ^ (crc >> 1)
                } else {
                    crc >> 1
                };
            }
        }
        !crc
    }

    /// 用 legal 的 stored deflate 块构造 gzip（不限大小），用于测试大响应/分块边界。
    fn gzip_stored(plain: &[u8]) -> Vec<u8> {
        let mut out = vec![0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 0xff];
        let chunks: Vec<&[u8]> = if plain.is_empty() {
            vec![&[]]
        } else {
            plain.chunks(65535).collect()
        };
        for (i, chunk) in chunks.iter().enumerate() {
            out.push(if i + 1 == chunks.len() { 1 } else { 0 });
            let len = chunk.len() as u16;
            out.extend_from_slice(&len.to_le_bytes());
            out.extend_from_slice(&(!len).to_le_bytes());
            out.extend_from_slice(chunk);
        }
        out.extend_from_slice(&crc32_bitwise(plain).to_le_bytes());
        out.extend_from_slice(&(plain.len() as u32).to_le_bytes());
        out
    }

    fn dechunk(mut raw: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        loop {
            let e = raw.windows(2).position(|w| w == b"\r\n").unwrap();
            let size =
                usize::from_str_radix(std::str::from_utf8(&raw[..e]).unwrap().trim(), 16).unwrap();
            raw = &raw[e + 2..];
            if size == 0 {
                break;
            }
            out.extend_from_slice(&raw[..size]);
            assert_eq!(&raw[size..size + 2], b"\r\n");
            raw = &raw[size + 2..];
        }
        out
    }

    /// 逐字节喂入（头、deflate、trailer 全部跨 feed 边界）+ FEXTRA/FNAME/
    /// FCOMMENT/FHCRC + 多 member，都必须还原出原始明文。
    #[test]
    fn gzip_decoder_流式逐字节与可选头多member() {
        let simple = hex("1f8b080000000000020acb48cdc9c95748afca2ce00200397c63560b000000");
        let mut d = GzipDecoder::new();
        let mut out = Vec::new();
        for b in &simple {
            d.feed(std::slice::from_ref(b), &mut out).unwrap();
        }
        d.finish().unwrap();
        assert_eq!(out, b"hello gzip\n");

        let fancy = hex(
            "1f8b081e0000000000ff020065786e616d652e747874006120636f6d6d656e740070c6cb48cdc9c95748afca2ce00200397c63560b000000",
        );
        let mut d = GzipDecoder::new();
        let mut out = Vec::new();
        for b in &fancy {
            d.feed(std::slice::from_ref(b), &mut out).unwrap();
        }
        d.finish().unwrap();
        assert_eq!(out, b"hello gzip\n");

        let multi = hex(
            "1f8b080000000000020acb48cdc9c95748afca2ce00200397c63560b0000001f8b080000000000020a2b4e4dcecf4b51c84dcd4d4a2de2020036184b0e0e000000",
        );
        let mut d = GzipDecoder::new();
        let mut out = Vec::new();
        d.feed(&multi, &mut out).unwrap();
        d.finish().unwrap();
        assert_eq!(out, b"hello gzip\nsecond member\n");
    }

    #[test]
    fn gzip_decoder_拒绝截断_crc错_非法头() {
        let simple = hex("1f8b080000000000020acb48cdc9c95748afca2ce00200397c63560b000000");
        // 缺最后 2 字节（ISIZE 不完整）
        let mut d = GzipDecoder::new();
        let mut out = Vec::new();
        d.feed(&simple[..simple.len() - 2], &mut out).unwrap();
        assert!(d.finish().is_err(), "截断的 trailer 必须报错");

        // CRC 被改：feed 完 trailer 就会报错
        let mut bad_crc = simple.clone();
        let crc_at = bad_crc.len() - 8;
        bad_crc[crc_at] ^= 0xff;
        let mut d = GzipDecoder::new();
        let mut out = Vec::new();
        assert!(d.feed(&bad_crc, &mut out).is_err(), "CRC32 不匹配必须报错");

        // 非 gzip magic
        let mut d = GzipDecoder::new();
        let mut out = Vec::new();
        assert!(d.feed(b"not gzip at all", &mut out).is_err());
    }

    /// 构造带 FNAME 的 gzip（`name_len` 个 `a` + NUL），deflate/trailer 用
    /// `gzip_stored` 的合法数据。
    fn gzip_with_fname_len(name_len: usize) -> Vec<u8> {
        let base = gzip_stored(b"hello gzip\n");
        let mut out = vec![0x1f, 0x8b, 8, 0x08, 0, 0, 0, 0, 0, 0xff];
        out.extend(std::iter::repeat_n(b'a', name_len));
        out.push(0);
        out.extend_from_slice(&base[10..]);
        out
    }

    /// Round 28 review2：gzip 头必须增量解析并受 64 KiB 上限约束。
    ///
    /// * 32 KiB FNAME（有 NUL）逐 137 字节喂入：成功，且已消费头字节必须
    ///   及时 drain（`pending` 不随头增长）；
    /// * 无 NUL 的 FNAME 超过 64 KiB：报「上限」错误，不能无限吃内存；
    /// * FEXTRA xlen=65535（固定头 10 + 2 + 65535 > 64 KiB）：同样报错。
    #[test]
    fn gzip_header_增量解析_上限与可选字段() {
        let gz = gzip_with_fname_len(32 * 1024);
        let mut d = GzipDecoder::new();
        let mut out = Vec::new();
        for chunk in gz.chunks(137) {
            d.feed(chunk, &mut out).unwrap();
            assert!(
                d.pending.len() <= 137,
                "已消费的头字节应及时 drain，pending={}",
                d.pending.len()
            );
            assert!(
                d.header_bytes <= GZIP_MAX_HEADER,
                "header_bytes={}",
                d.header_bytes
            );
        }
        d.finish().unwrap();
        assert_eq!(out, b"hello gzip\n");

        // 无 NUL 的超大 FNAME：上限前 pending 保持很小，超限立即 Err。
        let mut d = GzipDecoder::new();
        let mut out = Vec::new();
        let mut first = vec![0x1f, 0x8b, 8, 0x08, 0, 0, 0, 0, 0, 0xff];
        first.extend(std::iter::repeat_n(b'a', 2 * 1024));
        d.feed(&first, &mut out).unwrap();
        assert!(d.pending.len() <= 1024, "pending={}", d.pending.len());
        let chunk = [b'a'; 8 * 1024];
        let mut err = None;
        for _ in 0..10 {
            match d.feed(&chunk, &mut out) {
                Ok(_) => assert!(
                    d.pending.len() <= 1024,
                    "无 NUL 的 FNAME 不能留在 pending 里重扫：pending={}",
                    d.pending.len()
                ),
                Err(e) => {
                    err = Some(e);
                    break;
                }
            }
        }
        let err = err.expect("超过 64 KiB 的无 NUL FNAME 必须报错");
        assert!(format!("{err:#}").contains("上限"), "{err:#}");

        // FEXTRA xlen=65535：固定头 10 + XLEN 2 + 65535 = 65547 > 65536。
        let mut d = GzipDecoder::new();
        let mut out = Vec::new();
        let mut hdr = vec![0x1f, 0x8b, 8, 0x04, 0, 0, 0, 0, 0, 0xff, 0xff, 0xff];
        hdr.extend_from_slice(&[0u8; 17 * 4096]);
        let err = d.feed(&hdr, &mut out).unwrap_err();
        assert!(format!("{err:#}").contains("上限"), "{err:#}");
    }

    /// Round 28 review2：4 MiB 全零压缩后只有 4,098 字节；一次 feed 绝不能先把
    /// 4 MiB 全解进 `out`，必须按 `GZIP_MAX_OUTPUT_PER_PUMP`（256 KiB）分批
    /// 停下并保留 inflate 状态继续。只断言 `out.len()` 峰值（capacity 也检查），
    /// 直接锁住"单次 pump 输出预算"。
    #[test]
    fn gzip_output_budget_高压缩大响应() {
        let gz = include_bytes!("../tests/fixtures/gzip_zeros_4m.bin");
        let mut d = GzipDecoder::new();
        let mut out = Vec::new();
        let mut more = d.feed(gz, &mut out).unwrap();
        let mut total = 0usize;
        let mut peak = 0usize;
        let mut rounds = 0usize;
        loop {
            assert!(
                out.len() <= GZIP_MAX_OUTPUT_PER_PUMP,
                "单次 pump 输出 {} > 预算 {}",
                out.len(),
                GZIP_MAX_OUTPUT_PER_PUMP
            );
            assert!(
                out.capacity() <= GZIP_MAX_OUTPUT_PER_PUMP * 2,
                "out 容量不应随 4 MiB 总输出增长：{}",
                out.capacity()
            );
            peak = peak.max(out.len());
            total += out.len();
            out.clear();
            rounds += 1;
            assert!(rounds < 1000, "输出预算没有推进");
            if !more {
                break;
            }
            more = d.feed(&[], &mut out).unwrap();
        }
        d.finish().unwrap();
        assert_eq!(total, 4 * 1024 * 1024, "4 MiB 明文必须逐字节完整");
        assert_eq!(peak, GZIP_MAX_OUTPUT_PER_PUMP, "首轮应正好打满预算");
        assert!(rounds >= 16, "4 MiB 至少要 16 轮 256 KiB：{rounds}");
    }

    #[derive(Default)]
    struct CountingSink {
        total: usize,
        max_write: usize,
    }

    impl tokio::io::AsyncWrite for CountingSink {
        fn poll_write(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            buf: &[u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            let this = self.get_mut();
            this.total += buf.len();
            this.max_write = this.max_write.max(buf.len());
            std::task::Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }

        fn poll_shutdown(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
    }

    /// 同一份 4 MiB 高压缩数据经 `relay_gzip_body`：每次写出的明文块不超过
    /// 256 KiB 预算（而不是一次 write 4 MiB），总量完整。
    #[tokio::test]
    async fn relay_gzip_body_高压缩大响应按预算分批写出() {
        let gz = include_bytes!("../tests/fixtures/gzip_zeros_4m.bin");
        let mut up = HttpIo::with_prefill(tokio::io::empty(), gz.to_vec());
        let mut sink = CountingSink::default();
        relay_gzip_body(&mut up, &mut sink, false, Some(gz.len()), false)
            .await
            .unwrap();
        assert_eq!(sink.total, 4 * 1024 * 1024);
        assert_eq!(
            sink.max_write, GZIP_MAX_OUTPUT_PER_PUMP,
            "单次写出应为 256 KiB 预算块，而不是整段解压结果"
        );
    }

    #[tokio::test]
    async fn relay_gzip_body_定长与_eof_定界() {
        let plain = b"hello gzip\n";
        let gz = gzip_stored(plain);
        for (chunked_in, len) in [(false, Some(gz.len())), (false, None)] {
            let mut up = HttpIo::with_prefill(tokio::io::empty(), gz.clone());
            let (mut rd, mut wr) = duplex(1024 * 1024);
            relay_gzip_body(&mut up, &mut wr, chunked_in, len, false)
                .await
                .unwrap();
            drop(wr);
            let mut got = Vec::new();
            rd.read_to_end(&mut got).await.unwrap();
            assert_eq!(got, plain);
        }
    }

    #[tokio::test]
    async fn relay_gzip_body_chunked输入输出与大响应() {
        // 100 KiB 明文 => 多个 stored deflate 块 / 多次 32 KiB inflate 输出循环，
        // 并且 gzip 字节按 13 字节一段的 chunked 线格式喂入（跨所有边界）。
        let plain: Vec<u8> = (0..100_000u32).map(|i| (i % 251) as u8).collect();
        let gz = gzip_stored(&plain);
        let mut wire = Vec::new();
        for c in gz.chunks(13) {
            wire.extend_from_slice(format!("{:x}\r\n", c.len()).as_bytes());
            wire.extend_from_slice(c);
            wire.extend_from_slice(b"\r\n");
        }
        wire.extend_from_slice(b"0\r\n\r\n");

        let mut up = HttpIo::with_prefill(tokio::io::empty(), wire);
        let (mut rd, mut wr) = duplex(1024 * 1024);
        relay_gzip_body(&mut up, &mut wr, true, None, true)
            .await
            .unwrap();
        drop(wr);
        let mut got = Vec::new();
        rd.read_to_end(&mut got).await.unwrap();
        // out_chunked=true：输出必须是完整 chunked（含 0 终止块）
        assert!(got.ends_with(b"0\r\n\r\n"));
        assert_eq!(dechunk(&got), plain);
    }

    #[tokio::test]
    async fn relay_gzip_body_crc错或上游截断返回错误() {
        let plain = b"hello gzip\n";
        let gz = gzip_stored(plain);
        let mut bad = gz.clone();
        let crc_at = bad.len() - 8;
        bad[crc_at] ^= 0xff;
        let mut up = HttpIo::with_prefill(tokio::io::empty(), bad);
        let (mut rd, mut wr) = duplex(1024 * 1024);
        let err = relay_gzip_body(&mut up, &mut wr, false, Some(gz.len()), false)
            .await
            .unwrap_err();
        assert!(format!("{err:#}").contains("CRC32"), "{err:#}");
        drop(wr);
        let mut got = Vec::new();
        rd.read_to_end(&mut got).await.unwrap();
        assert!(got.is_empty(), "CRC 错误前不应写出已解明文？实际：{got:?}");

        // 上游 Content-Length 比实际短 2 字节：read_n_into 直接报提前结束
        let mut up = HttpIo::with_prefill(tokio::io::empty(), gz[..gz.len() - 2].to_vec());
        let (mut rd, mut wr) = duplex(1024 * 1024);
        assert!(
            relay_gzip_body(&mut up, &mut wr, false, Some(gz.len()), false)
                .await
                .is_err()
        );
        drop(wr);
        let mut got = Vec::new();
        rd.read_to_end(&mut got).await.unwrap();
        let _ = got;
    }
}

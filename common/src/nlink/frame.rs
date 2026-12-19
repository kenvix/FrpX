//! 版本化 TLV 与扩展帧、preamble 的编解码。
//!
//! # 格式（全部大端）
//!
//! ```text
//! 扩展帧（v2: 帧类型 0x4E 的负载；v1: 消息类型字节 0x7F 的 JSON 位置）
//!   u8   version        当前 1
//!   u8   kind           见 [FrameKind]
//!   u16  flags          保留，必须为 0（不认识就忽略）
//!   TLV*                 每个：u16 tag + u32 len + len 字节
//!
//! preamble（客户端 -> 服务端，紧贴在第一条协议消息之前）
//!   [8]  magic          b"NFRPLNK1"
//!   u8   version
//!   u64  caps
//!   u8   flags          FLAG_ENABLED / FLAG_RESUME / FLAG_QUIC
//!   [16] session        connection id
//!   u16  tlv_len
//!   TLV*
//! ```
//!
//! # 三条硬约束
//!
//! * **长度自描述**：每个 TLV 自带 `u32` 长度，不认识的 tag 直接
//!   `pos += len` 跳过，绝不因为"多了个字段"报错；
//! * **版本化**：帧头带 version。未来格式变了，老代码看到 `version != 1`
//!   会整帧忽略（返回 [`Decoded::Unknown`]），连接继续可用；
//! * **独立编号段**：TLV tag 全部落在 `0x4E00..0x4EFF`，与任何"标准帧字段"
//!   都不共享编号空间。

use anyhow::{bail, Result};

/// 单帧上限。v1 的 `DEFAULT_MAX_MSG_LENGTH` 是 10240（含 9 字节头），
/// 这里取 8192，保证扩展帧在 v1 下永远塞得进去。
pub const MAX_FRAME: usize = 8192;

/// TLV tag 的编号段前缀。
pub const TAG_BASE: u16 = 0x4E00;

pub const TAG_TRACE_ID: u16 = TAG_BASE + 1;
pub const TAG_SPAN: u16 = TAG_BASE + 2;
pub const TAG_KNOCK_TOKEN: u16 = TAG_BASE + 3;
pub const TAG_COUNT: u16 = TAG_BASE + 4;
pub const TAG_GRANTED: u16 = TAG_BASE + 5;
pub const TAG_TICKET: u16 = TAG_BASE + 6;
pub const TAG_OK: u16 = TAG_BASE + 7;
pub const TAG_IDENTITY: u16 = TAG_BASE + 8;
pub const TAG_PROXY: u16 = TAG_BASE + 9;
pub const TAG_RATE: u16 = TAG_BASE + 10;
pub const TAG_BURST: u16 = TAG_BASE + 11;
pub const TAG_ROUND: u16 = TAG_BASE + 12;
pub const TAG_TTL: u16 = TAG_BASE + 13;
pub const TAG_CODE: u16 = TAG_BASE + 14;
pub const TAG_ADDR: u16 = TAG_BASE + 15;
pub const TAG_POLICY: u16 = TAG_BASE + 16;
pub const TAG_DETAIL: u16 = TAG_BASE + 17;
pub const TAG_VERSION: u16 = TAG_BASE + 18;
/// `ResumeCommit` 分片：本片序号（从 0 开始，u16 大端）。
///
/// 代理名列表超过单帧上限时拆成多帧，每帧带这个 tag。
/// 只有一片时不带（兼容 0.7.1 的行为）。
pub const TAG_CHUNK: u16 = TAG_BASE + 19;
/// `ResumeCommit` 分片：总片数（u16 大端）。
pub const TAG_CHUNKS: u16 = TAG_BASE + 20;
/// 续传令牌（一次性）。登录成功时由服务端下发，重连时客户端带回。
pub const TAG_RESUME_TOKEN: u16 = TAG_BASE + 21;
/// 服务端为当前会话实际绑定的 `session_id`（16 字节，`ResumeResp` 携带）。
///
/// 协商了 [`CAP_RESUME_TOKEN`](crate::nlink::CAP_RESUME_TOKEN) 时，服务端在
/// 登录 / 续传的 `ResumeResp` 里回传这个值。绝大多数时候与 preamble 里的
/// 相同；当客户端带来的 `session_id` 已被别的在线 / 暂停会话或待用令牌占用
/// 时，服务端会换一个随机 id 并在这里告知，客户端据此更新下一次 preamble
/// 使用的 connection id。旧客户端不认这个 tag，直接忽略。
pub const TAG_SESSION: u16 = TAG_BASE + 23;
/// preamble 里客户端请求的批量工作连接条数（u32 大端）。
///
/// 仅当双方协商 [`CAP_BATCH_WORK`](crate::nlink::CAP_BATCH_WORK) 时读取；
/// 旧客户端（0.7.11 及更早）不带此 TLV，服务端按自己的
/// `batch_work_conn` 配置处理。最终条数 = min(客户端请求, 服务端配置上限)，
/// 服务端配置 0 表示关闭批量；客户端值 0 / 缺省等价于“用服务端默认”。
pub const TAG_BATCH_WORK_CONN: u16 = TAG_BASE + 24;
/// `ResumeCommit` 的无歧义名单载荷（v2）：TLV 值是长度前缀的名字列表。
///
/// 只有双方协商了 [`CAP_RESUME_COMMIT_V2`](crate::nlink::CAP_RESUME_COMMIT_V2)，
/// 才会使用：名单里出现旧换行格式承载不了的名字（含 `\n` / `\r`、空名、或
/// 单个名字超过 [`COMMIT_CHUNK_BUDGET`]），或者旧换行按名字边界分片会超过
/// Round 21 之前的 1030 片上界、改用 v2 后总量仍在预算内时，整份名单改用
/// v2。其余普通名单仍走 [`TAG_DETAIL`] 的换行格式。对端未回显该能力位时
/// （0.7.10/0.7.11 旧服务端不认识新 tag，只会读 `TAG_DETAIL`），
/// [`encode_resume_commit_for_peer`] 会退回旧格式或跳过本次对账，绝不发送
/// 只有 v2 tag 的帧。
pub const TAG_COMMIT_NAMES_V2: u16 = TAG_BASE + 22;

/// `ResumeCommit` 名单的**总字节预算**（不是片数）。
///
/// 这是**防 DoS 的硬上限**：没有它，恶意客户端可以一直发分片让服务端攒内存，
/// 或者声称一个巨大的总片数然后永远不发完。
///
/// # 为什么改成按字节而不是按片数
///
/// 0.7.2 写的是"最多 64 片"，换算下来约 512 KiB —— 按每个代理名平均 40 字节
/// 算只能放 1.3 万个代理。单 frps 实际能承载的代理数虽然远小于此，但把上限
/// 硬编码成"片数"有个隐患：`MAX_FRAME` 将来变大或变小，56 KiB 的实际承载
/// 能力会跟着漂移，而代码里的常量不会跟着变。
///
/// 改成字节预算后，片数由最坏情况的旧换行片长和总字节预算一起推出
/// （见 [`MAX_COMMIT_CHUNKS`]），语义更稳。
///
/// 取 8 MiB：按每名 40 字节算可容纳约 20 万个代理名 —— 远超任何单机 frps 的
/// 实际承载量，同时这个量级的内存占用对服务端是完全可接受的（而且只有**续传
/// 会话**才会走到这条路径）。
pub const MAX_COMMIT_BYTES: usize = 8 * 1024 * 1024;

/// 旧换行格式按名字边界分片时的最小平均片长（保守下界）。
///
/// 记第 `i` 片载荷为 `used_i`，下一片首名的长度为 `first_{i+1}`。贪心分片
/// 之所以没把首名并进第 `i` 片，是因为
/// `used_i + 1 + first_{i+1} > COMMIT_CHUNK_BUDGET`，即
/// `used_i + first_{i+1} >= COMMIT_CHUNK_BUDGET`；又 `used_{i+1} >= first_{i+1}`，
/// 所以相邻两片 `used_i + used_{i+1} >= COMMIT_CHUNK_BUDGET`，平均每片至少占
/// 半个预算。取整到 `(COMMIT_CHUNK_BUDGET + 1) / 2 = 4075`：长度 4075 B 的
/// 名字放不下两个（`4075 + 1 + 4075 = 8151 > 8150`），一片只装一个正好达到
/// 这个下界，因此 4075 也是旧换行分片能达到的最小平均片长。
const COMMIT_CHUNK_MIN_LEGACY_BYTES: usize = COMMIT_CHUNK_BUDGET.div_ceil(2);

/// `ResumeCommit` 的最大片数。
///
/// 不能直接用 `MAX_COMMIT_BYTES.div_ceil(COMMIT_CHUNK_BUDGET)`：旧换行格式只在
/// **名字边界**切分，4075 B 的名字每片只能装一个，单片只用到约一半预算
/// （`8 MiB / 8150 ≈ 1030` 会低估最坏情况近一倍）。
///
/// 改按最坏情况的平均片长推导：`ceil(8 MiB / 4075) = 2059`。`TAG_CHUNKS` 是
/// u16，2059 远小于 65535；2059 片可由 1 B / 8149 B 交替名字构造（见测试），
/// 总载荷 8,386,351 B ≤ 8,388,608 B；2060 片至少需要 `1030 × 8150` 字节
/// （相邻两片合计至少一个满预算，即 8,394,500 B），已超预算。所以 2059
/// 正好覆盖旧格式在 8 MiB 预算内的最坏情况，没有放宽字节预算。真正的总量
/// 上限仍由 [`CommitAssembler`] 的累计字节检查执行。
///
/// 发送端若分片数超过 [`COMMIT_WIRE_MAX_CHUNKS`]，线上 u16 的 `TAG_CHUNK` /
/// `TAG_CHUNKS` 装不下：必须整份跳过本次对账（见
/// [`encode_resume_commit_for_peer`]），绝不能把总数截断成 u16 回绕。
pub const MAX_COMMIT_CHUNKS: u16 = {
    let n = MAX_COMMIT_BYTES.div_ceil(COMMIT_CHUNK_MIN_LEGACY_BYTES);
    // 超出 u16 时饱和（当前常量下不会触发；片数仍受 u16 协议字段约束）
    if n > u16::MAX as usize {
        u16::MAX
    } else {
        n as u16
    }
};

/// Round 21 之前（0.7.11 的 Round 16–20）`MAX_COMMIT_CHUNKS` 的旧值：1030。
///
/// 当时按 `8 MiB / 8150 B` 向上取整得到。对端回显了
/// [`CAP_RESUME_COMMIT_V2`](crate::nlink::CAP_RESUME_COMMIT_V2) 只说明它认识
/// v2 编码，不代表它已经带上新的 2059 片上界；所以旧换行分片一旦超过这个
/// 旧值，只要 v2 载荷仍在 [`MAX_COMMIT_BYTES`] 内（此时 v2 字节分片至多
/// 1030 片），就改发 v2 —— 新对端和旧版 v2 对端都能收下。
pub const LEGACY_V2_PEER_MAX_COMMIT_CHUNKS: usize = 1030;

/// 线上 `TAG_CHUNK` / `TAG_CHUNKS` 是 u16：片号与分片总数最多 65,535。
///
/// [`MAX_COMMIT_CHUNKS`]（2059）是**接收端**的 DoS 上限，远小于这个协议字段
/// 上限；发送端即使绕过接收端上限直接编码，也必须保证片数装得进 u16。
pub const COMMIT_WIRE_MAX_CHUNKS: usize = u16::MAX as usize;

/// 一个 TLV 项。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tlv {
    pub tag: u16,
    pub value: Vec<u8>,
}

/// 有序 TLV 列表（同一 tag 出现多次时保留第一次）。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TlvMap {
    items: Vec<Tlv>,
}

impl TlvMap {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn push(&mut self, tag: u16, value: impl Into<Vec<u8>>) {
        self.items.push(Tlv {
            tag,
            value: value.into(),
        });
    }

    pub fn with(mut self, tag: u16, value: impl Into<Vec<u8>>) -> Self {
        self.push(tag, value);
        self
    }

    pub fn push_u32(&mut self, tag: u16, v: u32) {
        self.push(tag, v.to_be_bytes().to_vec());
    }

    pub fn push_u64(&mut self, tag: u16, v: u64) {
        self.push(tag, v.to_be_bytes().to_vec());
    }

    pub fn get(&self, tag: u16) -> Option<&[u8]> {
        self.items
            .iter()
            .find(|t| t.tag == tag)
            .map(|t| t.value.as_slice())
    }

    pub fn get_str(&self, tag: u16) -> Option<String> {
        self.get(tag)
            .map(|v| String::from_utf8_lossy(v).into_owned())
    }

    pub fn get_u32(&self, tag: u16) -> Option<u32> {
        self.get(tag)
            .and_then(|v| v.get(..4))
            .map(|v| u32::from_be_bytes([v[0], v[1], v[2], v[3]]))
    }

    pub fn get_u64(&self, tag: u16) -> Option<u64> {
        self.get(tag).and_then(|v| {
            v.get(..8)
                .map(|v| u64::from_be_bytes([v[0], v[1], v[2], v[3], v[4], v[5], v[6], v[7]]))
        })
    }

    pub fn len(&self) -> usize {
        self.items.len()
    }

    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    pub fn iter(&self) -> impl Iterator<Item = &Tlv> {
        self.items.iter()
    }

    fn encode_into(&self, out: &mut Vec<u8>) -> Result<()> {
        for tlv in &self.items {
            if tlv.value.len() > u32::MAX as usize {
                bail!("TLV 值过长");
            }
            out.extend_from_slice(&tlv.tag.to_be_bytes());
            out.extend_from_slice(&(tlv.value.len() as u32).to_be_bytes());
            out.extend_from_slice(&tlv.value);
        }
        Ok(())
    }

    /// 从 `buf[pos..]` 解析 TLV，直到结尾。
    ///
    /// 不认识的 tag **不报错**（这是前向兼容的核心）；只有"长度字段把
    /// 自己指到缓冲区外面"才算错 —— 那是坏帧，不是未来字段。
    fn decode_all(buf: &[u8], mut pos: usize) -> Result<Self> {
        let mut map = TlvMap::new();
        while pos < buf.len() {
            if buf.len() - pos < 6 {
                bail!("TLV 头不完整（剩 {} 字节）", buf.len() - pos);
            }
            let tag = u16::from_be_bytes([buf[pos], buf[pos + 1]]);
            let len = u32::from_be_bytes([buf[pos + 2], buf[pos + 3], buf[pos + 4], buf[pos + 5]])
                as usize;
            pos += 6;
            if buf.len() - pos < len {
                bail!("TLV 长度 {len} 超出剩余缓冲 {}", buf.len() - pos);
            }
            map.items.push(Tlv {
                tag,
                value: buf[pos..pos + len].to_vec(),
            });
            pos += len;
        }
        Ok(map)
    }

    /// `ResumeCommit` 分片：本片序号 / 总片数。返回 `None` 表示这是单帧（不分片）。
    pub fn commit_chunk_info(&self) -> Option<(u16, u16)> {
        let idx = self
            .get(TAG_CHUNK)
            .and_then(|v| v.get(..2))
            .map(|v| u16::from_be_bytes([v[0], v[1]]))?;
        let total = self
            .get(TAG_CHUNKS)
            .and_then(|v| v.get(..2))
            .map(|v| u16::from_be_bytes([v[0], v[1]]))?;
        Some((idx, total))
    }
}

// ---------------------------------------------------------------------------
// ResumeCommit 分片
// ---------------------------------------------------------------------------

/// 一片 `ResumeCommit` 实际能装多少字节。
///
/// 帧总上限 [`MAX_FRAME`] 减掉帧头（version+kind+flags = 4）、
/// `TAG_CHUNK` / `TAG_CHUNKS` 两个 TLV 各 6+2 字节、以及名单载荷
/// （`TAG_DETAIL` 或 `TAG_COMMIT_NAMES_V2`）自己的 6 字节头，再留一点余量。
pub const COMMIT_CHUNK_BUDGET: usize = MAX_FRAME - 4 - (6 + 2) * 2 - 6 - 16;

/// 单帧（不带 `TAG_CHUNK` / `TAG_CHUNKS`）里名单载荷能装的最大字节数。
const COMMIT_SINGLE_FRAME_BUDGET: usize = MAX_FRAME - 4 - 6;

/// v2 名单载荷的魔数（含版本号）。
const COMMIT_V2_MAGIC: &[u8; 8] = b"NFRPCMT2";

/// `ResumeCommit` 名单载荷的编码。
///
/// * [`CommitEncoding::Legacy`]：`TAG_DETAIL` 里用 `\n` 连接的名字列表
///   （0.7.1 起的线上格式，老服务端照常解析）；
/// * [`CommitEncoding::V2`]：`TAG_COMMIT_NAMES_V2` 里的长度前缀列表，
///   能无损承载含 `\n` / `\r`、空名或超过单帧分片预算的名字。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommitEncoding {
    Legacy,
    V2,
}

impl CommitEncoding {
    /// 按帧里带了哪个 tag 判定本帧的名单编码（v2 tag 优先）。
    pub fn detect(tlvs: &TlvMap) -> Self {
        if tlvs.get(TAG_COMMIT_NAMES_V2).is_some() {
            Self::V2
        } else {
            Self::Legacy
        }
    }

    /// 取本帧对应的名单载荷（没有该 tag 时为空）。
    pub fn payload(self, tlvs: &TlvMap) -> &[u8] {
        match self {
            Self::Legacy => tlvs.get(TAG_DETAIL).unwrap_or_default(),
            Self::V2 => tlvs.get(TAG_COMMIT_NAMES_V2).unwrap_or_default(),
        }
    }
}

/// 一个名字能否由旧的换行格式无损承载。
///
/// 这里按**当前版本服务端**的精确解析（`\n` 切分、不 trim）判断：`\n` 是
/// 分隔符，空名/空名单无法区分，`\r` 会被旧实现当行尾处理，且单个名字不能
/// 超过一片预算。这几类名字走 [`CommitEncoding::V2`]。
///
/// 0.7.10 服务端还额外对每个名字做 `str::trim` 并丢掉空项，因此首尾带空白
/// 的名字对旧服务端也不安全；兼容 0.7.10 的判断见
/// [`legacy_commit_name_old_server_ok`]。
fn legacy_commit_name_ok(name: &str) -> bool {
    // 用字节 `contains` 而不是 `contains(['\n', '\r'])`：`\n` / `\r` 是 ASCII
    // 控制字节，不会出现在 UTF-8 多字节字符的续字节里，语义相同；std 的字节
    // 搜索走 memchr，debug 下扫描 65,537 × 4,075 B 的回归名单也快得多。
    !name.is_empty()
        && name.len() <= COMMIT_CHUNK_BUDGET
        && !name.as_bytes().contains(&b'\n')
        && !name.as_bytes().contains(&b'\r')
}

/// 一个名字能否被 **0.7.10/0.7.11 旧服务端**的换行解码无损还原。
///
/// 旧服务端按 `.lines().map(str::trim).filter(|s| !s.is_empty())` 解析：
/// 除了 [`legacy_commit_name_ok`] 拒绝的情况外，首尾空白也会被吃掉。
/// 这类名字在旧服务端上发送换行格式会被误判为"已删除"，所以对未协商 v2
/// 的对端要跳过整份名单，而不是发一份会在旧服务端被 trim 坏的名单。
fn legacy_commit_name_old_server_ok(name: &str) -> bool {
    legacy_commit_name_ok(name) && name.trim() == name
}

/// 把整份名单编码成 v2 载荷：`MAGIC + u32 count + [u32 len + bytes]*`。
fn encode_commit_names_v2(names: &[String]) -> Vec<u8> {
    let mut out = Vec::with_capacity(COMMIT_V2_MAGIC.len() + 4);
    out.extend_from_slice(COMMIT_V2_MAGIC);
    out.extend_from_slice(&(names.len() as u32).to_be_bytes());
    for name in names {
        out.extend_from_slice(&(name.len() as u32).to_be_bytes());
        out.extend_from_slice(name.as_bytes());
    }
    out
}

/// v2 载荷的精确字节数（含魔数、条数和每条 4 字节长度前缀）。
///
/// 用 `checked_add` 防止极端大名单下溢出；正常名单远小于 `usize` 上限。
fn commit_names_v2_payload_len(names: &[String]) -> Option<usize> {
    names
        .iter()
        .try_fold(COMMIT_V2_MAGIC.len() + 4, |acc, name| {
            acc.checked_add(4)?.checked_add(name.len())
        })
}

fn read_commit_u32(payload: &[u8], pos: &mut usize) -> Result<u32> {
    let end = pos
        .checked_add(4)
        .ok_or_else(|| anyhow::anyhow!("ResumeCommit v2 载荷长度溢出"))?;
    let b = payload
        .get(*pos..end)
        .ok_or_else(|| anyhow::anyhow!("ResumeCommit v2 载荷不完整"))?;
    *pos = end;
    Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
}

/// 解析 v2 载荷（长度前缀、无歧义）。任何截断 / 尾随垃圾 / 非法 UTF-8 都报错。
pub fn decode_commit_names_v2(payload: &[u8]) -> Result<Vec<String>> {
    if !payload.starts_with(COMMIT_V2_MAGIC) {
        bail!("ResumeCommit v2 名单载荷缺少魔数");
    }
    let mut pos = COMMIT_V2_MAGIC.len();
    let count = read_commit_u32(payload, &mut pos)? as usize;
    // 每条名字至少 4 字节的长度前缀：count 不可能超过剩余字节 / 4。
    let remaining = payload.len() - pos;
    if count > remaining / 4 {
        bail!("ResumeCommit v2 名单条数 {count} 超过载荷能容纳的上限（剩 {remaining} 字节）");
    }
    let mut names = Vec::with_capacity(count);
    for _ in 0..count {
        let len = read_commit_u32(payload, &mut pos)? as usize;
        let end = pos
            .checked_add(len)
            .ok_or_else(|| anyhow::anyhow!("ResumeCommit v2 名字长度溢出"))?;
        let bytes = payload
            .get(pos..end)
            .ok_or_else(|| anyhow::anyhow!("ResumeCommit v2 名字长度 {len} 超出载荷"))?;
        let name = std::str::from_utf8(bytes)
            .map_err(|e| anyhow::anyhow!("ResumeCommit v2 名字不是合法 UTF-8：{e}"))?;
        names.push(name.to_string());
        pos = end;
    }
    if pos != payload.len() {
        bail!(
            "ResumeCommit v2 载荷尾部有 {} 字节多余数据",
            payload.len() - pos
        );
    }
    Ok(names)
}

/// 解析旧换行格式：**精确保留**每个名字，不 trim、不丢空行。
///
/// 空载荷 = 空名单（客户端发一个空 `TAG_DETAIL` 表示"一个都不剩"）。
/// 非空载荷按 `\n` 切分；`\r` 与首尾空白都是名字的一部分。0.7.1/0.7.2
/// 客户端只会发这种格式。
fn decode_legacy_commit_names(payload: &[u8]) -> Result<Vec<String>> {
    if payload.is_empty() {
        return Ok(Vec::new());
    }
    let text = String::from_utf8_lossy(payload);
    Ok(text.split('\n').map(str::to_string).collect())
}

/// 按编码解析一份完整的 `ResumeCommit` 名单。
pub fn decode_commit_names(encoding: CommitEncoding, payload: &[u8]) -> Result<Vec<String>> {
    match encoding {
        CommitEncoding::Legacy => decode_legacy_commit_names(payload),
        CommitEncoding::V2 => decode_commit_names_v2(payload),
    }
}

/// 把代理名列表切成若干段，每段长度不超过 `budget` 字节（含换行分隔）。
///
/// # 为什么需要分片
///
/// 0.7.1 把整份名单塞进一帧的 `TAG_DETAIL`。代理名多的会话会超过
/// [`MAX_FRAME`]，客户端只能**拒绝发送**并记日志 —— 续传照样成功，但
/// "已删除的代理立即可回收"这个对账能力就静默降级成 10 秒宽限期。
///
/// 分片后不再有名单长度上限（只受 [`MAX_COMMIT_CHUNKS`] 与 [`MAX_COMMIT_BYTES`]
/// 约束；后者才是真正的总量上限）。
///
/// # 切分规则
///
/// 按**代理名边界**切，不切断单个名字。**单个名字本身超过 `budget`** 时
/// （换行格式装不下）按 UTF-8 字符边界切成 ≤ `budget` 的片段，保证每片都
/// 不超预算 —— 但拆开的片段在旧格式里会被当成多个名字；[`encode_resume_commit`]
/// / [`encode_resume_commit_for_peer`] 在协商了 v2 时会对这类名单改用 v2
/// 长度前缀格式，因此线上不会走到这个兜底。
pub fn split_commit_names(names: &[String], budget: usize) -> Vec<Vec<String>> {
    let budget = budget.max(1);
    let mut out: Vec<Vec<String>> = Vec::new();
    let mut cur: Vec<String> = Vec::new();
    let mut cur_len = 0usize;

    for name in names {
        if name.len() > budget {
            if !cur.is_empty() {
                out.push(std::mem::take(&mut cur));
                cur_len = 0;
            }
            let mut start = 0usize;
            while start < name.len() {
                let mut end = (start + budget).min(name.len());
                while end > start && !name.is_char_boundary(end) {
                    end -= 1;
                }
                if end == start {
                    // budget 比一个多字节字符还小：至少前进一个字符，保证有进展。
                    end = name[start..]
                        .chars()
                        .next()
                        .map(|c| start + c.len_utf8())
                        .unwrap_or(name.len());
                }
                out.push(vec![name[start..end].to_string()]);
                start = end;
            }
            continue;
        }
        let add = name.len() + usize::from(!cur.is_empty());
        if !cur.is_empty() && cur_len + add > budget {
            out.push(std::mem::take(&mut cur));
            cur_len = name.len();
            cur.push(name.clone());
        } else {
            cur_len += add;
            cur.push(name.clone());
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

/// 旧换行格式按名字边界分片后的片数。
///
/// 与 [`split_commit_names`] 的贪心规则一致，但只计数、不克隆名字；调用方
/// 必须保证每个名字都已通过 [`legacy_commit_name_ok`]（长度 ≤ 单片预算，
/// 不会进入超长名字的兜底切分）。
fn legacy_commit_chunk_count(names: &[String]) -> usize {
    let mut chunks = 0usize;
    let mut cur_len = 0usize;
    for name in names {
        let add = name.len() + usize::from(cur_len != 0);
        if cur_len != 0 && cur_len + add > COMMIT_CHUNK_BUDGET {
            chunks += 1;
            cur_len = name.len();
        } else {
            cur_len += add;
        }
    }
    chunks + usize::from(cur_len != 0)
}

/// v2 载荷的原始分片：按字节切（名字可以跨帧，由 `CommitAssembler` 拼回后再解码）。
fn split_commit_payload(payload: &[u8], budget: usize) -> Vec<&[u8]> {
    payload.chunks(budget.max(1)).collect()
}

/// 把已切好的多片载荷编码成带 `TAG_CHUNK` / `TAG_CHUNKS` 的 `ResumeCommit` 帧。
///
/// `chunks` 至少两片（单帧路径不带分片标记，由调用方单独处理）。片号与总片数
/// 在线上都是 u16：片数超过 [`COMMIT_WIRE_MAX_CHUNKS`] 时返回 `None`，调用方
/// 必须**整份跳过**本次对账，绝不能像旧代码那样 `chunks.len() as u16` 回绕 ——
/// 例如 65,537 片会得到 `TAG_CHUNKS = 1`，接收端把第 0 片当成完整名单提前
/// 结算（只保留第一个代理、立刻关掉其余健康代理），后面的片再因序号越界被丢弃。
fn encode_commit_chunks(tag: u16, chunks: Vec<Vec<u8>>) -> Option<Vec<Frame>> {
    let total = u16::try_from(chunks.len()).ok()?;
    Some(
        chunks
            .into_iter()
            .enumerate()
            .map(|(i, part)| {
                // `i < chunks.len() == total <= u16::MAX`，所以序号同样不会截断。
                let idx = u16::try_from(i).expect("分片序号必须小于总片数");
                Frame::new(FrameKind::ResumeCommit)
                    .with(tag, part)
                    .with(TAG_CHUNK, idx.to_be_bytes().to_vec())
                    .with(TAG_CHUNKS, total.to_be_bytes().to_vec())
            })
            .collect(),
    )
}

/// 按载荷字节数算 `ResumeCommit` 的线上分片数：单帧装得下就是 1 片（不带
/// 分片标记），否则按 [`COMMIT_CHUNK_BUDGET`] 向上取整。
fn resume_commit_chunk_count(payload_len: usize) -> usize {
    if payload_len <= COMMIT_SINGLE_FRAME_BUDGET {
        1
    } else {
        payload_len.div_ceil(COMMIT_CHUNK_BUDGET)
    }
}

/// `None` = 分片数超出 u16 上限，调用方跳过整份对账。
fn encode_resume_commit_v2(names: &[String]) -> Option<Vec<Frame>> {
    // 先按精确载荷长度算片数：超过 u16 上限就提前放弃，免得为注定无法
    // 编码的几百 MB 名单再分配一次整段载荷与分片。
    let payload_len = commit_names_v2_payload_len(names)?;
    if resume_commit_chunk_count(payload_len) > COMMIT_WIRE_MAX_CHUNKS {
        return None;
    }
    let payload = encode_commit_names_v2(names);
    if payload.len() <= COMMIT_SINGLE_FRAME_BUDGET {
        return Some(vec![
            Frame::new(FrameKind::ResumeCommit).with(TAG_COMMIT_NAMES_V2, payload)
        ]);
    }
    let chunks = split_commit_payload(&payload, COMMIT_CHUNK_BUDGET);
    encode_commit_chunks(
        TAG_COMMIT_NAMES_V2,
        chunks.into_iter().map(|part| part.to_vec()).collect(),
    )
}

/// `encode_resume_commit_for_peer` 的结果。
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ResumeCommitPlan {
    /// 要发送的 `ResumeCommit` 帧。
    ///
    /// 为空表示本次**不发送**任何对账帧：对端未协商 v2 而名单里有旧换行
    /// 格式无法无损表示的名字，或者分片总数超过 u16 上限无法表示。服务端
    /// 会保守保留全部旧代理，直到宽限期 / `resume_ttl` 回收。
    pub frames: Vec<Frame>,
    /// 本次对账没有上报的名字：对端不支持 v2 且旧格式无法安全承载，或者
    /// 分片总数超过 `u16::MAX`（无法在总数/片号不回绕的前提下编码）。
    /// 非空时 `frames` 必为空（整份名单都不发，避免旧服务端把缺失的名字
    /// 当成已删除而关掉仍在运行的代理）。
    pub skipped: Vec<String>,
}

/// 整份名单都不发送时的计划：`frames` 为空，全部名字记入 `skipped`。
///
/// 用于两类情况：旧服务端不收 v2 而名单无法用旧换行无损表示；或者编码后
/// 分片总数超过 `u16::MAX`。两种情况下都**整份跳过**，服务端收不到
/// `ResumeCommit`，会保守保留全部旧代理直到宽限期 / `resume_ttl` 回收。
fn skip_resume_commit(names: &[String]) -> ResumeCommitPlan {
    ResumeCommitPlan {
        frames: Vec::new(),
        skipped: names.to_vec(),
    }
}

/// 按对端协商出的能力（`LoginResp._nlink.caps` 的最终交集）编码 `ResumeCommit`。
///
/// # 为什么要看对端能力
///
/// 0.7.10/0.7.11 服务端不认识 [`TAG_COMMIT_NAMES_V2`]：`TlvMap` 会按前向兼容
/// 跳过它，随后服务端只读到 `TAG_DETAIL` 的默认空值，把空名单当成"一个都
/// 不剩"并关掉该会话的全部代理。因此发送端不能仅凭名字内容决定用 v2：
///
/// * 对端回显了 [`CAP_RESUME_COMMIT_V2`](crate::nlink::CAP_RESUME_COMMIT_V2)：
///   普通名字通常仍走旧换行格式（线上格式与 0.7.1 相同）。只要有一个名字
///   无法被旧换行格式无损承载，整份名单改用 v2 长度前缀编码；或者旧换行
///   按名字边界分片会超过 Round 21 之前的旧上限、而 v2 载荷仍在
///   [`MAX_COMMIT_BYTES`] 内时，也改用 v2（见
///   [`LEGACY_V2_PEER_MAX_COMMIT_CHUNKS`]），这样旧版 v2 对端不必先升级
///   就能完成对账。
/// * 对端未回显（旧服务端）：最多只能用旧换行格式。全部名字都能被旧服务端
///   的 `lines().map(str::trim)` 无损还原时照常发送（普通名单完全兼容）；
///   否则**整份名单都不发送**（`frames` 为空，`skipped` 为全部名字）。
///   不发空 `TAG_DETAIL` 是这里的关键：旧服务端会保留全部旧代理，等它自己
///   的宽限期到期后再回收，绝不会误关仍在运行的代理。
/// * 分片总数超过 [`COMMIT_WIRE_MAX_CHUNKS`]（65,535）时，`TAG_CHUNK` /
///   `TAG_CHUNKS` 的 u16 装不下：**整份名单都不发送**（`frames` 为空、
///   `skipped` 为全部名字），由服务端在宽限期后回收。绝不能截断片数：
///   65,537 片会被回绕成 `TAG_CHUNKS = 1`，服务端把第 0 片当成完整名单
///   提前结算，反而立刻关掉其余全部健康代理。
///
/// 接收端（当前服务端）两种编码都接受：0.7.11 的旧客户端没有本能力位，
/// 但它在遇到特殊名字时已经会直接发 v2，不能因为没协商就拒收。
pub fn encode_resume_commit_for_peer(
    names: &[String],
    peer_caps: crate::nlink::Caps,
) -> ResumeCommitPlan {
    if peer_caps.contains(crate::nlink::CAP_RESUME_COMMIT_V2) {
        let all_legacy_ok = names.iter().all(|n| legacy_commit_name_ok(n));
        // 普通名单仍优先走旧换行格式。但旧格式按名字边界分片，最坏情况每片
        // 只装约一半预算；一旦超过旧版 1030 片上界，只要 v2 载荷仍在总预算
        // 内就改发 v2：字节流分片能填满每片（至多 1030 片），新对端和只认
        // 旧上限的 v2 对端都收得下。
        let use_v2 = !all_legacy_ok
            || (legacy_commit_chunk_count(names) > LEGACY_V2_PEER_MAX_COMMIT_CHUNKS
                && commit_names_v2_payload_len(names).is_some_and(|len| len <= MAX_COMMIT_BYTES));
        let frames = if use_v2 {
            encode_resume_commit_v2(names)
        } else {
            encode_resume_commit_legacy(names)
        };
        return match frames {
            Some(frames) => ResumeCommitPlan {
                frames,
                skipped: Vec::new(),
            },
            None => skip_resume_commit(names),
        };
    }
    if names.iter().all(|n| legacy_commit_name_old_server_ok(n)) {
        return match encode_resume_commit_legacy(names) {
            Some(frames) => ResumeCommitPlan {
                frames,
                skipped: Vec::new(),
            },
            None => skip_resume_commit(names),
        };
    }
    skip_resume_commit(names)
}

/// 把一份名单编码成一条或多条 `ResumeCommit` 帧，**假定对端支持 v2**。
///
/// * 普通名单（无 `\n` / `\r`、无空名、单个名字 ≤ [`COMMIT_CHUNK_BUDGET`]）
///   默认仍用 0.7.1 的换行格式：只有一片时不带 `TAG_CHUNK` / `TAG_CHUNKS`，
///   老服务端照常解析。旧换行分片超过旧版 1030 片上界且 v2 载荷仍在预算内时
///   改用 v2（Round 21，见 [`encode_resume_commit_for_peer`]）。
/// * 换行格式承载不了的名字（嵌入 `\n` / `\r`、空名、或单个名字超预算）
///   改用 v2 长度前缀格式（`TAG_COMMIT_NAMES_V2`），名字可跨帧分片后由
///   服务端拼回，长度只受 [`MAX_COMMIT_BYTES`] 总预算约束。
/// * 分片总数超过 [`COMMIT_WIRE_MAX_CHUNKS`] 时返回空帧集：本次对账整份
///   跳过（服务端保留全部旧代理到宽限期）。需要区分"跳过"与"空名单"时用
///   [`encode_resume_commit_for_peer`] 并检查 [`ResumeCommitPlan::skipped`]。
///
/// 真连接上必须用 [`encode_resume_commit_for_peer`] 传入协商结果：旧服务端
/// 不认识 v2 tag，直接发 v2 帧会被它读成空名单。
pub fn encode_resume_commit(names: &[String]) -> Vec<Frame> {
    encode_resume_commit_for_peer(names, crate::nlink::Caps::ALL).frames
}

/// `None` = 分片数超出 u16 上限，调用方跳过整份对账。
fn encode_resume_commit_legacy(names: &[String]) -> Option<Vec<Frame>> {
    // 所有名字都能走旧格式时，片数可以在切分（克隆名字）之前 O(n) 算出：
    // 超过 u16::MAX 直接放弃，免得为注定无法编码的名单再拷贝几百 MB。
    if names.iter().all(|n| legacy_commit_name_ok(n))
        && legacy_commit_chunk_count(names) > COMMIT_WIRE_MAX_CHUNKS
    {
        return None;
    }
    let chunks = split_commit_names(names, COMMIT_CHUNK_BUDGET);
    if chunks.is_empty() {
        // 空名单也要发一条，表示"一个都不剩"，否则服务端不会对账
        return Some(vec![
            Frame::new(FrameKind::ResumeCommit).with(TAG_DETAIL, Vec::new())
        ]);
    }
    if chunks.len() == 1 {
        return Some(vec![
            Frame::new(FrameKind::ResumeCommit).with(TAG_DETAIL, chunks[0].join("\n").into_bytes())
        ]);
    }
    if chunks.len() > COMMIT_WIRE_MAX_CHUNKS {
        // 名字不都能走旧格式时 split 会按字符兜底拆，片数只能切完才知道。
        return None;
    }
    encode_commit_chunks(
        TAG_DETAIL,
        chunks
            .into_iter()
            .map(|part| part.join("\n").into_bytes())
            .collect(),
    )
}

/// 组装 `ResumeCommit` 分片。
///
/// 调用方每收到一片调用一次；返回 `Ok(Some(names))` 表示**已收齐**。
///
/// # 防护
///
/// * `total == 0` 或 `total > MAX_COMMIT_CHUNKS` 直接判错 —— 前者是坏帧，
///   后者是 DoS 尝试（否则恶意客户端可以声称 65535 片让服务端一直攒内存）；
/// * `idx >= total` 判错，防止用越界序号把表撑大；
/// * 单片载荷超过 [`COMMIT_CHUNK_BUDGET`] 判错；
/// * **累计字节**超过 [`MAX_COMMIT_BYTES`] 也判错 —— 片数在范围内但每片塞满时，
///   总量仍可能超出预算；
/// * 同一轮分片的编码方式必须一致（v2 是跨帧字节流，不能与换行分片混拼）；
/// * 收不到的片永远不完成，但表是按会话保存的，会话断开即释放。
#[derive(Debug, Default)]
pub struct CommitAssembler {
    total: u16,
    parts: Vec<Option<Vec<u8>>>,
    encoding: Option<CommitEncoding>,
    received: u16,
    /// 已收到的原始载荷累计字节数（用于总的字节预算检查）。
    bytes: usize,
}

impl CommitAssembler {
    pub fn new() -> Self {
        Self::default()
    }

    /// 喂一片原始载荷。返回 `Ok(Some(names))` = 收齐并解码成功；`Ok(None)` = 还差。
    ///
    /// `encoding` 必须整轮一致；`part` 是该片载荷的原始字节（旧格式是
    /// `TAG_DETAIL` 的换行文本，v2 是 `TAG_COMMIT_NAMES_V2` 的字节片段）。
    pub fn push(
        &mut self,
        idx: u16,
        total: u16,
        encoding: CommitEncoding,
        part: &[u8],
    ) -> Result<Option<Vec<String>>> {
        if total == 0 {
            bail!("ResumeCommit 分片总数为 0");
        }
        if total > MAX_COMMIT_CHUNKS {
            bail!("ResumeCommit 分片数 {total} 超过上限 {MAX_COMMIT_CHUNKS}");
        }
        if idx >= total {
            bail!("ResumeCommit 分片序号 {idx} 越界（总数 {total}）");
        }
        if part.len() > COMMIT_CHUNK_BUDGET {
            bail!(
                "ResumeCommit 单片 {} 字节超过上限 {COMMIT_CHUNK_BUDGET}",
                part.len()
            );
        }
        // 总片数变了说明是两轮分片混在一起，重置：只认最新一轮
        if self.total != total {
            self.total = total;
            self.parts = vec![None; total as usize];
            self.encoding = None;
            self.received = 0;
            self.bytes = 0;
        }
        match self.encoding {
            Some(prev) if prev != encoding => {
                bail!("ResumeCommit 分片编码方式不一致（前 {prev:?}，本片 {encoding:?}）");
            }
            Some(_) => {}
            None => self.encoding = Some(encoding),
        }

        // 字节预算：替换同一片时要先扣掉旧的
        let slot = &mut self.parts[idx as usize];
        let replaced = slot.as_ref().map(Vec::len).unwrap_or(0);
        let projected = self.bytes - replaced + part.len();
        if projected > MAX_COMMIT_BYTES {
            bail!("ResumeCommit 名单总量 {projected} 字节超过预算 {MAX_COMMIT_BYTES}");
        }
        if slot.is_none() {
            self.received += 1;
        }
        *slot = Some(part.to_vec());
        self.bytes = projected;

        if self.received == self.total {
            let encoding = self.encoding.unwrap_or(CommitEncoding::Legacy);
            let mut parts: Vec<Vec<u8>> = Vec::with_capacity(self.total as usize);
            // 用 flatten 而不是 `if let Some(..)` + append：
            // clippy 把后者判成"只用到 Some 变体"的多余写法。
            for v in self.parts.drain(..).flatten() {
                parts.push(v);
            }
            let total_bytes = self.bytes;
            self.total = 0;
            self.received = 0;
            self.bytes = 0;
            self.encoding = None;
            // 旧换行格式每片是一份**独立**的名单（片间没有分隔符），必须逐片
            // 解码再拼接 —— 否则片尾名字会和下一片片头名字粘成一个。
            // v2 是跨帧连续的字节流，先拼回整段再解。
            return match encoding {
                CommitEncoding::Legacy => {
                    let mut all: Vec<String> = Vec::new();
                    for part in &parts {
                        all.extend(decode_legacy_commit_names(part)?);
                    }
                    Ok(Some(all))
                }
                CommitEncoding::V2 => {
                    let mut all: Vec<u8> = Vec::with_capacity(total_bytes);
                    for part in &parts {
                        all.extend_from_slice(part);
                    }
                    Ok(Some(decode_commit_names_v2(&all)?))
                }
            };
        }
        Ok(None)
    }

    pub fn is_idle(&self) -> bool {
        self.total == 0
    }
}

/// 扩展帧类型。
///
/// 数字一旦发布就不能改语义（只能新增）。不认识的一律整帧忽略。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameKind {
    /// 端到端 trace：控制连接与数据面共享同一个 trace id。
    Trace = 1,
    /// 端口敲门（控制面授权，数据面另有魔术字敲门）。
    Knock = 2,
    /// 批量申请工作连接。
    BatchReq = 3,
    /// 批量申请的回执。
    BatchResp = 4,
    /// 断线续传：客户端出示 ticket。
    ResumeReq = 5,
    /// 断线续传的回执。
    ResumeResp = 6,
    /// 零信任身份令牌。
    Identity = 7,
    /// 限流规则下发 / 回报。
    RateLimit = 8,
    /// P2P 探测请求（TTL 阶梯）。
    NatProbe = 9,
    /// P2P 探测结果（含失败原因码）。
    NatResult = 10,
    /// XTCP 直连策略。
    XtcpPolicy = 11,
    /// 通用失败回报（带原因码）。
    Failure = 12,
    /// 兼容性边界探测。
    CompatProbe = 13,
    /// 兼容性边界探测回执。
    CompatResp = 14,
    /// 续传完成后的代理清单（客户端 -> 服务端）。
    ///
    /// 客户端在续传会话里把**最终**代理名列表发上来，服务端据此回收
    /// "上次会话有、这次配置里已经删掉"的监听器。没有这一帧时服务端
    /// 只能保守保留旧监听器到 TTL 过期。
    ResumeCommit = 15,
}

impl FrameKind {
    pub fn from_u8(v: u8) -> Option<Self> {
        Some(match v {
            1 => Self::Trace,
            2 => Self::Knock,
            3 => Self::BatchReq,
            4 => Self::BatchResp,
            5 => Self::ResumeReq,
            6 => Self::ResumeResp,
            7 => Self::Identity,
            8 => Self::RateLimit,
            9 => Self::NatProbe,
            10 => Self::NatResult,
            11 => Self::XtcpPolicy,
            12 => Self::Failure,
            13 => Self::CompatProbe,
            14 => Self::CompatResp,
            15 => Self::ResumeCommit,
            _ => return None,
        })
    }

    pub fn as_u8(self) -> u8 {
        self as u8
    }
}

/// 一条扩展帧。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    pub kind: FrameKind,
    pub flags: u16,
    pub tlvs: TlvMap,
}

/// 解码结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decoded<T> {
    Known(T),
    /// 版本或类型不认识：整帧忽略，连接照常。
    Unknown {
        version: u8,
        kind: u8,
    },
}

impl Frame {
    pub fn new(kind: FrameKind) -> Self {
        Self {
            kind,
            flags: 0,
            tlvs: TlvMap::new(),
        }
    }

    pub fn with(mut self, tag: u16, value: impl Into<Vec<u8>>) -> Self {
        self.tlvs.push(tag, value);
        self
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(32);
        out.push(crate::nlink::PROTOCOL_VERSION);
        out.push(self.kind.as_u8());
        out.extend_from_slice(&self.flags.to_be_bytes());
        // 上面不可能失败（tag 与 len 都是定长），这里 unwrap 也安全；
        // 但既然返回值是 Result，就不在库内部制造 panic 点。
        let _ = self.tlvs.encode_into(&mut out);
        out
    }

    pub fn decode(buf: &[u8]) -> Result<Decoded<Self>> {
        if buf.len() < 4 {
            bail!("扩展帧头不完整（{} 字节）", buf.len());
        }
        let version = buf[0];
        let kind = buf[1];
        let flags = u16::from_be_bytes([buf[2], buf[3]]);
        if version != crate::nlink::PROTOCOL_VERSION {
            return Ok(Decoded::Unknown { version, kind });
        }
        let Some(kind) = FrameKind::from_u8(kind) else {
            return Ok(Decoded::Unknown { version, kind });
        };
        let tlvs = TlvMap::decode_all(buf, 4)?;
        Ok(Decoded::Known(Self { kind, flags, tlvs }))
    }
}

// ---------------------------------------------------------------------------
// preamble
// ---------------------------------------------------------------------------

/// 客户端第一条协议消息之前的那段"搭车"信息。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Preamble {
    pub version: u8,
    pub caps: crate::nlink::Caps,
    pub flags: u8,
    pub session: crate::nlink::ConnectionId,
    pub tlvs: TlvMap,
}

/// `magic(8) + version(1) + caps(8) + flags(1) + session(16) + tlv_len(2)`
pub const PREAMBLE_FIXED: usize = 36;

impl Preamble {
    pub fn new(caps: crate::nlink::Caps, session: crate::nlink::ConnectionId) -> Self {
        Self {
            version: crate::nlink::PROTOCOL_VERSION,
            caps,
            flags: crate::nlink::FLAG_ENABLED,
            session,
            tlvs: TlvMap::new(),
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut body = Vec::with_capacity(32);
        let _ = self.tlvs.encode_into(&mut body);
        let mut out = Vec::with_capacity(PREAMBLE_FIXED + body.len());
        out.extend_from_slice(&crate::nlink::MAGIC);
        out.push(self.version);
        out.extend_from_slice(&self.caps.bits().to_be_bytes());
        out.push(self.flags);
        out.extend_from_slice(self.session.as_bytes());
        out.extend_from_slice(&(body.len() as u16).to_be_bytes());
        out.extend_from_slice(&body);
        out
    }

    /// 解析固定部分 + TLV。`buf` 不包含那 8 字节魔术字（调用方已经比对过）。
    pub fn decode_after_magic(buf: &[u8]) -> Result<Self> {
        if buf.len() < PREAMBLE_FIXED - 8 {
            bail!("preamble 不完整（{} 字节）", buf.len());
        }
        let version = buf[0];
        let caps = u64::from_be_bytes([
            buf[1], buf[2], buf[3], buf[4], buf[5], buf[6], buf[7], buf[8],
        ]);
        let flags = buf[9];
        let mut sid = [0u8; 16];
        sid.copy_from_slice(&buf[10..26]);
        let tlv_len = u16::from_be_bytes([buf[26], buf[27]]) as usize;
        if buf.len() < 28 + tlv_len {
            bail!("preamble 的 TLV 长度 {tlv_len} 超出缓冲");
        }
        let tlvs = TlvMap::decode_all(&buf[28..28 + tlv_len], 0)?;
        Ok(Self {
            version,
            caps: crate::nlink::Caps::new(caps),
            flags,
            session: crate::nlink::ConnectionId::from_bytes(sid),
            tlvs,
        })
    }

    pub fn enabled(&self) -> bool {
        self.flags & crate::nlink::FLAG_ENABLED != 0
    }

    pub fn wants_resume(&self) -> bool {
        self.flags & crate::nlink::FLAG_RESUME != 0
    }

    pub fn wants_quic(&self) -> bool {
        self.flags & crate::nlink::FLAG_QUIC != 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::nlink::{CAP_RESUME, CAP_RESUME_COMMIT_V2, CAP_TRACE};

    #[test]
    fn 帧往返编解码() {
        let f = Frame::new(FrameKind::BatchReq)
            .with(TAG_COUNT, 8u32.to_be_bytes().to_vec())
            .with(TAG_TRACE_ID, vec![7u8; 16]);
        let raw = f.encode();
        match Frame::decode(&raw).unwrap() {
            Decoded::Known(got) => {
                assert_eq!(got.kind, FrameKind::BatchReq);
                assert_eq!(got.tlvs.get_u32(TAG_COUNT), Some(8));
                assert_eq!(got.tlvs.get(TAG_TRACE_ID).unwrap().len(), 16);
            }
            other => panic!("应解出已知帧，实际 {other:?}"),
        }
    }

    #[test]
    fn 不认识的_tlv_被跳过而不是报错() {
        // 手工拼一个含未来 tag 的帧
        let mut raw = vec![
            crate::nlink::PROTOCOL_VERSION,
            FrameKind::Trace.as_u8(),
            0,
            0,
        ];
        raw.extend_from_slice(&0x4EFFu16.to_be_bytes()); // 未来 tag
        raw.extend_from_slice(&5u32.to_be_bytes());
        raw.extend_from_slice(b"hello");
        raw.extend_from_slice(&TAG_TRACE_ID.to_be_bytes());
        raw.extend_from_slice(&2u32.to_be_bytes());
        raw.extend_from_slice(&[9, 9]);
        match Frame::decode(&raw).unwrap() {
            Decoded::Known(f) => {
                assert_eq!(f.kind, FrameKind::Trace);
                assert_eq!(f.tlvs.get(TAG_TRACE_ID), Some(&[9u8, 9][..]));
                assert_eq!(f.tlvs.len(), 2, "未知 tag 也要保留在 map 里（可再转发）");
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn 未来版本的帧整帧忽略() {
        let raw = vec![crate::nlink::PROTOCOL_VERSION + 1, 1, 0, 0];
        match Frame::decode(&raw).unwrap() {
            Decoded::Unknown { version, kind } => {
                assert_eq!(version, crate::nlink::PROTOCOL_VERSION + 1);
                assert_eq!(kind, 1);
            }
            other => panic!("未来版本必须忽略，实际 {other:?}"),
        }
    }

    #[test]
    fn 未来帧类型整帧忽略() {
        let raw = vec![crate::nlink::PROTOCOL_VERSION, 0xFE, 0, 0];
        assert!(matches!(
            Frame::decode(&raw).unwrap(),
            Decoded::Unknown { kind: 0xFE, .. }
        ));
    }

    #[test]
    fn 坏长度必须报错() {
        let mut raw = vec![
            crate::nlink::PROTOCOL_VERSION,
            FrameKind::Trace.as_u8(),
            0,
            0,
        ];
        raw.extend_from_slice(&TAG_TRACE_ID.to_be_bytes());
        raw.extend_from_slice(&999u32.to_be_bytes());
        assert!(
            Frame::decode(&raw).is_err(),
            "长度指到缓冲外是坏帧，不能静默"
        );
    }

    #[test]
    fn preamble_往返() {
        let sid = crate::nlink::ConnectionId::random();
        let mut p = Preamble::new(crate::nlink::Caps(CAP_TRACE | CAP_RESUME), sid);
        p.flags |= crate::nlink::FLAG_RESUME;
        p.tlvs.push(TAG_TRACE_ID, vec![3u8; 16]);
        let raw = p.encode();
        assert_eq!(&raw[..8], &crate::nlink::MAGIC);
        let got = Preamble::decode_after_magic(&raw[8..]).unwrap();
        assert_eq!(got.caps, p.caps);
        assert_eq!(got.session, sid);
        assert!(got.wants_resume());
        assert_eq!(got.tlvs.get(TAG_TRACE_ID).unwrap().len(), 16);
        assert_eq!(raw.len(), PREAMBLE_FIXED + 22);
    }

    #[test]
    fn preamble_批量请求_tlv_往返() {
        let sid = crate::nlink::ConnectionId::random();
        let mut p = Preamble::new(crate::nlink::Caps(crate::nlink::CAP_BATCH_WORK), sid);
        p.tlvs.push(
            crate::nlink::frame::TAG_BATCH_WORK_CONN,
            6u32.to_be_bytes().to_vec(),
        );
        let raw = p.encode();
        let got = Preamble::decode_after_magic(&raw[8..]).unwrap();
        assert_eq!(
            got.tlvs.get_u32(crate::nlink::frame::TAG_BATCH_WORK_CONN),
            Some(6)
        );
        // 旧客户端不带该 TLV 时仍然能正常解析（None 由服务端回退到默认值）。
        let old = Preamble::new(crate::nlink::Caps::EMPTY, sid);
        let old_raw = old.encode();
        let old_got = Preamble::decode_after_magic(&old_raw[8..]).unwrap();
        assert_eq!(
            old_got
                .tlvs
                .get_u32(crate::nlink::frame::TAG_BATCH_WORK_CONN),
            None
        );
    }

    #[test]
    fn preamble_截断报错而不是猜() {
        let sid = crate::nlink::ConnectionId::random();
        let raw = Preamble::new(crate::nlink::Caps::EMPTY, sid).encode();
        for cut in [1usize, 8, 20, 27] {
            assert!(
                Preamble::decode_after_magic(&raw[8..8 + cut]).is_err(),
                "截断 {cut} 字节时必须报错"
            );
        }
    }

    /// v1 的消息长度前缀是 10240，扩展帧必须留得下 9 字节头。
    ///
    /// 用 const 断言而不是运行时 ssert!：这是**编译期常量之间的关系**，
    /// 运行期断言会被 clippy 判成"断言值恒为真"，而且真出问题时也要等到
    /// 跑测试才发现 —— const 断言让它在编译期就失败。
    const _: () = assert!(MAX_FRAME + 9 < 10240);

    // ---- ResumeCommit 分片 ----

    /// 把 `encode_resume_commit` 的产物按线上路径完整走一遍：
    /// 单帧直接解码，多帧走 `CommitAssembler` 重组；并检查每帧不超过
    /// [`MAX_FRAME`] 上限（发送端 `send_nlink` 的硬约束）。
    fn resume_commit_roundtrip(frames: &[Frame], asm: &mut CommitAssembler) -> Vec<String> {
        let mut got: Option<Vec<String>> = None;
        for f in frames {
            let encoded = f.encode();
            assert!(
                encoded.len() <= MAX_FRAME,
                "ResumeCommit 帧 {} 字节超过 MAX_FRAME {MAX_FRAME}",
                encoded.len()
            );
            let enc = CommitEncoding::detect(&f.tlvs);
            let part = enc.payload(&f.tlvs);
            let maybe = if let Some((idx, total)) = f.tlvs.commit_chunk_info() {
                asm.push(idx, total, enc, part).expect("分片应当合法")
            } else {
                Some(decode_commit_names(enc, part).expect("单帧名单应当合法"))
            };
            if let Some(all) = maybe {
                got = Some(all);
            }
        }
        got.expect("名单应当收齐")
    }

    fn resume_commit_names(frames: &[Frame]) -> Vec<String> {
        resume_commit_roundtrip(frames, &mut CommitAssembler::new())
    }

    #[test]
    fn 单帧能装下时不分片且不带分片标记() {
        let names = vec!["alice.tcp1".to_string(), "alice.tcp2".to_string()];
        let frames = encode_resume_commit(&names);
        assert_eq!(frames.len(), 1, "小名单应当只发一帧");
        assert!(
            frames[0].tlvs.commit_chunk_info().is_none(),
            "单帧不应带分片标记（保持与 0.7.1 线上格式一致）"
        );
        let body = frames[0].tlvs.get_str(TAG_DETAIL).unwrap();
        assert_eq!(body, "alice.tcp1\nalice.tcp2");
    }

    #[test]
    fn 空名单也会发一条空帧() {
        let frames = encode_resume_commit(&[]);
        assert_eq!(frames.len(), 1);
        assert_eq!(frames[0].tlvs.get_str(TAG_DETAIL).unwrap(), "");
    }

    #[test]
    fn 超长名单会分片且每片都不超上限() {
        // 造 2000 个名字，每个 40 字节 → 约 80 KB，必然超过单帧
        let names: Vec<String> = (0..2000)
            .map(|i| format!("user{i:04}.proxy-name-padding-xxxx"))
            .collect();
        let frames = encode_resume_commit(&names);
        assert!(frames.len() > 1, "应当被拆成多帧（实际 {}）", frames.len());
        assert!(
            frames.len() <= MAX_COMMIT_CHUNKS as usize,
            "片数不能超过上限"
        );
        for f in &frames {
            let detail_len = f.tlvs.get(TAG_DETAIL).map(|v| v.len()).unwrap_or(0);
            assert!(
                detail_len <= COMMIT_CHUNK_BUDGET,
                "单片 {detail_len} 字节超过预算 {COMMIT_CHUNK_BUDGET}"
            );
        }
    }

    #[test]
    fn 分片按名字边界切不切断单个名字() {
        let names: Vec<String> = (0..300)
            .map(|i| format!("u{i}.a-fairly-long-proxy-name-for-testing"))
            .collect();
        let chunks = split_commit_names(&names, COMMIT_CHUNK_BUDGET);
        let mut flat: Vec<String> = Vec::new();
        for c in &chunks {
            for n in c {
                // 每个名字都必须是完整的
                assert!(names.contains(n), "分片里出现了被截断的名字：{n}");
                flat.push(n.clone());
            }
        }
        assert_eq!(flat, names, "重组后必须与原始顺序完全一致");
    }

    #[test]
    fn 组装器收齐后返回完整名单() {
        let names: Vec<String> = (0..1500)
            .map(|i| format!("user.proxy-{i:05}-padding-xxxxxxxx"))
            .collect();
        let frames = encode_resume_commit(&names);
        assert!(frames.len() > 1);

        let mut asm = CommitAssembler::new();
        let got = resume_commit_roundtrip(&frames, &mut asm);
        assert_eq!(got, names, "重组的名单必须与原始一致");
        assert!(asm.is_idle(), "收齐后组装器应复位");
    }

    #[test]
    fn 分片数超上限被拒() {
        let mut asm = CommitAssembler::new();
        let e = asm
            .push(
                0,
                MAX_COMMIT_CHUNKS.saturating_add(1),
                CommitEncoding::Legacy,
                b"x",
            )
            .unwrap_err();
        assert!(format!("{e:#}").contains("超过上限"), "应当报超限：{e:#}");
    }

    /// 片数在范围内、但**累计字节**超预算时也必须拒。
    ///
    /// 这是 0.7.4 新加的防护：0.7.2 只按"片数 ≤ 64"限，现在改成按字节预算，
    /// 就需要一条针对"每片塞满"的测试 —— 否则片数合法却能把内存吃光。
    #[test]
    fn 累计字节超预算被拒() {
        let mut asm = CommitAssembler::new();
        let full = vec![b'x'; COMMIT_CHUNK_BUDGET];
        let total = MAX_COMMIT_CHUNKS;
        // 前置：允许的最大片数全部塞满时，总量必须真的能超过总预算，
        // 否则这条测试就是恒真。
        assert!((total as usize) * COMMIT_CHUNK_BUDGET > MAX_COMMIT_BYTES);

        let mut err = None;
        for i in 0..total {
            if let Err(e) = asm.push(i, total, CommitEncoding::Legacy, &full) {
                err = Some(e);
                break;
            }
        }
        let e = err.expect("全部片塞满后必须触发累计预算");
        assert!(
            format!("{e:#}").contains("超过预算"),
            "累计超预算必须报错：{e:#}"
        );
    }

    /// 预算上限足够装下非常大的名单。
    ///
    /// 0.7.2 的 64 片 ≈ 512 KiB（约 1.3 万代理）；0.7.4 提到 8 MiB
    /// （约 20 万代理）。这条测试钉住"上限不能被悄悄改小"。
    #[test]
    fn 预算能装下十万级代理名() {
        // 造 5 万个 40 字节的代理名 ≈ 2 MB，仍在预算内
        let names: Vec<String> = (0..50_000)
            .map(|i| format!("u.proxy-{i:06}-padding-xxxxxxxx"))
            .collect();
        let total: usize = names.iter().map(|n| n.len() + 1).sum();
        assert!(
            total < MAX_COMMIT_BYTES,
            "5 万个代理名（{total} 字节）应当能装进预算 {MAX_COMMIT_BYTES}"
        );

        let frames = encode_resume_commit(&names);
        assert!(
            frames.len() <= MAX_COMMIT_CHUNKS as usize,
            "片数 {} 不应超过上限 {}",
            frames.len(),
            MAX_COMMIT_CHUNKS
        );

        // 走一遍完整重组，确认大名单不会在中途出问题
        let got = resume_commit_names(&frames);
        assert_eq!(got.len(), 50_000, "重组的代理数必须对得上");
        assert_eq!(got, names, "重组顺序与内容必须与原始一致");
    }

    #[test]
    fn 分片序号越界被拒() {
        let mut asm = CommitAssembler::new();
        let e = asm.push(3, 3, CommitEncoding::Legacy, b"x").unwrap_err();
        assert!(format!("{e:#}").contains("越界"), "应当报越界：{e:#}");
    }

    #[test]
    fn 分片总数为零被拒() {
        let mut asm = CommitAssembler::new();
        let e = asm.push(0, 0, CommitEncoding::Legacy, b"x").unwrap_err();
        assert!(format!("{e:#}").contains("总数为 0"), "应当报错：{e:#}");
    }

    #[test]
    fn 分片乱序到达也能正确重组() {
        let mut asm = CommitAssembler::new();
        // 先喂第 2 片，再喂第 1 片，最后第 0 片
        assert!(asm
            .push(2, 3, CommitEncoding::Legacy, b"c")
            .unwrap()
            .is_none());
        assert!(asm
            .push(1, 3, CommitEncoding::Legacy, b"b")
            .unwrap()
            .is_none());
        let all = asm
            .push(0, 3, CommitEncoding::Legacy, b"a")
            .unwrap()
            .expect("收齐");
        // 结果必须按片序号排序，不是按到达顺序
        assert_eq!(all, vec!["a".to_string(), "b".into(), "c".into()]);
    }

    #[test]
    fn 重复到达的分片不会重复计入() {
        let mut asm = CommitAssembler::new();
        assert!(asm
            .push(0, 2, CommitEncoding::Legacy, b"a")
            .unwrap()
            .is_none());
        // 同一片再来一次：不应把 received 加两次
        assert!(asm
            .push(0, 2, CommitEncoding::Legacy, b"a")
            .unwrap()
            .is_none());
        let all = asm
            .push(1, 2, CommitEncoding::Legacy, b"b")
            .unwrap()
            .expect("收齐");
        assert_eq!(all, vec!["a".to_string(), "b".into()]);
    }

    #[test]
    fn 新一轮分片会重置旧状态() {
        let mut asm = CommitAssembler::new();
        // 上一轮只到了一片就断了
        assert!(asm
            .push(0, 3, CommitEncoding::Legacy, b"old")
            .unwrap()
            .is_none());
        // 新一轮：总数变成 2
        assert!(asm
            .push(0, 2, CommitEncoding::Legacy, b"new1")
            .unwrap()
            .is_none());
        let all = asm
            .push(1, 2, CommitEncoding::Legacy, b"new2")
            .unwrap()
            .expect("收齐");
        assert_eq!(
            all,
            vec!["new1".to_string(), "new2".into()],
            "不能混进上一轮的数据"
        );
    }

    // ---- Round 15：无歧义编码 / 精确解析 / 超预算名字 ----

    #[test]
    fn 嵌入换行或回车的名字用_v2_无损往返() {
        let names = vec![
            "alice.a\nb".to_string(),
            "alice.c\r\nd".to_string(),
            "alice. trailing ".to_string(),
            "alice.plain".to_string(),
            "".to_string(),
        ];
        let frames = encode_resume_commit(&names);
        assert!(
            frames
                .iter()
                .all(|f| f.tlvs.get(TAG_COMMIT_NAMES_V2).is_some()),
            "含换行的名单必须走 v2，不能再用换行分隔"
        );
        assert!(
            frames.iter().all(|f| f.tlvs.get(TAG_DETAIL).is_none()),
            "v2 帧不应同时塞旧 TAG_DETAIL"
        );
        assert_eq!(resume_commit_names(&frames), names, "v2 必须无损往返");

        // 单个带换行的名字：一帧 v2，不带分片标记，服务端能直接解出原名。
        let single = encode_resume_commit(&["alice.a\nb".to_string()]);
        assert_eq!(single.len(), 1);
        assert!(single[0].tlvs.commit_chunk_info().is_none());
        let enc = CommitEncoding::detect(&single[0].tlvs);
        assert_eq!(enc, CommitEncoding::V2);
        assert_eq!(
            decode_commit_names(enc, enc.payload(&single[0].tlvs)).unwrap(),
            vec!["alice.a\nb".to_string()]
        );
    }

    #[test]
    fn 旧换行格式解码精确保留空白() {
        // 空载荷表示空名单（0.7.1：一个都不剩）。
        assert_eq!(
            decode_commit_names(CommitEncoding::Legacy, b"").unwrap(),
            Vec::<String>::new()
        );
        // 不 trim、不丢空行、不把 \r 当分隔符。
        assert_eq!(
            decode_commit_names(CommitEncoding::Legacy, b" alice.a \n\nb\r\nc").unwrap(),
            vec![
                " alice.a ".to_string(),
                "".to_string(),
                "b\r".to_string(),
                "c".to_string()
            ]
        );

        // 普通名单（含首尾空白）仍走 0.7.1 的换行线上格式，服务端精确解析后
        // 重组结果与原始完全一致（旧实现会 trim 掉首尾空白导致对不上）。
        let names = vec![" alice.a ".to_string(), "b".to_string()];
        let frames = encode_resume_commit(&names);
        assert_eq!(frames.len(), 1);
        assert!(frames[0].tlvs.commit_chunk_info().is_none());
        assert_eq!(
            frames[0].tlvs.get(TAG_DETAIL).unwrap(),
            b" alice.a \nb",
            "空白名字沿用旧格式仍应原样拼接"
        );
        assert_eq!(resume_commit_names(&frames), names);
    }

    // ---- Round 16：v2 编码必须经能力协商，旧服务端不能被误关代理 ----

    /// 按 v0.7.10 服务端的旧解码语义读一帧（只读 `TAG_DETAIL`，逐行 trim 掉空项）。
    fn legacy_v0_7_10_decode(tlvs: &TlvMap) -> Vec<String> {
        tlvs.get_str(TAG_DETAIL)
            .unwrap_or_default()
            .lines()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect()
    }

    #[test]
    fn 旧服务端未协商_v2_时普通名单仍走旧换行格式() {
        let names = vec!["alice.tcp1".to_string(), "alice.tcp2".to_string()];
        let plan = encode_resume_commit_for_peer(&names, crate::nlink::Caps(CAP_RESUME));
        assert!(plan.skipped.is_empty());
        assert_eq!(plan.frames.len(), 1);
        assert!(plan.frames[0].tlvs.get(TAG_DETAIL).is_some());
        assert!(plan.frames[0].tlvs.get(TAG_COMMIT_NAMES_V2).is_none());
        assert_eq!(legacy_v0_7_10_decode(&plan.frames[0].tlvs), names);
        assert_eq!(resume_commit_names(&plan.frames), names);
    }

    #[test]
    fn 未协商_v2_时旧服务端不认识的名字整份跳过而不是发空名单() {
        // 混合名单：普通名字 + 换行 / 首尾空白 / 超长 / 空名。
        let names = vec![
            "alice.keep".to_string(),
            "alice.a\nb".to_string(),
            " alice.pad ".to_string(),
            format!("alice.{}", "x".repeat(COMMIT_CHUNK_BUDGET + 1)),
            String::new(),
        ];
        let old = crate::nlink::Caps(CAP_RESUME);
        let plan = encode_resume_commit_for_peer(&names, old);
        assert!(
            plan.frames.is_empty(),
            "未协商 v2 时绝不能发出只有 TAG_COMMIT_NAMES_V2 的帧（旧服务端会读成空名单）"
        );
        assert_eq!(
            plan.skipped, names,
            "整份名单都应标记为未上报，旧服务端保守保留全部旧代理"
        );

        // 全是不安全名字时同样跳过，绝不能用空 TAG_DETAIL 让旧服务端关掉全部代理。
        let only_special = vec!["alice.a\nb".to_string()];
        let plan = encode_resume_commit_for_peer(&only_special, old);
        assert!(plan.frames.is_empty());
        assert_eq!(plan.skipped, only_special);

        // 空名单是明确信号"一个都不剩"：仍要发一条空 legacy 帧完成对账。
        let plan = encode_resume_commit_for_peer(&[], old);
        assert!(plan.skipped.is_empty());
        assert_eq!(plan.frames.len(), 1);
        assert_eq!(
            legacy_v0_7_10_decode(&plan.frames[0].tlvs),
            Vec::<String>::new()
        );
    }

    #[test]
    fn 协商_v2_后特殊名字走_v2_而旧服务端会把_v2_帧读成空名单() {
        let names = vec![
            "alice.keep".to_string(),
            "alice.a\nb".to_string(),
            " alice.pad ".to_string(),
        ];
        let modern = crate::nlink::Caps(CAP_RESUME | CAP_RESUME_COMMIT_V2);
        let v2 = encode_resume_commit_for_peer(&names, modern);
        assert!(v2.skipped.is_empty());
        assert!(!v2.frames.is_empty());
        assert!(
            v2.frames
                .iter()
                .all(|f| f.tlvs.get(TAG_COMMIT_NAMES_V2).is_some()
                    && f.tlvs.get(TAG_DETAIL).is_none()),
            "协商成功后特殊名字必须走 v2 且不混发 TAG_DETAIL"
        );
        assert_eq!(resume_commit_names(&v2.frames), names, "v2 必须无损往返");

        // 这正是不协商时会踩的坑：旧服务端只读 TAG_DETAIL，得到空名单。
        let old_view: Vec<String> = v2
            .frames
            .iter()
            .flat_map(|f| legacy_v0_7_10_decode(&f.tlvs))
            .collect();
        assert!(
            old_view.is_empty(),
            "0.7.10 服务端只认 TAG_DETAIL；v2 帧必须经协商才发：{old_view:?}"
        );

        // 0.7.10 还会 trim 名字，所以首尾空白对旧服务端也不安全。
        assert!(legacy_commit_name_ok(" alice.pad "));
        assert!(!legacy_commit_name_old_server_ok(" alice.pad "));
    }

    #[test]
    fn 未协商_v2_时旧服务端兼容的长名单仍按旧格式分片() {
        let names: Vec<String> = (0..2000)
            .map(|i| format!("user{i:04}.proxy-name-padding-xxxx"))
            .collect();
        let plan = encode_resume_commit_for_peer(&names, crate::nlink::Caps(CAP_RESUME));
        assert!(plan.skipped.is_empty());
        assert!(plan.frames.len() > 1, "长名单仍应被拆成多帧");
        assert!(plan
            .frames
            .iter()
            .all(|f| f.tlvs.get(TAG_COMMIT_NAMES_V2).is_none()));
        let old_view: Vec<String> = plan
            .frames
            .iter()
            .flat_map(|f| legacy_v0_7_10_decode(&f.tlvs))
            .collect();
        assert_eq!(old_view, names, "旧服务端按片拼回的名单必须与原始一致");
        assert_eq!(resume_commit_names(&plan.frames), names);
    }

    #[test]
    fn 单个超预算名字分片后能无损重组() {
        let big = format!("alice.{}", "x".repeat(COMMIT_CHUNK_BUDGET * 2));
        let names = vec![
            "alice.ok".to_string(),
            big.clone(),
            "alice.tail".to_string(),
        ];
        let frames = encode_resume_commit(&names);
        assert!(frames.len() >= 3, "超预算名字必须跨多帧");
        assert!(
            frames
                .iter()
                .all(|f| f.tlvs.get(TAG_COMMIT_NAMES_V2).is_some()),
            "超预算名字必须走 v2"
        );
        for f in &frames {
            assert!(
                f.encode().len() <= MAX_FRAME,
                "每帧必须能通过 send_nlink 的 MAX_FRAME 检查（实际 {}）",
                f.encode().len()
            );
        }
        assert_eq!(resume_commit_names(&frames), names, "名字跨帧后仍须无损");
    }

    #[test]
    fn 单名字超过预算时_split_commit_names_每片不超预算() {
        let budget = 16;
        let name = "代理".repeat(10); // 60 字节（多字节 UTF-8）
        let chunks = split_commit_names(std::slice::from_ref(&name), budget);
        assert!(chunks.len() > 1);
        let mut flat = String::new();
        for c in &chunks {
            let joined = c.join("\n");
            assert!(
                joined.len() <= budget,
                "单片 {} 字节超过预算 {budget}",
                joined.len()
            );
            flat.push_str(&joined);
        }
        assert_eq!(flat, name, "按字符边界切开后应能拼回原名");
    }

    #[test]
    fn v2_解码拒绝畸形载荷() {
        let payload = encode_commit_names_v2(&["a\nb".to_string()]);
        assert!(decode_commit_names_v2(&payload).is_ok());
        assert!(decode_commit_names_v2(b"NOPE").is_err(), "魔数不对要拒");
        assert!(
            decode_commit_names_v2(&payload[..payload.len() - 1]).is_err(),
            "截断要拒"
        );
        let mut trailing = payload.clone();
        trailing.push(0);
        assert!(decode_commit_names_v2(&trailing).is_err(), "尾随垃圾要拒");
        // 非法 UTF-8：count=1, len=1, byte 0xFF
        let mut bad = COMMIT_V2_MAGIC.to_vec();
        bad.extend_from_slice(&1u32.to_be_bytes());
        bad.extend_from_slice(&1u32.to_be_bytes());
        bad.push(0xff);
        assert!(decode_commit_names_v2(&bad).is_err(), "非法 UTF-8 要拒");
        // 条数大到明显超出载荷容量（防大分配）
        let mut bad_count = COMMIT_V2_MAGIC.to_vec();
        bad_count.extend_from_slice(&u32::MAX.to_be_bytes());
        assert!(decode_commit_names_v2(&bad_count).is_err());
    }

    #[test]
    fn 分片混合编码被拒() {
        let mut asm = CommitAssembler::new();
        assert!(asm.push(0, 2, CommitEncoding::V2, b"x").unwrap().is_none());
        let e = asm.push(1, 2, CommitEncoding::Legacy, b"y").unwrap_err();
        assert!(format!("{e:#}").contains("编码"), "{e:#}");
    }

    #[test]
    fn 单片超预算被拒() {
        let mut asm = CommitAssembler::new();
        let too_big = vec![b'x'; COMMIT_CHUNK_BUDGET + 1];
        let e = asm
            .push(0, 2, CommitEncoding::Legacy, &too_big)
            .unwrap_err();
        assert!(format!("{e:#}").contains("超过上限"), "{e:#}");
    }

    // ---- Round 21：旧换行填充率与片数上限 ----

    /// Round 21 回归：1031 个 4075 B 名字（共 4,201,325 B，仅约半个预算）
    /// 在旧换行格式下必须一片一个名字（`4075 + 1 + 4075 > 8150`），共 1031 片。
    /// 旧上限 1030 会把它们全部拒掉；新上限 2059 必须全部收下。
    #[test]
    fn 回归_1031_个_4075_字节名字不再被分片上限拒绝() {
        let names: Vec<String> = (0..1031)
            .map(|i| format!("p{i:05}-{}", "x".repeat(4075 - 7)))
            .collect();
        assert!(names.iter().all(|n| n.len() == 4075));
        let total_name_bytes: usize = names.iter().map(String::len).sum();
        assert_eq!(total_name_bytes, 4_201_325);
        assert!(total_name_bytes <= MAX_COMMIT_BYTES);

        let legacy_chunks = split_commit_names(&names, COMMIT_CHUNK_BUDGET);
        assert_eq!(legacy_chunks.len(), 1031, "4075 B 名字必须一片一个");
        assert_eq!(legacy_commit_chunk_count(&names), legacy_chunks.len());
        assert_eq!(legacy_chunks.len(), LEGACY_V2_PEER_MAX_COMMIT_CHUNKS + 1);
        assert_eq!(MAX_COMMIT_CHUNKS as usize, 2059);
        assert_eq!(LEGACY_V2_PEER_MAX_COMMIT_CHUNKS, 1030);

        // 未协商 v2（0.7.10/0.7.11 旧服务端）：仍走 legacy；新服务端必须收下
        // 1031 片（旧上限 1030 会全拒）。
        let old = crate::nlink::Caps(CAP_RESUME);
        let plan = encode_resume_commit_for_peer(&names, old);
        assert!(plan.skipped.is_empty());
        assert_eq!(plan.frames.len(), 1031);
        assert!(plan.frames.iter().all(|f| {
            f.tlvs.get(TAG_DETAIL).is_some() && f.tlvs.get(TAG_COMMIT_NAMES_V2).is_none()
        }));
        assert_eq!(
            resume_commit_names(&plan.frames),
            names,
            "1031 片旧换行格式必须能被新服务端全部收齐"
        );

        // 协商了 v2 的对端：旧换行 1031 片超过旧版 1030 上限，改用 v2 后只有
        // 517 片（≤ 1030），所以即便对端还是 Round 21 之前的 v2 服务端也能收下。
        let modern = crate::nlink::Caps(CAP_RESUME | CAP_RESUME_COMMIT_V2);
        let plan = encode_resume_commit_for_peer(&names, modern);
        assert!(plan.skipped.is_empty());
        assert!(
            plan.frames.iter().all(|f| {
                f.tlvs.get(TAG_COMMIT_NAMES_V2).is_some() && f.tlvs.get(TAG_DETAIL).is_none()
            }),
            "旧换行超过 1030 片且 v2 总量在预算内时应改用 v2"
        );
        assert_eq!(plan.frames.len(), 517);
        assert!(plan.frames.len() <= LEGACY_V2_PEER_MAX_COMMIT_CHUNKS);
        assert_eq!(
            resume_commit_names(&plan.frames),
            names,
            "v2 回退必须无损往返"
        );

        // 1030 × 4075 B 未超过旧上限：仍保持 legacy，不因协商了 v2 就改变格式。
        let below: Vec<String> = names[..1030].to_vec();
        let plan = encode_resume_commit_for_peer(&below, modern);
        assert_eq!(plan.frames.len(), 1030);
        assert!(plan.frames.iter().all(|f| f.tlvs.get(TAG_DETAIL).is_some()));
        assert_eq!(resume_commit_names(&plan.frames), below);
    }

    /// 旧换行分片的最坏情况：1 B 与 8149 B 名字交替，两者无法同片
    /// （`1 + 1 + 8149 > 8150`），于是 1030 个短名 + 1029 个长名产生 2059 片、
    /// 总载荷 8,386,351 B（仍在 8 MiB 预算内）。新上限必须刚好覆盖它；
    /// 对端协商 v2 时，v2 的长度前缀会让总量超预算，所以仍应保留 legacy，
    /// 而不是为了回退 v2 把一份本来合法的名单变成超预算。
    #[test]
    fn 旧换行最坏填充_2059_片仍在上限内且可收齐() {
        assert_eq!(COMMIT_CHUNK_MIN_LEGACY_BYTES, 4075);
        assert_eq!(MAX_COMMIT_CHUNKS as usize, 2059);
        const {
            assert!(2058 * COMMIT_CHUNK_MIN_LEGACY_BYTES <= MAX_COMMIT_BYTES);
            assert!(2059 * COMMIT_CHUNK_MIN_LEGACY_BYTES > MAX_COMMIT_BYTES);
        }

        let long = |i: usize| -> String {
            let prefix = format!("L{i:04}-");
            format!("{prefix}{}", "x".repeat(8149 - prefix.len()))
        };
        let mut names: Vec<String> = Vec::with_capacity(2059);
        for i in 0..1029 {
            names.push("z".to_string());
            names.push(long(i));
        }
        names.push("z".to_string());
        assert_eq!(names.len(), 2059);

        let chunks = split_commit_names(&names, COMMIT_CHUNK_BUDGET);
        assert_eq!(chunks.len(), 2059, "构造出的最坏名单必须正好 2059 片");
        assert_eq!(legacy_commit_chunk_count(&names), chunks.len());
        let payload_bytes: usize = chunks.iter().map(|c| c.join("\n").len()).sum();
        assert_eq!(payload_bytes, 8_386_351);
        assert!(payload_bytes <= MAX_COMMIT_BYTES);
        assert!(chunks
            .iter()
            .all(|c| c.join("\n").len() <= COMMIT_CHUNK_BUDGET));

        // 旧对端（未协商 v2）只能走 legacy：新服务端的 MAX_COMMIT_CHUNKS 必须放行。
        let old = crate::nlink::Caps(CAP_RESUME);
        let plan = encode_resume_commit_for_peer(&names, old);
        assert!(plan.skipped.is_empty());
        assert_eq!(plan.frames.len(), 2059);
        assert!(plan.frames.iter().all(|f| {
            f.tlvs.get(TAG_DETAIL).is_some() && f.tlvs.get(TAG_COMMIT_NAMES_V2).is_none()
        }));
        assert_eq!(
            resume_commit_names(&plan.frames),
            names,
            "最坏旧格式名单必须无损收齐"
        );

        // 现代对端：v2 载荷带 4 B/名长度前缀，会超过 8 MiB 总预算。
        let v2_len = commit_names_v2_payload_len(&names).unwrap();
        assert!(v2_len > MAX_COMMIT_BYTES, "前提：v2 载荷应超出总预算");
        let modern = crate::nlink::Caps(CAP_RESUME | CAP_RESUME_COMMIT_V2);
        let plan = encode_resume_commit_for_peer(&names, modern);
        assert!(
            plan.frames.iter().all(|f| f.tlvs.get(TAG_DETAIL).is_some()),
            "v2 载荷超预算时应保留 legacy，新服务端能收下 2059 片"
        );
        assert_eq!(plan.frames.len(), 2059);
        assert_eq!(resume_commit_names(&plan.frames), names);

        // 上限提高后，组装器只是 2059 个槽位（< 64 KiB 固定开销）+ ≤ 8 MiB 载荷。
        assert!(
            MAX_COMMIT_CHUNKS as usize * std::mem::size_of::<Option<Vec<u8>>>() <= 64 * 1024,
            "2059 个分片槽位必须只是小常数级开销"
        );
    }

    // ---- Round 21 extra：分片总数 u16 溢出（65,537 片回绕成 1） ----

    /// `TAG_CHUNK` / `TAG_CHUNKS` 的 u16 边界：65,535 片仍能编码（序号
    /// 0..=65,534、总数 65,535）；65,536 片起装不下，必须返回 `None` 让调用方
    /// 整份跳过，绝不能截断成 `(n & 0xffff) as u16`。
    #[test]
    fn 分片总数_u16_边界_65535_可编码_65536_起必须跳过() {
        let parts = |n: usize| -> Vec<Vec<u8>> { vec![vec![b'x']; n] };

        let frames = encode_commit_chunks(TAG_DETAIL, parts(COMMIT_WIRE_MAX_CHUNKS))
            .expect("65,535 片应当仍能用 u16 片号表示");
        assert_eq!(frames.len(), COMMIT_WIRE_MAX_CHUNKS);
        assert_eq!(
            frames.first().unwrap().tlvs.commit_chunk_info(),
            Some((0, u16::MAX)),
            "第 0 片的总片数必须是 65,535，而不是回绕后的 0"
        );
        assert_eq!(
            frames.last().unwrap().tlvs.commit_chunk_info(),
            Some((u16::MAX - 1, u16::MAX)),
            "最后一片的序号必须是 65,534"
        );

        for n in [
            COMMIT_WIRE_MAX_CHUNKS + 1,
            COMMIT_WIRE_MAX_CHUNKS + 2,
            65_540,
        ] {
            assert!(
                encode_commit_chunks(TAG_DETAIL, parts(n)).is_none(),
                "{n} 片超出 u16 总数（或片号）范围，必须返回 None 让调用方跳过"
            );
        }

        // v2 的片数换算：单帧装得下 → 1 片；再按 COMMIT_CHUNK_BUDGET 向上取整。
        // 65,536 片 v2 载荷约 534 MB，这里只钉换算本身，避免真的分配。
        assert_eq!(resume_commit_chunk_count(COMMIT_SINGLE_FRAME_BUDGET), 1);
        assert_eq!(resume_commit_chunk_count(COMMIT_SINGLE_FRAME_BUDGET + 1), 2);
        assert_eq!(
            resume_commit_chunk_count(COMMIT_CHUNK_BUDGET * COMMIT_WIRE_MAX_CHUNKS),
            COMMIT_WIRE_MAX_CHUNKS
        );
        assert_eq!(
            resume_commit_chunk_count(COMMIT_CHUNK_BUDGET * COMMIT_WIRE_MAX_CHUNKS + 1),
            COMMIT_WIRE_MAX_CHUNKS + 1
        );
    }

    /// Round 21 extra 回归：65,537 个 4,075 B 旧格式安全名字（≈267 MB）按名
    /// 边界贪心分片，每片只能装一个名字，共 65,537 片。旧代码
    /// `chunks.len() as u16` 把总数回绕成 1：接收端会把第 0 片当成完整名单
    /// 提前结算（只保留第一个代理、立刻关掉其余 65,536 个健康代理），
    /// 随后的片全因序号越界被拒。修复后发送端知道 65,537 片装不进 u16，
    /// 整份跳过对账（`frames` 为空、`skipped` 为全部名字），服务端保守保留
    /// 全部旧代理直到宽限期。
    #[test]
    fn 回归_65537_个_4075_字节名字不把分片总数回绕成_1() {
        let names: Vec<String> = (0..65_537)
            .map(|i| format!("p{i:05}-{}", "x".repeat(4075 - 7)))
            .collect();
        assert_eq!(names.len(), 65_537);
        assert!(names.iter().all(|n| n.len() == 4075));

        let chunks = split_commit_names(&names, COMMIT_CHUNK_BUDGET);
        assert_eq!(chunks.len(), 65_537, "4,075 B 名字必须一片一个");
        assert_eq!(legacy_commit_chunk_count(&names), chunks.len());
        assert_eq!(
            chunks.len() % (COMMIT_WIRE_MAX_CHUNKS + 1),
            1,
            "旧代码 as u16 会得到 TAG_CHUNKS=1 —— 这正是回绕成 1 的来源"
        );
        drop(chunks);

        // 旧服务端（未协商 v2）：legacy 片数超 u16 → 整份跳过。
        let old = crate::nlink::Caps(CAP_RESUME);
        let plan = encode_resume_commit_for_peer(&names, old);
        assert!(
            plan.frames.is_empty(),
            "65,537 片必须整份跳过，不能发出被回绕成 TAG_CHUNKS=1 的帧"
        );
        assert_eq!(plan.skipped, names, "整份名单都应标记为未上报");
        drop(plan);

        // 协商了 v2 的对端：v2 载荷（≈267 MB）超 8 MiB 预算，回退 legacy 后
        // 片数同样超 u16 → 跳过。
        let v2_len = commit_names_v2_payload_len(&names).unwrap();
        assert!(v2_len > MAX_COMMIT_BYTES, "前提：v2 载荷应超出总预算");
        let modern = crate::nlink::Caps(CAP_RESUME | CAP_RESUME_COMMIT_V2);
        let plan = encode_resume_commit_for_peer(&names, modern);
        assert!(
            plan.frames.is_empty(),
            "v2 载荷超预算时只能回退 legacy；65,537 片 legacy 必须跳过而不是回绕"
        );
        assert_eq!(plan.skipped, names);
        drop(plan);

        // `encode_resume_commit` 等价于 Caps::ALL（协商 v2）：同样返回空帧集。
        assert!(
            encode_resume_commit(&names).is_empty(),
            "分片总数超出 u16 时 encode_resume_commit 不能再发出回绕帧"
        );
    }
}

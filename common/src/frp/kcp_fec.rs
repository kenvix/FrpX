//! kcp-go 的 FEC 线格式：Reed-Solomon **10 数据分片 + 3 校验分片**。
//!
//! 官方 frp v0.72.1 的 KCP 传输不是"裸 IKCP"：`pkg/util/net/kcp.go` 用
//! `kcp.ListenWithOptions(addr, nil, 10, 3)`，客户端 `golib/net/dial.go` 用
//! `kcp.DialWithOptions(addr, nil, 10, 3)`。kcp-go 在 IKCP 报文前面加了一层
//! FEC（`github.com/xtaci/kcp-go/v5 v5.6.73` 的 `fec.go`），所以只实现 IKCP
//! 状态机是**连不上官方 frp** 的。
//!
//! 本模块逐字节对齐 kcp-go v5.6.73：
//!
//! ```text
//! 数据分片: | seqid u32 LE | type=0x00f1 u16 LE | size u16 LE | KCP 报文 ... |
//! 校验分片: | seqid u32 LE | type=0x00f2 u16 LE | RS 校验字节（含 size 槽位）... |
//! ```
//!
//! * `size` 是 `KCP 报文长度 + 2`（包含它自己）；只有**恢复出来**的分片才会
//!   用它裁剪，直接收到的数据分片与 kcp-go 一样把 FEC 头之后的字节整段交给
//!   KCP。
//! * 每 13 个 seqid 为一组：前 10 个是数据分片（`seqid % 13 < 10`），后 3 个
//!   是校验分片。校验分片长度等于本组最大数据分片长度（数据分片短的部分补零
//!   参与 RS 运算）。
//! * 编码矩阵与 `klauspost/reedsolomon v1.12.0` 的默认矩阵一致：先取
//!   `13 × 10` 的 Vandermonde 矩阵，再右乘其上方 `10 × 10` 子矩阵的逆，使前
//!   10 行成为单位阵；后 3 行是校验系数。GF(2^8) 的生成多项式是 `0x11d`。
//! * 编码器在凑满 10 个数据分片时**总是**生成 3 个校验分片；kcp-go 在数据
//!   间隔超过 500ms 时会跳过校验分片并空出 3 个 seqid——解码器通过
//!   `seqid / 13` 分组，天然支持这种空洞。
//! * 与 kcp-go 一样，解码器也接受**不带 FEC 头**的裸 KCP 报文（`data[4..6]`
//!   不是 0xf1/0xf2/0xf3 时原样放行）；这既兼容老 FrpX 数据报，也与官方
//!   `UDPSession.kcpInput` 的 `default` 分支一致。
//!
//! 这里只做 FEC 编解码本身；KCP 状态机与 UDP 收发仍由 [`super::kcp`] 负责。

use std::collections::HashMap;
use std::sync::OnceLock;

/// 每组的数据分片数（kcp-go `ListenWithOptions(..., 10, 3)` 的第一个参数）。
pub const DATA_SHARDS: usize = 10;
/// 每组的校验分片数。
pub const PARITY_SHARDS: usize = 3;
/// 一组的全是分片数（seqid 按此取模）。
pub const SHARD_SIZE: usize = DATA_SHARDS + PARITY_SHARDS;

/// FEC 头里 seqid(4B) + type(2B) 的长度。
pub const FEC_HEADER_SIZE: usize = 6;
/// FEC 头 + 2 字节长度字段（`fecHeaderSizePlus2`）。
pub const FEC_HEADER_SIZE_PLUS2: usize = FEC_HEADER_SIZE + 2;

/// 数据分片的类型标记（小端 `f1 00`）。
pub const TYPE_DATA: u16 = 0x00f1;
/// 校验分片的类型标记。
pub const TYPE_PARITY: u16 = 0x00f2;
/// 带外（不可靠）分片的类型标记；FrpX 不发送 OOB，只在识别后忽略。
pub const TYPE_OOB: u16 = 0x00f3;

/// 最多同时保留多少个分组；更老的会在 `discardShards` 里被清掉。
/// kcp-go 的 `maxShardSets = 3`（即相差 > 3 组时丢弃）。
pub const MAX_SHARD_SETS: u32 = 3;

/// seqid 的回绕点：`0xffffffff / 13 * 13`（与 kcp-go `paws` 完全一致）。
const PAWS: u32 = (u32::MAX / SHARD_SIZE as u32) * SHARD_SIZE as u32;

// ---------------------------------------------------------------------------
// GF(2^8)：生成多项式 0x11d，生成元 2（与 klauspost/reedsolomon 的默认表一致）
// ---------------------------------------------------------------------------

/// `EXP[i] = 2^i`（在 GF(2^8) 上），周期 255；多留一轮方便`exp[255] = 1`。
const EXP: [u8; 510] = build_exp();
/// `LOG[a] = log_2(a)`；`LOG[0]` 不使用。
const LOG: [u8; 256] = build_log();

const fn build_exp() -> [u8; 510] {
    let mut exp = [0u8; 510];
    let mut x: u16 = 1;
    let mut i = 0;
    while i < 255 {
        exp[i] = x as u8;
        exp[i + 255] = x as u8;
        x <<= 1;
        if x & 0x100 != 0 {
            x ^= 0x11d;
        }
        i += 1;
    }
    exp
}

const fn build_log() -> [u8; 256] {
    let mut log = [0u8; 256];
    let mut i = 0;
    while i < 255 {
        log[EXP[i] as usize] = i as u8;
        i += 1;
    }
    log
}

/// GF(2^8) 乘法。
#[inline]
fn gf_mul(a: u8, b: u8) -> u8 {
    if a == 0 || b == 0 {
        0
    } else {
        EXP[LOG[a as usize] as usize + LOG[b as usize] as usize]
    }
}

/// GF(2^8) 求逆（`a != 0`）。
#[inline]
fn gf_inv(a: u8) -> u8 {
    debug_assert!(a != 0);
    // EXP[255] == 1（与 Go 的 `galOneOver` 用 `logTable[a] ^ 255` 等价）。
    EXP[255 - LOG[a as usize] as usize]
}

/// `a^n`，语义与 klauspost 的 `galExp` 一致（`n == 0 ⇒ 1`，`a == 0 ⇒ 0`）。
fn gf_exp(a: u8, n: usize) -> u8 {
    if n == 0 {
        return 1;
    }
    if a == 0 {
        return 0;
    }
    let log = LOG[a as usize] as usize;
    EXP[(log * n) % 255]
}

/// 对增广矩阵 `[A | I]`（10 行）做 Gauss-Jordan 消元，左边化成单位阵。
/// 左边成为 `A^{-1}` 后返回 `true`；奇异时返回 `false`。
fn gauss_jordan(work: &mut [[u8; DATA_SHARDS * 2]; DATA_SHARDS]) -> bool {
    for col in 0..DATA_SHARDS {
        let Some(pivot) = (col..DATA_SHARDS).find(|&r| work[r][col] != 0) else {
            return false;
        };
        work.swap(col, pivot);
        let inv = gf_inv(work[col][col]);
        if inv != 1 {
            for v in &mut work[col] {
                *v = gf_mul(*v, inv);
            }
        }
        for r in 0..DATA_SHARDS {
            if r == col {
                continue;
            }
            let factor = work[r][col];
            if factor == 0 {
                continue;
            }
            for c in 0..DATA_SHARDS * 2 {
                let sub = gf_mul(factor, work[col][c]);
                work[r][c] ^= sub;
            }
        }
    }
    true
}

/// kcp-go / klauspost 默认的校验系数矩阵（3 行 × 10 列）。
///
/// 由 `build_coding_matrix` 在首次使用时算出：Vandermonde(13×10) 右乘其
/// 10×10 逆。数值已用真实的 klauspost/reedsolomon v1.12.0 对拍（见
/// `tests/fixtures/kcp_fec_vectors.json` 与 `common/tests/kcp_fec.rs`）。
fn coding_matrix() -> &'static [[u8; DATA_SHARDS]; PARITY_SHARDS] {
    static MATRIX: OnceLock<[[u8; DATA_SHARDS]; PARITY_SHARDS]> = OnceLock::new();
    MATRIX.get_or_init(build_coding_matrix)
}

/// 当前使用的校验系数矩阵（3 行 × 10 列，GF(2^8)）。
///
/// 公开给对拍测试用：`common/tests/kcp_fec.rs` 直接拿它与真实
/// klauspost/reedsolomon v1.12.0 的输出比对。
pub fn parity_matrix() -> &'static [[u8; DATA_SHARDS]; PARITY_SHARDS] {
    coding_matrix()
}

fn build_coding_matrix() -> [[u8; DATA_SHARDS]; PARITY_SHARDS] {
    // vm[r][c] = galExp(r, c)
    let mut vm = [[0u8; DATA_SHARDS]; SHARD_SIZE];
    for (r, row) in vm.iter_mut().enumerate() {
        for (c, v) in row.iter_mut().enumerate() {
            *v = gf_exp(r as u8, c);
        }
    }

    // topInv = inverse(vm[0..10][..]); [vm_top | I] -> [I | topInv]
    let mut work = [[0u8; DATA_SHARDS * 2]; DATA_SHARDS];
    for r in 0..DATA_SHARDS {
        work[r][..DATA_SHARDS].copy_from_slice(&vm[r]);
        work[r][DATA_SHARDS + r] = 1;
    }
    let ok = gauss_jordan(&mut work);
    assert!(ok, "Vandermonde 上三角必然可逆");

    // parity = vm[10..] * topInv
    let mut out = [[0u8; DATA_SHARDS]; PARITY_SHARDS];
    for r in 0..PARITY_SHARDS {
        for c in 0..DATA_SHARDS {
            let mut v = 0u8;
            for i in 0..DATA_SHARDS {
                v ^= gf_mul(vm[DATA_SHARDS + r][i], work[i][DATA_SHARDS + c]);
            }
            out[r][c] = v;
        }
    }
    out
}

/// 编码矩阵第 `row` 行（`0..13`）第 `col` 列（`0..10`）的系数。
///
/// 前 10 行是单位阵（数据分片原样保留），后 3 行来自 [`coding_matrix`]。
fn coding_coeff(row: usize, col: usize) -> u8 {
    if row < DATA_SHARDS {
        u8::from(row == col)
    } else {
        coding_matrix()[row - DATA_SHARDS][col]
    }
}

// ---------------------------------------------------------------------------
// 解码：按 seqid / 13 分组的滑动窗口 + RS 恢复
// ---------------------------------------------------------------------------

/// 一个分片组里收到的分片：每项是 FEC 头（前 6 字节）**之后**的字节。
///
/// 数据分片：`[2 字节长度][KCP 报文]`；校验分片：`[RS 校验字节]`（长度等于
/// 本组最大数据分片长度 - 6）。索引就是 `seqid % 13`。
struct ShardGroup {
    shards: [Option<Vec<u8>>; SHARD_SIZE],
    count: usize,
}

impl ShardGroup {
    fn new() -> Self {
        Self {
            shards: std::array::from_fn(|_| None),
            count: 0,
        }
    }

    /// 用已经收到的任意 10 个分片恢复缺失的数据分片（最多 3 个）。
    ///
    /// 返回顺序与 kcp-go 的 `ReconstructData` 一致：按缺失数据分片的下标升序。
    /// 每个恢复值的布局与收到的数据分片相同：`[2 字节长度][KCP 报文][补零]`。
    fn recover(&self) -> Option<Vec<Vec<u8>>> {
        let mut available: Vec<usize> = (0..SHARD_SIZE)
            .filter(|&i| self.shards[i].is_some())
            .collect();
        if available.len() < DATA_SHARDS {
            return None;
        }
        available.truncate(DATA_SHARDS);

        // 选出这 10 个分片对应的编码矩阵行，组成 10x10 的 A，求 A^{-1}。
        let mut work = [[0u8; DATA_SHARDS * 2]; DATA_SHARDS];
        for (r, &slot) in available.iter().enumerate() {
            for (c, cell) in work[r][..DATA_SHARDS].iter_mut().enumerate() {
                *cell = coding_coeff(slot, c);
            }
            work[r][DATA_SHARDS + r] = 1;
        }
        if !gauss_jordan(&mut work) {
            return None;
        }

        // 所有收到分片里最长的那个（校验分片总是本组最大长度，所以有校验时
        // 这里正好是 maxSize - 6；没有缺失数据时根本不会走到这里）。
        let max_len = available
            .iter()
            .map(|&slot| self.shards[slot].as_ref().map_or(0, Vec::len))
            .max()
            .unwrap_or(0);

        let mut recovered = Vec::new();
        for missing in 0..DATA_SHARDS {
            if self.shards[missing].is_some() {
                continue;
            }
            // x = A^{-1} * y：缺失的数据分片是可用分片的线性组合。
            let mut out = vec![0u8; max_len];
            for (r, &slot) in available.iter().enumerate() {
                let coeff = work[missing][DATA_SHARDS + r];
                if coeff == 0 {
                    continue;
                }
                let src = self.shards[slot].as_ref().expect("available 里必为 Some");
                for (dst, &b) in out.iter_mut().zip(src.iter()) {
                    *dst ^= gf_mul(coeff, b);
                }
            }
            recovered.push(out);
        }
        if recovered.is_empty() {
            None
        } else {
            Some(recovered)
        }
    }
}

/// 从数据报里读 FEC 类型字段（`data[4..6]` 的小端 u16）。
///
/// 注意：普通 KCP 报文的 `cmd`(81..84) 在低字节、`frg` 在高字节，不可能等于
/// 0x00f1/0x00f2/0x00f3 —— 这也是 kcp-go 用它做多路复用的依据。
pub fn flag_of(datagram: &[u8]) -> Option<u16> {
    datagram.get(4..6).map(|b| u16::from_le_bytes([b[0], b[1]]))
}

/// 读 FEC seqid（`data[0..4]` 的小端 u32）。
pub fn seqid_of(datagram: &[u8]) -> Option<u32> {
    datagram
        .get(0..4)
        .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

/// 一条数据报到 KCP 状态机之前被 FEC 层分成了哪一类。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FecPayload<'a> {
    /// 不带 FEC 头的裸 KCP 报文，原样喂给 KCP。
    Raw(&'a [u8]),
    /// 带 FEC 头的数据分片：`FEC_HEADER_SIZE_PLUS2` 之后就是 KCP 报文。
    Data(&'a [u8]),
    /// 校验分片 / OOB / 过短或过旧的包：没有直接交给 KCP 的内容。
    None,
}

/// [`FecDecoder::decode`] 的结果。
#[derive(Debug)]
pub struct Decoded<'a> {
    /// 这条数据报直接对应的内容（裸 KCP 或 FEC 数据分片）。
    pub payload: FecPayload<'a>,
    /// 本条数据报触发的 Reed-Solomon 恢复结果：每项是缺失数据分片的
    /// `[2 字节长度][KCP 报文][补零]`，用 [`recovered_payload`] 取 KCP 报文。
    pub recovered: Vec<Vec<u8>>,
}

/// kcp-go `fecDecoder` 的移植：按 `seqid / 13` 分组收集分片，凑够 10 片就
/// 尝试恢复缺失的数据分片。
pub struct FecDecoder {
    groups: HashMap<u32, ShardGroup>,
    newest_group: u32,
    have_newest: bool,
}

impl Default for FecDecoder {
    fn default() -> Self {
        Self::new()
    }
}

impl FecDecoder {
    pub fn new() -> Self {
        Self {
            groups: HashMap::new(),
            newest_group: 0,
            have_newest: false,
        }
    }

    /// 当前还缓存着的分组数（测试 / 诊断用；正常不超过 `MAX_SHARD_SETS + 1`）。
    pub fn pending_groups(&self) -> usize {
        self.groups.len()
    }

    /// 喂进一条 UDP 载荷，返回直接可交给 KCP 的内容以及可能恢复出的数据分片。
    ///
    /// 输入可以是 kcp-go FEC 数据分片、校验分片、OOB，或裸 KCP 报文；后三者
    /// 中只有裸 KCP 会产生 `payload`（校验分片可能触发 `recovered`）。
    pub fn decode<'a>(&mut self, datagram: &'a [u8]) -> Decoded<'a> {
        let mut decoded = Decoded {
            payload: FecPayload::None,
            recovered: Vec::new(),
        };
        let Some(flag) = flag_of(datagram) else {
            return decoded;
        };
        match flag {
            TYPE_DATA => {
                if datagram.len() < FEC_HEADER_SIZE_PLUS2 {
                    return decoded;
                }
                // 与 kcp-go 一致：直接收到的数据分片整段（FEC 头之后）交给 KCP。
                decoded.payload = FecPayload::Data(&datagram[FEC_HEADER_SIZE_PLUS2..]);
                self.ingest(
                    datagram,
                    TYPE_DATA,
                    &datagram[FEC_HEADER_SIZE..],
                    &mut decoded.recovered,
                );
            }
            TYPE_PARITY => {
                if datagram.len() < FEC_HEADER_SIZE_PLUS2 {
                    return decoded;
                }
                self.ingest(
                    datagram,
                    TYPE_PARITY,
                    &datagram[FEC_HEADER_SIZE..],
                    &mut decoded.recovered,
                );
            }
            TYPE_OOB => {
                // FrpX 不发送 OOB；保持忽略即可（官方对端目前也不会发）。
            }
            _ => {
                decoded.payload = FecPayload::Raw(datagram);
            }
        }
        decoded
    }

    fn ingest(&mut self, datagram: &[u8], flag: u16, shard: &[u8], recovered: &mut Vec<Vec<u8>>) {
        let Some(seqid) = seqid_of(datagram) else {
            return;
        };
        if seqid >= PAWS {
            return;
        }
        let slot = (seqid % SHARD_SIZE as u32) as usize;
        let expect = if slot < DATA_SHARDS {
            TYPE_DATA
        } else {
            TYPE_PARITY
        };
        // kcp-go 遇到类型与槽位不匹配会启动 auto-tune；frp 两端固定 10/3，
        // 这里直接忽略不匹配的分片（正常对端不会发出来）。
        if flag != expect {
            return;
        }
        let group_id = seqid / SHARD_SIZE as u32;
        self.note_group(group_id);
        self.groups.entry(group_id).or_insert_with(ShardGroup::new);

        let mut remove = false;
        let mut recovered_now = Vec::new();
        {
            let group = self.groups.get_mut(&group_id).expect("刚插入");
            if group.shards[slot].is_some() {
                // 重复分片：kcp-go 的 shardHeap 也按 seqid 去重。
                self.prune();
                return;
            }
            group.shards[slot] = Some(shard.to_vec());
            group.count += 1;

            if group.count >= DATA_SHARDS {
                let all_data = group.shards[..DATA_SHARDS].iter().all(Option::is_some);
                if all_data {
                    // 数据全齐，已经逐个交给 KCP 了；这组不用再留。
                    remove = true;
                } else if let Some(rec) = group.recover() {
                    recovered_now = rec;
                    remove = true;
                }
            }
        }
        if remove {
            self.groups.remove(&group_id);
        }
        recovered.extend(recovered_now);
        self.prune();
    }

    fn note_group(&mut self, group_id: u32) {
        // 与 kcp-go 一样在 **seqid 空间**里做回绕比较：`group_id * 13` 在
        // PAWS 处回到 0 时，`newest * 13` 与 0 的差正好是回绕后的小正数。
        let base = group_id * SHARD_SIZE as u32;
        let newest_base = self.newest_group * SHARD_SIZE as u32;
        if !self.have_newest || (base.wrapping_sub(newest_base) as i32) > 0 {
            self.newest_group = group_id;
            self.have_newest = true;
        }
    }

    fn prune(&mut self) {
        if !self.have_newest {
            return;
        }
        let newest_base = self.newest_group * SHARD_SIZE as u32;
        let keep = MAX_SHARD_SETS as i32 * SHARD_SIZE as i32;
        self.groups.retain(|&group_id, _| {
            (newest_base.wrapping_sub(group_id * SHARD_SIZE as u32) as i32) <= keep
        });
    }
}

/// 从 RS 恢复出来的数据分片里取出 KCP 报文。
///
/// 分片布局：`[size u16 LE][KCP 报文][补零到本组最大分片]`，`size` 包含自身
/// 2 字节。对应 kcp-go `kcpInput` 里的 `sz := ...; Input(r[2:sz])`。
pub fn recovered_payload(shard: &[u8]) -> Option<&[u8]> {
    let size = u16::from_le_bytes(*shard.first_chunk::<2>()?) as usize;
    if size < 2 || size > shard.len() {
        return None;
    }
    Some(&shard[2..size])
}

// ---------------------------------------------------------------------------
// 编码：每 10 个数据分片生成 3 个校验分片
// ---------------------------------------------------------------------------

/// kcp-go `fecEncoder` 的移植。
///
/// 与官方不同的一点：这里**总是**为凑满的 10 个数据分片生成校验分片，不按
/// 数据间隔（官方 `maxFECEncodeLatency = 500ms`）跳过。多发校验分片对解码端
/// 完全合法，且稀疏流量下也能恢复丢包。
pub struct FecEncoder {
    next_seqid: u32,
    /// 当前组已编码的数据分片（完整数据报，含 8 字节 FEC 头）。
    pending: Vec<Vec<u8>>,
    /// 当前组最大数据分片长度（完整数据报，含 FEC 头）。
    max_size: usize,
}

impl Default for FecEncoder {
    fn default() -> Self {
        Self::new()
    }
}

impl FecEncoder {
    pub fn new() -> Self {
        Self {
            next_seqid: 0,
            pending: Vec::with_capacity(DATA_SHARDS),
            max_size: 0,
        }
    }

    /// 当前待发组的 seqid 起点（诊断用）。
    pub fn next_seqid(&self) -> u32 {
        self.next_seqid
    }

    /// 把一条 KCP 数据报包成 FEC 数据分片；凑满 10 个后追加 3 个校验分片。
    ///
    /// 返回的顺序即应发送的顺序：数据分片在前，随后是本组校验分片。
    /// `kcp_packet` 长度必须能装进 2 字节的 `size` 字段（KCP 的 MTU 远小于
    /// 65533，实际不会触顶）。
    pub fn encode(&mut self, kcp_packet: &[u8]) -> Vec<Vec<u8>> {
        debug_assert!(
            kcp_packet.len() + 2 <= u16::MAX as usize,
            "KCP 数据报超出 FEC 2 字节长度字段"
        );
        let total = FEC_HEADER_SIZE_PLUS2 + kcp_packet.len();
        let mut data = vec![0u8; total];
        let seqid = self.next_seqid;
        self.next_seqid = (seqid + 1) % PAWS;
        data[..4].copy_from_slice(&seqid.to_le_bytes());
        data[4..6].copy_from_slice(&TYPE_DATA.to_le_bytes());
        data[6..8].copy_from_slice(&((kcp_packet.len() + 2) as u16).to_le_bytes());
        data[8..].copy_from_slice(kcp_packet);

        let mut out = Vec::with_capacity(1 + PARITY_SHARDS);
        out.push(data.clone());
        self.max_size = self.max_size.max(total);
        self.pending.push(data);

        if self.pending.len() == DATA_SHARDS {
            out.extend(self.encode_parity());
            self.pending.clear();
            self.max_size = 0;
        }
        out
    }

    /// 对 `pending` 里的 10 个数据分片做 RS 编码，生成 3 个校验分片。
    ///
    /// RS 的输入是每个分片的 `[6..max_size]`（即 2 字节长度 + KCP 报文，短的
    /// 分片补零），输出同样长度；校验分片前 6 字节写 seqid/type，后面的字节
    /// 就是 RS 输出（前 2 个字节是数据分片的 size 槽位的校验值，kcp-go 也如此）。
    fn encode_parity(&mut self) -> Vec<Vec<u8>> {
        let matrix = coding_matrix();
        let mut out = Vec::with_capacity(PARITY_SHARDS);
        for coeffs in matrix {
            let mut parity = vec![0u8; self.max_size];
            let seqid = self.next_seqid;
            self.next_seqid = (seqid + 1) % PAWS;
            parity[..4].copy_from_slice(&seqid.to_le_bytes());
            parity[4..6].copy_from_slice(&TYPE_PARITY.to_le_bytes());
            for (j, coeff) in coeffs.iter().enumerate() {
                if *coeff == 0 {
                    continue;
                }
                let src = &self.pending[j][FEC_HEADER_SIZE..];
                for (dst, &b) in parity[FEC_HEADER_SIZE..].iter_mut().zip(src.iter()) {
                    *dst ^= gf_mul(*coeff, b);
                }
            }
            out.push(parity);
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// klauspost/reedsolomon v1.12.0 的默认 10+3 校验系数（实跑 Go 得到）。
    const KCP_GO_PARITY_MATRIX: [[u8; DATA_SHARDS]; PARITY_SHARDS] = [
        [0x81, 0x96, 0xaf, 0xb8, 0xd2, 0xc4, 0xfe, 0xe8, 0x03, 0x02],
        [0x96, 0x81, 0xb8, 0xaf, 0xc4, 0xd2, 0xe8, 0xfe, 0x02, 0x03],
        [0xbf, 0xd6, 0x62, 0x0a, 0x06, 0x6f, 0xdf, 0xb7, 0x05, 0x04],
    ];

    #[test]
    fn gf_tables_match_klauspost() {
        // expTable 的开头（0x11d, 生成元 2）与 Go 的 expTable 一致
        assert_eq!(gf_exp(2, 0), 1);
        assert_eq!(gf_exp(2, 1), 2);
        assert_eq!(gf_exp(2, 8), 0x1d);
        assert_eq!(gf_exp(2, 10), 0x74);
        assert_eq!(gf_exp(2, 16), 0x4c);
        assert_eq!(gf_exp(2, 254), 0x8e);
        assert_eq!(gf_exp(2, 255), 1);
        assert_eq!(gf_exp(1, 12345), 1);
        assert_eq!(gf_exp(0, 3), 0);
        for a in 1..=255u8 {
            assert_eq!(gf_mul(a, gf_inv(a)), 1, "a={a:#x} 的逆元不对");
            assert_eq!(gf_mul(a, 1), a);
            assert_eq!(gf_mul(a, 0), 0);
        }
    }

    #[test]
    fn parity_matrix_matches_kcp_go() {
        assert_eq!(*coding_matrix(), KCP_GO_PARITY_MATRIX);
    }

    #[test]
    fn raw_kcp_passthrough() {
        let mut raw = vec![0u8; 24];
        raw[..4].copy_from_slice(&7u32.to_le_bytes());
        raw[4] = 0x51;
        let mut dec = FecDecoder::new();
        let out = dec.decode(&raw);
        assert_eq!(out.payload, FecPayload::Raw(&raw));
        assert!(out.recovered.is_empty());
    }

    #[test]
    fn data_and_parity_flags_are_classified() {
        let mut enc = FecEncoder::new();
        let mut packets = Vec::new();
        for i in 0..DATA_SHARDS {
            packets.extend(enc.encode(&vec![i as u8; 30 + i]));
        }
        assert_eq!(packets.len(), SHARD_SIZE);
        assert_eq!(flag_of(&packets[0]), Some(TYPE_DATA));
        assert_eq!(flag_of(&packets[DATA_SHARDS]), Some(TYPE_PARITY));
        for (i, p) in packets.iter().enumerate() {
            let sid = seqid_of(p).unwrap();
            assert_eq!(sid as usize, i, "seqid 必须线性递增");
            assert_eq!(p[..4], (i as u32).to_le_bytes());
        }
        // 第 10 个数据分片的数据报头：size = KCP 报文 + 2
        let d = &packets[9];
        assert_eq!(d[4..6], TYPE_DATA.to_le_bytes());
        assert_eq!(u16::from_le_bytes([d[6], d[7]]) as usize, d.len() - 6);
        assert_eq!(d.len(), FEC_HEADER_SIZE_PLUS2 + 30 + 9);

        // 校验分片长度 = 本组最大数据分片长度，且首 6 字节为 seqid/type
        let max_data_len = packets[..DATA_SHARDS].iter().map(Vec::len).max().unwrap();
        for p in &packets[DATA_SHARDS..] {
            assert_eq!(p.len(), max_data_len);
            assert_eq!(flag_of(p), Some(TYPE_PARITY));
        }
    }

    /// 丢 0/1/2/3 个数据分片（或再丢若干校验分片）都能原样恢复。
    #[test]
    fn rs_recovers_up_to_three_data_shards() {
        let payloads: Vec<Vec<u8>> = (0..DATA_SHARDS)
            .map(|i| (0..(40 + i * 37)).map(|k| (i * 31 + k * 7) as u8).collect())
            .collect();
        let mut enc = FecEncoder::new();
        let mut packets = Vec::new();
        for p in &payloads {
            packets.extend(enc.encode(p));
        }
        assert_eq!(packets.len(), SHARD_SIZE);

        // 依次丢 0、1、2、3 个数据分片；同时丢掉对应数量的校验分片
        // （只要还能凑满 10 片就能恢复；丢 3 个数据分片时 3 个校验必须全在）。
        for lost_data in 0..=PARITY_SHARDS {
            let lost_data_idx: Vec<usize> =
                (0..lost_data).map(|i| (i * 3 + 1) % DATA_SHARDS).collect();
            // 丢 d 个数据分片后，最多还能再丢 3-d 个校验分片，仍凑得出 10 片。
            let lost_parity_count = PARITY_SHARDS - lost_data;
            for drop_extra in [false, true] {
                let mut dec = FecDecoder::new();
                let mut recovered = Vec::new();
                for (i, pkt) in packets.iter().enumerate() {
                    let drop = lost_data_idx.contains(&i)
                        || (drop_extra && i >= DATA_SHARDS && i - DATA_SHARDS < lost_parity_count);
                    if drop {
                        continue;
                    }
                    let out = dec.decode(pkt);
                    if let FecPayload::Data(d) = out.payload {
                        assert!(payloads[i].as_slice() == d, "直接收到的数据必须原样");
                    }
                    recovered.extend(out.recovered);
                }
                assert_eq!(
                    recovered.len(),
                    lost_data_idx.len(),
                    "lost_data={lost_data} drop_extra={drop_extra}：恢复片数不对"
                );
                for (rec, &idx) in recovered.iter().zip(lost_data_idx.iter()) {
                    let payload = recovered_payload(rec).expect("size 字段必须合法");
                    assert_eq!(payload, payloads[idx].as_slice());
                }
            }
        }
    }

    #[test]
    fn missing_fragment_is_recovered_with_exact_size() {
        // 缺的是**最大**的那个数据分片：校验分片必须携带完整的 maxSize，
        // 恢复后 size 字段仍指向原始长度，尾部补零不能混进 KCP 报文。
        let payloads: Vec<Vec<u8>> = (0..DATA_SHARDS)
            .map(|i| vec![i as u8; if i == 7 { 1318 } else { 20 + i }])
            .collect();
        let mut enc = FecEncoder::new();
        let mut packets = Vec::new();
        for p in &payloads {
            packets.extend(enc.encode(p));
        }
        let mut dec = FecDecoder::new();
        let mut recovered = Vec::new();
        for (i, p) in packets.iter().enumerate() {
            if i == 7 {
                continue;
            }
            recovered.extend(dec.decode(p).recovered);
        }
        assert_eq!(recovered.len(), 1);
        let payload = recovered_payload(&recovered[0]).unwrap();
        assert_eq!(payload.len(), 1318);
        assert_eq!(payload, payloads[7].as_slice());
        assert_eq!(recovered[0].len(), 1318 + 2);
    }

    #[test]
    fn duplicate_shards_are_ignored() {
        let mut enc = FecEncoder::new();
        let mut packets = Vec::new();
        for i in 0..DATA_SHARDS {
            packets.extend(enc.encode(&[i as u8; 40]));
        }
        let mut dec = FecDecoder::new();
        for p in &packets[..4] {
            let out = dec.decode(p);
            assert!(matches!(out.payload, FecPayload::Data(_)));
        }
        // 重复喂前 4 片不会重复计数
        for p in &packets[..4] {
            let out = dec.decode(p);
            assert!(matches!(out.payload, FecPayload::Data(_)));
            assert!(out.recovered.is_empty());
        }
        assert_eq!(dec.pending_groups(), 1);
    }

    #[test]
    fn too_short_and_mismatched_shards_are_ignored() {
        let mut dec = FecDecoder::new();
        // 只有 4 字节：连 FEC 头都不够
        assert_eq!(dec.decode(&[0, 0, 0, 0]).payload, FecPayload::None);
        // 类型是 data，但只有 8 字节（无 KCP 头）
        let mut short = vec![0u8; 8];
        short[4..6].copy_from_slice(&TYPE_DATA.to_le_bytes());
        let out = dec.decode(&short);
        assert!(matches!(out.payload, FecPayload::Data(&[])));
        assert!(out.recovered.is_empty());
        // seqid=0 的槽位期望 data，却标成 parity ⇒ 忽略
        let mut wrong = vec![0u8; 8];
        wrong[4..6].copy_from_slice(&TYPE_PARITY.to_le_bytes());
        assert_eq!(dec.decode(&wrong).payload, FecPayload::None);
    }

    #[test]
    fn recovered_payload_validates_length() {
        // size 包含自己的 2 字节：size=2 表示空 KCP 报文
        assert_eq!(recovered_payload(&[2, 0, 1, 2]), Some(&[][..]));
        assert_eq!(recovered_payload(&[4, 0, 1, 2]), Some(&[1u8, 2][..]));
        // 补零到本组最大分片：size 之后多出来的 0 不能算进报文
        assert_eq!(recovered_payload(&[4, 0, 1, 2, 0]), Some(&[1u8, 2][..]));
        assert_eq!(recovered_payload(&[5, 0, 1, 2, 0]), Some(&[1u8, 2, 0][..]));
        assert_eq!(recovered_payload(&[1, 0, 9]), None);
        assert_eq!(recovered_payload(&[9, 0, 1]), None);
        assert_eq!(recovered_payload(&[2]), None);
    }

    /// 只保留最新 4 组；seqid 在 PAWS 处回绕后仍按 kcp-go 的 seqid 空间比较。
    #[test]
    fn old_groups_are_pruned_and_seqid_wrap_is_handled() {
        fn data_packet(seqid: u32) -> Vec<u8> {
            let mut p = vec![0u8; FEC_HEADER_SIZE_PLUS2 + 24];
            p[..4].copy_from_slice(&seqid.to_le_bytes());
            p[4..6].copy_from_slice(&TYPE_DATA.to_le_bytes());
            p[6..8].copy_from_slice(&26u16.to_le_bytes());
            p
        }

        // 5 个不同分组的单片：最老的（group 0）会被清掉，剩最新 4 组。
        let mut dec = FecDecoder::new();
        for group in 0..5u32 {
            let p = data_packet(group * SHARD_SIZE as u32);
            assert!(matches!(dec.decode(&p).payload, FecPayload::Data(_)));
        }
        assert_eq!(dec.pending_groups(), 4);
        assert_eq!(dec.newest_group, 4);

        // PAWS 前最后一组（seqid 4294967274..4294967286）之后回绕到 seqid 0。
        let mut dec = FecDecoder::new();
        let last_group = PAWS / SHARD_SIZE as u32 - 1;
        let last = data_packet(last_group * SHARD_SIZE as u32);
        assert!(matches!(dec.decode(&last).payload, FecPayload::Data(_)));
        assert_eq!(dec.newest_group, last_group);

        let first = data_packet(0);
        assert!(matches!(dec.decode(&first).payload, FecPayload::Data(_)));
        assert_eq!(dec.newest_group, 0, "回绕后最新分组必须更新为 0");
        assert_eq!(dec.pending_groups(), 2, "旧组在回绕后仍先保留");
        for group in 1..=3u32 {
            let p = data_packet(group * SHARD_SIZE as u32);
            assert!(matches!(dec.decode(&p).payload, FecPayload::Data(_)));
        }
        assert_eq!(dec.newest_group, 3);
        assert_eq!(dec.pending_groups(), 4, "回绕前的最后旧组应已被清掉");
    }
}

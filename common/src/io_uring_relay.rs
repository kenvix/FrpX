//! Linux `io_uring` 原始 TCP 中继后端（可选，默认关闭）。
//!
//! # 它解决什么问题
//!
//! 默认数据面走 Tokio epoll + `copy_bidirectional_with_sizes`：每个方向一个
//! 128 KiB 用户态缓冲，每次 `read`/`write` 都是一次系统调用 + 一次用户态拷贝。
//! 本模块为 **两端都是裸 `TcpStream`** 的连接提供一条 Linux `io_uring` 快路径：
//!
//! * 使用 `io-uring` crate（非 Tokio 的 `io-uring` feature —— 那个只覆盖文件系统）
//!   直接操作内核 ring；
//! * 零拷贝路径（`splice = true`，默认关闭，需显式开启）：每个方向 1–2 个管道，用 `IORING_OP_SPLICE`
//!   做 `socket -> pipe -> socket` 两段内核转发，数据不经过用户态缓冲；
//!   `-EAGAIN` 时用 `IORING_OP_POLL_ADD` 等就绪后重试。安装阶段会用一次性
//!   probe 验证 `IORING_OP_SPLICE`，内核不支持（`EINVAL`/`ENOSYS`/
//!   `EOPNOTSUPP` 等）时自动退回下面的固定缓冲路径（见「零拷贝 SPLICE 路径」）；
//! * 固定缓冲路径（`splice = false`，或 SPLICE 不可用时的回退）：每个方向
//!   预注册固定缓冲（`io_uring_register(2)`），用 `IORING_OP_READ_FIXED` /
//!   `IORING_OP_WRITE_FIXED` 完成读写（是 READ/WRITE 的固定缓冲版本；
//!   `fixed_buffers = false` 或注册失败时退回普通 `IORING_OP_READ` /
//!   `IORING_OP_WRITE`——见下面 `RLIMIT_MEMLOCK` 一节）；
//! * 每方向可配置 1 或 2 个固定缓冲槽位（默认 2 个）：严格保持顺序的前提下，
//!   同时只允许 1 个在途读 + 1 个在途写，第 2 个槽位让「读下一块」与「写上一块」
//!   重叠；SPLICE 路径下 `slots_per_direction` 对应每方向 1/2 个管道（double
//!   buffering：1 = 串行，2 = 一个管道填充时另一个可同时排空）；
//! * 通过 `IORING_REGISTER_EVENTFD` 注册 eventfd，再用 Tokio 的
//!   [`tokio::io::unix::AsyncFd`] 等待完成，任务在等待期间不阻塞运行时线程；
//! * 保留半关闭语义：一侧读到 EOF 后只 `shutdown(SHUT_WR)` 对端写端，另一个
//!   方向继续，直到两个方向都结束才返回。
//!
//! # 开关
//!
//! 1. 编译期：`nfrp-common` 的 Cargo feature `io-uring`（Linux 专属依赖，默认关）。
//!    `cargo build --features nfrp-common/io-uring`。未开 feature 时本模块只有
//!    开关解析/计数等纯逻辑，默认路径完全不变。
//! 2. 运行期：环境变量 `NFRP_IO_URING`：
//!    * 未设置 / `0` / `off` / `false` / `epoll`：始终走原 epoll 路径；
//!    * `1` / `on` / `true` / `auto`：两端是裸 `TcpStream` 时尝试 io_uring，
//!      ring 的**安装阶段**失败（内核不支持、seccomp 拒绝、eventfd 注册失败）
//!      自动回退到 epoll（`auto` 语义）；
//!    * `require` / `strict` / `force`：两端是裸 `TcpStream` 时若 ring 安装失败
//!      则返回错误，不再静默回退（用于验证/压测）；非裸流仍走 epoll；
//!    * 可达性：客户端默认 `tls_enable=true` 且 `tcp_mux=true`，工作连接会被
//!      TLS / yamux 包装，`raw_tcp_pair` 返回 `None`；要让本后端生效，两端还需
//!      同时设 `tls_enable=false` + `tcp_mux=false`（且不启用加密/压缩/限流）。
//!    * `IORING_OP_SPLICE` 探测/初始化失败、固定缓冲注册（`register_buffers`）
//!      失败都**不算** ring 安装失败：不论 `auto` 还是 `require`，都会在同一条
//!      ring 内退回 READ/WRITE（SPLICE → 固定缓冲/普通 READ/WRITE；固定缓冲 →
//!      普通 READ/WRITE）并继续使用 io_uring。
//!    * `NFRP_IO_URING_SPLICE`：`relay_between` 的 SPLICE 开关。未设置或
//!      `0|off|...` 时保持原来的固定缓冲 READ/WRITE 路径；设为
//!      `1|on|true|yes|auto|require|strict|force` 时优先尝试 SPLICE，不可用仍
//!      自动退回 READ/WRITE。
//!
//! 需要回退的原因很明确：io_uring 依赖内核 ≥ 5.1（本模块还用 eventfd 通知，
//! 实际需要 `IORING_REGISTER_EVENTFD`，约 ≥ 5.2），而容器/seccomp 常把
//! `io_uring_setup` 禁用（EPERM/ENOSYS）。WSL1 的 4.4 内核就是典型的不支持环境。
//!
//! # 零拷贝 SPLICE 路径（可选：`splice = true` 或 `NFRP_IO_URING_SPLICE=1`）
//!
//! `splice(2)` 要求一端是管道，因此方向 `dir` 的数据流是
//! `源 socket -> pipe -> 目标 socket`：
//!
//! 1. `IORING_OP_SPLICE`（socket → pipe，下称 splice-in）把源 socket 的数据
//!    移入一个**空**管道，不经过用户态；
//! 2. `IORING_OP_SPLICE`（pipe → socket，下称 splice-out）把管道里的字节移到
//!    目标 socket。
//!
//! 每个方向只允许 1 个在途 splice-in 和 1 个在途 splice-out，并用 1–2 个管道
//! 轮转：splice-in 只投递到空管道，splice-out 只投递已知有数据的管道，且严格
//! 按填充顺序排空，因此既不会乱序，也不会因为「管道实际已被小包占满但字节数
//! 还小于容量」而误判可写。`slots_per_direction = 2` 时一个管道在 splice-out
//! 排空的同时另一个可以 splice-in，保持读写重叠；`1` 时完全串行。
//!
//! Tokio 的 `TcpStream` 与这里的管道都是 `O_NONBLOCK`，SPLICE 还带
//! `SPLICE_F_MOVE | SPLICE_F_NONBLOCK`。无数据/发送缓冲满时 op 以 `-EAGAIN`
//! 完成，本模块分别对源 socket 注册 `POLLIN`、对目标 socket 注册 `POLLOUT`
//! 的 `IORING_OP_POLL_ADD`，就绪后再重试，不在用户态忙等。`EINTR` 直接重试。
//!
//! **不可用时的回退**：`Relay::new` 在真正读取任何 socket 字节之前，用两个
//! 临时管道做一次 `IORING_OP_SPLICE(1 byte)` 探测。探测失败（典型是内核 < 5.7
//! 返回 `EINVAL`/`ENOSYS`/`EOPNOTSUPP`，或 seccomp 拒绝）时，会在同一条 ring
//! 内退回固定缓冲 READ/WRITE 路径，`IoUringStats::splice_used = false`、
//! `splice_fallbacks = 1`，累计次数见 [`io_uring_splice_fallback_count`]。
//! 这与固定缓冲注册失败的回退语义一致：`auto` 不回退 epoll，`require` 也不报错
//! （因为仍在用 io_uring）；只有 ring 安装失败才按 Setup 错误处理。
//!
//! SPLICE 路径不分配、不注册固定缓冲，`fixed_buffers` 被忽略，
//! `IoUringStats::fixed_buffers_used = false`；`buffer_size` 作为目标管道容量
//! 与单次 splice 上限（`F_SETPIPE_SZ` 失败/被内核限幅时以 `F_GETPIPE_SZ` 为准）。
//! 总字节数：`read_bytes` 在 splice-in 完成时累加（从源 socket 移出），
//! `write_bytes` 在 splice-out 完成时累加（写入目标 socket）；半关闭正常完成时
//! 两者相等，返回值取已写入目标端的字节数。`read_ops`/`write_ops` 同时统计
//! splice-in/splice-out，另有 `splice_in_ops`/`splice_out_ops`/`splice_poll_ops`。
//!
//! 取消/排空与缓冲路径共用 `outstanding` + `ASYNC_CANCEL` 清理：SPLICE 和
//! POLL_ADD 的 `user_data` 同样带唯一 tag，`Drop` 会取消并等到它们的终止 CQE
//! 才释放 ring/管道。splice-in 的源 fd 在 io-wq 执行时才按 fd 号解析，因此
//! SPLICE 路径用 `dup` 的 socket fd 并持有到 `Relay` 结束；若清理超时，除了
//! （回退路径的）固定缓冲外，还会故意泄漏这些 dup fd 和管道 fd，避免 fd 号被
//! 复用后内核操作到别的文件，次数记在 `teardown_leaked_fds`。
//!
//! # `RLIMIT_MEMLOCK` / `ulimit -l`：固定缓冲的规模上限
//!
//! 这一节只适用于固定缓冲 READ/WRITE 路径（`splice = false` 或 SPLICE 回退）；
//! SPLICE 路径不注册固定缓冲，不占 `RLIMIT_MEMLOCK` 中被 pin 的用户页。
//! 默认 `fixed_buffers = true` 时每条活跃固定缓冲中继注册 4 × 128 KiB = 512 KiB
//! 固定缓冲（2 个方向 × 2 个槽位）。没有 `CAP_IPC_LOCK` 的进程，Linux 把这些被
//! pin 住的页记在 `RLIMIT_MEMLOCK` 上（较新的内核还把 ring 自身的页算进去）。
//! 常见 soft limit 8 MiB 只够约 15 条并发中继，64 KiB 连第一条的固定缓冲都
//! 注册不了；再往后 `register_buffers` 返回 `ENOMEM`。
//!
//! 因此 `register_buffers` 失败（常见 `ENOMEM`，也包括 seccomp 只拦
//! `io_uring_register` 等情况）时，本模块**不放弃 io_uring**：在同一条 ring 上
//! 自动退化为普通 `IORING_OP_READ` / `IORING_OP_WRITE`（不注册固定缓冲，槽位
//! 数不变，仍保持 2 槽位的读写重叠）。这时
//! [`IoUringStats::fixed_buffers_used`] 为 `false`、
//! [`IoUringStats::buffer_registration_fallbacks`] 为 1，累计次数见
//! [`io_uring_buffer_fallback_count`]。
//!
//! * `Auto`：这些中继仍走 io_uring，不会因为 memlock 不足静默掉回 epoll；
//! * `Require`：同样不报 `ENOMEM`，因为仍在用 io_uring；只有 ring 本身创建 /
//!   eventfd 注册失败才按安装失败处理；
//! * 限额释放后，新中继仍会先尝试固定缓冲（每条中继独立判断），不需要重启；
//! * 若连 `io_uring_setup` 都被 memlock 拒绝（旧内核或极小 hard limit），
//!   `Auto` 仍回退 epoll、`Require` 仍报错——退化只免掉 buffer pin，ring 自身
//!   的页仍占 memlock。WSL2 6.18 实测：8 MiB 下 16 条并发全部留在 io_uring
//!   （15 条固定缓冲 + 1 条普通 READ/WRITE）；64 KiB 下空 ring 约能建 8 个，
//!   再多仍会在 setup 处 ENOMEM，需把 `ulimit -l` 提到与并发规模匹配。
//!
//! 想保留固定缓冲（`READ_FIXED` / `WRITE_FIXED`）可提高进程的 locked-memory
//! 限额：在 hard limit 允许的范围内 `ulimit -l unlimited`（或等价地配置
//! systemd `LimitMEMLOCK=infinity` / 容器 `--ulimit memlock=-1`）后重启进程。
//! 用 `ulimit -l` 或 `/proc/<pid>/limits` 查看当前值。`slots_per_direction = 1`
//! 可把每条中继的固定缓冲减半到 256 KiB，但读写串行（见 [`IoUringConfig`]）。
//! 首次退化会打一条 `warn` 日志并带上当前 `RLIMIT_MEMLOCK`，同一进程后续退化
//! 降为 `debug`，避免每来一条连接就刷屏。
//!
//! # 为什么只在 `relay_between` 内部自动探测
//!
//! `relay_between` 的参数是泛型 `AsyncRead + AsyncWrite`，生产调用点大多已经
//! 把流擦成 `BoxStream`。本模块用 `Any` 递归拆开
//! `BoxStream -> PrefixedStream -> ... -> TcpStream`（只认这几层，且
//! `PrefixedStream` 的前缀必须已经消费完），拿到原始 fd 后才使用 io_uring。
//! 任何包装层（TLS、yamux、`ProxyStream`、`ThrottledStream`…）都会让探测失败并
//! 回到 epoll —— 这是正确的：TLS/yamux 本来就需要用户态字节，内核零拷贝帮不上忙。
//!
//! # 安全性 / 局限
//!
//! * 裸 fd 访问、`register_buffers`、eventfd 读都集中在本模块内部，调用方只接触
//!   安全的 async 函数；`relay_between` 只在拿到 fd 的整个期间持有调用方的
//!   `&mut` 引用（流对象还活着），不会在 fd 关闭后使用它。
//! * `unsafe` 的安全前提见各处的 `SAFETY` 注释。缓冲区的生命周期**不能**只靠
//!   “ring 字段先 drop”：Linux 6.18 的 `io_uring_release()` 只是把
//!   `io_ring_exit_work` 排到 workqueue，`close(ring_fd)` 返回时在途的
//!   `READ_FIXED` / `WRITE_FIXED` 仍可能访问用户缓冲区（固定缓冲只 pin 物理
//!   页，不保护 `Box<[u8]>` 堆分配；`fixed_buffers = false` 时更是裸指针）。
//!   正常半关闭结束时所有在途 op 的 CQE 都已收割；**错误 / future 取消**
//!   路径由 `Drop for Relay` 主动 `IORING_OP_ASYNC_CANCEL` 每个在途 op，并等
//!   到它们的终止 CQE 之后才释放缓冲区；若等待超时则故意泄漏缓冲区兜底
//!   （见 [`IoUringStats::teardown_leaked_buffers`]）。
//! * SPLICE 路径仍是一次内核拷贝（socket 接收页 → 管道页引用 → socket 发送），
//!   但不再把数据复制进用户态缓冲；固定缓冲路径有用户态缓冲那一份拷贝。SPLICE
//!   每个方向多经过一个管道，且 `IORING_OP_SPLICE` 在较新内核上强制走 io-wq
//!   异步执行，是否更快取决于内核与负载；可用 `io_uring_relay_bench` 的
//!   `uring-splice` 与 `uring-fixed` 对照。
//! * 只对**两端都是裸 TCP**且前缀已消费的连接生效；默认的 TLS+yamux 模式仍是
//!   epoll。`NFRP_IO_URING` 未设置时行为与改动前完全一致。

use std::sync::atomic::{AtomicU64, Ordering};

/// 编译期开关是否打开了 Linux io_uring 后端。
///
/// 返回 `true` 仅表示**编进了**后端，不表示当前内核支持；运行期是否使用还要看
/// [`IoUringMode::from_env`] 以及 `io_uring_setup` 能否成功。
pub const fn io_uring_compiled() -> bool {
    cfg!(all(target_os = "linux", feature = "io-uring"))
}

/// `NFRP_IO_URING` 的运行期语义。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IoUringMode {
    /// 不尝试 io_uring，完全走原 epoll 路径（未设置环境变量时的默认值）。
    Off,
    /// 能用的裸 TCP 连接尝试 io_uring；ring 安装失败自动回退 epoll。
    ///
    /// 固定缓冲注册失败（如 `RLIMIT_MEMLOCK` 不足）不算安装失败：会在同一
    /// ring 内退化为普通 READ/WRITE，仍走 io_uring。
    Auto,
    /// 能用的裸 TCP 连接必须用 io_uring；ring 安装失败直接返回错误。
    ///
    /// 固定缓冲注册失败同样在 ring 内退化为普通 READ/WRITE，不报错。
    Require,
}

impl IoUringMode {
    /// 解析 `NFRP_IO_URING` 的取值（大小写不敏感，忽略首尾空白）。
    ///
    /// 未知值一律按 [`IoUringMode::Off`] 处理：拼错开关时宁可保留原路径，
    /// 也不要悄悄改变生产数据面行为。
    pub fn parse(value: &str) -> Self {
        match value.trim().to_ascii_lowercase().as_str() {
            "1" | "on" | "true" | "yes" | "auto" => Self::Auto,
            "require" | "required" | "strict" | "force" => Self::Require,
            _ => Self::Off,
        }
    }

    /// 读取当前进程的 `NFRP_IO_URING`；未设置/非法值均为 [`IoUringMode::Off`]。
    ///
    /// 每次调用都读环境变量（不缓存）：单个连接一次 `getenv` 的开销可以忽略，
    /// 同时方便测试/压测脚本在同一进程里切换。
    pub fn from_env() -> Self {
        match std::env::var("NFRP_IO_URING") {
            Ok(value) => Self::parse(&value),
            Err(_) => Self::Off,
        }
    }

    /// 是否允许尝试 io_uring（`Off` 之外都为 `true`）。
    pub const fn is_enabled(self) -> bool {
        match self {
            Self::Off => false,
            Self::Auto | Self::Require => true,
        }
    }
}

/// 是否允许 `relay_between` 尝试 `IORING_OP_SPLICE` 零拷贝路径。
///
/// 读取 `NFRP_IO_URING_SPLICE`：未设置时返回 `false`（保持原来的固定缓冲
/// READ/WRITE 行为）；`1` / `on` / `true` / `yes` / `auto` / `require` / `strict`
/// / `force` 返回 `true`（优先尝试 SPLICE，探测失败自动退回 READ/WRITE）；其它值
/// （含 `0` / `off` / `false` / `buffered`）返回 `false`。取值语义与
/// [`IoUringMode::parse`] 一致，大小写不敏感并忽略首尾空白。显式传入
/// `IoUringConfig` 的调用方不受该环境变量影响（例如
/// `relay_tcp_io_uring_with_config`）。
///
/// 该开关只在 `relay_between` 内部使用；任何情况下 SPLICE 不可用都会在同一 ring
/// 内退回 READ/WRITE，不会导致 `auto` 回退 epoll 或 `require` 报错。
pub fn splice_enabled_from_env() -> bool {
    match std::env::var("NFRP_IO_URING_SPLICE") {
        Ok(value) => parse_splice_enabled(&value),
        Err(_) => false,
    }
}

/// `NFRP_IO_URING_SPLICE` 的取值解析（复用 [`IoUringMode::parse`] 的 enabled
/// 集合：只有显式开启值才返回 `true`，未知值按关闭处理）。
fn parse_splice_enabled(value: &str) -> bool {
    IoUringMode::parse(value).is_enabled()
}

/// 一条 io_uring 中继的统计（用于测试、压测与排障，不影响数据面）。
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct IoUringStats {
    /// 提交的读操作次数（含重试；正常每批数据一次）。
    ///
    /// SPLICE 路径下这是 splice-in（socket → pipe）的次数，同时计入
    /// `splice_in_ops`；两种路径不会同时搬运数据。
    pub read_ops: u64,
    /// 提交的写操作次数（含部分写后的续写）。
    ///
    /// SPLICE 路径下这是 splice-out（pipe → socket）的次数，同时计入
    /// `splice_out_ops`。
    pub write_ops: u64,
    /// 读到并转发成功的字节数（两个方向合计）。
    ///
    /// SPLICE 路径下在 splice-in 完成（数据从源 socket 移入管道）时累加。
    pub read_bytes: u64,
    /// 写出成功的字节数（两个方向合计）。
    ///
    /// SPLICE 路径下在 splice-out 完成（数据写入目标 socket）时累加。
    pub write_bytes: u64,
    /// 调用 `io_uring_enter` 提交的次数。
    pub submits: u64,
    /// 收割的 CQE 个数。
    pub cqes: u64,
    /// 等待 ring 就绪（eventfd / AsyncFd）的次数。
    pub wait_ready: u64,
    /// 实际是否使用了注册固定缓冲（`READ_FIXED` / `WRITE_FIXED`）。
    ///
    /// 配置 `fixed_buffers = true` 但 `register_buffers` 失败、退化为普通
    /// READ/WRITE 时为 `false`（同时 `buffer_registration_fallbacks` 为 1）。
    /// SPLICE 路径不分配/注册固定缓冲，也为 `false`（此时看 `splice_used`）。
    pub fixed_buffers_used: bool,
    /// `register_buffers` 失败后在同一条 ring 内退化为普通 READ/WRITE 的次数
    /// （每条中继 0 或 1）。常见原因是 `RLIMIT_MEMLOCK`（`ulimit -l`）不足。
    pub buffer_registration_fallbacks: u64,
    /// 实际是否使用了 `IORING_OP_SPLICE` 零拷贝路径。
    ///
    /// 请求了 `splice = true` 但安装探测/管道初始化失败并退回 READ/WRITE 时为
    /// `false`（同时 `splice_fallbacks` 为 1）。
    pub splice_used: bool,
    /// 请求 SPLICE 但因安装探测或管道初始化失败而退回 READ/WRITE 的次数
    /// （每条中继 0 或 1）。`EINVAL`/`ENOSYS`/`EOPNOTSUPP` 等「内核不支持」是
    /// 典型原因。
    pub splice_fallbacks: u64,
    /// 提交的 splice-in（socket → pipe）操作次数（含重试），是 `read_ops` 的子集。
    pub splice_in_ops: u64,
    /// 提交的 splice-out（pipe → socket）操作次数（含重试），是 `write_ops` 的子集。
    pub splice_out_ops: u64,
    /// 因 splice 返回 `-EAGAIN` 而提交的 `IORING_OP_POLL_ADD` 等待次数。
    pub splice_poll_ops: u64,
    /// 放弃中继（`run` 出错或 future 被取消）时，为了在释放缓冲区前停止内核
    /// 访问而在 SQ 里排入的 `IORING_OP_ASYNC_CANCEL` 个数；正常半关闭结束为 0。
    ///
    /// SPLICE 路径下包括在途的 splice-in/splice-out 与 POLL_ADD。
    pub teardown_cancelled_ops: u64,
    /// 上述取消中目标是写操作（`WRITE_FIXED` / `WRITE` / splice-out）或等待目标
    /// socket 可写的 `POLLOUT` 的个数；其余是读或 `POLLIN`。
    pub teardown_cancelled_writes: u64,
    /// 放弃中继时，在释放缓冲区之前等到的原始（非 cancel）终止 CQE 数。
    /// 清理成功时应等于 `teardown_cancelled_ops`。
    pub teardown_reaped_ops: u64,
    /// 放弃中继时因等待超时、仍有在途 op 未等到终止 CQE 而故意泄漏的缓冲区
    /// 块数（每块 `buffer_size` 字节；0 = 清理完整、缓冲区已正常释放）。
    pub teardown_leaked_buffers: u64,
    /// 放弃中继等待超时时，为避免 fd 号被复用而故意泄漏的 SPLICE 相关 fd 数
    /// （`dup` 的源/目标 socket 与管道两端；0 = 无泄漏）。SPLICE 路径没有用户
    /// 缓冲区，但源 fd 在 io-wq 执行时才解析，所以 fd 也要保持有效。
    pub teardown_leaked_fds: u64,
}

/// 单条 io_uring 中继的缓冲/队列配置。
///
/// 默认值：每方向 2 个槽位、每槽位 128 KiB（= [`crate::util::RELAY_BUF`]）、
/// 注册固定缓冲，`splice = false`（保持原有固定缓冲 READ/WRITE 行为）。
///
/// * SPLICE 路径（`splice = true`，需显式开启）：`slots_per_direction` 是每方向
///   管道数（1 = 串行，2 = double buffer），`buffer_size` 是目标管道容量/单次
///   splice 上限；不分配/注册固定缓冲。每条中继最多占用约
///   `2 × slots × min(buffer_size, 管道上限)` 的管道容量（页按实际数据占用），
///   不占 `RLIMIT_MEMLOCK` 中被 pin 的用户页。
/// * 固定缓冲路径（`splice = false`，或 SPLICE 不可用时的回退）：每方向 2 个
///   槽位时每条活跃连接占用 2 × 2 × 128 KiB = 512 KiB（epoll 路径为
///   256 KiB）。`register_buffers` 成功时这 512 KiB 会被内核 pin 住并计入
///   `RLIMIT_MEMLOCK`（`ulimit -l`，无 `CAP_IPC_LOCK` 时）；限额不足返回
///   `ENOMEM` 时自动退回普通 READ/WRITE（不 pin 固定缓冲，仍走 io_uring），详见
///   模块文档。内存敏感场景可设 `slots_per_direction = 1` 回到 256 KiB，固定
///   缓冲的 memlock 占用也随之减半。
///
/// **为什么每方向最多 2 个槽位**：为了严格保持 TCP 字节顺序，每个方向同时
/// 只允许 1 个在途读 + 1 个在途写 —— 第 2 个槽位用于「读下一块」与「写上一块」
/// 重叠（1 个槽位则读写串行）。多个并发读/写在同一 socket 上的完成顺序不由
/// io_uring 保证；如果不做额外重排，乱序写会破坏数据。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IoUringConfig {
    /// 每个方向的槽位数（1 或 2）。1 = 读写完全串行；2 = 读下一块与写上一块重叠。
    ///
    /// SPLICE 路径下是每方向管道数：1 = 填充/排空串行；2 = 一个管道排空时另一个
    /// 可继续填充（double buffer）。
    pub slots_per_direction: usize,
    /// 每个槽位的缓冲大小（字节，默认 128 KiB）；SPLICE 路径下是目标管道容量
    /// 与单次 splice 上限。
    pub buffer_size: usize,
    /// 固定缓冲路径（`splice = false`）：`true` 注册固定缓冲并使用
    /// `READ_FIXED`/`WRITE_FIXED`（默认）；`false` 使用普通 `READ`/`WRITE`
    /// （不注册缓冲），便于对照。`true` 但 `register_buffers` 失败（常见
    /// `ENOMEM` / memlock 不足）时，实际会退化为普通 `READ`/`WRITE`；见
    /// [`IoUringStats::fixed_buffers_used`]。SPLICE 路径忽略本字段。
    pub fixed_buffers: bool,
    /// `true`：尝试 `IORING_OP_SPLICE` 零拷贝路径；探测或初始化失败
    /// （`EINVAL`/`ENOSYS`/`EOPNOTSUPP` 等）时自动退回固定缓冲 READ/WRITE，不报错。
    /// `false`（默认，保持原有行为）：直接走原有的固定缓冲/普通 READ/WRITE 路径。
    pub splice: bool,
}

impl Default for IoUringConfig {
    fn default() -> Self {
        Self {
            slots_per_direction: 2,
            buffer_size: crate::util::RELAY_BUF,
            fixed_buffers: true,
            splice: false,
        }
    }
}

/// 成功的 io_uring 中继次数（进程内累计；只在 Linux + feature 下增长）。
static ACTIVE_IO_URING_RELAYS: AtomicU64 = AtomicU64::new(0);

/// 因 `register_buffers` 失败而退化为普通 READ/WRITE 的次数（进程内累计；
/// 只在 Linux + feature 下增长）。
static BUFFER_REGISTRATION_FALLBACKS: AtomicU64 = AtomicU64::new(0);

/// 请求了 SPLICE 但安装探测/管道初始化失败、退回 READ/WRITE 的次数（进程内累计；
/// 只在 Linux + feature 下增长）。
static SPLICE_FALLBACKS: AtomicU64 = AtomicU64::new(0);

/// 实际使用了 SPLICE 零拷贝路径的 io_uring 中继数（进程内累计；只在 Linux +
/// feature 下增长）。用于开关测试与 e2e 验证。
static SPLICE_IO_URING_RELAYS: AtomicU64 = AtomicU64::new(0);

/// 本进程已经成功建立过多少条 io_uring 中继（用于开关测试与 e2e 验证）。
pub fn io_uring_relay_count() -> u64 {
    ACTIVE_IO_URING_RELAYS.load(Ordering::Relaxed)
}

/// 本进程发生了多少次「固定缓冲注册失败 → 同一 ring 内退化普通 READ/WRITE」。
///
/// 常见原因是 `RLIMIT_MEMLOCK`（`ulimit -l`）不足：默认每条固定缓冲中继注册
/// 512 KiB，没有 `CAP_IPC_LOCK` 时内核把它计入 locked memory。该计数只用于
/// 排障 / 测试；`require` 下的退化不算失败，中继仍成功使用 io_uring。
pub fn io_uring_buffer_fallback_count() -> u64 {
    BUFFER_REGISTRATION_FALLBACKS.load(Ordering::Relaxed)
}

/// 本进程发生了多少次「SPLICE 安装探测失败 → 同一 ring 内退回 READ/WRITE」。
///
/// 典型原因是内核 < 5.7 没有 `IORING_OP_SPLICE`（`EINVAL`/`ENOSYS`）或环境
/// 不允许创建管道；`require` 下该回退不算失败，中继仍使用 io_uring。
pub fn io_uring_splice_fallback_count() -> u64 {
    SPLICE_FALLBACKS.load(Ordering::Relaxed)
}

/// 本进程已经成功建立过多少条走 `IORING_OP_SPLICE` 零拷贝路径的 io_uring 中继。
///
/// 回退到 READ/WRITE 的中继不计入这里（见 [`io_uring_splice_fallback_count`]）；
/// 总量见 [`io_uring_relay_count`]。
pub fn io_uring_splice_relay_count() -> u64 {
    SPLICE_IO_URING_RELAYS.load(Ordering::Relaxed)
}

#[cfg(all(target_os = "linux", feature = "io-uring"))]
mod imp {
    use super::{
        IoUringConfig, IoUringStats, ACTIVE_IO_URING_RELAYS, BUFFER_REGISTRATION_FALLBACKS,
        SPLICE_FALLBACKS, SPLICE_IO_URING_RELAYS,
    };
    use crate::frp::stream::{BoxStream, PrefixedStream};
    use io_uring::{opcode, types, IoUring};
    use std::any::Any;
    use std::io;
    use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd, OwnedFd, RawFd};
    use std::pin::Pin;
    use std::sync::atomic::Ordering;
    use std::time::{Duration, Instant};
    use tokio::io::unix::AsyncFd;
    use tokio::io::Interest;
    use tokio::net::TcpStream;

    /// ring 的 SQ/CQ 深度。固定缓冲路径最多 4 个在途 op；SPLICE 路径最多
    /// 2 方向 ×（splice-in + splice-out + POLLIN + POLLOUT）= 8 个，外加 teardown
    /// 的 ASYNC_CANCEL；64 足够。
    const RING_ENTRIES: u32 = 64;
    /// 配置允许的每方向最大槽位数。
    const MAX_SLOTS_PER_DIR: usize = 2;
    /// 单次收割的 CQE 上限（在途 op 最多 8，teardown 时另有 cancel 与重试）。
    const MAX_CQ_BATCH: usize = 32;
    /// `user_data` 里的写操作标记位；低 32 位放槽位下标。
    const WRITE_TAG: u64 = 1 << 32;
    /// `user_data` 里取消操作的标记位；低 32 位放槽位下标。`ASYNC_CANCEL`
    /// 自己的 CQE 用它与原始完成事件区分开。
    const CANCEL_TAG: u64 = 1 << 33;
    /// SPLICE 路径的 user_data tag：低 32 位为管道下标（0..2×slots）。
    const SPLICE_IN_TAG: u64 = 1 << 34;
    const SPLICE_OUT_TAG: u64 = 1 << 35;
    /// `POLL_ADD` 等待的 user_data tag：低 32 位为方向（0/1）。
    const POLL_READ_TAG: u64 = 1 << 36;
    const POLL_WRITE_TAG: u64 = 1 << 37;
    /// 探测 `IORING_OP_SPLICE` 时用的 user_data；不会进入 `outstanding`。
    const PROBE_TAG: u64 = 1 << 38;
    /// 放弃中继时最多等多久让在途 op 的终止 CQE 落地。正常 cancel 是本地操作
    /// （亚毫秒级）；卡在 io-wq 的阻塞 socket 写可能更久。超时后宁可不释放
    /// 缓冲区（见 `Drop for Relay`），也不冒内核异步 teardown 期间 UAF 的风险。
    const TEARDOWN_WAIT: Duration = Duration::from_secs(2);

    /// 仅测试：下一次 `register_fixed_buffers` 强制返回 `ENOMEM`，用于验证
    /// 固定缓冲注册失败后的退化路径（不必真的耗尽 `RLIMIT_MEMLOCK`）。
    #[cfg(test)]
    static TEST_FORCE_REGISTER_ENOMEM: std::sync::atomic::AtomicBool =
        std::sync::atomic::AtomicBool::new(false);

    /// 仅测试：下一次 `probe_splice_support` 强制返回指定 errno（`EINVAL` /
    /// `ENOSYS` / `EOPNOTSUPP` 等），用于验证 SPLICE 不可用时的回退（不必真的
    /// 运行在不支持 SPLICE 的内核上）。0 = 不注入；取走后自动清零。
    #[cfg(test)]
    static TEST_FORCE_SPLICE_UNAVAILABLE: std::sync::atomic::AtomicI32 =
        std::sync::atomic::AtomicI32::new(0);

    /// io_uring 中继失败：区分「安装阶段失败」与「已开始搬运后的运行错误」。
    ///
    /// 只有 [`UringRelayError::Setup`] 可以安全回退 epoll —— 这时还没有从 socket
    /// 读走任何字节；运行期失败若回退会丢/重数据，必须原样返回错误。
    #[derive(Debug)]
    pub(crate) enum UringRelayError {
        Setup(io::Error),
        Runtime(io::Error),
    }

    impl UringRelayError {
        pub(crate) fn into_io(self) -> io::Error {
            match self {
                Self::Setup(e) | Self::Runtime(e) => e,
            }
        }
    }

    impl std::fmt::Display for UringRelayError {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            match self {
                Self::Setup(e) => write!(f, "io_uring setup failed: {e}"),
                Self::Runtime(e) => write!(f, "io_uring relay failed: {e}"),
            }
        }
    }

    impl std::error::Error for UringRelayError {}

    /// 把裸 `BoxStream` 的内层 trait object 借成 `&mut dyn IoStream`。
    ///
    /// `BoxStream = Pin<Box<dyn IoStream>>`，而 `dyn IoStream` 没有 `Unpin` 约束，
    /// 因此用 `Pin::into_inner_unchecked` 拿可变引用。我们只调用 `as_any_mut`
    /// 读类型/fd，从不移动或替换被 pin 的对象，所以不会破坏 pin 约定。
    fn box_stream_inner_mut(stream: &mut BoxStream) -> &mut dyn crate::frp::stream::IoStream {
        // SAFETY: 不移动 `dyn IoStream`，仅通过可变引用做类型探测。
        unsafe { Pin::into_inner_unchecked(stream.as_mut()) }
    }

    /// 从类型擦除的引用里尽力找出裸 `TcpStream` 的 fd。
    ///
    /// 只拆已知的透明层：
    /// * `TcpStream`；
    /// * `BoxStream`（可嵌套：服务端会把 `into_stream()` 的 `BoxStream` 再 `Box::pin` 一次）；
    /// * 前缀已经消费完的 `PrefixedStream<...>`：递归拆 `BoxStream`，并对连续
    ///   的 `PrefixedStream` 层最多匹配到 5 层（Rust 的 `Any` 只能 downcast 到
    ///   具体单态类型，无法对 `PrefixedStream<S>` 做真正的泛型递归）。
    ///
    /// Round 18：主端口 HTTP/HTTPS mux（`vhostHTTPPort == bindPort`）读走首部后
    /// 会再套一层 `PrefixedStream`；和 `handle_conn` / TLS 首字节探测的层叠加后，
    /// 明文工作连接可能有 3 层连续前缀（`PrefixedStream<PrefixedStream<
    /// PrefixedStream<TcpStream>>>`）。只匹配 2 层会让 `raw_tcp_pair` 返回
    /// `None`，io_uring 快路径静默退回 epoll（`NFRP_IO_URING=require` 也不会报错）。
    ///
    /// 任何其它类型（TLS、yamux、ProxyStream、ThrottledStream…）返回 `None`，
    /// 调用方回退 epoll。前缀还没消费完的 `PrefixedStream` 也返回 `None` ——
    /// 此时前缀字节还在用户态缓冲里，直接裸 fd 会丢掉它们。
    fn tcp_fd_from_any(any: &mut dyn Any) -> Option<RawFd> {
        if let Some(stream) = any.downcast_mut::<TcpStream>() {
            return Some(stream.as_raw_fd());
        }
        if let Some(stream) = any.downcast_mut::<BoxStream>() {
            return tcp_fd_from_any(box_stream_inner_mut(stream).as_any_mut());
        }
        // 连续 PrefixedStream 层：每层都必须已消费完前缀，最内层再递归拆
        // （TcpStream 直接返回 fd；BoxStream 回到上面的 BoxStream 分支继续）。
        // 枚举到 5 层：生产最多 3 层，给以后新增探测层留余量。
        macro_rules! try_prefixed_layers {
            ($any:expr, $($ty:ty),+ $(,)?) => {
                $(
                    if let Some(stream) = $any.downcast_mut::<$ty>() {
                        if stream.prefix_exhausted() {
                            if let Some(fd) = tcp_fd_from_any(stream.inner_mut()) {
                                return Some(fd);
                            }
                        }
                    }
                )+
            };
        }
        try_prefixed_layers!(
            any,
            PrefixedStream<TcpStream>,
            PrefixedStream<BoxStream>,
            PrefixedStream<PrefixedStream<TcpStream>>,
            PrefixedStream<PrefixedStream<BoxStream>>,
            PrefixedStream<PrefixedStream<PrefixedStream<TcpStream>>>,
            PrefixedStream<PrefixedStream<PrefixedStream<BoxStream>>>,
            PrefixedStream<PrefixedStream<PrefixedStream<PrefixedStream<TcpStream>>>>,
            PrefixedStream<PrefixedStream<PrefixedStream<PrefixedStream<BoxStream>>>>,
            PrefixedStream<
                PrefixedStream<PrefixedStream<PrefixedStream<PrefixedStream<TcpStream>>>>,
            >,
            PrefixedStream<
                PrefixedStream<PrefixedStream<PrefixedStream<PrefixedStream<BoxStream>>>>,
            >,
        );
        None
    }

    /// 若 `a`、`b` 都是（可透明拆开的）裸 `TcpStream`，返回两个 fd。
    ///
    /// 只在 `a`、`b` 都满足时才返回 `Some`：单边是裸 TCP、另一边是 TLS/yamux
    /// 时无法只对一边用 io_uring（还要保留另一边用户态读写的协议语义）。
    pub(crate) fn raw_tcp_pair<A: 'static, B: 'static>(
        a: &mut A,
        b: &mut B,
    ) -> Option<(RawFd, RawFd)> {
        Some((tcp_fd_from_any(a)?, tcp_fd_from_any(b)?))
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum SlotState {
        Reading,
        /// 已读到数据，等本方向的在途写完成后才能写（保证字节顺序）。
        Ready {
            len: usize,
        },
        Writing {
            len: usize,
            sent: usize,
        },
        Free,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    struct Slot {
        dir: usize,
        state: SlotState,
    }

    /// SPLICE 路径中每个管道的状态。同一管道同一时刻最多一个在途 op，保证
    /// `Empty` 时 splice-in 一定能写入至少一些字节（没有管道槽位/字节容量被
    /// 小包碎片占满却仍被误判为空的问题），`Full/Draining/WaitingWrite` 时
    /// splice-out 一定有数据可读。
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum PipeState {
        /// 空管道，无在途 op。
        Empty,
        /// splice-in（socket → pipe）在途。
        Filling,
        /// splice-in 返回 `-EAGAIN`，等待源 socket 的 `POLLIN`。
        WaitingRead,
        /// 管道中有 `bytes` 字节，等待 splice-out（保证顺序：一次只排空一个管道）。
        Full { bytes: usize },
        /// splice-out 在途；`remaining` 是管道中尚未写入目标 socket 的总字节数
        /// （含本次在途的 `in_flight` 字节）。
        Draining { remaining: usize, in_flight: usize },
        /// splice-out 返回 `-EAGAIN`，等待目标 socket 的 `POLLOUT`。
        WaitingWrite { remaining: usize, in_flight: usize },
    }

    /// SPLICE 路径的中间管道（`pipe2(O_NONBLOCK | O_CLOEXEC)` 得到）。
    ///
    /// `OwnedFd` 用 `Option` 包装，只有 teardown 超时兜底时才会 `take()` 并
    /// `into_raw_fd()` 泄漏（保持 fd 号有效，避免 io-wq 之后按 fd 号解析时撞上
    /// 被复用的新文件）。
    struct SplicePipe {
        dir: usize,
        read: Option<OwnedFd>,
        write: Option<OwnedFd>,
        /// 目标/实际容量（`F_GETPIPE_SZ`，失败时退回 `buffer_size`）。
        capacity: usize,
        state: PipeState,
    }

    impl SplicePipe {
        fn read_fd(&self) -> RawFd {
            self.read
                .as_ref()
                .expect("splice pipe read fd leaked?")
                .as_raw_fd()
        }

        fn write_fd(&self) -> RawFd {
            self.write
                .as_ref()
                .expect("splice pipe write fd leaked?")
                .as_raw_fd()
        }

        /// 故意泄漏读写两端 fd（teardown 超时兜底），返回泄漏个数。
        fn leak_fds(&mut self) -> u64 {
            let mut leaked = 0;
            if let Some(fd) = self.read.take() {
                let _ = fd.into_raw_fd();
                leaked += 1;
            }
            if let Some(fd) = self.write.take() {
                let _ = fd.into_raw_fd();
                leaked += 1;
            }
            leaked
        }
    }

    /// [`Relay::cancel_and_drain_inflight`] 的结果：写入 [`IoUringStats`]，
    /// 并决定 `Drop` 是否要泄漏缓冲区兜底。
    #[derive(Debug, Default, Clone, Copy)]
    struct TeardownOutcome {
        /// 排入 SQ 的 `ASYNC_CANCEL` 个数。
        cancelled: u64,
        /// 其中针对写操作（`WRITE_TAG` / `SPLICE_OUT_TAG`）的个数。
        cancelled_writes: u64,
        /// 清理期间收割到的原始（非 cancel）终止 CQE 数。
        reaped: u64,
        /// 超时后仍有在途 op 未收割（调用方必须让缓冲区继续存活）。
        timed_out: bool,
    }

    /// 一条 io_uring 中继的全部状态。
    ///
    /// 字段顺序：`event` → `ring` → `splice_pipes`/`splice_fds` → `buffers`，
    /// 保证 ring fd 先关闭、管道/缓冲区后释放。但它**不是**“内核已停止访问”
    /// 的同步点：Linux 6.18 的 `io_uring_release()` 只排队 `io_ring_exit_work`
    /// 就返回。因此：
    /// * 正常 `is_done()` 返回时所有在途 op 的 CQE 都已收割，字段顺序足够；
    /// * 其它退出（`run` 出错、future 被取消）由 `Drop` 先取消并等待在途 op 的
    ///   终止 CQE（超时则泄漏 `buffers` 以及 splice 的 dup socket/管道 fd），
    ///   之后字段才按序 drop。
    struct Relay<'a> {
        /// eventfd 的 AsyncFd。必须最先 drop：先摘掉 epoll 注册并关 fd；
        /// ring 仍持有 eventfd 的文件引用，内核会安全释放。
        event: AsyncFd<OwnedFd>,
        ring: IoUring,
        /// SPLICE 路径使用的管道；固定缓冲路径为空。
        splice_pipes: Vec<SplicePipe>,
        /// SPLICE 路径 `dup` 出来的源/目标 socket fd（执行时按 fd 号解析 splice
        /// 的 fd_in，必须比调用方的 fd 存活更久，且超时泄漏时不能关闭）。
        splice_fds: [Option<OwnedFd>; 2],
        buffers: Vec<Box<[u8]>>,
        fds: [RawFd; 2],
        slots: Vec<Slot>,
        read_inflight: [usize; 2],
        write_inflight: [usize; 2],
        read_eof: [bool; 2],
        shutdown_sent: [bool; 2],
        bytes: [u64; 2],
        queued: usize,
        /// 是否正在使用 SPLICE 路径（false = 固定缓冲/普通 READ/WRITE）。
        splice_active: bool,
        /// SPLICE 路径的填充/排空管道游标（每方向独立，模 `slots_per_direction`）。
        splice_fill_index: [usize; 2],
        splice_drain_index: [usize; 2],
        /// 该方向源端已读到 EOF（SPLICE 路径；固定缓冲用 `read_eof`）。
        splice_eof: [bool; 2],
        splice_in_inflight: [bool; 2],
        splice_out_inflight: [bool; 2],
        poll_read_inflight: [bool; 2],
        poll_write_inflight: [bool; 2],
        /// 已 push 进 SQ、但 CQE 尚未被 [`Relay::drain_cq`] 取走的请求的
        /// `user_data`。这是放弃中继时的“在途集合”：只要某个请求还在这里，
        /// 内核就可能仍在读写它的缓冲区。它比 `slots` 状态更精确——出错时
        /// 可能已有 CQE 被取出但还没 `handle`（op 已完成，不再碰缓冲区）。
        outstanding: Vec<u64>,
        config: IoUringConfig,
        stats: &'a mut IoUringStats,
    }

    impl<'a> Relay<'a> {
        fn new(
            a_fd: RawFd,
            b_fd: RawFd,
            config: IoUringConfig,
            stats: &'a mut IoUringStats,
        ) -> Result<Self, UringRelayError> {
            Self::new_with_register(a_fd, b_fd, config, stats, &mut register_fixed_buffers)
        }

        /// 同 [`Relay::new`]，但固定缓冲的注册函数可以注入：测试用它模拟
        /// `register_buffers` 返回 `ENOMEM`，不必真的压低进程的 `RLIMIT_MEMLOCK`。
        fn new_with_register(
            a_fd: RawFd,
            b_fd: RawFd,
            mut config: IoUringConfig,
            stats: &'a mut IoUringStats,
            register_buffers: &mut dyn FnMut(&IoUring, &[libc::iovec]) -> io::Result<()>,
        ) -> Result<Self, UringRelayError> {
            if config.slots_per_direction == 0 {
                return Err(UringRelayError::Setup(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "io_uring slots_per_direction must be >= 1",
                )));
            }
            if config.slots_per_direction > MAX_SLOTS_PER_DIR {
                return Err(UringRelayError::Setup(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("io_uring slots_per_direction must be <= {MAX_SLOTS_PER_DIR}"),
                )));
            }
            if !(1024..=4 * 1024 * 1024).contains(&config.buffer_size) {
                return Err(UringRelayError::Setup(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "io_uring buffer_size must be in 1024..=4194304",
                )));
            }

            let slot_count = config.slots_per_direction * 2;
            let mut ring = IoUring::new(RING_ENTRIES).map_err(UringRelayError::Setup)?;

            // 先决定数据路径：`splice=true` 时尝试 SPLICE；探测或管道/dup 初始化
            // 失败（典型是内核 < 5.7 的 EINVAL/ENOSYS）时退回固定缓冲 READ/WRITE。
            // 此刻还没有从任何 socket 读走字节，回退是安全的。
            let mut splice_active = false;
            let mut had_splice_fallback = false;
            let mut splice_pipes: Vec<SplicePipe> = Vec::new();
            let mut splice_fds: [Option<OwnedFd>; 2] = [None, None];
            if config.splice {
                let init = probe_splice_support(&mut ring).and_then(|()| {
                    let a_dup = dup_cloexec(a_fd)?;
                    let b_dup = dup_cloexec(b_fd)?;
                    let pipes = create_splice_pipes(&config)?;
                    Ok((a_dup, b_dup, pipes))
                });
                match init {
                    Ok((a_dup, b_dup, pipes)) => {
                        splice_active = true;
                        splice_fds = [Some(a_dup), Some(b_dup)];
                        splice_pipes = pipes;
                    }
                    Err(err) => {
                        had_splice_fallback = true;
                        let fallback_no = SPLICE_FALLBACKS.fetch_add(1, Ordering::Relaxed) + 1;
                        if fallback_no == 1 {
                            tracing::warn!(
                                target: "nfrp::io_uring",
                                error = %err,
                                "io_uring IORING_OP_SPLICE 不可用或初始化失败，已退回 READ_FIXED/WRITE_FIXED 路径"
                            );
                        } else {
                            tracing::debug!(
                                target: "nfrp::io_uring",
                                error = %err,
                                "io_uring IORING_OP_SPLICE 不可用，继续以 READ/WRITE 运行"
                            );
                        }
                        // `init` 内创建的 dup/管道随 Err 分支的局部变量释放；这里显式
                        // 保险清空，确保不会把半初始化状态带进 buffered 路径。
                        splice_pipes.clear();
                        splice_fds = [None, None];
                    }
                }
            }

            // 固定缓冲路径才分配/注册用户缓冲。SPLICE 路径不分配缓冲区，
            // `fixed_buffers_used` 为 false。缓冲区的堆地址在 move 后不变；字段
            // 顺序保证 ring 先于 buffers drop。
            let mut buffers: Vec<Box<[u8]>> = Vec::new();
            let mut had_registration_fallback = false;
            if !splice_active {
                buffers = (0..slot_count)
                    .map(|_| vec![0u8; config.buffer_size].into_boxed_slice())
                    .collect();
            }
            if !splice_active && config.fixed_buffers {
                let iovecs: Vec<libc::iovec> = buffers
                    .iter()
                    .map(|buf| libc::iovec {
                        iov_base: buf.as_ptr().cast_mut().cast(),
                        iov_len: buf.len(),
                    })
                    .collect();
                // 固定缓冲注册失败（典型是 `RLIMIT_MEMLOCK` 不足 → ENOMEM，
                // 也可能是 seccomp 只拦 `io_uring_register`）不能当整个 ring
                // 安装失败：同一条 ring 还支持普通 READ/WRITE，退化后仍是
                // io_uring，auto 不必回退 epoll、require 也不应报错。
                if let Err(err) = register_buffers(&ring, &iovecs) {
                    had_registration_fallback = true;
                    config.fixed_buffers = false;
                    let fallback_no =
                        BUFFER_REGISTRATION_FALLBACKS.fetch_add(1, Ordering::Relaxed) + 1;
                    if fallback_no == 1 {
                        // memlock 耗尽后每条新中继都会走到这里；只首条 warn，
                        // 其余降为 debug，避免大量连接时刷屏。
                        tracing::warn!(
                            target: "nfrp::io_uring",
                            error = %err,
                            rlimit_memlock = ?memlock_limit(),
                            "io_uring register_buffers 失败，已退化为普通 READ/WRITE（不注册固定缓冲）；\
                             若为 ENOMEM，请提高 RLIMIT_MEMLOCK（ulimit -l）以保留固定缓冲"
                        );
                    } else {
                        tracing::debug!(
                            target: "nfrp::io_uring",
                            error = %err,
                            "io_uring register_buffers 失败，继续以普通 READ/WRITE 运行"
                        );
                    }
                }
            }

            // eventfd：内核每完成一批 CQE 就往这里写计数，AsyncFd 在 epoll 上等它。
            // 这样不依赖 io_uring ring fd 本身是否可 poll（5.13 之前不可 poll）。
            // SAFETY: eventfd 参数合法；返回的新 fd 立刻转成 OwnedFd 管理生命周期。
            let event_raw = unsafe { libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC) };
            if event_raw < 0 {
                return Err(UringRelayError::Setup(io::Error::last_os_error()));
            }
            // SAFETY: event_raw 是刚创建、尚未被他人持有的合法 fd。
            let event_owned = unsafe { OwnedFd::from_raw_fd(event_raw) };
            ring.submitter()
                .register_eventfd(event_owned.as_raw_fd())
                .map_err(UringRelayError::Setup)?;
            // SAFETY: event_owned 是有效 fd 且整个 AsyncFd 生命周期内保持打开
            //（event 字段在 Relay 中最先 drop，之后 ring 才关）。
            let event = unsafe { AsyncFd::register_with_interest(event_owned, Interest::READABLE) }
                .map_err(|e| UringRelayError::Setup(e.into()))?;

            let slots = (0..slot_count)
                .map(|idx| Slot {
                    dir: idx / config.slots_per_direction,
                    state: SlotState::Free,
                })
                .collect();

            stats.fixed_buffers_used = !splice_active && config.fixed_buffers;
            stats.buffer_registration_fallbacks = u64::from(had_registration_fallback);
            stats.splice_used = splice_active;
            stats.splice_fallbacks = u64::from(had_splice_fallback);

            // 计数器：到这一步说明 io_uring 已真正安装完成，接下来会发 op。
            ACTIVE_IO_URING_RELAYS.fetch_add(1, Ordering::Relaxed);
            if splice_active {
                SPLICE_IO_URING_RELAYS.fetch_add(1, Ordering::Relaxed);
            }

            Ok(Self {
                event,
                ring,
                splice_pipes,
                splice_fds,
                buffers,
                fds: [a_fd, b_fd],
                slots,
                read_inflight: [0; 2],
                write_inflight: [0; 2],
                read_eof: [false; 2],
                shutdown_sent: [false; 2],
                bytes: [0; 2],
                queued: 0,
                splice_active,
                splice_fill_index: [0; 2],
                splice_drain_index: [0; 2],
                splice_eof: [false; 2],
                splice_in_inflight: [false; 2],
                splice_out_inflight: [false; 2],
                poll_read_inflight: [false; 2],
                poll_write_inflight: [false; 2],
                outstanding: Vec::new(),
                config,
                stats,
            })
        }

        fn slot_count(&self) -> usize {
            self.slots.len()
        }

        /// 给 `idx` 号槽位提交一次读（源端由 `slot.dir` 决定）。
        fn push_read(&mut self, idx: usize) -> io::Result<()> {
            let dir = self.slots[idx].dir;
            let fd = self.fds[dir];
            let buf = &self.buffers[idx];
            let len = buf.len() as u32;
            let user_data = idx as u64;
            let entry = if self.config.fixed_buffers {
                opcode::ReadFixed::new(types::Fd(fd), buf.as_ptr().cast_mut(), len, idx as u16)
                    .build()
                    .user_data(user_data)
            } else {
                opcode::Read::new(types::Fd(fd), buf.as_ptr().cast_mut(), len)
                    .build()
                    .user_data(user_data)
            };
            // SAFETY: `entry` 的 buf 指向 `Relay::buffers` 里的槽位缓冲；缓冲区
            // 只在 `Drop` 取消并收割完所有在途 op 的终止 CQE 之后才释放（超时
            // 则泄漏）。user_data 编码槽位下标/读写标记，由本模块的 handle 解析。
            unsafe {
                self.ring
                    .submission()
                    .push(&entry)
                    .map_err(|_| io::Error::other("io_uring submission queue is full"))?;
            }
            self.queued += 1;
            self.outstanding.push(user_data);
            self.stats.read_ops += 1;
            Ok(())
        }

        /// 给 `idx` 号槽位提交一次写：从缓冲 `offset` 起写 `len` 字节到对端。
        fn push_write(&mut self, idx: usize, offset: usize, len: usize) -> io::Result<()> {
            let dir = self.slots[idx].dir;
            let dst = self.fds[1 - dir];
            let buf = &self.buffers[idx];
            let slice = &buf[offset..offset + len];
            let user_data = WRITE_TAG | idx as u64;
            let entry = if self.config.fixed_buffers {
                opcode::WriteFixed::new(types::Fd(dst), slice.as_ptr(), len as u32, idx as u16)
                    .build()
                    .user_data(user_data)
            } else {
                opcode::Write::new(types::Fd(dst), slice.as_ptr(), len as u32)
                    .build()
                    .user_data(user_data)
            };
            // SAFETY: 同 push_read；写缓冲同样由 `Drop` 的在途 op 取消/收割保证
            // 生命周期覆盖内核访问。
            unsafe {
                self.ring
                    .submission()
                    .push(&entry)
                    .map_err(|_| io::Error::other("io_uring submission queue is full"))?;
            }
            self.queued += 1;
            self.outstanding.push(user_data);
            self.stats.write_ops += 1;
            Ok(())
        }

        fn submit_queued(&mut self) -> io::Result<()> {
            if self.queued == 0 {
                return Ok(());
            }
            loop {
                self.stats.submits += 1;
                match self.ring.submitter().submit() {
                    Ok(_) => {
                        self.queued = 0;
                        return Ok(());
                    }
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) => return Err(e),
                }
            }
        }

        /// 本方向还有没有排队/在途的写？用于判断能否安全半关闭。
        fn has_pending_write(&self, dir: usize) -> bool {
            self.slots.iter().any(|slot| {
                slot.dir == dir
                    && matches!(
                        slot.state,
                        SlotState::Ready { .. } | SlotState::Writing { .. }
                    )
            })
        }

        /// 补一次读：每个方向同时只允许 1 个在途读，保证字节顺序不被打乱。
        fn refill_read(&mut self, dir: usize) -> io::Result<()> {
            if self.read_eof[dir] || self.read_inflight[dir] > 0 {
                return Ok(());
            }
            let Some(idx) = self
                .slots
                .iter()
                .position(|slot| slot.dir == dir && slot.state == SlotState::Free)
            else {
                return Ok(());
            };
            self.slots[idx].state = SlotState::Reading;
            self.read_inflight[dir] = 1;
            self.push_read(idx)
        }

        /// 若本方向没有在途写，就把下一个 `Ready` 的槽位写出去。
        ///
        /// 同一时刻每个方向只允许 1 个在途写：io_uring 不保证同一 socket 上
        /// 并发写的完成/落地顺序，压着写反而可能把相邻两块数据写反。
        fn kick_write(&mut self, dir: usize) -> io::Result<()> {
            if self.write_inflight[dir] > 0 {
                return Ok(());
            }
            let Some(idx) = self
                .slots
                .iter()
                .position(|slot| slot.dir == dir && matches!(slot.state, SlotState::Ready { .. }))
            else {
                return Ok(());
            };
            let len = match self.slots[idx].state {
                SlotState::Ready { len } => len,
                _ => unreachable!(),
            };
            self.slots[idx].state = SlotState::Writing { len, sent: 0 };
            self.write_inflight[dir] = 1;
            self.push_write(idx, 0, len)
        }

        /// 一侧该关写端了吗？条件：读到 EOF、该方向没有在途读写/排队写、且还没关过。
        fn maybe_shutdown(&mut self, dir: usize) {
            if self.read_eof[dir]
                && self.read_inflight[dir] == 0
                && self.write_inflight[dir] == 0
                && !self.has_pending_write(dir)
                && !self.shutdown_sent[dir]
            {
                let dst = self.fds[1 - dir];
                // SAFETY: `dst` 是调用方持有的活跃 TcpStream 的 fd；整个中继期间
                // 流对象由 relay_between 的可变借用保证存活，不会被关闭/复用。
                // shutdown 失败（如对端已重置）不当作致命错误：与
                // copy_bidirectional 的收尾行为一致，继续等另一方向结束。
                let _ = unsafe { libc::shutdown(dst, libc::SHUT_WR) };
                self.shutdown_sent[dir] = true;
            }
        }

        fn is_done(&self) -> bool {
            self.shutdown_sent[0]
                && self.shutdown_sent[1]
                && self.read_inflight[0] == 0
                && self.read_inflight[1] == 0
                && self.write_inflight[0] == 0
                && self.write_inflight[1] == 0
        }

        fn handle_read(&mut self, idx: usize, res: i32) -> io::Result<()> {
            if self.slots[idx].state != SlotState::Reading {
                return Err(io::Error::other(
                    "io_uring read completion for non-reading slot",
                ));
            }
            let dir = self.slots[idx].dir;
            if res < 0 {
                let err = io::Error::from_raw_os_error(-res);
                if is_retryable(&err) {
                    // io_uring 通常会替 socket 挂 poll、不返回 EAGAIN；这里只是
                    // 对极老内核/特殊错误的兜底，重新提交同一次读。
                    return self.push_read(idx);
                }
                return Err(err);
            }
            let n = res as usize;
            if n == 0 {
                debug_assert!(self.read_inflight[dir] > 0);
                self.read_inflight[dir] = 0;
                self.read_eof[dir] = true;
                self.slots[idx].state = SlotState::Free;
                // 本方向可能还有一个更早读完、排在 Ready/Writing 的槽位：先把
                // 它写完再半关闭，不能把未写的数据截掉。
                self.kick_write(dir)?;
                self.maybe_shutdown(dir);
                return Ok(());
            }
            // 这次读已经完成（数据在缓冲里，接下来由写 op 接力），不再算在途读。
            debug_assert!(self.read_inflight[dir] > 0);
            self.read_inflight[dir] = 0;
            self.bytes[dir] += n as u64;
            self.stats.read_bytes += n as u64;
            self.slots[idx].state = SlotState::Ready { len: n };
            // 顺序很重要：先补下一块读（如果还有 Free 槽位），再尝试写当前块；
            // 这样「读下一块」与「写上一块」可重叠，而两者都不会越过顺序约束。
            self.refill_read(dir)?;
            self.kick_write(dir)
        }

        fn handle_write(&mut self, idx: usize, res: i32) -> io::Result<()> {
            let (len, sent) = match self.slots[idx].state {
                SlotState::Writing { len, sent } => (len, sent),
                _ => {
                    return Err(io::Error::other(
                        "io_uring write completion for non-writing slot",
                    ))
                }
            };
            let dir = self.slots[idx].dir;
            if res < 0 {
                let err = io::Error::from_raw_os_error(-res);
                if is_retryable(&err) {
                    return self.push_write(idx, sent, len - sent);
                }
                return Err(err);
            }
            let written = res as usize;
            if written == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "io_uring write returned 0 bytes",
                ));
            }
            self.stats.write_bytes += written as u64;
            let new_sent = sent + written;
            if new_sent >= len {
                self.write_inflight[dir] = 0;
                self.slots[idx].state = SlotState::Free;
                // 这个槽位空出来了：先补读（若没有别的在途读），再启动排队中的
                // 下一个写，最后判断能否半关闭。
                self.refill_read(dir)?;
                self.kick_write(dir)?;
                self.maybe_shutdown(dir);
            } else {
                self.slots[idx].state = SlotState::Writing {
                    len,
                    sent: new_sent,
                };
                self.push_write(idx, new_sent, len - new_sent)?;
            }
            Ok(())
        }

        fn handle(&mut self, user_data: u64, res: i32) -> io::Result<()> {
            let idx = (user_data & 0xffff_ffff) as usize;
            if user_data & SPLICE_OUT_TAG != 0 {
                return self.handle_splice_out(idx, res);
            }
            if user_data & SPLICE_IN_TAG != 0 {
                return self.handle_splice_in(idx, res);
            }
            if user_data & POLL_READ_TAG != 0 {
                return self.handle_poll_read(idx, res);
            }
            if user_data & POLL_WRITE_TAG != 0 {
                return self.handle_poll_write(idx, res);
            }
            if idx >= self.slot_count() {
                return Err(io::Error::other(format!(
                    "io_uring completion with out-of-range slot {idx}"
                )));
            }
            if user_data & WRITE_TAG != 0 {
                self.handle_write(idx, res)
            } else {
                self.handle_read(idx, res)
            }
        }

        // ---- SPLICE 零拷贝路径（socket → pipe → socket） ----

        fn pipes_per_dir(&self) -> usize {
            self.config.slots_per_direction
        }

        fn splice_pipe_index(&self, dir: usize, local: usize) -> usize {
            dir * self.pipes_per_dir() + local
        }

        fn advance_splice_fill(&mut self, dir: usize) {
            let n = self.pipes_per_dir();
            self.splice_fill_index[dir] = (self.splice_fill_index[dir] + 1) % n;
        }

        fn advance_splice_drain(&mut self, dir: usize) {
            let n = self.pipes_per_dir();
            self.splice_drain_index[dir] = (self.splice_drain_index[dir] + 1) % n;
        }

        /// 提交一次 splice-in（源 socket → 空管道）。
        ///
        /// 只允许对 `Empty` 管道调用：这样 `-EAGAIN` 一定表示源 socket 暂无数据，
        /// 不会与「管道被小包占满」混淆，可以用 `POLLIN` 等源端就绪。
        fn push_splice_in(&mut self, pipe_idx: usize) -> io::Result<()> {
            let dir = self.splice_pipes[pipe_idx].dir;
            let src = self.splice_fds[dir]
                .as_ref()
                .expect("splice source fd must be alive")
                .as_raw_fd();
            let dst = self.splice_pipes[pipe_idx].write_fd();
            let len = self.splice_pipes[pipe_idx]
                .capacity
                .min(self.config.buffer_size)
                .max(1) as u32;
            let user_data = SPLICE_IN_TAG | pipe_idx as u64;
            let entry = opcode::Splice::new(types::Fd(src), -1, types::Fd(dst), -1, len)
                .flags(libc::SPLICE_F_MOVE | libc::SPLICE_F_NONBLOCK)
                .build()
                .user_data(user_data);
            // SAFETY: `src` 是 dup 出来并由 `Relay::splice_fds` 持有的源 socket，
            // `dst` 是 `Relay::splice_pipes` 持有的管道写端，两者都活到本 op 的
            // 终止 CQE 收割之后（超时则 fd 与管道一起泄漏）；op 不引用用户内存。
            unsafe {
                self.ring
                    .submission()
                    .push(&entry)
                    .map_err(|_| io::Error::other("io_uring submission queue is full"))?;
            }
            self.queued += 1;
            self.outstanding.push(user_data);
            self.stats.read_ops += 1;
            self.stats.splice_in_ops += 1;
            Ok(())
        }

        /// 提交一次 splice-out（管道 → 目标 socket），`len` 不得超过管道已知字节数。
        fn push_splice_out(&mut self, pipe_idx: usize, len: usize) -> io::Result<()> {
            debug_assert!(len > 0, "splice-out with zero length");
            let dir = self.splice_pipes[pipe_idx].dir;
            let src = self.splice_pipes[pipe_idx].read_fd();
            let dst = self.splice_fds[1 - dir]
                .as_ref()
                .expect("splice destination fd must be alive")
                .as_raw_fd();
            let user_data = SPLICE_OUT_TAG | pipe_idx as u64;
            let entry = opcode::Splice::new(types::Fd(src), -1, types::Fd(dst), -1, len as u32)
                .flags(libc::SPLICE_F_MOVE | libc::SPLICE_F_NONBLOCK)
                .build()
                .user_data(user_data);
            // SAFETY: `src` 是 `Relay::splice_pipes` 持有的管道读端，`dst` 是
            // dup 出来并由 `Relay::splice_fds` 持有的目标 socket；生命周期由
            // Drop 的取消/收割+超时泄漏保证。op 不引用用户内存。
            unsafe {
                self.ring
                    .submission()
                    .push(&entry)
                    .map_err(|_| io::Error::other("io_uring submission queue is full"))?;
            }
            self.queued += 1;
            self.outstanding.push(user_data);
            self.stats.write_ops += 1;
            self.stats.splice_out_ops += 1;
            Ok(())
        }

        fn start_splice_in(&mut self, pipe_idx: usize) -> io::Result<()> {
            let dir = self.splice_pipes[pipe_idx].dir;
            debug_assert!(self.splice_pipes[pipe_idx].state == PipeState::Empty);
            debug_assert!(!self.splice_in_inflight[dir]);
            self.splice_pipes[pipe_idx].state = PipeState::Filling;
            self.splice_in_inflight[dir] = true;
            self.push_splice_in(pipe_idx)
        }

        fn start_splice_out(&mut self, pipe_idx: usize, bytes: usize) -> io::Result<()> {
            let dir = self.splice_pipes[pipe_idx].dir;
            debug_assert!(self.splice_pipes[pipe_idx].state == PipeState::Full { bytes });
            debug_assert!(!self.splice_out_inflight[dir]);
            let len = bytes.min(self.config.buffer_size).max(1);
            self.splice_pipes[pipe_idx].state = PipeState::Draining {
                remaining: bytes,
                in_flight: len,
            };
            self.splice_out_inflight[dir] = true;
            self.push_splice_out(pipe_idx, len)
        }

        fn push_poll_read(&mut self, dir: usize) -> io::Result<()> {
            let fd = self.splice_fds[dir]
                .as_ref()
                .expect("splice source fd must be alive")
                .as_raw_fd();
            let user_data = POLL_READ_TAG | dir as u64;
            let entry = opcode::PollAdd::new(types::Fd(fd), libc::POLLIN as u32)
                .build()
                .user_data(user_data);
            // SAFETY: `fd` 由 Relay::splice_fds 持有；POLL_ADD 不引用用户内存。
            unsafe {
                self.ring
                    .submission()
                    .push(&entry)
                    .map_err(|_| io::Error::other("io_uring submission queue is full"))?;
            }
            self.queued += 1;
            self.outstanding.push(user_data);
            self.stats.splice_poll_ops += 1;
            Ok(())
        }

        fn push_poll_write(&mut self, dir: usize) -> io::Result<()> {
            let fd = self.splice_fds[1 - dir]
                .as_ref()
                .expect("splice destination fd must be alive")
                .as_raw_fd();
            let user_data = POLL_WRITE_TAG | dir as u64;
            let entry = opcode::PollAdd::new(types::Fd(fd), libc::POLLOUT as u32)
                .build()
                .user_data(user_data);
            // SAFETY: `fd` 由 Relay::splice_fds 持有；POLL_ADD 不引用用户内存。
            unsafe {
                self.ring
                    .submission()
                    .push(&entry)
                    .map_err(|_| io::Error::other("io_uring submission queue is full"))?;
            }
            self.queued += 1;
            self.outstanding.push(user_data);
            self.stats.splice_poll_ops += 1;
            Ok(())
        }

        /// 按字节顺序约束推进一个方向的流水线：最多 1 个在途 splice-out、
        /// 最多 1 个在途 splice-in。二者可同时在不同管道上重叠（double buffer）。
        fn dispatch_splice(&mut self, dir: usize) -> io::Result<()> {
            if !self.splice_out_inflight[dir] {
                let idx = self.splice_pipe_index(dir, self.splice_drain_index[dir]);
                if let PipeState::Full { bytes } = self.splice_pipes[idx].state {
                    self.start_splice_out(idx, bytes)?;
                }
            }
            if !self.splice_in_inflight[dir] && !self.splice_eof[dir] {
                let idx = self.splice_pipe_index(dir, self.splice_fill_index[dir]);
                if self.splice_pipes[idx].state == PipeState::Empty {
                    self.start_splice_in(idx)?;
                }
            }
            Ok(())
        }

        fn splice_direction_idle(&self, dir: usize) -> bool {
            let n = self.pipes_per_dir();
            (0..n).all(|local| {
                self.splice_pipes[self.splice_pipe_index(dir, local)].state == PipeState::Empty
            }) && !self.splice_in_inflight[dir]
                && !self.splice_out_inflight[dir]
                && !self.poll_read_inflight[dir]
                && !self.poll_write_inflight[dir]
        }

        /// 该方向 EOF 且管道已排空、没有在途 splice/poll 时才 `shutdown(SHUT_WR)`。
        fn maybe_shutdown_splice(&mut self, dir: usize) {
            if self.splice_eof[dir] && !self.shutdown_sent[dir] && self.splice_direction_idle(dir) {
                let dst = self.splice_fds[1 - dir]
                    .as_ref()
                    .expect("splice destination fd must be alive")
                    .as_raw_fd();
                // SAFETY: dst 是 dup 出来的已连接 TCP socket fd，由 Relay 持有。
                let _ = unsafe { libc::shutdown(dst, libc::SHUT_WR) };
                self.shutdown_sent[dir] = true;
            }
        }

        fn handle_splice_in(&mut self, pipe_idx: usize, res: i32) -> io::Result<()> {
            if pipe_idx >= self.splice_pipes.len() {
                return Err(io::Error::other(format!(
                    "io_uring splice-in completion with out-of-range pipe {pipe_idx}"
                )));
            }
            let dir = self.splice_pipes[pipe_idx].dir;
            if self.splice_pipes[pipe_idx].state != PipeState::Filling
                || !self.splice_in_inflight[dir]
            {
                return Err(io::Error::other(
                    "io_uring splice-in completion for non-filling pipe",
                ));
            }
            self.splice_in_inflight[dir] = false;
            if res < 0 {
                let err = io::Error::from_raw_os_error(-res);
                if err.kind() == io::ErrorKind::WouldBlock {
                    // 管道为空时 `-EAGAIN` 只能是源 socket 暂无可读数据。
                    self.splice_pipes[pipe_idx].state = PipeState::WaitingRead;
                    self.poll_read_inflight[dir] = true;
                    return self.push_poll_read(dir);
                }
                if err.kind() == io::ErrorKind::Interrupted {
                    self.splice_in_inflight[dir] = true;
                    return self.push_splice_in(pipe_idx);
                }
                return Err(err);
            }
            let n = res as usize;
            if n == 0 {
                self.splice_pipes[pipe_idx].state = PipeState::Empty;
                self.splice_eof[dir] = true;
                self.dispatch_splice(dir)?;
                self.maybe_shutdown_splice(dir);
                return Ok(());
            }
            debug_assert!(n <= self.splice_pipes[pipe_idx].capacity);
            self.splice_pipes[pipe_idx].state = PipeState::Full { bytes: n };
            self.stats.read_bytes += n as u64;
            self.advance_splice_fill(dir);
            self.dispatch_splice(dir)?;
            Ok(())
        }

        fn handle_splice_out(&mut self, pipe_idx: usize, res: i32) -> io::Result<()> {
            if pipe_idx >= self.splice_pipes.len() {
                return Err(io::Error::other(format!(
                    "io_uring splice-out completion with out-of-range pipe {pipe_idx}"
                )));
            }
            let dir = self.splice_pipes[pipe_idx].dir;
            let (remaining, in_flight) = match self.splice_pipes[pipe_idx].state {
                PipeState::Draining {
                    remaining,
                    in_flight,
                }
                | PipeState::WaitingWrite {
                    remaining,
                    in_flight,
                } => (remaining, in_flight),
                _ => {
                    return Err(io::Error::other(
                        "io_uring splice-out completion for non-draining pipe",
                    ))
                }
            };
            if !self.splice_out_inflight[dir] {
                return Err(io::Error::other(
                    "io_uring splice-out completion without in-flight op",
                ));
            }
            self.splice_out_inflight[dir] = false;
            if res < 0 {
                let err = io::Error::from_raw_os_error(-res);
                if err.kind() == io::ErrorKind::WouldBlock {
                    // 管道里有数据时 `-EAGAIN` 只能是目标 socket 发送缓冲已满。
                    self.splice_pipes[pipe_idx].state = PipeState::WaitingWrite {
                        remaining,
                        in_flight,
                    };
                    self.poll_write_inflight[dir] = true;
                    return self.push_poll_write(dir);
                }
                if err.kind() == io::ErrorKind::Interrupted {
                    self.splice_pipes[pipe_idx].state = PipeState::Draining {
                        remaining,
                        in_flight,
                    };
                    self.splice_out_inflight[dir] = true;
                    return self.push_splice_out(pipe_idx, in_flight);
                }
                return Err(err);
            }
            let n = (res as usize).min(in_flight);
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "io_uring splice-out returned 0 bytes with data in pipe",
                ));
            }
            let remaining = remaining - n;
            self.bytes[dir] += n as u64;
            self.stats.write_bytes += n as u64;
            if remaining == 0 {
                self.splice_pipes[pipe_idx].state = PipeState::Empty;
                self.advance_splice_drain(dir);
            } else {
                self.splice_pipes[pipe_idx].state = PipeState::Full { bytes: remaining };
            }
            self.dispatch_splice(dir)?;
            self.maybe_shutdown_splice(dir);
            Ok(())
        }

        fn handle_poll_read(&mut self, dir: usize, res: i32) -> io::Result<()> {
            if dir >= 2 || !self.poll_read_inflight[dir] {
                return Err(io::Error::other(
                    "io_uring POLLIN completion without in-flight poll",
                ));
            }
            self.poll_read_inflight[dir] = false;
            if res < 0 {
                let err = io::Error::from_raw_os_error(-res);
                if is_retryable(&err) {
                    self.poll_read_inflight[dir] = true;
                    return self.push_poll_read(dir);
                }
                return Err(err);
            }
            let idx = self.splice_pipe_index(dir, self.splice_fill_index[dir]);
            if self.splice_pipes[idx].state != PipeState::WaitingRead
                || self.splice_in_inflight[dir]
            {
                return Err(io::Error::other(
                    "io_uring POLLIN completion with unexpected splice-in state",
                ));
            }
            self.splice_pipes[idx].state = PipeState::Filling;
            self.splice_in_inflight[dir] = true;
            self.push_splice_in(idx)
        }

        fn handle_poll_write(&mut self, dir: usize, res: i32) -> io::Result<()> {
            if dir >= 2 || !self.poll_write_inflight[dir] {
                return Err(io::Error::other(
                    "io_uring POLLOUT completion without in-flight poll",
                ));
            }
            self.poll_write_inflight[dir] = false;
            if res < 0 {
                let err = io::Error::from_raw_os_error(-res);
                if is_retryable(&err) {
                    self.poll_write_inflight[dir] = true;
                    return self.push_poll_write(dir);
                }
                return Err(err);
            }
            let idx = self.splice_pipe_index(dir, self.splice_drain_index[dir]);
            let (remaining, in_flight) = match self.splice_pipes[idx].state {
                PipeState::WaitingWrite {
                    remaining,
                    in_flight,
                } => (remaining, in_flight),
                _ => {
                    return Err(io::Error::other(
                        "io_uring POLLOUT completion with unexpected splice-out state",
                    ))
                }
            };
            if self.splice_out_inflight[dir] {
                return Err(io::Error::other(
                    "io_uring POLLOUT completion with in-flight splice-out",
                ));
            }
            self.splice_pipes[idx].state = PipeState::Draining {
                remaining,
                in_flight,
            };
            self.splice_out_inflight[dir] = true;
            self.push_splice_out(idx, in_flight)
        }

        async fn run_splice(mut self) -> Result<(u64, u64), UringRelayError> {
            // 初始每个方向只挂 1 条 splice-in 到 0 号空管道；后续由完成事件
            // 驱动提交。slots=2 时第 2 个管道用于与在途 splice-out 重叠。
            for dir in 0..2 {
                let idx = self.splice_pipe_index(dir, 0);
                self.start_splice_in(idx)
                    .map_err(UringRelayError::Runtime)?;
            }
            self.submit_queued().map_err(UringRelayError::Runtime)?;

            let mut batch = [(0u64, 0i32); MAX_CQ_BATCH];
            loop {
                let n = self.drain_cq(&mut batch);
                if n == 0 {
                    if self.shutdown_sent[0] && self.shutdown_sent[1] {
                        return Ok((self.bytes[0], self.bytes[1]));
                    }
                    self.wait_event().await?;
                    continue;
                }
                for &(user_data, res) in &batch[..n] {
                    self.handle(user_data, res)
                        .map_err(UringRelayError::Runtime)?;
                }
                if self.shutdown_sent[0] && self.shutdown_sent[1] {
                    return Ok((self.bytes[0], self.bytes[1]));
                }
                self.submit_queued().map_err(UringRelayError::Runtime)?;
            }
        }

        /// 把当前 CQ 里的完成全部取出来（不等待），最多 `MAX_CQ_BATCH` 个。
        ///
        /// 取到 CQE 即把对应 `user_data` 从 `outstanding` 移除：不管调用方随后
        /// 是否处理它，内核都已经完成这次 op，不会再用其缓冲区。
        fn drain_cq(&mut self, batch: &mut [(u64, i32); MAX_CQ_BATCH]) -> usize {
            let mut n = 0;
            let mut cq = self.ring.completion();
            cq.sync();
            while n < batch.len() {
                match cq.next() {
                    Some(cqe) => {
                        let user_data = cqe.user_data();
                        batch[n] = (user_data, cqe.result());
                        if user_data & CANCEL_TAG == 0 {
                            self.outstanding.retain(|&pending| pending != user_data);
                        }
                        self.stats.cqes += 1;
                        n += 1;
                    }
                    None => break,
                }
            }
            n
        }

        /// 提交 SQ 中待处理的 SQE，并最多等 `max_wait` 让至少一个 CQE 到达。
        ///
        /// 内核支持 `IORING_ENTER_EXT_ARG`（≥ 5.11）时用 `io_uring_enter2` 的
        /// `timespec` 超时，不会无限阻塞；更老的内核（本模块最低要求 5.2 的
        /// eventfd 注册）退化为非阻塞提交 + 至多 1 ms sleep 轮询。`-ETIME` /
        /// `EINTR` 都视为“本轮没有新完成”，由调用方按 deadline 判断超时。
        fn submit_and_wait_bounded(&mut self, max_wait: Duration) -> io::Result<()> {
            self.stats.submits += 1;
            if self.ring.params().is_feature_ext_arg() {
                let timespec = types::Timespec::from(max_wait);
                let args = types::SubmitArgs::new().timespec(&timespec);
                match self.ring.submitter().submit_with_args(1, &args) {
                    Ok(_) => Ok(()),
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => Ok(()),
                    Err(e) if e.raw_os_error() == Some(libc::ETIME) => Ok(()),
                    Err(e) => Err(e),
                }
            } else {
                match self.ring.submitter().submit() {
                    Ok(_) => {}
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                    Err(e) => return Err(e),
                }
                std::thread::sleep(max_wait.min(Duration::from_millis(1)));
                Ok(())
            }
        }

        /// 取消所有已交给 ring、尚未收割 CQE 的在途 op，并等到它们的原始（非
        /// cancel）终止 CQE 落地；返回清理结果。调用方保证之后不再提交新 op。
        /// SPLICE 路径的在途 splice-in/splice-out/POLL_ADD 也走同一套清理。
        ///
        /// **为什么必须等**：Linux 6.18 的 `io_uring_release()` 只把
        /// `io_ring_exit_work` 排进 workqueue 就返回，`close(ring_fd)` 后
        /// `READ_FIXED`/`WRITE_FIXED` 仍可能访问用户缓冲（固定缓冲只 pin 物理
        /// 页，不保护 `Box<[u8]>` 堆分配；`fixed_buffers=false` 更是裸指针）。
        /// 所以这里对每个在途 `user_data` 提交 `IORING_OP_ASYNC_CANCEL`，并把
        /// 它们对应的原始 CQE 全部收割后才返回；`timed_out` 时调用方负责让
        /// 缓冲区继续存活。
        fn cancel_and_drain_inflight(&mut self) -> TeardownOutcome {
            let mut pending = std::mem::take(&mut self.outstanding);
            let mut outcome = TeardownOutcome::default();
            if pending.is_empty() {
                return outcome;
            }
            // 给每个在途请求排一个 ASYNC_CANCEL。若 SQ 里还有未提交的原始 SQE
            //（出错时 `queued > 0`），它们排在取消请求之前，会在下面的 submit
            // 里先交给内核，所以原始请求一定会以完成或取消结束。
            for &user_data in &pending {
                let entry = opcode::AsyncCancel::new(user_data)
                    .build()
                    .user_data(CANCEL_TAG | (user_data & 0xffff_ffff));
                // SAFETY: ASYNC_CANCEL 不引用用户缓冲区；它的 user_data 只用于
                // 让本函数把 cancel 自己的 CQE 与原始完成事件区分开。
                if unsafe { self.ring.submission().push(&entry) }.is_ok() {
                    outcome.cancelled += 1;
                    if user_data & (WRITE_TAG | SPLICE_OUT_TAG | POLL_WRITE_TAG) != 0 {
                        outcome.cancelled_writes += 1;
                    }
                }
            }

            let deadline = Instant::now() + TEARDOWN_WAIT;
            let mut batch = [(0u64, 0i32); MAX_CQ_BATCH];
            loop {
                // 先收割已在 CQ 里的完成：包括进入清理前就已完成、CQE 尚未来得
                // 及处理的 op；它们已经不再触碰缓冲区。
                let n = self.drain_cq(&mut batch);
                for &(user_data, _res) in &batch[..n] {
                    if user_data & CANCEL_TAG != 0 {
                        continue;
                    }
                    if let Some(pos) = pending.iter().position(|&p| p == user_data) {
                        pending.swap_remove(pos);
                        outcome.reaped += 1;
                    }
                }
                if pending.is_empty() {
                    break;
                }
                let now = Instant::now();
                if now >= deadline {
                    outcome.timed_out = true;
                    break;
                }
                let wait = deadline - now;
                match self.submit_and_wait_bounded(wait) {
                    Ok(()) => {}
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                    Err(e) => {
                        tracing::debug!(
                            target: "nfrp::io_uring",
                            error = %e,
                            "io_uring 放弃中继的清理等待失败，按 deadline 重试/超时"
                        );
                        // submit 持续失败时不要忙等。
                        std::thread::sleep(wait.min(Duration::from_millis(1)));
                    }
                }
            }
            outcome
        }

        /// 等 eventfd 可读并把计数读空。
        ///
        /// 用水平触发的 `AsyncFd::readable_mut` + `clear_ready`：读空 eventfd 后
        /// 清掉 user-space 就绪位；若期间又有完成，eventfd 再次可读，下一轮
        /// `readable_mut` 会立刻返回，不存在丢唤醒。
        async fn wait_event(&mut self) -> Result<(), UringRelayError> {
            loop {
                self.stats.wait_ready += 1;
                let mut ready = self
                    .event
                    .readable_mut()
                    .await
                    .map_err(UringRelayError::Runtime)?;
                let fd = ready.get_inner().as_raw_fd();
                let mut drained = false;
                loop {
                    let mut value: u64 = 0;
                    // SAFETY: 传的是 8 字节对齐的栈上 u64；eventfd 的 read 语义为
                    // 写入/读取 8 字节计数，fd 由 self.event 持有且此时有效。
                    let n = unsafe {
                        libc::read(fd, (&mut value as *mut u64).cast::<libc::c_void>(), 8)
                    };
                    if n == 8 {
                        drained = true;
                        continue;
                    }
                    if n < 0 {
                        let err = io::Error::last_os_error();
                        match err.kind() {
                            io::ErrorKind::WouldBlock => break,
                            io::ErrorKind::Interrupted => continue,
                            _ => return Err(UringRelayError::Runtime(err)),
                        }
                    }
                    break;
                }
                ready.clear_ready();
                if drained {
                    return Ok(());
                }
            }
        }

        async fn run(mut self) -> Result<(u64, u64), UringRelayError> {
            if self.splice_active {
                return self.run_splice().await;
            }
            // 初始：每个方向只挂 1 个读（顺序保证），一次 submit 送进内核。
            for dir in 0..2 {
                let idx = self
                    .slots
                    .iter()
                    .position(|slot| slot.dir == dir && slot.state == SlotState::Free)
                    .expect("每方向至少 1 个槽位");
                self.slots[idx].state = SlotState::Reading;
                self.read_inflight[dir] = 1;
                self.push_read(idx).map_err(UringRelayError::Runtime)?;
            }
            self.submit_queued().map_err(UringRelayError::Runtime)?;

            let mut batch = [(0u64, 0i32); MAX_CQ_BATCH];
            loop {
                let n = self.drain_cq(&mut batch);
                if n == 0 {
                    if self.is_done() {
                        return Ok((self.bytes[0], self.bytes[1]));
                    }
                    // 没有现成 CQE：等 eventfd。完成到来后由下一轮 drain 处理。
                    self.wait_event().await?;
                    continue;
                }
                for &(user_data, res) in &batch[..n] {
                    self.handle(user_data, res)
                        .map_err(UringRelayError::Runtime)?;
                }
                if self.is_done() {
                    return Ok((self.bytes[0], self.bytes[1]));
                }
                // 处理完这批 CQE 时可能已经 push 了新的读/写 SQE。
                self.submit_queued().map_err(UringRelayError::Runtime)?;
            }
        }
    }

    impl Drop for Relay<'_> {
        fn drop(&mut self) {
            if self.outstanding.is_empty() {
                // 正常结束（或还没发出任何 op）：没有在途操作，字段按声明顺序
                // drop 即可——ring 先关、缓冲区后释放。
                return;
            }
            // 错误 / future 取消：先取消并等到所有在途 op 的终止 CQE；否则
            // `io_uring_release()` 的异步 teardown 可能在缓冲区已释放后仍访问它。
            let outcome = self.cancel_and_drain_inflight();
            self.stats.teardown_cancelled_ops += outcome.cancelled;
            self.stats.teardown_cancelled_writes += outcome.cancelled_writes;
            self.stats.teardown_reaped_ops += outcome.reaped;
            if !outcome.timed_out {
                return;
            }
            // 兜底：仍有在途 op 没等到终止 CQE。ring 关闭只是异步排队
            // `io_ring_exit_work`，这些 op 之后仍可能读/写用户缓冲区；把分配
            // 泄漏给进程生命周期（不归还 allocator）即可保证地址一直有效。
            // 最坏每条中继 4 × 128 KiB = 512 KiB，只在清理超时的异常路径发生。
            let leaked = self.buffers.len() as u64;
            for buf in std::mem::take(&mut self.buffers) {
                let _ = Box::leak(buf);
            }
            self.stats.teardown_leaked_buffers += leaked;
            // SPLICE 路径没有用户缓冲，但 splice-in 的 `fd_in` 在 io-wq 执行时才
            // 按 fd 号解析；超时后仍不能关闭/复用这些 fd。把 dup 的 socket 和
            // 管道两端都泄漏给进程生命周期（只发生在清理超时的异常路径）。
            let mut leaked_fds = 0u64;
            for pipe in &mut self.splice_pipes {
                leaked_fds += pipe.leak_fds();
            }
            for slot in &mut self.splice_fds {
                if let Some(fd) = slot.take() {
                    let _ = fd.into_raw_fd();
                    leaked_fds += 1;
                }
            }
            self.stats.teardown_leaked_fds += leaked_fds;
            tracing::warn!(
                target: "nfrp::io_uring",
                leaked_buffers = leaked,
                leaked_fds,
                buffer_size = self.config.buffer_size,
                cancelled = outcome.cancelled,
                reaped = outcome.reaped,
                "io_uring 中继放弃时等待在途操作终止超时，已泄漏缓冲区/splice fd 以避免内核异步 teardown 期间的 UAF/fd 复用"
            );
        }
    }

    fn is_retryable(err: &io::Error) -> bool {
        matches!(
            err.kind(),
            io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
        )
    }

    /// 复制一个 `FD_CLOEXEC` 的 fd。SPLICE 路径用 dup 出来的 socket fd：内核在
    /// io-wq 真正执行 splice-in 时才按 fd 号取 `fd_in` 的文件，dup 保证调用方
    /// 之后关闭原 fd 也不会让内核解析到被复用的新文件。
    fn dup_cloexec(fd: RawFd) -> io::Result<OwnedFd> {
        // SAFETY: `fd` 是调用方保证有效的 socket fd；F_DUPFD_CLOEXEC 返回新 fd。
        let dup = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 0) };
        if dup < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: dup 是刚创建、尚未被他人持有的合法 fd。
        Ok(unsafe { OwnedFd::from_raw_fd(dup) })
    }

    /// 创建一对 `O_NONBLOCK | O_CLOEXEC` 匿名管道。
    fn make_nonblocking_pipe() -> io::Result<(OwnedFd, OwnedFd)> {
        let mut fds = [0 as RawFd; 2];
        // SAFETY: fds 是两个可写的 RawFd 槽位；pipe2 成功时写入合法 fd。
        let rc = unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_NONBLOCK | libc::O_CLOEXEC) };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: pipe2 成功返回的两个 fd 尚未被他人持有。
        Ok(unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) })
    }

    /// 尝试把管道容量调整到 `target`（`buffer_size`），返回实际容量。
    ///
    /// 未特权进程不允许超过 `/proc/sys/fs/pipe-max-size`，`F_SETPIPE_SZ` 会失败；
    /// 这时保留默认容量（通常 64 KiB）。只用于选择单次 splice 上限，失败不影响
    /// 正确性，所以忽略 set 错误，只读回 `F_GETPIPE_SZ`。
    fn configure_pipe_capacity(read_fd: RawFd, target: usize) -> usize {
        let target = target.clamp(4096, 4 * 1024 * 1024) as libc::c_int;
        // SAFETY: read_fd 是有效管道 fd；F_SETPIPE_SZ/F_GETPIPE_SZ 的参数为 int。
        let set = unsafe { libc::fcntl(read_fd, libc::F_SETPIPE_SZ, target) };
        // SAFETY: 同上；返回值 >= 0 时是实际容量。
        let current = unsafe { libc::fcntl(read_fd, libc::F_GETPIPE_SZ) };
        if current > 0 {
            current as usize
        } else if set > 0 {
            set as usize
        } else {
            target as usize
        }
    }

    /// 为一条 SPLICE 中继创建每方向 `slots_per_direction` 个管道。
    fn create_splice_pipes(config: &IoUringConfig) -> io::Result<Vec<SplicePipe>> {
        let pipes_per_dir = config.slots_per_direction;
        let mut pipes = Vec::with_capacity(pipes_per_dir * 2);
        for dir in 0..2 {
            for _ in 0..pipes_per_dir {
                let (read, write) = make_nonblocking_pipe()?;
                let capacity = configure_pipe_capacity(read.as_raw_fd(), config.buffer_size);
                pipes.push(SplicePipe {
                    dir,
                    read: Some(read),
                    write: Some(write),
                    capacity,
                    state: PipeState::Empty,
                });
            }
        }
        Ok(pipes)
    }

    /// 安装阶段探测 `IORING_OP_SPLICE`：用两个临时管道搬运 1 字节。
    ///
    /// 探测在读取任何 socket 字节之前完成；失败（不支持 opcode、seccomp、管道
    /// 创建失败等）时调用方安全退回 READ/WRITE。`EINVAL`/`ENOSYS`/`EOPNOTSUPP`
    /// 都在这里被捕获，不会等到数据路径上才失败。
    fn probe_splice_support(ring: &mut IoUring) -> io::Result<()> {
        #[cfg(test)]
        {
            let forced = TEST_FORCE_SPLICE_UNAVAILABLE.swap(0, Ordering::SeqCst);
            if forced != 0 {
                return Err(io::Error::from_raw_os_error(forced));
            }
        }
        let (src_read, src_write) = make_nonblocking_pipe()?;
        let (dst_read, dst_write) = make_nonblocking_pipe()?;
        let byte = 0xa5u8;
        loop {
            // SAFETY: 向有效的非阻塞管道写端写 1 字节；空间充足（空管道）。
            let n = unsafe {
                libc::write(
                    src_write.as_raw_fd(),
                    (&byte as *const u8).cast::<libc::c_void>(),
                    1,
                )
            };
            if n == 1 {
                break;
            }
            if n < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(err);
            }
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "probe pipe write made no progress",
            ));
        }
        let entry = opcode::Splice::new(
            types::Fd(src_read.as_raw_fd()),
            -1,
            types::Fd(dst_write.as_raw_fd()),
            -1,
            1,
        )
        .flags(libc::SPLICE_F_MOVE | libc::SPLICE_F_NONBLOCK)
        .build()
        .user_data(PROBE_TAG);
        // SAFETY: 两个 fd 都有效且活到 submit_and_wait 返回；probe 不使用用户缓冲。
        unsafe { ring.submission().push(&entry) }
            .map_err(|_| io::Error::other("io_uring submission queue is full"))?;
        loop {
            match ring.submitter().submit_and_wait(1) {
                Ok(_) => break,
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(err) => return Err(err),
            }
        }
        let cqe = ring
            .completion()
            .next()
            .ok_or_else(|| io::Error::other("io_uring probe completed without CQE"))?;
        let res = cqe.result();
        drop((dst_read, dst_write, src_read, src_write));
        if res == 1 {
            Ok(())
        } else if res < 0 {
            Err(io::Error::from_raw_os_error(-res))
        } else {
            Err(io::Error::other(format!(
                "io_uring splice probe returned unexpected {res}"
            )))
        }
    }

    /// 注册固定缓冲；**失败不在这里上报**，由 [`Relay::new_with_register`]
    /// 退化为同 ring 内的普通 READ/WRITE（memlock 不足很常见，不该让整个
    /// io_uring 后端失败）。
    fn register_fixed_buffers(ring: &IoUring, iovecs: &[libc::iovec]) -> io::Result<()> {
        #[cfg(test)]
        if TEST_FORCE_REGISTER_ENOMEM.swap(false, Ordering::SeqCst) {
            return Err(io::Error::from_raw_os_error(libc::ENOMEM));
        }
        // SAFETY: `iovecs` 指向即将移入 `Relay::buffers` 的堆缓冲。`Relay`
        // 的 `Drop` 会在释放缓冲区前取消并等待所有在途 `READ_FIXED` /
        // `WRITE_FIXED` 的终止 CQE（超时则泄漏缓冲区）；字段顺序另保证 ring
        // 先于 buffers drop。iovec 数组本身只在本调用期间被内核读取拷贝。
        unsafe { ring.submitter().register_buffers(iovecs) }
    }

    /// 当前进程 `RLIMIT_MEMLOCK` 的 (soft, hard) 字节数；`getrlimit` 失败返回
    /// `None`。只用于退化日志，帮助定位 `ENOMEM` 的 memlock 根因。
    fn memlock_limit() -> Option<(u64, u64)> {
        // SAFETY: `getrlimit` 只写入我们提供的、已清零的 `rlimit` 结构体。
        let mut limit: libc::rlimit = unsafe { std::mem::zeroed() };
        // SAFETY: `limit` 是有效的可写 `rlimit` 结构体。
        if unsafe { libc::getrlimit(libc::RLIMIT_MEMLOCK, &mut limit) } != 0 {
            return None;
        }
        Some((limit.rlim_cur as u64, limit.rlim_max as u64))
    }

    /// 核心入口：对两个裸 fd 做 io_uring 双向中继。
    ///
    /// # Safety（逻辑上的调用约定，不由 `unsafe fn` 表达）
    ///
    /// 两个 fd 必须是当前有效的已连接 TCP socket，并且在 future 完成/取消前
    /// 一直由调用方持有；本函数不关闭它们，只可能 `shutdown(SHUT_WR)`。
    /// `relay_between` 通过 `&mut A`/`&mut B` 的借用保证这一点。
    pub(crate) async fn relay_raw_fds(
        a_fd: RawFd,
        b_fd: RawFd,
        config: IoUringConfig,
        stats: &mut IoUringStats,
    ) -> Result<(u64, u64), UringRelayError> {
        let relay = Relay::new(a_fd, b_fd, config, stats)?;
        relay.run().await
    }

    /// 对两个裸 `TcpStream` 做 io_uring 双向中继（显式入口，绕过 `relay_between` 探测）。
    ///
    /// 与 `relay_between` 相同：返回 `(a -> b, b -> a)` 的字节数；任一方读到 EOF
    /// 后只关对应对端的写半部，另一方向继续，直到两个方向都完成。失败时返回
    /// 原始 `io::Error`（含 io_uring 安装失败）。
    pub async fn relay_tcp_io_uring(a: &TcpStream, b: &TcpStream) -> io::Result<(u64, u64)> {
        let mut stats = IoUringStats::default();
        relay_tcp_io_uring_with_stats(a, b, IoUringConfig::default(), &mut stats).await
    }

    /// 同 [`relay_tcp_io_uring`]，但允许指定槽位/缓冲/固定缓冲配置（压测/测试用）。
    pub async fn relay_tcp_io_uring_with_config(
        a: &TcpStream,
        b: &TcpStream,
        config: IoUringConfig,
    ) -> io::Result<(u64, u64)> {
        let mut stats = IoUringStats::default();
        relay_tcp_io_uring_with_stats(a, b, config, &mut stats).await
    }

    /// 同 [`relay_tcp_io_uring`]，并回填 [`IoUringStats`]（压测/测试/排障用）。
    pub async fn relay_tcp_io_uring_with_stats(
        a: &TcpStream,
        b: &TcpStream,
        config: IoUringConfig,
        stats: &mut IoUringStats,
    ) -> io::Result<(u64, u64)> {
        relay_raw_fds(a.as_raw_fd(), b.as_raw_fd(), config, stats)
            .await
            .map_err(UringRelayError::into_io)
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use std::time::Duration;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        static ENV_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

        /// 临时设置 NFRP_IO_URING，drop 时恢复（含 panic 时）。
        struct EnvGuard {
            old: Option<std::ffi::OsString>,
        }

        impl EnvGuard {
            fn set(value: &str) -> Self {
                let old = std::env::var_os("NFRP_IO_URING");
                std::env::set_var("NFRP_IO_URING", value);
                Self { old }
            }

            fn unset() -> Self {
                let old = std::env::var_os("NFRP_IO_URING");
                std::env::remove_var("NFRP_IO_URING");
                Self { old }
            }
        }

        impl Drop for EnvGuard {
            fn drop(&mut self) {
                match &self.old {
                    Some(v) => std::env::set_var("NFRP_IO_URING", v),
                    None => std::env::remove_var("NFRP_IO_URING"),
                }
            }
        }

        /// 临时设置 `NFRP_IO_URING_SPLICE`；drop 时恢复。调用方必须持有
        /// `ENV_LOCK`（环境变量是进程级的）。
        struct SpliceEnvGuard {
            old: Option<std::ffi::OsString>,
        }

        impl SpliceEnvGuard {
            fn set(value: &str) -> Self {
                let old = std::env::var_os("NFRP_IO_URING_SPLICE");
                std::env::set_var("NFRP_IO_URING_SPLICE", value);
                Self { old }
            }
        }

        impl Drop for SpliceEnvGuard {
            fn drop(&mut self) {
                match &self.old {
                    Some(v) => std::env::set_var("NFRP_IO_URING_SPLICE", v),
                    None => std::env::remove_var("NFRP_IO_URING_SPLICE"),
                }
            }
        }

        /// 仅测试：arm 后下一次 SPLICE 探测返回指定 errno（`EINVAL`/`ENOSYS`/
        /// `EOPNOTSUPP` 等）；drop 时清除，避免 panic 影响后续测试。
        struct SpliceUnavailableGuard;

        impl SpliceUnavailableGuard {
            fn arm(raw_errno: i32) -> Self {
                TEST_FORCE_SPLICE_UNAVAILABLE.store(raw_errno, Ordering::SeqCst);
                Self
            }
        }

        impl Drop for SpliceUnavailableGuard {
            fn drop(&mut self) {
                TEST_FORCE_SPLICE_UNAVAILABLE.store(0, Ordering::SeqCst);
            }
        }

        /// 仅测试：arm 后下一次固定缓冲注册返回 `ENOMEM`；drop 时恢复，
        /// 避免断言失败（panic）把注入状态留给同一测试进程里的后续测试。
        struct RegisterEnomemGuard;

        impl RegisterEnomemGuard {
            fn arm() -> Self {
                TEST_FORCE_REGISTER_ENOMEM.store(true, Ordering::SeqCst);
                Self
            }
        }

        impl Drop for RegisterEnomemGuard {
            fn drop(&mut self) {
                TEST_FORCE_REGISTER_ENOMEM.store(false, Ordering::SeqCst);
            }
        }

        async fn tcp_pair() -> (tokio::net::TcpStream, tokio::net::TcpStream) {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let client =
                tokio::spawn(async move { tokio::net::TcpStream::connect(addr).await.unwrap() });
            let (server, _) = listener.accept().await.unwrap();
            let client = client.await.unwrap();
            client.set_nodelay(true).unwrap();
            server.set_nodelay(true).unwrap();
            (client, server)
        }

        /// 建立 client <-> (relay_a, relay_b) <-> backend 的拓扑，并用指定 relay
        /// 函数（对 relay 的两个流）搬运一个「请求/半关闭/响应」往返。
        async fn roundtrip_with_relay<F, Fut>(relay: F, payload: Vec<u8>) -> (Vec<u8>, (u64, u64))
        where
            F: FnOnce(tokio::net::TcpStream, tokio::net::TcpStream) -> Fut + Send + 'static,
            Fut: std::future::Future<Output = io::Result<(u64, u64)>> + Send + 'static,
        {
            let (mut client, relay_a) = tcp_pair().await;
            let (relay_b, mut backend) = tcp_pair().await;
            let relay_task = tokio::spawn(relay(relay_a, relay_b));

            let expected = payload.clone();
            let backend_task = tokio::spawn(async move {
                let mut got = Vec::new();
                backend.read_to_end(&mut got).await.unwrap();
                assert_eq!(got, expected, "backend 收到的请求字节必须完整一致");
                // 半关闭：先读端见到 client 的 EOF，再回同样内容并关写端。
                backend.write_all(&got).await.unwrap();
                backend.shutdown().await.unwrap();
            });

            let payload_len = payload.len();
            let payload_for_client = payload.clone();
            let client_task = tokio::spawn(async move {
                client.write_all(&payload_for_client).await.unwrap();
                // 只关写端，保留读端：验证 relay 的半关闭语义。
                client.shutdown().await.unwrap();
                let mut got = Vec::new();
                client.read_to_end(&mut got).await.unwrap();
                got
            });

            let got = tokio::time::timeout(Duration::from_secs(20), client_task)
                .await
                .expect("client roundtrip 超时")
                .unwrap();
            backend_task.await.unwrap();
            let counts = tokio::time::timeout(Duration::from_secs(20), relay_task)
                .await
                .expect("relay task 超时")
                .unwrap()
                .unwrap();
            assert_eq!(got, payload);
            assert_eq!(counts, (payload_len as u64, payload_len as u64));
            (got, counts)
        }

        fn sample_payload(len: usize) -> Vec<u8> {
            let mut x = 0x9e37_79b9_7f4a_7c15u64;
            (0..len)
                .map(|_| {
                    x ^= x << 13;
                    x ^= x >> 7;
                    x ^= x << 17;
                    (x & 0xff) as u8
                })
                .collect()
        }

        /// 显式 io_uring 路径：双向回显 + 半关闭 + 大数据完整性。
        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn uring_roundtrip_and_half_close() {
            if IoUring::new(8).is_err() {
                eprintln!("skip: 当前内核/环境不支持 io_uring");
                return;
            }
            // `io_uring_relay_count()` 是进程级全局计数；与 ENV_LOCK 同步，
            // 避免 `relay_between_env_switch` 的「off 不增长」断言被并行测试干扰。
            let _lock = ENV_LOCK.lock().await;
            let payload = sample_payload(2 * 1024 * 1024 + 123);
            let (_, counts) = roundtrip_with_relay(
                |a, b| async move { relay_tcp_io_uring(&a, &b).await },
                payload,
            )
            .await;
            assert_eq!(counts.0, counts.1);
        }

        /// 1/2/4 槽位 × fixed/plain 缓冲的完整往返（64KiB 小数据）。
        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn uring_config_matrix_roundtrip() {
            if IoUring::new(8).is_err() {
                eprintln!("skip: 当前内核/环境不支持 io_uring");
                return;
            }
            // 见 `uring_roundtrip_and_half_close`：与全局计数断言串行化。
            let _lock = ENV_LOCK.lock().await;
            let payload = sample_payload(256 * 1024 + 7);
            for slots in [1usize, 2] {
                for fixed in [true, false] {
                    let payload = payload.clone();
                    let config = IoUringConfig {
                        slots_per_direction: slots,
                        buffer_size: 64 * 1024,
                        fixed_buffers: fixed,
                        splice: false,
                    };
                    let stats = IoUringStats::default();
                    let (_, counts) = roundtrip_with_relay(
                        move |a, b| async move {
                            let mut stats = stats;
                            let r = relay_tcp_io_uring_with_stats(&a, &b, config, &mut stats).await;
                            eprintln!("slots={slots} fixed={fixed} stats={stats:?}");
                            r
                        },
                        payload,
                    )
                    .await;
                    assert_eq!(counts.0, counts.1);
                }
            }
        }

        /// 零拷贝 SPLICE 路径：slots 1/2 × 16/64/128 KiB 的完整双向往返与统计。
        ///
        /// 如果运行环境支持 `IORING_OP_SPLICE`（WSL2 6.18 / Linux ≥ 5.7），必须
        /// 真走零拷贝路径；否则也必须自动退回 READ/WRITE 并完成同一往返。
        #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
        async fn splice_config_matrix_roundtrip_and_stats() {
            if IoUring::new(8).is_err() {
                eprintln!("skip: 当前内核/环境不支持 io_uring");
                return;
            }
            let _lock = ENV_LOCK.lock().await;
            let payload = sample_payload(512 * 1024 + 37);
            let payload_len = payload.len() as u64;
            let mut saw_splice = false;
            for slots in [1usize, 2] {
                for buffer_size in [16 * 1024usize, 64 * 1024, 128 * 1024] {
                    let stats_out =
                        std::sync::Arc::new(tokio::sync::Mutex::new(IoUringStats::default()));
                    let stats_in = std::sync::Arc::clone(&stats_out);
                    let config = IoUringConfig {
                        slots_per_direction: slots,
                        buffer_size,
                        fixed_buffers: true,
                        splice: true,
                    };
                    let expected = payload.clone();
                    let (got, counts) = roundtrip_with_relay(
                        move |a, b| async move {
                            let mut stats = stats_in.lock().await;
                            relay_tcp_io_uring_with_stats(&a, &b, config, &mut stats).await
                        },
                        payload.clone(),
                    )
                    .await;
                    assert_eq!(got, expected, "slots={slots} buffer_size={buffer_size}");
                    assert_eq!(
                        counts,
                        (payload_len, payload_len),
                        "slots={slots} buffer_size={buffer_size}"
                    );
                    let stats = *stats_out.lock().await;
                    eprintln!("splice slots={slots} buffer_size={buffer_size} stats={stats:?}");
                    if stats.splice_used {
                        saw_splice = true;
                        assert_eq!(stats.splice_fallbacks, 0);
                        assert!(!stats.fixed_buffers_used, "SPLICE 路径不注册固定缓冲");
                        assert_eq!(
                            stats.read_ops, stats.splice_in_ops,
                            "SPLICE 路径 read_ops 应全部是 splice-in"
                        );
                        assert_eq!(
                            stats.write_ops, stats.splice_out_ops,
                            "SPLICE 路径 write_ops 应全部是 splice-out"
                        );
                        assert!(stats.splice_in_ops > 0 && stats.splice_out_ops > 0);
                        assert_eq!(stats.read_bytes, 2 * payload_len);
                        assert_eq!(stats.write_bytes, 2 * payload_len);
                    } else {
                        assert_eq!(stats.splice_fallbacks, 1);
                        assert!(stats.read_ops > 0 && stats.write_ops > 0);
                        assert_eq!(stats.splice_in_ops, 0);
                        assert_eq!(stats.splice_out_ops, 0);
                    }
                }
            }
            if !saw_splice {
                eprintln!("note: 当前内核不支持 IORING_OP_SPLICE，矩阵已覆盖回退路径");
            }
        }

        /// SPLICE 不可用（`EINVAL`/`ENOSYS`/`EOPNOTSUPP`）时必须在同一条 ring
        /// 内退回 READ/WRITE，不报错、不丢数据；全局回退计数 +1，且注入恰好消费。
        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn splice_unavailable_falls_back_to_read_write() {
            if IoUring::new(8).is_err() {
                eprintln!("skip: 当前内核/环境不支持 io_uring");
                return;
            }
            let _lock = ENV_LOCK.lock().await;
            for raw_errno in [libc::EINVAL, libc::ENOSYS, libc::EOPNOTSUPP] {
                let stats_out =
                    std::sync::Arc::new(tokio::sync::Mutex::new(IoUringStats::default()));
                let stats_in = std::sync::Arc::clone(&stats_out);
                let before = super::super::io_uring_splice_fallback_count();
                let payload = sample_payload(256 * 1024 + 11);
                let payload_len = payload.len() as u64;
                let expected = payload.clone();
                let _armed = SpliceUnavailableGuard::arm(raw_errno);
                let (got, counts) = roundtrip_with_relay(
                    move |a, b| async move {
                        let mut stats = stats_in.lock().await;
                        let config = IoUringConfig {
                            buffer_size: 64 * 1024,
                            splice: true,
                            ..IoUringConfig::default()
                        };
                        relay_tcp_io_uring_with_stats(&a, &b, config, &mut stats).await
                    },
                    payload,
                )
                .await;
                assert_eq!(got, expected, "errno={raw_errno}");
                assert_eq!(counts, (payload_len, payload_len), "errno={raw_errno}");
                let stats = *stats_out.lock().await;
                eprintln!("splice fallback errno={raw_errno} stats={stats:?}");
                assert!(!stats.splice_used, "errno={raw_errno}");
                assert_eq!(stats.splice_fallbacks, 1, "errno={raw_errno}");
                assert_eq!(stats.splice_in_ops, 0);
                assert_eq!(stats.splice_out_ops, 0);
                assert_eq!(stats.splice_poll_ops, 0);
                assert!(stats.read_ops > 0 && stats.write_ops > 0);
                assert_eq!(stats.read_bytes, 2 * payload_len);
                assert_eq!(stats.write_bytes, 2 * payload_len);
                assert_eq!(
                    super::super::io_uring_splice_fallback_count(),
                    before + 1,
                    "errno={raw_errno}"
                );
                assert_eq!(
                    TEST_FORCE_SPLICE_UNAVAILABLE.load(Ordering::SeqCst),
                    0,
                    "注入的回退应恰好被消费一次"
                );
            }
        }

        /// 公共入口 `relay_between` + `NFRP_IO_URING=require`：SPLICE 探测失败
        /// 也必须留在 io_uring 内退回 READ/WRITE，而不是回退 epoll 或报错。
        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn splice_unavailable_in_relay_between_require_falls_back_inside_uring() {
            if IoUring::new(8).is_err() {
                eprintln!("skip: 当前内核/环境不支持 io_uring");
                return;
            }
            let _lock = ENV_LOCK.lock().await;
            let _env = EnvGuard::set("require");
            let _splice = SpliceEnvGuard::set("1");
            let before_relays = super::super::io_uring_relay_count();
            let before_splice = super::super::io_uring_splice_fallback_count();
            let _armed = SpliceUnavailableGuard::arm(libc::ENOSYS);
            let payload = sample_payload(128 * 1024 + 5);
            let payload_len = payload.len() as u64;
            let expected = payload.clone();
            let (got, counts) = roundtrip_with_relay(
                |mut a, mut b| async move { crate::util::relay_between(&mut a, &mut b).await },
                payload,
            )
            .await;
            assert_eq!(got, expected);
            assert_eq!(counts, (payload_len, payload_len));
            assert_eq!(
                super::super::io_uring_relay_count(),
                before_relays + 1,
                "require 下 SPLICE 不可用也应继续使用 io_uring"
            );
            assert_eq!(
                super::super::io_uring_splice_fallback_count(),
                before_splice + 1,
                "探测失败必须走同 ring 回退并计数"
            );
            assert_eq!(TEST_FORCE_SPLICE_UNAVAILABLE.load(Ordering::SeqCst), 0);
        }

        /// `NFRP_IO_URING_SPLICE` 开关走公共入口：`=1` 时 `relay_between` 必须
        /// 真正走 SPLICE（不支持则同 ring 回退并计数）；`=off` 时保持原 READ/WRITE。
        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn relay_between_splice_env_switch() {
            if IoUring::new(8).is_err() {
                eprintln!("skip: 当前内核/环境不支持 io_uring");
                return;
            }
            let _lock = ENV_LOCK.lock().await;
            let _env = EnvGuard::set("require");
            let payload = sample_payload(128 * 1024 + 17);
            let payload_len = payload.len() as u64;

            {
                let _splice_on = SpliceEnvGuard::set("1");
                let before_relays = super::super::io_uring_relay_count();
                let before_splice = super::super::io_uring_splice_relay_count();
                let before_fallback = super::super::io_uring_splice_fallback_count();
                let (got, counts) = roundtrip_with_relay(
                    |mut a, mut b| async move { crate::util::relay_between(&mut a, &mut b).await },
                    payload.clone(),
                )
                .await;
                assert_eq!(got, payload);
                assert_eq!(counts, (payload_len, payload_len));
                assert_eq!(super::super::io_uring_relay_count(), before_relays + 1);
                if super::super::io_uring_splice_relay_count() == before_splice + 1 {
                    assert_eq!(
                        super::super::io_uring_splice_fallback_count(),
                        before_fallback,
                        "SPLICE 成功时不应留下回退计数"
                    );
                } else {
                    // 内核支持 io_uring 但不支持 SPLICE：同 ring 回退并计数。
                    assert_eq!(super::super::io_uring_splice_relay_count(), before_splice);
                    assert_eq!(
                        super::super::io_uring_splice_fallback_count(),
                        before_fallback + 1
                    );
                }
            }

            {
                let _splice_off = SpliceEnvGuard::set("off");
                let before_relays = super::super::io_uring_relay_count();
                let before_splice = super::super::io_uring_splice_relay_count();
                let before_fallback = super::super::io_uring_splice_fallback_count();
                let (got, counts) = roundtrip_with_relay(
                    |mut a, mut b| async move { crate::util::relay_between(&mut a, &mut b).await },
                    payload.clone(),
                )
                .await;
                assert_eq!(got, payload);
                assert_eq!(counts, (payload_len, payload_len));
                assert_eq!(super::super::io_uring_relay_count(), before_relays + 1);
                assert_eq!(
                    super::super::io_uring_splice_relay_count(),
                    before_splice,
                    "NFRP_IO_URING_SPLICE=off 必须使用原 READ/WRITE 路径"
                );
                assert_eq!(
                    super::super::io_uring_splice_fallback_count(),
                    before_fallback,
                    "显式关闭 SPLICE 不算回退"
                );
            }
        }

        /// 固定缓冲注册失败必须退化为同 ring 内的普通 READ/WRITE，而不是让
        /// 整个 io_uring 中继失败。注入的注册函数分别模拟 `ENOMEM`（memlock
        /// 不足的典型错误）与 `EPERM`（seccomp 只拦 `io_uring_register`），
        /// 不依赖真实 `RLIMIT_MEMLOCK`，并在退化后完整跑一次往返验证数据。
        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn register_buffers_failure_degrades_to_plain_read_write() {
            if IoUring::new(8).is_err() {
                eprintln!("skip: 当前内核/环境不支持 io_uring");
                return;
            }
            let _lock = ENV_LOCK.lock().await;
            for raw_errno in [libc::ENOMEM, libc::EPERM] {
                let attempts = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
                let attempts_in = std::sync::Arc::clone(&attempts);
                let stats_out =
                    std::sync::Arc::new(tokio::sync::Mutex::new(IoUringStats::default()));
                let stats_in = std::sync::Arc::clone(&stats_out);
                let (_, counts) = roundtrip_with_relay(
                    move |a, b| async move {
                        let mut stats = stats_in.lock().await;
                        let relay = Relay::new_with_register(
                            a.as_raw_fd(),
                            b.as_raw_fd(),
                            IoUringConfig {
                                splice: false,
                                ..IoUringConfig::default()
                            },
                            &mut stats,
                            &mut |_ring, iovecs| {
                                assert_eq!(iovecs.len(), 4, "默认 2 槽位/方向应注册 4 块缓冲");
                                assert!(
                                    iovecs.iter().all(|iov| iov.iov_len == 128 * 1024),
                                    "默认固定缓冲应为 4 × 128 KiB"
                                );
                                attempts_in.fetch_add(1, Ordering::SeqCst);
                                Err(io::Error::from_raw_os_error(raw_errno))
                            },
                        )
                        .map_err(UringRelayError::into_io)?;
                        assert!(
                            !relay.config.fixed_buffers,
                            "register_buffers 失败后必须切换为普通 READ/WRITE"
                        );
                        assert_eq!(
                            relay.slot_count(),
                            4,
                            "退化不得缩槽位，仍应保持 2 槽位/方向的读写重叠"
                        );
                        relay.run().await.map_err(UringRelayError::into_io)
                    },
                    sample_payload(256 * 1024 + 11),
                )
                .await;
                assert_eq!(counts.0, counts.1);
                let stats = *stats_out.lock().await;
                assert_eq!(
                    attempts.load(Ordering::SeqCst),
                    1,
                    "必须实际尝试过一次固定缓冲注册"
                );
                assert!(!stats.fixed_buffers_used, "退化后固定缓冲不得标记为已使用");
                assert_eq!(stats.buffer_registration_fallbacks, 1);
                assert!(stats.read_ops > 0 && stats.write_ops > 0);
                assert!(stats.read_bytes > 0 && stats.write_bytes > 0);
            }
        }

        /// 固定缓冲模式（`fixed_buffers` / `fixed_buffers_used` /
        /// `buffer_registration_fallbacks`）必须如实反映实际使用情况：
        /// 显式关闭时绝不注册；默认开启时要么真的用上固定缓冲，要么如实报告
        /// 退化（便于在极小 memlock 的 CI/容器里也能稳定通过）。
        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn buffer_mode_stats_match_actual_mode() {
            if IoUring::new(8).is_err() {
                eprintln!("skip: 当前内核/环境不支持 io_uring");
                return;
            }
            let _lock = ENV_LOCK.lock().await;
            let (a, b) = tcp_pair().await;

            let mut stats = IoUringStats::default();
            let plain = Relay::new(
                a.as_raw_fd(),
                b.as_raw_fd(),
                IoUringConfig {
                    fixed_buffers: false,
                    splice: false,
                    ..IoUringConfig::default()
                },
                &mut stats,
            )
            .expect("fixed_buffers=false 时不应注册固定缓冲");
            assert!(!plain.config.fixed_buffers);
            drop(plain);
            assert!(!stats.fixed_buffers_used);
            assert_eq!(stats.buffer_registration_fallbacks, 0);

            let mut stats = IoUringStats::default();
            let default_cfg = Relay::new(
                a.as_raw_fd(),
                b.as_raw_fd(),
                IoUringConfig {
                    splice: false,
                    ..IoUringConfig::default()
                },
                &mut stats,
            )
            .expect("默认配置应能建立 ring");
            let used_fixed = default_cfg.config.fixed_buffers;
            drop(default_cfg);
            assert_eq!(stats.fixed_buffers_used, used_fixed);
            assert_eq!(
                stats.buffer_registration_fallbacks,
                u64::from(!used_fixed),
                "只有真正发生注册失败时才允许留下退化计数"
            );
            if !used_fixed {
                eprintln!("note: 当前进程 memlock 不足，默认固定缓冲已退化为普通 READ/WRITE");
            }
        }

        /// x41 的 `require` 场景：修复前 `register_buffers` 返回 ENOMEM 会把
        /// 整条中继判成 Setup 错误（`Cannot allocate memory`）。现在必须仍成功
        /// 走 io_uring（relay 计数 +1、退化计数 +1），既不能报错也不能静默回退
        /// epoll。通过 `NFRP_IO_URING=require` + 注入的注册失败走完整
        /// `relay_between` 公共入口。
        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn require_degrades_inside_uring_on_register_buffers_enomem() {
            if IoUring::new(8).is_err() {
                eprintln!("skip: 当前内核/环境不支持 io_uring");
                return;
            }
            let _lock = ENV_LOCK.lock().await;
            let _env = EnvGuard::set("require");
            // 本测试专门覆盖固定缓冲注册失败的回退；显式关闭 SPLICE，避免
            // 零拷贝路径不注册固定缓冲、注入的 ENOMEM 不被消费。
            let _splice_off = SpliceEnvGuard::set("off");
            let before_relays = super::super::io_uring_relay_count();
            let before_fallbacks = super::super::io_uring_buffer_fallback_count();
            let _armed = RegisterEnomemGuard::arm();
            let payload = sample_payload(256 * 1024 + 9);
            let (got, counts) = roundtrip_with_relay(
                |mut a, mut b| async move { crate::util::relay_between(&mut a, &mut b).await },
                payload.clone(),
            )
            .await;
            assert_eq!(got, payload);
            assert_eq!(counts, (payload.len() as u64, payload.len() as u64));
            assert_eq!(
                super::super::io_uring_relay_count(),
                before_relays + 1,
                "require 下必须仍成功建立 io_uring 中继，而不是报 ENOMEM 或回退 epoll"
            );
            assert_eq!(
                super::super::io_uring_buffer_fallback_count(),
                before_fallbacks + 1,
                "固定缓冲注册失败必须走同 ring 退化并计数"
            );
            assert!(
                !super::TEST_FORCE_REGISTER_ENOMEM.load(Ordering::SeqCst),
                "注入的注册失败应恰好被消费一次"
            );
        }

        /// x41 的规模回归：默认每条中继注册 4 × 128 KiB = 512 KiB，8 MiB 的
        /// `RLIMIT_MEMLOCK` 只够 15 条固定缓冲中继。`require` 下并发数取
        /// 「固定缓冲容量 + 1」：8 MiB 时 16 条（15 固定 + 1 退化），默认
        /// 64 MiB 时封顶 20 条（全部固定）；全部必须成功，第 16 条起在同
        /// ring 内退化为普通 READ/WRITE，而不是修复前那样返回 `ENOMEM`。
        /// 把进程 memlock 降到 8 MiB 后跑本测试可实际命中退化
        /// （`fallbacks = 1`）。64 KiB 时内核只够约 8 个空 ring，测试降到
        /// 4 条并发，仍覆盖「注册 ENOMEM → 同 ring 退化」；超过空 ring 上限
        /// 的 setup 失败属于文档写明的残余限制（`Auto` 回退 epoll /
        /// `Require` 报错）。并发数按 `RLIMIT_MEMLOCK` 自适应，避免 8 MiB 下
        /// 「15 条固定缓冲 + 20 个 ring 自身页」贴边造成偶发 setup ENOMEM。
        #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
        async fn require_many_concurrent_relays_survive_low_memlock() {
            if IoUring::new(8).is_err() {
                eprintln!("skip: 当前内核/环境不支持 io_uring");
                return;
            }
            let _lock = ENV_LOCK.lock().await;
            let _env = EnvGuard::set("require");
            // 并发压力测试的目的是覆盖固定缓冲 memlock 退化；显式关闭 SPLICE
            // （它不占固定缓冲，也不应计入 buffer_registration_fallbacks）。
            let _splice_off = SpliceEnvGuard::set("off");
            let before_relays = super::super::io_uring_relay_count();
            let before_fallbacks = super::super::io_uring_buffer_fallback_count();
            let soft_memlock = memlock_limit().map(|(soft, _)| soft).unwrap_or(u64::MAX);
            // 并发数跨过固定缓冲容量：先给 ring 自身页留 512 KiB，再 +1 条让
            // 最后一条只能走普通 READ/WRITE。8 MiB => 16 条（15 固定 + 1 退化）；
            // 64 MiB 及以上封顶 20 条（全部固定）。极小限额下空 ring 本身只够
            // 约 8 个（64 KiB 实测），缩到 4 条避免撞 io_uring_setup 而非注册。
            let fixed_capacity = (soft_memlock / (512 * 1024)).saturating_sub(1);
            let relays = if soft_memlock < 1024 * 1024 {
                4
            } else {
                (fixed_capacity as usize + 1).clamp(1, 20)
            };
            let mut tasks = Vec::with_capacity(relays);
            for _ in 0..relays {
                tasks.push(tokio::spawn(async move {
                    let _ =
                        roundtrip_with_relay(
                            |mut a, mut b| async move {
                                crate::util::relay_between(&mut a, &mut b).await
                            },
                            sample_payload(128 * 1024 + 1),
                        )
                        .await;
                }));
            }
            for task in tasks {
                task.await.expect("并发中继任务 panic");
            }
            assert_eq!(
                super::super::io_uring_relay_count(),
                before_relays + relays as u64,
                "require 下所有并发中继必须全部成功建立 io_uring 中继"
            );
            let fallbacks = super::super::io_uring_buffer_fallback_count() - before_fallbacks;
            eprintln!(
                "{relays} concurrent relays (RLIMIT_MEMLOCK soft={soft_memlock}): \
                 buffer_registration_fallbacks={fallbacks}"
            );
            assert!(fallbacks <= relays as u64);
        }

        /// 并发双向回显：两方向同时有大流量，验证无丢字节/错序/重复。
        #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
        async fn uring_concurrent_bidirectional_echo() {
            if IoUring::new(8).is_err() {
                eprintln!("skip: 当前内核/环境不支持 io_uring");
                return;
            }
            // 见 `uring_roundtrip_and_half_close`：与全局计数断言串行化。
            let _lock = ENV_LOCK.lock().await;
            const LEN: usize = 4 * 1024 * 1024 + 321;
            let client_data = sample_payload(LEN);

            let (client, relay_a) = tcp_pair().await;
            let (relay_b, backend) = tcp_pair().await;
            let relay_task = tokio::spawn(async move {
                let mut stats = IoUringStats::default();
                let r = relay_tcp_io_uring_with_stats(
                    &relay_a,
                    &relay_b,
                    IoUringConfig {
                        slots_per_direction: 2,
                        buffer_size: 64 * 1024,
                        fixed_buffers: true,
                        splice: false,
                    },
                    &mut stats,
                )
                .await;
                (r, stats)
            });

            // backend: 读多少立刻写回多少（分裂读写，两个方向真正并发）。
            let (mut br, mut bw) = backend.into_split();
            let echo = tokio::spawn(async move {
                let mut buf = vec![0u8; 64 * 1024];
                loop {
                    let n = br.read(&mut buf).await.unwrap();
                    if n == 0 {
                        break;
                    }
                    bw.write_all(&buf[..n]).await.unwrap();
                }
                bw.shutdown().await.unwrap();
            });

            let (mut cr, mut cw) = client.into_split();
            let expected = client_data.clone();
            let writer = tokio::spawn(async move {
                cw.write_all(&client_data).await.unwrap();
                cw.shutdown().await.unwrap();
            });
            let mut got = Vec::with_capacity(LEN);
            cr.read_to_end(&mut got).await.unwrap();
            writer.await.unwrap();
            echo.await.unwrap();

            let (r, stats) = tokio::time::timeout(Duration::from_secs(30), relay_task)
                .await
                .expect("relay 超时")
                .unwrap();
            let (up, down) = r.unwrap();
            assert_eq!(got, expected, "回显数据被破坏");
            assert_eq!(up, LEN as u64, "a -> b 计数");
            assert_eq!(down, LEN as u64, "b -> a 计数");
            assert!(stats.read_ops > 0 && stats.write_ops > 0);
            assert_eq!(stats.read_bytes, stats.write_bytes);
            assert_eq!(stats.read_bytes, 2 * LEN as u64);
        }

        /// SPLICE 路径的并发双向回显（两方向同时大流量）：验证大量交错管道/
        /// POLL_ADD 下仍无丢字节、错序、重复，并且统计如实反映零拷贝路径。
        #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
        async fn splice_concurrent_bidirectional_echo() {
            if IoUring::new(8).is_err() {
                eprintln!("skip: 当前内核/环境不支持 io_uring");
                return;
            }
            let _lock = ENV_LOCK.lock().await;
            const LEN: usize = 4 * 1024 * 1024 + 321;
            let client_data = sample_payload(LEN);

            let (client, relay_a) = tcp_pair().await;
            let (relay_b, backend) = tcp_pair().await;
            let relay_task = tokio::spawn(async move {
                let mut stats = IoUringStats::default();
                let r = relay_tcp_io_uring_with_stats(
                    &relay_a,
                    &relay_b,
                    IoUringConfig {
                        slots_per_direction: 2,
                        buffer_size: 64 * 1024,
                        fixed_buffers: true,
                        splice: true,
                    },
                    &mut stats,
                )
                .await;
                (r, stats)
            });

            let (mut br, mut bw) = backend.into_split();
            let echo = tokio::spawn(async move {
                let mut buf = vec![0u8; 64 * 1024];
                loop {
                    let n = br.read(&mut buf).await.unwrap();
                    if n == 0 {
                        break;
                    }
                    bw.write_all(&buf[..n]).await.unwrap();
                }
                bw.shutdown().await.unwrap();
            });

            let (mut cr, mut cw) = client.into_split();
            let expected = client_data.clone();
            let writer = tokio::spawn(async move {
                cw.write_all(&client_data).await.unwrap();
                cw.shutdown().await.unwrap();
            });
            let mut got = Vec::with_capacity(LEN);
            cr.read_to_end(&mut got).await.unwrap();
            writer.await.unwrap();
            echo.await.unwrap();

            let (r, stats) = tokio::time::timeout(Duration::from_secs(60), relay_task)
                .await
                .expect("relay 超时")
                .unwrap();
            let (up, down) = r.unwrap();
            assert_eq!(got, expected, "SPLICE 回显数据被破坏");
            assert_eq!(up, LEN as u64, "a -> b 计数");
            assert_eq!(down, LEN as u64, "b -> a 计数");
            assert!(stats.read_ops > 0 && stats.write_ops > 0);
            assert_eq!(stats.read_bytes, stats.write_bytes);
            assert_eq!(stats.read_bytes, 2 * LEN as u64);
            if stats.splice_used {
                assert_eq!(stats.read_ops, stats.splice_in_ops);
                assert_eq!(stats.write_ops, stats.splice_out_ops);
                assert!(stats.splice_in_ops > 0 && stats.splice_out_ops > 0);
                assert!(!stats.fixed_buffers_used);
                assert_eq!(stats.splice_fallbacks, 0);
            } else {
                assert_eq!(stats.splice_fallbacks, 1);
            }
        }

        /// `relay_between` 自动探测：原始 TcpStream 在 `NFRP_IO_URING=require` 下
        /// 必须真的走进 io_uring（计数器 +1）；`off` / 未设置时保持 epoll。
        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn relay_between_env_switch() {
            if IoUring::new(8).is_err() {
                eprintln!("skip: 当前内核/环境不支持 io_uring");
                return;
            }

            {
                let _lock = ENV_LOCK.lock().await;
                let _env = EnvGuard::unset();
                let before = super::super::io_uring_relay_count();
                roundtrip_with_relay(
                    |mut a, mut b| async move { crate::util::relay_between(&mut a, &mut b).await },
                    b"default-off".to_vec(),
                )
                .await;
                assert_eq!(
                    super::super::io_uring_relay_count(),
                    before,
                    "未设置 NFRP_IO_URING 时默认必须走 epoll"
                );

                let _env = EnvGuard::set("off");
                let before = super::super::io_uring_relay_count();
                roundtrip_with_relay(
                    |mut a, mut b| async move { crate::util::relay_between(&mut a, &mut b).await },
                    b"explicit-off".to_vec(),
                )
                .await;
                assert_eq!(super::super::io_uring_relay_count(), before);

                let _env = EnvGuard::set("require");
                let before = super::super::io_uring_relay_count();
                roundtrip_with_relay(
                    |mut a, mut b| async move { crate::util::relay_between(&mut a, &mut b).await },
                    b"require-uring".to_vec(),
                )
                .await;
                assert_eq!(
                    super::super::io_uring_relay_count(),
                    before + 1,
                    "require 下裸 TcpStream 必须走 io_uring"
                );
            }

            // 非裸流（duplex）在 require 下仍回退 epoll：不应报错、不应计数。
            let _lock = ENV_LOCK.lock().await;
            let _env = EnvGuard::set("require");
            let before = super::super::io_uring_relay_count();
            let (mut ca, mut ra) = tokio::io::duplex(4096);
            let (mut rb, mut ba) = tokio::io::duplex(4096);
            let relay =
                tokio::spawn(async move { crate::util::relay_between(&mut ra, &mut rb).await });
            ca.write_all(b"duplex-fallback").await.unwrap();
            ca.shutdown().await.unwrap();
            let mut got = Vec::new();
            ba.read_to_end(&mut got).await.unwrap();
            assert_eq!(got, b"duplex-fallback");
            // 半关闭：回程也要 EOF，relay 才会把 rb->ra 方向收尾。
            ba.shutdown().await.unwrap();
            relay.await.unwrap().unwrap();
            assert_eq!(super::super::io_uring_relay_count(), before);
        }

        /// 透明包装层探测：BoxStream / 已消费的 PrefixedStream 可逐层拆到 TcpStream；
        /// 前缀未消费或遇到普通包装则必须返回 None（回退 epoll）。
        #[tokio::test]
        async fn raw_tcp_detection_through_box_and_prefixed_layers() {
            let (mut client, server) = tcp_pair().await;
            let server_fd = server.as_raw_fd();

            // 裸 TcpStream
            assert_eq!(
                tcp_fd_from_any(&mut client as &mut dyn Any),
                Some(client.as_raw_fd())
            );
            // BoxStream
            let mut boxed: BoxStream = Box::pin(server);
            assert_eq!(tcp_fd_from_any(&mut boxed as &mut dyn Any), Some(server_fd));
            // 嵌套 BoxStream（bridge 里的 Box::pin(BoxStream)）
            let mut nested: BoxStream = Box::pin(boxed);
            assert_eq!(
                tcp_fd_from_any(&mut nested as &mut dyn Any),
                Some(server_fd)
            );

            // 未消费前缀：不能直接用裸 fd
            let (_, server2) = tcp_pair().await;
            let mut unconsumed = PrefixedStream::new(vec![b'x'], server2);
            assert!(tcp_fd_from_any(&mut unconsumed as &mut dyn Any).is_none());

            // 已消费前缀（写一个字节并读掉），且包在 BoxStream 里
            let (mut client3, server3) = tcp_pair().await;
            client3.write_all(b"p").await.unwrap();
            let mut prefixed = PrefixedStream::new(vec![b'p'], server3);
            let mut one = [0u8; 1];
            prefixed.read_exact(&mut one).await.unwrap();
            assert!(prefixed.prefix_exhausted());
            let mut prefixed_box: BoxStream = Box::pin(prefixed);
            assert!(tcp_fd_from_any(&mut prefixed_box as &mut dyn Any).is_some());

            // 服务端真实栈的一层形态：Box::pin(PrefixedStream<BoxStream>) 且前缀已消费
            let (mut client4, server4) = tcp_pair().await;
            client4.write_all(b"q").await.unwrap();
            let mut inner_prefixed = PrefixedStream::new(vec![b'q'], server4);
            inner_prefixed.read_exact(&mut one).await.unwrap();
            let inner: BoxStream = Box::pin(inner_prefixed);
            let outer_prefixed = PrefixedStream::new(Vec::new(), inner);
            assert!(outer_prefixed.prefix_exhausted());
            let mut outer: BoxStream = Box::pin(outer_prefixed);
            assert!(tcp_fd_from_any(&mut outer as &mut dyn Any).is_some());

            // 普通包装（非 TcpStream）：返回 None
            let (mut ca, _ra) = tokio::io::duplex(64);
            assert!(tcp_fd_from_any(&mut ca as &mut dyn Any).is_none());
        }

        /// Round 18：主端口 mux 读走首部后，`dispatch_main_conn` 的
        /// `PrefixedStream(head)` + `handle_conn` + `tls::accept_server` 会留下
        /// **3 层连续**已消费前缀（`PrefixedStream<PrefixedStream<
        /// PrefixedStream<TcpStream>>>`）。`raw_tcp_pair` 必须仍能识别出两侧
        /// 裸 TcpStream，否则 io_uring 快路径在 auto/require 下都会静默退回
        /// epoll（`require` 也不会报错）。
        #[tokio::test]
        async fn raw_tcp_pair_unwraps_three_nested_prefixed_layers() {
            // 裸 3 层形态（wire-crypto 审计的测试）：PS<PS<PS<TcpStream>>>。
            let (mut client, server) = tcp_pair().await;
            let server_fd = server.as_raw_fd();
            client.write_all(b"abc").await.unwrap();
            let mut prefixed = PrefixedStream::new(
                vec![b'a'],
                PrefixedStream::new(vec![b'b'], PrefixedStream::new(vec![b'c'], server)),
            );
            let mut got = [0u8; 3];
            prefixed.read_exact(&mut got).await.unwrap();
            assert_eq!(&got, b"abc");
            // 直接传 3 层具体类型（未装箱）也必须识别。
            assert_eq!(
                raw_tcp_pair(&mut client, &mut prefixed),
                Some((client.as_raw_fd(), server_fd)),
                "3 层连续已消费 PrefixedStream 必须仍走 io_uring 快路径"
            );
            // 再包一层 BoxStream（bridge 里的类型擦除）同样识别。
            let mut boxed: BoxStream = Box::pin(prefixed);
            assert_eq!(
                raw_tcp_pair(&mut client, &mut boxed),
                Some((client.as_raw_fd(), server_fd))
            );

            // 4 层（全空前缀 = 已消费）也应识别：给以后新增探测层留余量。
            let (mut client4, server4) = tcp_pair().await;
            let server4_fd = server4.as_raw_fd();
            let mut four = PrefixedStream::new(
                Vec::new(),
                PrefixedStream::new(
                    Vec::new(),
                    PrefixedStream::new(Vec::new(), PrefixedStream::new(Vec::new(), server4)),
                ),
            );
            assert_eq!(
                raw_tcp_pair(&mut client4, &mut four),
                Some((client4.as_raw_fd(), server4_fd)),
                "4 层连续已消费前缀也应识别"
            );

            // 任一层前缀没消费完 ⇒ 不能当裸 fd（会丢前缀字节）。
            let (mut client5, server5) = tcp_pair().await;
            let inner = PrefixedStream::new(vec![b'z'], server5);
            let mut outer = PrefixedStream::new(Vec::new(), PrefixedStream::new(Vec::new(), inner));
            assert!(
                raw_tcp_pair(&mut client5, &mut outer).is_none(),
                "最内层前缀尚未消费时必须回退 epoll"
            );

            // 真实 mux+明文栈（`vhostHTTPPort == bindPort`、`tcpMux=false`）：
            // dispatch 的 head 层（PS<TcpStream>）→ handle_conn 的 PS<PS<TcpStream>>
            // → tls 的 PS<BoxStream> → bridge 再 Box::pin。3 层前缀，其中两层
            // 相邻、第三层隔着 BoxStream。
            let (mut client6, server6) = tcp_pair().await;
            let server6_fd = server6.as_raw_fd();
            client6.write_all(b"0123456789XYabcdefgh").await.unwrap();
            let mut ok = [0u8; 1];
            let mut s0 = PrefixedStream::new(b"0123456789".to_vec(), server6);
            s0.read_exact(&mut ok).await.unwrap();
            let mut b1: BoxStream = Box::pin(PrefixedStream::new(vec![ok[0]], s0));
            b1.read_exact(&mut ok).await.unwrap();
            let mut b2: BoxStream = Box::pin(PrefixedStream::new(vec![ok[0]], b1));
            let mut drain = [0u8; 14];
            b2.read_exact(&mut drain).await.unwrap();
            let mut b3: BoxStream = Box::pin(b2);
            assert_eq!(
                raw_tcp_pair(&mut client6, &mut b3),
                Some((client6.as_raw_fd(), server6_fd)),
                "真实 mux+明文工作连接栈必须仍能识别裸 TcpStream"
            );
        }

        /// 内核不支持 io_uring 时（WSL1 4.4 等）：
        /// 显式入口返回错误；`relay_between` 在 `auto` 下回退 epoll 并成功；
        /// `require` 下则返回错误（严格语义）。
        /// 支持 io_uring 的机器上此测试自动跳过（安装失败的路径由 WSL1 实测覆盖）。
        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn auto_falls_back_when_kernel_lacks_io_uring() {
            // 探测「io_uring 能否建立 ring」；能建立则无法在本机触发 Setup 失败。
            let probe = match IoUring::new(8) {
                Ok(_) => {
                    eprintln!("skip: 本机内核支持 io_uring；回退路径在 WSL1/无 uring 内核上验证");
                    return;
                }
                Err(e) => e,
            };
            // ENOMEM 多半是 RLIMIT_MEMLOCK 瞬时不足（例如前一个测试进程刚退出、
            // ring 页尚未回收），不代表内核不支持；此时 ring 随后可能装好，
            // 而 register_buffers 的 ENOMEM 现在会合法退化，`require` 会启动
            // 中继并等待数据，原「必须报错」断言会永久阻塞。这类资源性失败
            // 跳过；ENOSYS/EPERM 等真正的内核/安装失败仍走下面的断言。
            if probe.raw_os_error() == Some(libc::ENOMEM) {
                eprintln!(
                    "skip: io_uring_setup 因 RLIMIT_MEMLOCK/ENOMEM 失败，非内核不支持；限额释放后可覆盖"
                );
                return;
            }
            let _lock = ENV_LOCK.lock().await;
            let _env = EnvGuard::set("auto");
            // 显式入口必须把 ENOSYS/EPERM 报出来。
            let (_client, mut relay_a) = tcp_pair().await;
            let (mut relay_b, _backend) = tcp_pair().await;
            let err = relay_tcp_io_uring(&relay_a, &relay_b)
                .await
                .expect_err("内核不支持时显式入口应失败");
            eprintln!("explicit uring failed as expected: {err}");
            // auto 下 relay_between 必须回退到 epoll 并完成转发。
            roundtrip_with_relay(
                |mut a, mut b| async move { crate::util::relay_between(&mut a, &mut b).await },
                b"fallback".to_vec(),
            )
            .await;
            // require 下同一对裸 TcpStream 必须把安装错误报出来，而不是静默回退。
            let _strict = EnvGuard::set("require");
            let strict = crate::util::relay_between(&mut relay_a, &mut relay_b).await;
            assert!(
                strict.is_err(),
                "require 下内核不支持 io_uring 时必须报错，实际 {strict:?}"
            );
            let _ = relay_a.shutdown().await;
        }

        /// 构造非法配置：明确报 InvalidInput（Setup 类错误），而不是 panic。
        #[tokio::test]
        async fn invalid_config_is_setup_error() {
            let (a, b) = tcp_pair().await;
            let mut stats = IoUringStats::default();
            for cfg in [
                IoUringConfig {
                    slots_per_direction: 0,
                    ..IoUringConfig::default()
                },
                IoUringConfig {
                    slots_per_direction: 9,
                    ..IoUringConfig::default()
                },
                IoUringConfig {
                    buffer_size: 16,
                    ..IoUringConfig::default()
                },
            ] {
                let err = relay_raw_fds(a.as_raw_fd(), b.as_raw_fd(), cfg, &mut stats)
                    .await
                    .expect_err("非法配置应失败");
                assert!(matches!(err, UringRelayError::Setup(_)), "{err}");
            }
        }

        /// 设置 TCP socket 的 `SO_LINGER = {on=1, linger=0}`：随后 close 会发 RST
        /// 而不是 FIN（用于制造 `ECONNRESET` 运行期错误路径）。
        fn set_linger_zero(stream: &tokio::net::TcpStream) {
            let linger = libc::linger {
                l_onoff: 1,
                l_linger: 0,
            };
            let rc = unsafe {
                libc::setsockopt(
                    stream.as_raw_fd(),
                    libc::SOL_SOCKET,
                    libc::SO_LINGER,
                    (&linger as *const libc::linger).cast(),
                    std::mem::size_of::<libc::linger>() as libc::socklen_t,
                )
            };
            assert_eq!(
                rc,
                0,
                "setsockopt(SO_LINGER): {}",
                io::Error::last_os_error()
            );
        }

        /// 设置一个整型 socket 选项（用于把发送/接收缓冲压小，制造阻塞写）。
        fn set_sockopt_int(stream: &tokio::net::TcpStream, opt: libc::c_int, value: libc::c_int) {
            let rc = unsafe {
                libc::setsockopt(
                    stream.as_raw_fd(),
                    libc::SOL_SOCKET,
                    opt,
                    (&value as *const libc::c_int).cast(),
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                )
            };
            assert_eq!(rc, 0, "setsockopt({opt}): {}", io::Error::last_os_error());
        }

        /// x27：两个方向的读都还挂在 ring 上时丢弃 future（`tokio::time::timeout`
        /// 触发 `Relay::drop`）。Linux 6.18 的 `io_uring_release()` 是异步的（只排队
        /// `io_ring_exit_work`），所以 Drop 必须自己 ASYNC_CANCEL 并等到两条读的
        /// 终止 CQE 才能释放缓冲区。fixed / plain × 1 / 2 槽位都覆盖。
        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn abandoned_relay_cancels_and_reaps_pending_reads_before_buffers_drop() {
            if IoUring::new(8).is_err() {
                eprintln!("skip: 当前内核/环境不支持 io_uring");
                return;
            }
            let _lock = ENV_LOCK.lock().await;
            for fixed in [true, false] {
                for slots in [1usize, 2] {
                    let (a, b) = tcp_pair().await;
                    let config = IoUringConfig {
                        slots_per_direction: slots,
                        buffer_size: 16 * 1024,
                        fixed_buffers: fixed,
                        splice: false,
                    };
                    let mut stats = IoUringStats::default();
                    let result = tokio::time::timeout(
                        Duration::from_millis(120),
                        relay_raw_fds(a.as_raw_fd(), b.as_raw_fd(), config, &mut stats),
                    )
                    .await;
                    assert!(
                        result.is_err(),
                        "fixed={fixed} slots={slots}: 两侧都没发数据，relay 不应提前结束"
                    );
                    assert_eq!(stats.read_ops, 2, "fixed={fixed} slots={slots}");
                    assert_eq!(
                        stats.teardown_cancelled_ops, 2,
                        "fixed={fixed} slots={slots}: 两条在途读都必须被取消"
                    );
                    assert_eq!(stats.teardown_cancelled_writes, 0);
                    assert_eq!(
                        stats.teardown_reaped_ops, 2,
                        "fixed={fixed} slots={slots}: 必须在释放缓冲前收割两条读的终止 CQE"
                    );
                    assert_eq!(
                        stats.teardown_leaked_buffers, 0,
                        "fixed={fixed} slots={slots}: 取消应在超时内完成，无需泄漏缓冲"
                    );
                }
            }
        }

        /// x27：运行期错误路径。客户端用 `SO_LINGER 0` 发 RST，relay 一个方向的
        /// 读得到 `ECONNRESET` 并立刻返回 `Err(Runtime)`；此时另一个方向还挂着
        /// 一条 poll-armed 的 READ_FIXED（对端不发数据）。`Relay::drop` 必须取消并
        /// 收割这条在途读，之后才允许释放缓冲区。
        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn reset_error_cancels_and_reaps_the_other_directions_pending_read() {
            if IoUring::new(8).is_err() {
                eprintln!("skip: 当前内核/环境不支持 io_uring");
                return;
            }
            let _lock = ENV_LOCK.lock().await;
            for fixed in [true, false] {
                let (client, relay_a) = tcp_pair().await;
                // backend 只保持连接、不读不写 ⇒ relay 在 backend 方向的读一直挂起。
                let (relay_b, _backend) = tcp_pair().await;
                set_linger_zero(&client);
                drop(client);
                let config = IoUringConfig {
                    slots_per_direction: 2,
                    buffer_size: 16 * 1024,
                    fixed_buffers: fixed,
                    splice: false,
                };
                let mut stats = IoUringStats::default();
                let result = tokio::time::timeout(
                    Duration::from_secs(5),
                    relay_raw_fds(relay_a.as_raw_fd(), relay_b.as_raw_fd(), config, &mut stats),
                )
                .await
                .expect("fixed={fixed}: RST 后 relay 应在超时内返回错误");
                let err = result.expect_err("fixed={fixed}: 客户端 RST 应让 relay 返回运行期错误");
                assert!(
                    matches!(err, UringRelayError::Runtime(_)),
                    "fixed={fixed}: 应为 Runtime 错误，实际 {err}"
                );
                assert_eq!(
                    stats.teardown_cancelled_ops, 1,
                    "fixed={fixed}: 另一方向那条在途读必须被取消"
                );
                assert_eq!(stats.teardown_cancelled_writes, 0);
                assert_eq!(
                    stats.teardown_reaped_ops, 1,
                    "fixed={fixed}: 清理必须在释放缓冲前收割它"
                );
                assert_eq!(stats.teardown_leaked_buffers, 0, "fixed={fixed}");
            }
        }

        /// x27：在途 **写** 的取消路径。把发送/接收缓冲压小、对端不读，让 relay 的
        /// `WRITE_FIXED`/`WRITE` 卡在等待可写；随后丢弃 future。Drop 必须取消并
        /// 收割这条在途写（以及另一方向挂起的读）后才释放缓冲区。
        #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
        async fn abandoned_relay_cancels_and_reaps_an_inflight_write() {
            if IoUring::new(8).is_err() {
                eprintln!("skip: 当前内核/环境不支持 io_uring");
                return;
            }
            let _lock = ENV_LOCK.lock().await;
            for fixed in [true, false] {
                let (mut client, relay_a) = tcp_pair().await;
                let (relay_b, backend) = tcp_pair().await;
                set_sockopt_int(&relay_b, libc::SO_SNDBUF, 4096);
                set_sockopt_int(&backend, libc::SO_RCVBUF, 4096);
                let payload = sample_payload(4 * 1024 * 1024);
                let writer = tokio::spawn(async move {
                    let _ = client.write_all(&payload).await;
                    // 保持 client 打开，直到测试 abort。
                    std::future::pending::<()>().await;
                });
                let config = IoUringConfig {
                    slots_per_direction: 1,
                    buffer_size: 16 * 1024,
                    fixed_buffers: fixed,
                    splice: false,
                };
                let mut stats = IoUringStats::default();
                let result = tokio::time::timeout(
                    Duration::from_millis(300),
                    relay_raw_fds(relay_a.as_raw_fd(), relay_b.as_raw_fd(), config, &mut stats),
                )
                .await;
                assert!(
                    result.is_err(),
                    "fixed={fixed}: 对端不读时应卡在写，不能提前结束"
                );
                assert!(
                    stats.write_ops >= 2,
                    "fixed={fixed}: 应已写出多块并卡住，write_ops={}",
                    stats.write_ops
                );
                assert!(
                    stats.teardown_cancelled_writes >= 1,
                    "fixed={fixed}: 被取消的在途 op 应包含写，cancelled={} writes={}",
                    stats.teardown_cancelled_ops,
                    stats.teardown_cancelled_writes
                );
                assert_eq!(
                    stats.teardown_reaped_ops, stats.teardown_cancelled_ops,
                    "fixed={fixed}: 每个被取消的在途 op 都要在释放缓冲前收割终止 CQE"
                );
                assert_eq!(stats.teardown_leaked_buffers, 0, "fixed={fixed}");
                writer.abort();
                let _ = writer.await;
                drop(backend);
            }
        }

        /// x27 压测：数据持续双向流动时在 0.2–1.4 ms 的随机窗口里反复丢弃 future，
        /// 覆盖读/写/部分写/Ready/完成事件已到但尚未处理等各种在途状态。每一轮
        /// 都必须满足：取消数 == 释放缓冲前收割到的终止 CQE 数、缓冲区零泄漏。
        ///
        /// （窗口实际取 2–8 ms：tokio 定时器粒度约 1 ms，太短的窗口只会命中
        /// “两条读刚提交”这一种状态。）
        #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
        async fn stress_abandoned_relays_cancel_and_reap_all_inflight_ops_before_buffer_release() {
            if IoUring::new(8).is_err() {
                eprintln!("skip: 当前内核/环境不支持 io_uring");
                return;
            }
            let _lock = ENV_LOCK.lock().await;
            let rounds = 100usize;
            let mut cancelled_total = 0u64;
            let mut reaped_total = 0u64;
            let mut cancelled_writes_total = 0u64;
            let mut write_ops_total = 0u64;
            for round in 0..rounds {
                let fixed = round % 2 == 0;
                let slots = 1 + (round % 2);
                let (mut client, relay_a) = tcp_pair().await;
                let (relay_b, mut backend) = tcp_pair().await;
                let chunk = sample_payload(16 * 1024 + round % 13);
                let writer = tokio::spawn(async move {
                    loop {
                        if client.write_all(&chunk).await.is_err() {
                            break;
                        }
                    }
                    let _ = client.shutdown().await;
                });
                let reader = tokio::spawn(async move {
                    let mut buf = vec![0u8; 8 * 1024];
                    loop {
                        match backend.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(_) => {}
                        }
                    }
                });
                let config = IoUringConfig {
                    slots_per_direction: slots,
                    buffer_size: 16 * 1024,
                    fixed_buffers: fixed,
                    splice: false,
                };
                let mut stats = IoUringStats::default();
                // tokio 定时器粒度约 1 ms；2–8 ms 的窗口让部分轮次在取消前已经
                // 完成过若干次读/写，从而覆盖比“两条读刚提交”更多的状态。
                let window = Duration::from_millis(2 + (round as u64 % 7));
                let result = tokio::time::timeout(
                    window,
                    relay_raw_fds(relay_a.as_raw_fd(), relay_b.as_raw_fd(), config, &mut stats),
                )
                .await;
                assert!(
                    result.is_err(),
                    "round {round}: 没有半关闭，relay 不应提前结束"
                );
                assert_eq!(
                    stats.teardown_cancelled_ops, stats.teardown_reaped_ops,
                    "round {round} (fixed={fixed}, slots={slots}): cancelled={} reaped={}",
                    stats.teardown_cancelled_ops, stats.teardown_reaped_ops
                );
                assert_eq!(
                    stats.teardown_leaked_buffers, 0,
                    "round {round} (fixed={fixed}, slots={slots}): 取消不应超时"
                );
                cancelled_total += stats.teardown_cancelled_ops;
                reaped_total += stats.teardown_reaped_ops;
                cancelled_writes_total += stats.teardown_cancelled_writes;
                write_ops_total += stats.write_ops;
                writer.abort();
                let _ = writer.await;
                reader.abort();
                let _ = reader.await;
            }
            assert!(
                cancelled_total >= rounds as u64,
                "每轮取消时至少有一个在途 op，实际共 {cancelled_total}"
            );
            assert_eq!(cancelled_total, reaped_total);
            assert!(write_ops_total > 0, "压测应实际发生过写操作");
            assert!(
                cancelled_writes_total > 0,
                "压测应至少取消过一条在途写；write_ops={write_ops_total}"
            );
            eprintln!(
                "x27 stress: {rounds} rounds, cancelled={cancelled_total}, reaped={reaped_total}, \
                 cancelled_writes={cancelled_writes_total}, write_ops={write_ops_total}"
            );
        }

        /// SPLICE 路径：两侧都没有数据时，两条 splice-in 会返回 EAGAIN 并各挂一条
        /// POLLIN。丢弃 future 时 Drop 必须取消并收割这两条 poll 的终止 CQE，
        /// 之后再释放管道/dup 的 socket fd；不允许忙等重试（splice_in_ops 仍为 2）。
        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn splice_abandoned_relay_cancels_and_reaps_pending_polls() {
            if IoUring::new(8).is_err() {
                eprintln!("skip: 当前内核/环境不支持 io_uring");
                return;
            }
            let _lock = ENV_LOCK.lock().await;
            for slots in [1usize, 2] {
                let (a, b) = tcp_pair().await;
                let config = IoUringConfig {
                    slots_per_direction: slots,
                    buffer_size: 16 * 1024,
                    fixed_buffers: true,
                    splice: true,
                };
                let mut stats = IoUringStats::default();
                let result = tokio::time::timeout(
                    Duration::from_millis(150),
                    relay_raw_fds(a.as_raw_fd(), b.as_raw_fd(), config, &mut stats),
                )
                .await;
                assert!(
                    result.is_err(),
                    "slots={slots}: 两侧无数据，relay 不应提前结束"
                );
                eprintln!("splice abandon polls slots={slots} stats={stats:?}");
                if !stats.splice_used {
                    assert_eq!(stats.splice_fallbacks, 1);
                    continue;
                }
                assert_eq!(
                    stats.splice_in_ops, 2,
                    "slots={slots}: 不应在 EAGAIN 上空转重试"
                );
                assert_eq!(stats.splice_poll_ops, 2, "slots={slots}: 每方向一条 POLLIN");
                assert_eq!(
                    stats.teardown_cancelled_ops, 2,
                    "slots={slots}: 两条在途 POLLIN 都必须被取消"
                );
                assert_eq!(stats.teardown_cancelled_writes, 0);
                assert_eq!(
                    stats.teardown_reaped_ops, 2,
                    "slots={slots}: 必须在释放前收割两条 poll 的终止 CQE"
                );
                assert_eq!(stats.teardown_leaked_buffers, 0);
                assert_eq!(stats.teardown_leaked_fds, 0);
            }
        }

        /// SPLICE 路径运行期错误：客户端 RST 让一个方向的 splice-in 返回
        /// `ECONNRESET`，另一方向仍挂着一条 POLLIN；Drop 必须取消并收割它。
        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn splice_reset_error_cancels_and_reaps_the_other_directions_pending_poll() {
            if IoUring::new(8).is_err() {
                eprintln!("skip: 当前内核/环境不支持 io_uring");
                return;
            }
            let _lock = ENV_LOCK.lock().await;
            for slots in [1usize, 2] {
                let (client, relay_a) = tcp_pair().await;
                // backend 只保持连接、不读不写 ⇒ 另一方向一直挂 POLLIN。
                let (relay_b, _backend) = tcp_pair().await;
                set_linger_zero(&client);
                drop(client);
                let config = IoUringConfig {
                    slots_per_direction: slots,
                    buffer_size: 16 * 1024,
                    fixed_buffers: true,
                    splice: true,
                };
                let mut stats = IoUringStats::default();
                let result = tokio::time::timeout(
                    Duration::from_secs(5),
                    relay_raw_fds(relay_a.as_raw_fd(), relay_b.as_raw_fd(), config, &mut stats),
                )
                .await
                .expect("slots={slots}: RST 后 relay 应在超时内返回错误");
                let err = result.expect_err("slots={slots}: RST 应让 relay 返回运行期错误");
                assert!(matches!(err, UringRelayError::Runtime(_)), "{err}");
                eprintln!("splice reset slots={slots} stats={stats:?}");
                if !stats.splice_used {
                    assert_eq!(stats.splice_fallbacks, 1);
                    continue;
                }
                // 若另一个方向的 splice-in 恰好和出错的 CQE 落在同一批 drain 里，
                // 它已经完成（EAGAIN 或 0）且尚未挂 poll，此时没有在途 op 可取消；
                // 两种时序都必须满足「取消数==收割数、无泄漏」。
                assert_eq!(
                    stats.teardown_cancelled_ops, stats.teardown_reaped_ops,
                    "slots={slots}: 每个被取消的在途 op 都要收割终止 CQE"
                );
                assert_eq!(stats.teardown_cancelled_writes, 0, "slots={slots}");
                assert_eq!(stats.teardown_leaked_buffers, 0);
                assert_eq!(stats.teardown_leaked_fds, 0);
            }
        }

        /// SPLICE 路径在途「写」的取消：发送/接收缓冲压小、对端不读，让 splice-out
        /// 或它的 POLLOUT 卡住；丢弃 future 后必须全部取消并收割。
        #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
        async fn splice_abandoned_relay_cancels_and_reaps_blocked_splice_out() {
            if IoUring::new(8).is_err() {
                eprintln!("skip: 当前内核/环境不支持 io_uring");
                return;
            }
            let _lock = ENV_LOCK.lock().await;
            for slots in [1usize, 2] {
                let (mut client, relay_a) = tcp_pair().await;
                let (relay_b, backend) = tcp_pair().await;
                set_sockopt_int(&relay_b, libc::SO_SNDBUF, 4096);
                set_sockopt_int(&backend, libc::SO_RCVBUF, 4096);
                let payload = sample_payload(4 * 1024 * 1024);
                let writer = tokio::spawn(async move {
                    let _ = client.write_all(&payload).await;
                    std::future::pending::<()>().await;
                });
                let config = IoUringConfig {
                    slots_per_direction: slots,
                    buffer_size: 16 * 1024,
                    fixed_buffers: true,
                    splice: true,
                };
                let mut stats = IoUringStats::default();
                let result = tokio::time::timeout(
                    Duration::from_millis(300),
                    relay_raw_fds(relay_a.as_raw_fd(), relay_b.as_raw_fd(), config, &mut stats),
                )
                .await;
                assert!(
                    result.is_err(),
                    "slots={slots}: 对端不读时应卡在写，不能提前结束"
                );
                eprintln!("splice blocked write slots={slots} stats={stats:?}");
                if stats.splice_used {
                    assert!(stats.splice_out_ops >= 1, "slots={slots}");
                    assert!(stats.splice_poll_ops >= 1, "slots={slots}");
                    assert!(
                        stats.teardown_cancelled_writes >= 1,
                        "slots={slots}: 被取消的应包含写/splice-out/POLLOUT，stats={stats:?}"
                    );
                    assert_eq!(
                        stats.teardown_cancelled_ops, stats.teardown_reaped_ops,
                        "slots={slots}: 每个被取消的 op 都要在释放前收割"
                    );
                    assert_eq!(stats.teardown_leaked_buffers, 0);
                    assert_eq!(stats.teardown_leaked_fds, 0);
                } else {
                    assert_eq!(stats.splice_fallbacks, 1);
                }
                writer.abort();
                let _ = writer.await;
                drop(backend);
            }
        }

        /// SPLICE 压测：双向数据流动时随机窗口丢弃 future，覆盖 splice-in 在途、
        /// splice-out 在途、POLLIN/POLLOUT 等待、部分 splice-out 等各种状态。
        /// 每轮都必须取消==收割、无缓冲区/fd 泄漏。
        #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
        async fn splice_stress_abandoned_relays_cancel_and_reap_all_inflight_ops() {
            if IoUring::new(8).is_err() {
                eprintln!("skip: 当前内核/环境不支持 io_uring");
                return;
            }
            let _lock = ENV_LOCK.lock().await;
            let rounds = 50usize;
            let mut cancelled_total = 0u64;
            let mut reaped_total = 0u64;
            let mut cancelled_writes_total = 0u64;
            let mut splice_in_total = 0u64;
            let mut splice_out_total = 0u64;
            for round in 0..rounds {
                let slots = 1 + (round % 2);
                let (mut client, relay_a) = tcp_pair().await;
                let (relay_b, mut backend) = tcp_pair().await;
                let chunk = sample_payload(16 * 1024 + round % 13);
                let writer = tokio::spawn(async move {
                    loop {
                        if client.write_all(&chunk).await.is_err() {
                            break;
                        }
                    }
                    let _ = client.shutdown().await;
                });
                let reader = tokio::spawn(async move {
                    let mut buf = vec![0u8; 8 * 1024];
                    loop {
                        match backend.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(_) => {}
                        }
                    }
                });
                let config = IoUringConfig {
                    slots_per_direction: slots,
                    buffer_size: 16 * 1024,
                    fixed_buffers: true,
                    splice: true,
                };
                let mut stats = IoUringStats::default();
                let window = Duration::from_millis(2 + (round as u64 % 7));
                let result = tokio::time::timeout(
                    window,
                    relay_raw_fds(relay_a.as_raw_fd(), relay_b.as_raw_fd(), config, &mut stats),
                )
                .await;
                assert!(result.is_err(), "round {round}: relay 不应提前结束");
                if !stats.splice_used {
                    assert_eq!(stats.splice_fallbacks, 1);
                    assert_eq!(stats.teardown_cancelled_ops, stats.teardown_reaped_ops);
                    writer.abort();
                    let _ = writer.await;
                    reader.abort();
                    let _ = reader.await;
                    continue;
                }
                assert_eq!(
                    stats.teardown_cancelled_ops, stats.teardown_reaped_ops,
                    "round {round} slots={slots}: cancelled={} reaped={}",
                    stats.teardown_cancelled_ops, stats.teardown_reaped_ops
                );
                assert_eq!(
                    stats.teardown_leaked_buffers, 0,
                    "round {round} slots={slots}: 取消不应超时"
                );
                assert_eq!(
                    stats.teardown_leaked_fds, 0,
                    "round {round} slots={slots}: 取消不应泄漏 fd"
                );
                cancelled_total += stats.teardown_cancelled_ops;
                reaped_total += stats.teardown_reaped_ops;
                cancelled_writes_total += stats.teardown_cancelled_writes;
                splice_in_total += stats.splice_in_ops;
                splice_out_total += stats.splice_out_ops;
                writer.abort();
                let _ = writer.await;
                reader.abort();
                let _ = reader.await;
            }
            assert!(
                cancelled_total >= rounds as u64,
                "每轮取消时至少有一个在途 op，实际共 {cancelled_total}"
            );
            assert_eq!(cancelled_total, reaped_total);
            assert!(splice_in_total > 0, "压测应实际提交过 splice-in");
            assert!(splice_out_total > 0, "压测应实际提交过 splice-out");
            assert!(
                cancelled_writes_total > 0,
                "压测应取消过写/splice-out/POLLOUT；splice_out_ops={splice_out_total}"
            );
            eprintln!(
                "splice stress: {rounds} rounds, cancelled={cancelled_total}, \
                 reaped={reaped_total}, cancelled_writes={cancelled_writes_total}, \
                 splice_in_ops={splice_in_total}, splice_out_ops={splice_out_total}"
            );
        }

        /// SPLICE 清理超时的兜底：SPLICE 路径没有用户缓冲，但必须泄漏 dup 的
        /// socket 与管道 fd（避免 io-wq 之后按 fd 号解析到被复用的新文件）。
        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn splice_teardown_timeout_leaks_fds_instead_of_closing_them() {
            if IoUring::new(8).is_err() {
                eprintln!("skip: 当前内核/环境不支持 io_uring");
                return;
            }
            let _lock = ENV_LOCK.lock().await;
            let (a, b) = tcp_pair().await;
            let mut stats = IoUringStats::default();
            let mut relay = Relay::new(
                a.as_raw_fd(),
                b.as_raw_fd(),
                IoUringConfig {
                    slots_per_direction: 1,
                    buffer_size: 1024,
                    fixed_buffers: true,
                    splice: true,
                },
                &mut stats,
            )
            .expect("建立 ring 失败");
            if !relay.splice_active {
                eprintln!("skip: 当前内核不支持 SPLICE，无法测试 fd 泄漏兜底");
                return;
            }
            assert!(relay.buffers.is_empty(), "SPLICE 路径不应分配用户缓冲");
            assert_eq!(relay.splice_pipes.len(), 2);
            let expected_fds = relay
                .splice_pipes
                .iter()
                .map(|p| u64::from(p.read.is_some()) + u64::from(p.write.is_some()))
                .sum::<u64>()
                + relay.splice_fds.iter().filter(|fd| fd.is_some()).count() as u64;
            assert_eq!(expected_fds, 6, "2 管道 × 2 端 + 2 个 dup socket");
            // 伪造“已 push 进 SQ、但永远等不到终止 CQE”的在途请求。
            relay.outstanding.push(0xdead_beef);
            let started = std::time::Instant::now();
            drop(relay);
            assert!(
                started.elapsed() >= TEARDOWN_WAIT,
                "必须等满 TEARDOWN_WAIT 才放弃，实际 {:?}",
                started.elapsed()
            );
            assert_eq!(stats.teardown_cancelled_ops, 1);
            assert_eq!(stats.teardown_cancelled_writes, 0);
            assert_eq!(stats.teardown_reaped_ops, 0);
            assert_eq!(
                stats.teardown_leaked_buffers, 0,
                "SPLICE 路径没有用户缓冲可泄漏"
            );
            assert_eq!(
                stats.teardown_leaked_fds, expected_fds,
                "超时后必须泄漏 dup socket 与管道两端 fd"
            );
            drop((a, b));
        }

        /// x27：清理超时的兜底路径。往 `outstanding` 里放一个没有对应请求的假
        /// `user_data`（`ASYNC_CANCEL` 只会回 `-ENOENT`，永远等不到原始终止 CQE），
        /// 模拟“取消后 [`TEARDOWN_WAIT`] 内仍收不齐 CQE”。此时绝不能释放缓冲区，
        /// 必须走泄漏兜底并在 `IoUringStats` 里如实反映。
        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn teardown_timeout_leaks_buffers_instead_of_freeing_them() {
            if IoUring::new(8).is_err() {
                eprintln!("skip: 当前内核/环境不支持 io_uring");
                return;
            }
            let _lock = ENV_LOCK.lock().await;
            let (a, b) = tcp_pair().await;
            let mut stats = IoUringStats::default();
            let mut relay = Relay::new(
                a.as_raw_fd(),
                b.as_raw_fd(),
                IoUringConfig {
                    slots_per_direction: 1,
                    buffer_size: 1024,
                    fixed_buffers: false,
                    splice: false,
                },
                &mut stats,
            )
            .expect("建立 ring 失败");
            assert_eq!(relay.buffers.len(), 2);
            // 伪造“已 push 进 SQ、但永远等不到终止 CQE”的在途请求。
            relay.outstanding.push(0xdead_beef);
            let started = std::time::Instant::now();
            drop(relay);
            assert!(
                started.elapsed() >= TEARDOWN_WAIT,
                "必须等满 TEARDOWN_WAIT 才放弃，实际 {:?}",
                started.elapsed()
            );
            assert_eq!(stats.teardown_cancelled_ops, 1);
            assert_eq!(stats.teardown_cancelled_writes, 0);
            assert_eq!(stats.teardown_reaped_ops, 0);
            assert_eq!(
                stats.teardown_leaked_buffers, 2,
                "超时后必须泄漏全部缓冲区，不能释放仍可能被内核访问的内存"
            );
            drop((a, b));
        }
    }
}

#[cfg(all(target_os = "linux", feature = "io-uring"))]
pub(crate) use imp::{raw_tcp_pair, relay_raw_fds, UringRelayError};
#[cfg(all(target_os = "linux", feature = "io-uring"))]
pub use imp::{relay_tcp_io_uring, relay_tcp_io_uring_with_config, relay_tcp_io_uring_with_stats};

#[cfg(test)]
mod tests {
    use super::{io_uring_compiled, parse_splice_enabled, IoUringMode};

    /// 未设置/非法开关值 ⇒ Off；大小写与空白不敏感；require 走严格分支。
    ///
    /// 这个测试不依赖 Linux/feature，任何平台默认构建都会跑。
    #[test]
    fn mode_parse() {
        for s in ["0", "off", "false", "no", "epoll", "nonsense", ""] {
            assert_eq!(IoUringMode::parse(s), IoUringMode::Off, "{s:?}");
        }
        for s in ["1", "on", "true", "yes", "auto", " AUTO "] {
            assert_eq!(IoUringMode::parse(s), IoUringMode::Auto, "{s:?}");
        }
        for s in ["require", "REQUIRED", "strict", "force"] {
            assert_eq!(IoUringMode::parse(s), IoUringMode::Require, "{s:?}");
        }
        assert!(!IoUringMode::Off.is_enabled());
        assert!(IoUringMode::Auto.is_enabled());
        assert!(IoUringMode::Require.is_enabled());
    }

    /// `NFRP_IO_URING_SPLICE`：未设置默认关闭（保持旧行为）；仅显式开启值
    /// （与 `IoUringMode` 的 enabled 集合同口径）才尝试 SPLICE；未知值关闭。
    #[test]
    fn splice_env_parse() {
        for s in [
            "0",
            "off",
            "OFF",
            "false",
            "no",
            "disable",
            "disabled",
            "buffered",
            "rw",
            "readwrite",
            "read_write",
            "READ-WRITE",
            " off ",
            "nonsense",
            "",
        ] {
            assert!(!parse_splice_enabled(s), "{s:?}");
        }
        for s in [
            "1", "on", "ON", "true", "yes", "auto", " AUTO ", "require", "strict", "force",
        ] {
            assert!(parse_splice_enabled(s), "{s:?}");
        }
    }

    /// 默认构建（无 feature）必须报告“未编入 io_uring”，且开关默认是 Off。
    #[test]
    fn compiled_flag_and_default_off() {
        if cfg!(all(target_os = "linux", feature = "io-uring")) {
            assert!(io_uring_compiled());
        } else {
            assert!(!io_uring_compiled());
        }
        // 未设置 NFRP_IO_URING 时默认 Off（不在测试里改环境，避免与其它测试竞争）。
        if std::env::var_os("NFRP_IO_URING").is_none() {
            assert_eq!(IoUringMode::from_env(), IoUringMode::Off);
        }
    }
}

//! Windows 服务控制管理器（SCM）支持。
//!
//! 本模块只在 `cfg(windows)` 下编译；Linux / macOS 既不会编译它，也不会引入
//! `windows-sys`。它提供三块能力：
//!
//! 1. **安装 / 卸载 / 控制**：`install` / `uninstall` / `start_service` /
//!    `stop_service` / `pause_service` / `continue_service` / `query`。
//!    所有 SCM 调用都使用 `windows-sys` 的宽字符 API（`OpenSCManagerW`、
//!    `CreateServiceW`、`ControlService`、`QueryServiceStatusEx` ...），不经过
//!    命令行 shell；等待均为有界轮询（[`SERVICE_WAIT_TIMEOUT`]）。
//! 2. **作为服务运行**：[`run_service`] 在**服务主线程**调用
//!    `StartServiceCtrlDispatcherW`，由 SCM 回调 `ServiceMain`；随后用
//!    `RegisterServiceCtrlHandlerExW` 注册控制处理器，把应用 future 派生到
//!    调用方传入的 Tokio 运行时，并正确上报 START_PENDING → RUNNING →
//!    STOP_PENDING → STOPPED、PAUSED / RUNNING。
//! 3. **进程级协调**：[`shutdown_requested`]（可被 `common::util::shutdown_signal`
//!    合并，SCM STOP/SHUTDOWN 因而能触发 server / client 既有优雅退出路径）、
//!    [`is_paused`]、[`wait_while_paused`]。
//!
//! # 调用契约（`run_service`）
//!
//! * 在服务进程的入口（`#[tokio::main]` 的 async `main` 内）调用，且运行时必须是
//!   **多线程**（`#[tokio::main]` 默认即 `multi_thread`）。它捕获
//!   `Handle::current()` 后在调用线程上执行 `StartServiceCtrlDispatcherW`，并
//!   通过 `tokio::task::block_in_place` 把该 worker 转为阻塞线程（Tokio 会把
//!   同 worker 上其它任务迁走），因此应用 future 仍能继续推进。
//! * `current_thread` 运行时无法同时阻塞主线程并驱动 future，会返回明确的错误；
//!   在完全没有 Tokio 上下文时，本函数会自建一个多线程运行时并把 `run()` 派生
//!   到它上面。
//! * `run()` 返回的 future 是服务主体：**它不返回，服务就保持 RUNNING**。
//!   收到 SCM STOP / SHUTDOWN 时，本模块置位全局 [`shutdown_requested`]、
//!   上报 STOP_PENDING，然后最多等待 [`SERVICE_STOP_GRACE`]（OS 关机时用更短的
//!   [`SERVICE_SHUTDOWN_GRACE`]，避免超过 `WaitToKillServiceTimeout`）让 future
//!   自行完成优雅退出；超时才 abort 该 future。正常停止依赖 `run()` 自己 select
//!   `util::shutdown_signal()`（Windows 下已包含 SCM 停止信号）并返回 `Ok(())`。
//!   **不会**在 future 仍重试网络错误时无端终止它：只有显式 STOP/SHUTDOWN 或
//!   应用自己返回才会结束。
//! * 应用返回 `Err(e)` → 上报 `STOPPED`（`dwWin32ExitCode =
//!   ERROR_SERVICE_SPECIFIC_ERROR`，`dwServiceSpecificExitCode =
//!   SERVICE_EXIT_CODE_APP_ERROR`），`run_service` 返回 `Err`；panic → 退出码
//!   [`SERVICE_EXIT_CODE_APP_PANIC`]；停止宽限期耗尽 → 退出码
//!   [`SERVICE_EXIT_CODE_SHUTDOWN_TIMEOUT`]（`run_service` 返回 `Ok`）。
//!   release profile 是 `panic = "abort"`：release 下 panic 直接终止进程，
//!   `catch_unwind` 捕获不到，上面的 panic 退出码只在 unwind 构建（dev/test）生效。
//! * **RUNNING 不等于配置已加载/监听已绑定**：dispatcher 启动并派生应用 future 后
//!   立即上报 RUNNING；应用可能随即失败并转入 STOPPED（退出码 1）。`start_service`
//!   观察到 RUNNING 后会再等 300ms 复核（捕获“启动后立刻退出”），但不是完整就绪
//!   探针。日志/错误应以 `service status` 与退出码为准。
//! * 一个进程只支持一个 SCM 服务（`SERVICE_WIN32_OWN_PROCESS`）。
//!
//! # 暂停语义
//!
//! 收到 `SERVICE_CONTROL_PAUSE` 时置位全局暂停标志并**立即**上报 `PAUSED`
//! （不经过 PAUSE_PENDING）；`CONTINUE` 清除标志并上报 `RUNNING`。本模块只提供
//! 协作式门闩，不代替应用暂停隧道：应用循环调用 [`wait_while_paused`] 或轮询
//! [`is_paused`]；[`wait_while_paused`] 在恢复**或**收到停止请求时返回（STOP /
//! SHUTDOWN 会同时清除暂停标志），避免停服务时卡在暂停等待里。
//!
//! `INTERROGATE` 按当前状态应答；`PARAMCHANGE` 只确认并记录日志（不重读配置，
//! 应用层热重载由 server/client 自己负责）；其它未支持的控制码返回
//! `ERROR_CALL_NOT_IMPLEMENTED`。
//!
//! # 安装与 ACL（保守、最小权限）
//!
//! 服务以 `NT AUTHORITY\NetworkService`（`*S-1-5-20`）身份运行，密码为 NULL。
//! `install` 的顺序是：校验 → **先以 `SC_MANAGER_CREATE_SERVICE` 打开 SCM**
//! （非管理员会在这里失败，此时**不动任何 ACL**）→ [`ensure_service_file_access`]
//! → `CreateServiceW` → `ChangeServiceConfig2W` 写描述。
//!
//! `ensure_service_file_access` 只做**安全的最小增量修改**，绝不删除 DENY ACE、
//! 不改继承、不改父目录 ACL：
//!
//! * 先只读检查配置文件、可执行文件以及它们所有祖先目录的 DACL（含继承 ACE）。
//!   若存在可能阻止 NETWORK SERVICE 的 DENY ACE（受托方为 S-1-5-20 /
//!   S-1-1-0 Everyone / S-1-5-11 Authenticated Users / S-1-5-32-545 Users /
//!   S-1-5-6 SERVICE，且掩码与所需权限有交集），则**取消安装**并说明路径、
//!   SID、掩码与手工处理建议，不修改任何 ACL。所需权限按完整的
//!   `GENERIC_READ` 映射检查：配置 = `FILE_GENERIC_READ`（含 READ_CONTROL /
//!   SYNCHRONIZE / READ_EA），可执行文件 = `FILE_GENERIC_READ |
//!   FILE_GENERIC_EXECUTE`，祖先遍历 = `FILE_TRAVERSE`。标准 ACE 与 object ACE
//!   （按 Flags 计算可选 GUID 后的 SID 偏移）都解析；无法读取 ACL 或遇到不
//!   认识的 ACE 类型同样取消。
//! * 祖先目录只读检查：若某祖先有覆盖“遍历”的 DENY 就取消（不修改父目录）。
//!   没有 ALLOW 时依赖 NETWORK SERVICE 默认的 `SeChangeNotifyPrivilege`
//!   （绕过遍历检查）——这也是 `C:\Users\<用户>` 这类目录下配置能工作的前提。
//! * 只有确认没有阻断性 DENY 后，才对**文件本身**补一条最小 ALLOW：
//!   `icacls <config> /grant "*S-1-5-20:(R)"`、`icacls <exe> /grant
//!   "*S-1-5-20:(RX)"`；写入后重新读取 DACL 复核 NETWORK SERVICE 的 ALLOW
//!   确实覆盖上述完整所需权限。已覆盖时跳过，因此幂等。不授予写权限、
//!   不递归（无 `/T`）。
//! * `icacls.exe` 通过 `std::process::Command` 逐个 argv 传入（无 shell 引号
//!   问题），隐藏控制台窗口。任何一步失败都返回以 `已取消 service install：`
//!   开头的错误，且不会创建服务。
//!
//! 已知边界：ACL 检查不评估完整性标签（Mandatory Label）、条件 ACE 等高级语义；
//! 遇到未知 ACE 类型会保守取消。DENY 的受托方只按上述 5 个 SID 精确匹配；
//! 其它组（如 Administrators）的 DENY 一般不适用于 NETWORK SERVICE。若这些
//! 高级场景下仍读不到文件，需要管理员手工调整 ACL（`icacls`）。
//!
//! # 测试钩子
//!
//! [`__test_reset_globals`]、[`__test_trigger_shutdown`]、[`__test_set_paused`]
//! 供集成测试驱动进程级状态（集成测试二进制里库不是 `cfg(test)` 编译，故不能
//! 用 `#[cfg(test)]`）。全局状态在进程内共享，测试请串行使用。

use std::any::Any;
use std::ffi::c_void;
use std::fmt;
use std::future::Future;
use std::io;
use std::mem::size_of;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::{Command, Stdio};
use std::str::FromStr;
use std::sync::atomic::{AtomicPtr, Ordering};
use std::sync::{Condvar, Mutex, MutexGuard, OnceLock};
use std::time::{Duration, Instant};

use anyhow::{anyhow, bail, Context, Result};
use futures::FutureExt;
use tokio::sync::watch;

use windows_sys::core::PWSTR;
use windows_sys::Win32::Foundation::{
    LocalFree, ERROR_ACCESS_DENIED, ERROR_CALL_NOT_IMPLEMENTED,
    ERROR_FAILED_SERVICE_CONTROLLER_CONNECT, ERROR_INVALID_NAME, ERROR_INVALID_SERVICE_CONTROL,
    ERROR_SERVICE_ALREADY_RUNNING, ERROR_SERVICE_CANNOT_ACCEPT_CTRL, ERROR_SERVICE_DISABLED,
    ERROR_SERVICE_DOES_NOT_EXIST, ERROR_SERVICE_EXISTS, ERROR_SERVICE_MARKED_FOR_DELETE,
    ERROR_SERVICE_NOT_ACTIVE, ERROR_SERVICE_SPECIFIC_ERROR, GENERIC_ALL, GENERIC_EXECUTE,
    GENERIC_READ, GENERIC_WRITE, NO_ERROR,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, GetNamedSecurityInfoW, SE_FILE_OBJECT,
};
use windows_sys::Win32::Security::{
    GetAce, ACCESS_ALLOWED_ACE, ACCESS_DENIED_ACE, ACE_HEADER, ACE_INHERITED_OBJECT_TYPE_PRESENT,
    ACE_OBJECT_TYPE_PRESENT, ACL, DACL_SECURITY_INFORMATION, INHERIT_ONLY_ACE,
    PSECURITY_DESCRIPTOR, PSID,
};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_ALL_ACCESS, FILE_GENERIC_EXECUTE, FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_TRAVERSE,
};
use windows_sys::Win32::System::Services::{
    ChangeServiceConfig2W, CloseServiceHandle, ControlService, CreateServiceW, DeleteService,
    OpenSCManagerW, OpenServiceW, QueryServiceStatusEx, RegisterServiceCtrlHandlerExW,
    SetServiceStatus, StartServiceCtrlDispatcherW, StartServiceW, SC_HANDLE, SC_MANAGER_CONNECT,
    SC_MANAGER_CREATE_SERVICE, SC_STATUS_PROCESS_INFO, SERVICE_ACCEPT_PARAMCHANGE,
    SERVICE_ACCEPT_PAUSE_CONTINUE, SERVICE_ACCEPT_SHUTDOWN, SERVICE_ACCEPT_STOP,
    SERVICE_ALL_ACCESS, SERVICE_AUTO_START, SERVICE_CONFIG_DESCRIPTION, SERVICE_CONTINUE_PENDING,
    SERVICE_CONTROL_CONTINUE, SERVICE_CONTROL_INTERROGATE, SERVICE_CONTROL_PARAMCHANGE,
    SERVICE_CONTROL_PAUSE, SERVICE_CONTROL_SHUTDOWN, SERVICE_CONTROL_STOP, SERVICE_DEMAND_START,
    SERVICE_DESCRIPTIONW, SERVICE_DISABLED, SERVICE_ERROR_NORMAL, SERVICE_PAUSED,
    SERVICE_PAUSE_CONTINUE, SERVICE_PAUSE_PENDING, SERVICE_QUERY_STATUS, SERVICE_RUNNING,
    SERVICE_START, SERVICE_START_PENDING, SERVICE_STATUS, SERVICE_STATUS_HANDLE,
    SERVICE_STATUS_PROCESS, SERVICE_STOP, SERVICE_STOPPED, SERVICE_STOP_PENDING,
    SERVICE_TABLE_ENTRYW, SERVICE_WIN32_OWN_PROCESS,
};
use windows_sys::Win32::System::SystemServices::{
    ACCESS_ALLOWED_ACE_TYPE, ACCESS_ALLOWED_OBJECT_ACE_TYPE, ACCESS_DENIED_ACE_TYPE,
    ACCESS_DENIED_OBJECT_ACE_TYPE,
};
use windows_sys::Win32::System::Threading::CREATE_NO_WINDOW;

use std::os::windows::process::CommandExt;

/// 服务运行账户：内置 NetworkService（`*S-1-5-20`）。
pub const NETWORK_SERVICE_ACCOUNT: &str = r"NT AUTHORITY\NetworkService";

/// 控制/查询 SCM 时单次等待的上限（启动、停止、暂停、卸载）。
pub const SERVICE_WAIT_TIMEOUT: Duration = Duration::from_secs(30);

/// 收到 STOP / SHUTDOWN 后等待应用 future 自行优雅退出的宽限期；超时则 abort
/// future 并上报 STOPPED（退出码 [`SERVICE_EXIT_CODE_SHUTDOWN_TIMEOUT`]）。
pub const SERVICE_STOP_GRACE: Duration = Duration::from_secs(10);

/// `SERVICE_CONTROL_SHUTDOWN`（系统关机）时等待应用退出的上限。
///
/// 默认 `WaitToKillServiceTimeout` 常见为 5 秒；若仍用 10 秒，Windows 可能在
/// 我们 abort 并上报 STOPPED 之前就终止进程。取 4 秒留出上报时间；普通
/// `service stop` 仍用 [`SERVICE_STOP_GRACE`]。
pub const SERVICE_SHUTDOWN_GRACE: Duration = Duration::from_secs(4);

/// 应用 future 返回 `Err` 时写入 `dwServiceSpecificExitCode` 的值。
pub const SERVICE_EXIT_CODE_APP_ERROR: u32 = 1;
/// 应用 future panic 时写入 `dwServiceSpecificExitCode` 的值。
///
/// 注意：release profile 配置了 `panic = "abort"`，此时 panic 会直接终止进程，
/// `catch_unwind` 捕获不到，SCM 只能看到进程异常退出（本退出码仅在 unwind
/// 构建，例如 dev/test profile 中生效）。
pub const SERVICE_EXIT_CODE_APP_PANIC: u32 = 2;
/// 停止宽限期耗尽、被迫 abort 应用 future 时的 `dwServiceSpecificExitCode`。
pub const SERVICE_EXIT_CODE_SHUTDOWN_TIMEOUT: u32 = 3;

/// Windows 服务名的最大长度（UTF-16 码元，不含结尾 NUL）。
pub const MAX_SERVICE_NAME_LEN: usize = 256;
/// 显示名称最大长度。
pub const MAX_DISPLAY_NAME_LEN: usize = 256;
/// 服务描述最大长度。
pub const MAX_DESCRIPTION_LEN: usize = 32_767;

const SERVICE_POLL_INTERVAL: Duration = Duration::from_millis(200);
const DELETE_WAIT_TIMEOUT: Duration = Duration::from_secs(5);
const START_WAIT_HINT_MS: u32 = 5_000;
/// 新服务上报 RUNNING 后的稳定复核窗口（`start_service` 用）。
const START_SETTLE: Duration = Duration::from_millis(300);

/// NetworkService 及其所属/适用的知名组（用于判断 DENY 是否可能影响它）。
const RELEVANT_TRUSTEE_SIDS: [&str; 5] = [
    "S-1-5-20",     // NT AUTHORITY\NETWORK SERVICE
    "S-1-1-0",      // Everyone
    "S-1-5-11",     // NT AUTHORITY\Authenticated Users
    "S-1-5-32-545", // BUILTIN\Users
    "S-1-5-6",      // NT AUTHORITY\SERVICE
];
const SID_NETWORK_SERVICE: &str = "S-1-5-20";
const ACL_GRANT_SID: &str = "*S-1-5-20";

/// 配置文件供 NETWORK SERVICE 读取所需的权限。
///
/// 必须与 `std::fs::File::open` / `GENERIC_READ` 的访问检查一致，即完整的
/// `FILE_GENERIC_READ`（READ_CONTROL + SYNCHRONIZE + FILE_READ_DATA +
/// FILE_READ_ATTRIBUTES + FILE_READ_EA），不能只查读数据/读属性——否则只挡
/// SYNCHRONIZE/READ_CONTROL 的 DENY 或只有窄 ALLOW 时会误判为可用。
const NEED_CONFIG: u32 = FILE_GENERIC_READ;
/// 可执行文件所需权限 = `GENERIC_READ` 的完整映射 + 执行。
const NEED_EXE: u32 = FILE_GENERIC_READ | FILE_GENERIC_EXECUTE;
/// 穿越祖先目录所需的最小权限。
const NEED_TRAVERSE: u32 = FILE_TRAVERSE;

// ===========================================================================
// 服务类型 / 启动类型
// ===========================================================================

/// 本产品可安装为 Windows 服务的两种角色；决定默认服务名、显示名与描述。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ServiceKind {
    /// `frpx-server`
    Server,
    /// `frpx-client`
    Client,
}

impl ServiceKind {
    /// 默认 SCM 服务名。
    pub const fn default_name(self) -> &'static str {
        match self {
            Self::Server => "frpx-server",
            Self::Client => "frpx-client",
        }
    }

    /// 服务管理器里显示的默认显示名。
    pub const fn default_display_name(self) -> &'static str {
        match self {
            Self::Server => "FrpX Server",
            Self::Client => "FrpX Client",
        }
    }

    /// 默认服务描述。
    pub const fn default_description(self) -> &'static str {
        match self {
            Self::Server => "FrpX server (frp-compatible reverse proxy server)",
            Self::Client => "FrpX client (frp-compatible reverse proxy client)",
        }
    }

    /// 解析 `server` / `client`（也接受 `frpx-server` / `frpx-client`，忽略大小写）。
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "server" | "frpx-server" => Some(Self::Server),
            "client" | "frpx-client" => Some(Self::Client),
            _ => None,
        }
    }
}

impl fmt::Display for ServiceKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Server => "server",
            Self::Client => "client",
        })
    }
}

impl FromStr for ServiceKind {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self> {
        Self::parse(s).ok_or_else(|| anyhow!("未知服务类型 {s:?}（可选：server / client）"))
    }
}

/// 服务启动类型（对应 SCM 的 `SERVICE_AUTO_START` / `SERVICE_DEMAND_START` /
/// `SERVICE_DISABLED`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum ServiceStartMode {
    /// 开机自动启动（默认）。
    #[default]
    Auto,
    /// 手动（按需）启动。
    Demand,
    /// 禁用。
    Disabled,
}

impl ServiceStartMode {
    /// 映射为 `CreateServiceW` 的 `dwStartType`。
    pub const fn as_scm(self) -> u32 {
        match self {
            Self::Auto => SERVICE_AUTO_START,
            Self::Demand => SERVICE_DEMAND_START,
            Self::Disabled => SERVICE_DISABLED,
        }
    }

    /// CLI / 日志用的稳定小写名称。
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Demand => "demand",
            Self::Disabled => "disabled",
        }
    }

    /// 解析 `auto`/`automatic`、`demand`/`manual`、`disabled`/`disable`（忽略大小写）。
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "auto" | "automatic" => Some(Self::Auto),
            "demand" | "manual" => Some(Self::Demand),
            "disabled" | "disable" => Some(Self::Disabled),
            _ => None,
        }
    }
}

impl fmt::Display for ServiceStartMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for ServiceStartMode {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self> {
        Self::parse(s)
            .ok_or_else(|| anyhow!("未知启动类型 {s:?}（可选：auto / demand / disabled）"))
    }
}

// ===========================================================================
// 状态 / 控制码映射（纯逻辑，可在无 SCM 的单元测试里覆盖）
// ===========================================================================

/// SCM 服务控制码。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ServiceControl {
    Stop,
    Pause,
    Continue,
    Interrogate,
    ParamChange,
    Shutdown,
    /// 其它/未知控制码（原样保留）。
    Other(u32),
}

impl ServiceControl {
    /// 从 SCM 的 `dwControl` 映射。
    pub fn from_scm(code: u32) -> Self {
        match code {
            SERVICE_CONTROL_STOP => Self::Stop,
            SERVICE_CONTROL_PAUSE => Self::Pause,
            SERVICE_CONTROL_CONTINUE => Self::Continue,
            SERVICE_CONTROL_INTERROGATE => Self::Interrogate,
            SERVICE_CONTROL_SHUTDOWN => Self::Shutdown,
            SERVICE_CONTROL_PARAMCHANGE => Self::ParamChange,
            other => Self::Other(other),
        }
    }

    /// 映射回 SCM 控制码。
    pub const fn scm_code(self) -> u32 {
        match self {
            Self::Stop => SERVICE_CONTROL_STOP,
            Self::Pause => SERVICE_CONTROL_PAUSE,
            Self::Continue => SERVICE_CONTROL_CONTINUE,
            Self::Interrogate => SERVICE_CONTROL_INTERROGATE,
            Self::Shutdown => SERVICE_CONTROL_SHUTDOWN,
            Self::ParamChange => SERVICE_CONTROL_PARAMCHANGE,
            Self::Other(code) => code,
        }
    }
}

/// SCM 服务状态（`SERVICE_STATUS_PROCESS.dwCurrentState` 的语义化映射）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ServiceState {
    Stopped,
    StartPending,
    StopPending,
    Running,
    ContinuePending,
    PausePending,
    Paused,
    /// 不认识的原始状态码（原样保留）。
    Unknown(u32),
}

impl ServiceState {
    /// 从 `dwCurrentState` 原始值映射。
    pub fn from_scm_state(raw: u32) -> Self {
        match raw {
            SERVICE_STOPPED => Self::Stopped,
            SERVICE_START_PENDING => Self::StartPending,
            SERVICE_STOP_PENDING => Self::StopPending,
            SERVICE_RUNNING => Self::Running,
            SERVICE_CONTINUE_PENDING => Self::ContinuePending,
            SERVICE_PAUSE_PENDING => Self::PausePending,
            SERVICE_PAUSED => Self::Paused,
            other => Self::Unknown(other),
        }
    }

    /// 映射回 SCM 原始状态码；[`Self::Unknown`] 没有对应常量，返回 `None`。
    pub fn scm_state(self) -> Option<u32> {
        match self {
            Self::Stopped => Some(SERVICE_STOPPED),
            Self::StartPending => Some(SERVICE_START_PENDING),
            Self::StopPending => Some(SERVICE_STOP_PENDING),
            Self::Running => Some(SERVICE_RUNNING),
            Self::ContinuePending => Some(SERVICE_CONTINUE_PENDING),
            Self::PausePending => Some(SERVICE_PAUSE_PENDING),
            Self::Paused => Some(SERVICE_PAUSED),
            Self::Unknown(_) => None,
        }
    }

    /// 稳定的机器可读小写名称。
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Stopped => "stopped",
            Self::StartPending => "start_pending",
            Self::StopPending => "stop_pending",
            Self::Running => "running",
            Self::ContinuePending => "continue_pending",
            Self::PausePending => "pause_pending",
            Self::Paused => "paused",
            Self::Unknown(_) => "unknown",
        }
    }

    /// 是否正在运行（不含暂停；暂停见 [`Self::is_paused`]）。
    pub const fn is_running(self) -> bool {
        matches!(self, Self::Running)
    }

    pub const fn is_paused(self) -> bool {
        matches!(self, Self::Paused)
    }

    /// 是否处于某个 `*_PENDING` 过渡态。
    pub const fn is_pending(self) -> bool {
        matches!(
            self,
            Self::StartPending | Self::StopPending | Self::ContinuePending | Self::PausePending
        )
    }

    pub const fn is_stopped(self) -> bool {
        matches!(self, Self::Stopped)
    }

    /// 是否是终态（SCM 语义下只有 STOPPED）。`Unknown` 不算终态。
    pub const fn is_terminal(self) -> bool {
        matches!(self, Self::Stopped)
    }

    /// 在此状态下向 SCM 上报的 `dwControlsAccepted` 位掩码。
    ///
    /// RUNNING / PAUSED 都接受 STOP | SHUTDOWN | PAUSE_CONTINUE | PARAMCHANGE；
    /// 过渡态与 STOPPED 不接受控制（0）。INTERROGATE 永远接受，不占位。
    pub const fn accepted_controls(self) -> u32 {
        match self {
            Self::Running | Self::Paused => {
                SERVICE_ACCEPT_STOP
                    | SERVICE_ACCEPT_SHUTDOWN
                    | SERVICE_ACCEPT_PAUSE_CONTINUE
                    | SERVICE_ACCEPT_PARAMCHANGE
            }
            _ => 0,
        }
    }

    /// `control` 在 `self` 状态下是否有效（与 `dwControlsAccepted` 的语义一致）。
    pub const fn accepts_control(self, control: ServiceControl) -> bool {
        match control {
            ServiceControl::Interrogate => true,
            ServiceControl::Stop | ServiceControl::Shutdown => {
                matches!(self, Self::Running | Self::Paused)
            }
            // Running/Paused 都上报 PAUSE_CONTINUE 位：PAUSE 只对 Running 有效
            // （Paused 下再 PAUSE 是无效的空操作），CONTINUE 在 Running 下是
            // 被接受的无害空操作（SCM 可能发），在 Paused 下恢复 RUNNING。
            ServiceControl::Pause => matches!(self, Self::Running),
            ServiceControl::Continue => matches!(self, Self::Running | Self::Paused),
            ServiceControl::ParamChange => matches!(self, Self::Running | Self::Paused),
            ServiceControl::Other(_) => false,
        }
    }

    /// 纯控制状态机：在 `self` 状态下接受 `control` 后要上报的状态。
    ///
    /// * STOP / SHUTDOWN：非 STOPPED → STOP_PENDING（STOPPED 保持 STOPPED）；
    /// * PAUSE：仅 RUNNING → PAUSED（本模块立即置位暂停标志，不经过 PENDING）；
    /// * CONTINUE：仅 PAUSED → RUNNING；
    /// * INTERROGATE / PARAMCHANGE / 其它：状态不变；
    /// * 不适用的控制（如 START_PENDING 下的 CONTINUE）保持原状态。
    pub const fn after_control(self, control: ServiceControl) -> Self {
        match control {
            ServiceControl::Stop | ServiceControl::Shutdown => match self {
                Self::Stopped => Self::Stopped,
                _ => Self::StopPending,
            },
            ServiceControl::Pause => match self {
                Self::Running => Self::Paused,
                _ => self,
            },
            ServiceControl::Continue => match self {
                Self::Paused => Self::Running,
                _ => self,
            },
            ServiceControl::Interrogate
            | ServiceControl::ParamChange
            | ServiceControl::Other(_) => self,
        }
    }
}

impl fmt::Display for ServiceState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// `QueryServiceStatusEx` 的结果（`state`、`pid`、`exit` 以及原始退出码）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ServiceStatus {
    /// 当前状态。
    pub state: ServiceState,
    /// 服务进程 PID；未运行时 SCM 返回 0。
    pub pid: u32,
    /// **有效**退出码：`win32_exit_code == ERROR_SERVICE_SPECIFIC_ERROR` 时取
    /// `service_exit_code`，否则取 `win32_exit_code`。
    pub exit_code: u32,
    /// `SERVICE_STATUS_PROCESS.dwWin32ExitCode` 原值。
    pub win32_exit_code: u32,
    /// `SERVICE_STATUS_PROCESS.dwServiceSpecificExitCode` 原值（本模块在应用
    /// 失败时写入 [`SERVICE_EXIT_CODE_APP_ERROR`] 等）。
    pub service_exit_code: u32,
    /// SCM 建议的等待提示（毫秒）。
    pub wait_hint_ms: u32,
}

impl ServiceStatus {
    /// 纯映射：从 `QueryServiceStatusEx` 的原始字段构造（供单测）。
    pub fn from_raw(
        raw_state: u32,
        pid: u32,
        win32_exit_code: u32,
        service_exit_code: u32,
        wait_hint_ms: u32,
    ) -> Self {
        let exit_code = if win32_exit_code == ERROR_SERVICE_SPECIFIC_ERROR {
            service_exit_code
        } else {
            win32_exit_code
        };
        Self {
            state: ServiceState::from_scm_state(raw_state),
            pid,
            exit_code,
            win32_exit_code,
            service_exit_code,
            wait_hint_ms,
        }
    }

    pub fn is_running(&self) -> bool {
        self.state.is_running()
    }

    pub fn is_terminal(&self) -> bool {
        self.state.is_terminal()
    }
}

impl fmt::Display for ServiceStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "state={}", self.state.as_str())?;
        if self.pid != 0 {
            write!(f, " pid={}", self.pid)?;
        }
        if self.state.is_terminal() {
            write!(f, " exit={}", self.exit_code)?;
        }
        Ok(())
    }
}

// ===========================================================================
// 名称 / 路径 / 命令行（纯函数）
// ===========================================================================

fn validate_string_common(
    what: &str,
    value: &str,
    max_utf16: usize,
    allow_controls_except_nul: bool,
) -> Result<()> {
    if value.is_empty() {
        bail!("{what}不合法：不能为空");
    }
    if value.encode_utf16().count() > max_utf16 {
        bail!("{what}不合法：不能超过 {max_utf16} 个字符");
    }
    if value.contains('\0') {
        bail!("{what}不合法：不能包含 NUL 字符");
    }
    if !allow_controls_except_nul && value.chars().any(|c| c.is_control()) {
        bail!("{what}不合法：不能包含控制字符（换行、制表符等）");
    }
    Ok(())
}

/// 校验 Windows 服务名。
///
/// 规则：1..=256 个 UTF-16 码元；不能包含 `/`、`\`、`"`、`%` 或控制字符；不能以
/// 空白或 `-` 开头、不能以空白结尾；不能是 `.` / `..`；中间允许空格（安装命令行
/// 会加引号，不会歧义）。
///
/// 这是 SCM 限制（禁止 `/`、`\`、最长 256）与我们的引用/安全约束的并集：
/// * 以 `-` 开头：ImagePath 用 `--name "<name>"` 传值，clap 会把 `-foo` 当选项，
///   服务能安装却永远无法启动；
/// * `%`：SCM 把 ImagePath 存为 `REG_EXPAND_SZ` 并在启动时展开 `%VAR%`，名字里
///   的 `%` 会被环境变量展开而破坏 `--name` 参数。
pub fn validate_service_name(name: &str) -> Result<()> {
    let invalid = |reason: &str| -> anyhow::Error {
        anyhow!(
            "服务名不合法：{name:?}：{reason}。Windows 服务名最长 {MAX_SERVICE_NAME_LEN} 个字符，\
             不能包含 /、\\、\" 或控制字符，且首尾不能是空白"
        )
    };
    if name.is_empty() {
        return Err(invalid("服务名不能为空"));
    }
    if name.encode_utf16().count() > MAX_SERVICE_NAME_LEN {
        return Err(invalid("服务名过长"));
    }
    if name.chars().any(|c| c.is_control()) {
        return Err(invalid("包含控制字符"));
    }
    if name.contains('/') || name.contains('\\') {
        return Err(invalid("包含 / 或 \\"));
    }
    if name.contains('"') {
        return Err(invalid("包含双引号"));
    }
    if name.contains('%') {
        return Err(invalid("包含 %（SCM 会对 ImagePath 做环境变量展开）"));
    }
    if name.trim() != name {
        return Err(invalid("首尾有空白"));
    }
    if name.starts_with('-') {
        return Err(invalid("不能以 - 开头（会被命令行解析当作选项）"));
    }
    if name == "." || name == ".." {
        return Err(invalid("不能是 . 或 .."));
    }
    Ok(())
}

/// 校验服务显示名（非空、≤256 个 UTF-16 码元、无控制字符）。
pub fn validate_display_name(display_name: &str) -> Result<()> {
    validate_string_common("显示名称", display_name, MAX_DISPLAY_NAME_LEN, false)
}

/// 校验服务描述（≤32767 个 UTF-16 码元、无 NUL；允许换行）。
pub fn validate_description(description: &str) -> Result<()> {
    validate_string_common("服务描述", description, MAX_DESCRIPTION_LEN, true)
}

/// 规范化配置文件路径：必须是已存在的**普通文件**；返回 `std::fs::canonicalize`
/// 的结果（Windows 上通常是 `\\?\C:\...` 的 verbatim 路径）。
pub fn canonicalize_config_path(path: &Path) -> Result<PathBuf> {
    if path.as_os_str().is_empty() {
        bail!("配置文件不存在：路径为空（请用 -c/--config 指定）");
    }
    let meta = std::fs::metadata(path).with_context(|| {
        format!(
            "配置文件不存在：{}（请检查 -c/--config；{}）",
            path.display(),
            io_error_text()
        )
    })?;
    if !meta.is_file() {
        bail!("配置文件不是普通文件：{}", path.display());
    }
    std::fs::canonicalize(path)
        .with_context(|| format!("无法规范化配置文件路径：{}", path.display()))
}

/// 构造服务的 `ImagePath`（`lpBinaryPathName`）：
/// `"<exe>" service run --name "<name>" --config "<config>"`。
///
/// 三处都总是加双引号，因此含空格路径/名称不会歧义。Windows 文件名不能包含 `"`；
/// 服务名已由 [`validate_service_name`] 禁止 `"`，配置路径来自 canonicalize 的
/// 真实文件路径，`current_exe()` 也是真实文件路径——都不会以 `\` 结尾，故无需
/// 额外的反斜杠转义。`CreateProcess` 不经过 shell，`&` / `%` 等不会被展开。
///
/// **注意 `%`**：SCM 把 ImagePath 存为 `REG_EXPAND_SZ`，启动时会对整条命令行做
/// `%VAR%` 环境变量展开（这不是 shell，而是 SCM 自身行为）。服务名已禁止 `%`；
/// 若 exe 或配置路径里出现成对的 `%...%`，请确认展开结果仍正确，或避免在路径里
/// 使用 `%`。
pub fn build_service_command_line(executable: &Path, name: &str, config_path: &Path) -> String {
    format!(
        "\"{}\" service run --name \"{}\" --config \"{}\"",
        executable.display(),
        name,
        config_path.display()
    )
}

/// 安装参数：由角色 + 配置文件路径（以及当前可执行文件）构造，可覆盖名称、显示名、
/// 描述与启动类型。字段私有，保证通过构造函数/校验保持不变量。
#[derive(Debug, Clone)]
pub struct InstallSpec {
    kind: ServiceKind,
    name: String,
    display_name: String,
    description: String,
    start_mode: ServiceStartMode,
    config_path: PathBuf,
    executable: PathBuf,
}

impl InstallSpec {
    /// 以 `current_exe()` 为服务程序、规范化 `config_path`（必须已存在的普通文件）
    /// 并填入该角色的默认服务名/显示名/描述；启动类型默认 [`ServiceStartMode::Auto`]。
    pub fn new(kind: ServiceKind, config_path: impl AsRef<Path>) -> Result<Self> {
        let config_path = canonicalize_config_path(config_path.as_ref())?;
        let executable =
            std::env::current_exe().context("无法获取当前可执行文件路径 current_exe()")?;
        Ok(Self {
            kind,
            name: kind.default_name().to_owned(),
            display_name: kind.default_display_name().to_owned(),
            description: kind.default_description().to_owned(),
            start_mode: ServiceStartMode::Auto,
            config_path,
            executable,
        })
    }

    /// 设置服务名（校验失败返回 `Err`）。
    pub fn with_name(mut self, name: impl Into<String>) -> Result<Self> {
        self.set_name(name)?;
        Ok(self)
    }

    /// 替换可执行文件路径（主要用于测试：指向临时复制的 exe；也会原样写入
    /// `ImagePath`）。安装前仍会校验它是已存在的普通文件。
    pub fn with_executable(mut self, executable: impl AsRef<Path>) -> Self {
        self.executable = executable.as_ref().to_path_buf();
        self
    }

    pub fn with_display_name(mut self, display_name: impl Into<String>) -> Self {
        self.display_name = display_name.into();
        self
    }

    pub fn with_description(mut self, description: impl Into<String>) -> Self {
        self.description = description.into();
        self
    }

    pub fn with_start_mode(mut self, start_mode: ServiceStartMode) -> Self {
        self.start_mode = start_mode;
        self
    }

    pub fn set_name(&mut self, name: impl Into<String>) -> Result<()> {
        let name = name.into();
        validate_service_name(&name)?;
        self.name = name;
        Ok(())
    }

    pub fn set_executable(&mut self, executable: impl AsRef<Path>) -> &mut Self {
        self.executable = executable.as_ref().to_path_buf();
        self
    }

    pub fn set_display_name(&mut self, display_name: impl Into<String>) -> &mut Self {
        self.display_name = display_name.into();
        self
    }

    pub fn set_description(&mut self, description: impl Into<String>) -> &mut Self {
        self.description = description.into();
        self
    }

    pub fn set_start_mode(&mut self, start_mode: ServiceStartMode) -> &mut Self {
        self.start_mode = start_mode;
        self
    }

    pub fn kind(&self) -> ServiceKind {
        self.kind
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn display_name(&self) -> &str {
        &self.display_name
    }

    pub fn description(&self) -> &str {
        &self.description
    }

    pub fn start_mode(&self) -> ServiceStartMode {
        self.start_mode
    }

    /// 规范化后的配置文件路径（`\\?\...` verbatim 形式）。
    pub fn config_path(&self) -> &Path {
        &self.config_path
    }

    /// 服务可执行文件路径（默认 `current_exe()`）。
    pub fn executable(&self) -> &Path {
        &self.executable
    }

    /// 要写入 SCM 的 `lpBinaryPathName`。
    pub fn command_line(&self) -> String {
        build_service_command_line(&self.executable, &self.name, &self.config_path)
    }

    /// 校验当前所有字段（服务名、显示名、描述；配置文件与可执行文件仍存在且是
    /// 普通文件）。`install` 第一步会调用它。
    pub fn validate(&self) -> Result<()> {
        validate_service_name(&self.name)?;
        validate_display_name(&self.display_name)?;
        validate_description(&self.description)?;
        if !self.config_path.is_file() {
            bail!(
                "配置文件不存在或不是普通文件：{}",
                self.config_path.display()
            );
        }
        if !self.executable.is_file() {
            bail!(
                "可执行文件不存在或不是普通文件：{}",
                self.executable.display()
            );
        }
        Ok(())
    }
}

// ===========================================================================
// ACL 检查 / 最小增量授权（保守策略）
// ===========================================================================

/// [`plan_service_file_access`] 的结果：需要检查/授权的文件与祖先目录（只读检查）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceAclPlan {
    /// 配置文件（已去掉 `\\?\` 前缀）。
    pub config_file: PathBuf,
    /// 可执行文件（已去掉 `\\?\` 前缀；解析符号链接后的真实路径）。
    pub executable: PathBuf,
    /// 两者的全部祖先目录（去重，从叶子到根，含盘符/共享根）。
    pub ancestor_dirs: Vec<PathBuf>,
}

/// 去掉 `\\?\` 前缀（仅盘符路径 `\\?\C:\...` 与 `\\?\UNC\...`），便于 `icacls`
/// 输出和祖先路径计算；其余路径原样返回。
fn strip_verbatim_prefix(path: &Path) -> PathBuf {
    let s = path.as_os_str().to_string_lossy();
    if let Some(rest) = s.strip_prefix(r"\\?\UNC\") {
        return PathBuf::from(format!(r"\\{rest}"));
    }
    if let Some(rest) = s.strip_prefix(r"\\?\") {
        let b = rest.as_bytes();
        if b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && b[2] == b'\\' {
            return PathBuf::from(rest);
        }
    }
    path.to_path_buf()
}

/// 返回 `path` 的所有祖先目录（从直接父目录到盘符/共享根；不含 `path` 自身）。
fn ancestor_dirs(path: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut cur = path.parent();
    while let Some(dir) = cur {
        if dir.as_os_str().is_empty() {
            break;
        }
        out.push(dir.to_path_buf());
        match dir.parent() {
            Some(parent) if parent != dir && !parent.as_os_str().is_empty() => cur = Some(parent),
            _ => break,
        }
    }
    out
}

/// 计算 ACL 检查计划（纯路径逻辑，不访问 SCM、不修改 ACL；会确认文件存在）。
pub fn plan_service_file_access(spec: &InstallSpec) -> Result<ServiceAclPlan> {
    if !spec.config_path.is_file() {
        bail!(
            "配置文件不存在或不是普通文件：{}",
            spec.config_path.display()
        );
    }
    if !spec.executable.is_file() {
        bail!(
            "可执行文件不存在或不是普通文件：{}",
            spec.executable.display()
        );
    }
    let config_file = strip_verbatim_prefix(&spec.config_path);
    // 实际被 CreateProcess 打开的可执行文件：解析符号链接后的真实目标。
    let canonical_exe = std::fs::canonicalize(&spec.executable)
        .map(|p| strip_verbatim_prefix(&p))
        .unwrap_or_else(|_| strip_verbatim_prefix(&spec.executable));
    // 同时考虑 ImagePath 里写的路径本身的祖先（符号链接场景）。
    let listed_exe = strip_verbatim_prefix(&spec.executable);

    let mut ancestor_dirs_out: Vec<PathBuf> = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for file in [&config_file, &listed_exe, &canonical_exe] {
        for dir in ancestor_dirs(file) {
            if seen.insert(dir.clone()) {
                ancestor_dirs_out.push(dir);
            }
        }
    }
    Ok(ServiceAclPlan {
        config_file,
        executable: canonical_exe,
        ancestor_dirs: ancestor_dirs_out,
    })
}

/// 一个路径的 DACL 检查结果（仅关注可能影响 NETWORK SERVICE 的 ACE）。
#[derive(Debug, Default)]
struct AclEvaluation {
    /// 可能阻断所需权限的 DENY ACE 描述。
    denies: Vec<String>,
    /// 是否存在覆盖所需权限、受托方恰为 NetworkService 的 ALLOW ACE。
    network_service_allow: bool,
    /// 是否存在覆盖所需权限、受托方为任一相关 SID 的 ALLOW ACE。
    relevant_allow: bool,
}

struct SecurityDescriptorGuard(PSECURITY_DESCRIPTOR);

impl Drop for SecurityDescriptorGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                let _ = LocalFree(self.0 as _);
            }
        }
    }
}

fn wide_ptr_to_string(p: *const u16) -> String {
    if p.is_null() {
        return String::new();
    }
    unsafe {
        let mut len = 0usize;
        while *p.add(len) != 0 {
            len += 1;
        }
        String::from_utf16_lossy(std::slice::from_raw_parts(p, len))
    }
}

fn sid_to_string(sid: PSID) -> Result<String> {
    let mut out: PWSTR = std::ptr::null_mut();
    let ok = unsafe { ConvertSidToStringSidW(sid, &mut out) };
    if ok == 0 {
        bail!("ConvertSidToStringSidW 失败（{}）", last_error_text());
    }
    let s = wide_ptr_to_string(out);
    unsafe {
        let _ = LocalFree(out as _);
    }
    Ok(s)
}

/// 展开 generic 访问位（ACE 掩码里可能仍是 GENERIC_*，而不是具体文件权限）。
fn expand_generic_mask(mask: u32) -> u32 {
    let mut m = mask;
    if mask & GENERIC_ALL != 0 {
        m |= FILE_ALL_ACCESS;
    }
    if mask & GENERIC_READ != 0 {
        m |= FILE_GENERIC_READ;
    }
    if mask & GENERIC_EXECUTE != 0 {
        m |= FILE_GENERIC_EXECUTE;
    }
    // GENERIC_WRITE 也映射到 FILE_GENERIC_WRITE（含 SYNCHRONIZE / READ_CONTROL），
    // 因此一个用 GENERIC_WRITE 的 DENY 同样可能与 GENERIC_READ 的请求重叠。
    if mask & GENERIC_WRITE != 0 {
        m |= FILE_GENERIC_WRITE;
    }
    m
}

fn mask_covers(mask: u32, required: u32) -> bool {
    (expand_generic_mask(mask) & required) == required
}

fn mask_blocks(mask: u32, required: u32) -> bool {
    (expand_generic_mask(mask) & required) != 0
}

fn describe_deny(sid: &str, mask: u32, required: u32) -> String {
    let sid_name = if sid == SID_NETWORK_SERVICE {
        "NT AUTHORITY\\NETWORK SERVICE (S-1-5-20)"
    } else {
        sid
    };
    format!("{sid_name} mask=0x{mask:08X}，所需权限=0x{required:08X}")
}

/// 只读检查一个路径的 DACL：识别相关受托方的 DENY 与覆盖所需权限的 ALLOW。
///
/// `GetNamedSecurityInfoW` 返回的 DACL 同时包含显式与继承 ACE；逐条按 ACE 类型
/// 解析 SID 与掩码。遇到不支持的 ACE 类型返回 `Err`（调用方据此取消安装）。
fn evaluate_path_acl(path: &Path, required: u32) -> Result<AclEvaluation> {
    let wide = path_to_wide(path);
    let mut dacl: *mut ACL = std::ptr::null_mut();
    let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    let err = unsafe {
        GetNamedSecurityInfoW(
            wide.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut dacl,
            std::ptr::null_mut(),
            &mut sd,
        )
    };
    if err != NO_ERROR {
        bail!(
            "GetNamedSecurityInfoW 失败：{}（错误码 {err}）",
            os_error_text(err)
        );
    }
    let _guard = SecurityDescriptorGuard(sd);
    let mut eval = AclEvaluation::default();
    if dacl.is_null() {
        // NULL DACL = 所有人完全访问：不存在 DENY，视为已有 ALLOW。
        eval.relevant_allow = true;
        eval.network_service_allow = true;
        return Ok(eval);
    }
    let ace_count = unsafe { (*dacl).AceCount };
    for i in 0..ace_count {
        let mut ace_ptr: *mut c_void = std::ptr::null_mut();
        if unsafe { GetAce(dacl as *const ACL, i as u32, &mut ace_ptr) } == 0 || ace_ptr.is_null() {
            bail!("GetAce 失败（ACE 索引 {i}，{}）", last_error_text());
        }
        let header = unsafe { *(ace_ptr as *const ACE_HEADER) };
        // INHERIT_ONLY 的 ACE 只继承给子对象，不作用于当前对象本身（例如目录上
        // 的 (OI)(CI)(IO) 允许不表示目录自身可遍历，文件上的 IO allow 也不能
        // 让 NetworkService 读到文件）。忽略它们，避免把仅继承的 ALLOW 当成有效。
        if header.AceFlags as u32 & INHERIT_ONLY_ACE != 0 {
            continue;
        }
        let (is_allow, mask, sid_ptr): (bool, u32, PSID) = match header.AceType as u32 {
            ACCESS_ALLOWED_ACE_TYPE => {
                let ace = unsafe { &*(ace_ptr as *const ACCESS_ALLOWED_ACE) };
                (true, ace.Mask, unsafe {
                    (ace_ptr as *const u8).add(8) as PSID
                })
            }
            ACCESS_DENIED_ACE_TYPE => {
                let ace = unsafe { &*(ace_ptr as *const ACCESS_DENIED_ACE) };
                (false, ace.Mask, unsafe {
                    (ace_ptr as *const u8).add(8) as PSID
                })
            }
            ACCESS_ALLOWED_OBJECT_ACE_TYPE | ACCESS_DENIED_OBJECT_ACE_TYPE => {
                // ACCESS_*_OBJECT_ACE：Header(4) + Mask(4) + Flags(4)，随后是
                // **可选**的 ObjectType GUID（ACE_OBJECT_TYPE_PRESENT）与
                // InheritedObjectType GUID（ACE_INHERITED_OBJECT_TYPE_PRESENT），
                // 再往后才是 SID。不能假设两个 GUID 都存在（固定 +44 是错的）。
                let mask = unsafe { (ace_ptr as *const u8).add(4).cast::<u32>().read_unaligned() };
                let flags = unsafe { (ace_ptr as *const u8).add(8).cast::<u32>().read_unaligned() };
                let mut sid_offset = 12usize;
                if flags & ACE_OBJECT_TYPE_PRESENT != 0 {
                    sid_offset += 16;
                }
                if flags & ACE_INHERITED_OBJECT_TYPE_PRESENT != 0 {
                    sid_offset += 16;
                }
                let is_allow = header.AceType as u32 == ACCESS_ALLOWED_OBJECT_ACE_TYPE;
                (is_allow, mask, unsafe {
                    (ace_ptr as *const u8).add(sid_offset) as PSID
                })
            }
            other => {
                bail!(
                    "ACL 中存在暂不支持的 ACE 类型 {other}（ACE 索引 {i}），无法确认是否影响 NETWORK SERVICE"
                );
            }
        };
        let sid = sid_to_string(sid_ptr)?;
        if !RELEVANT_TRUSTEE_SIDS.contains(&sid.as_str()) {
            continue;
        }
        if is_allow {
            if mask_covers(mask, required) {
                eval.relevant_allow = true;
                if sid == SID_NETWORK_SERVICE {
                    eval.network_service_allow = true;
                }
            }
        } else if mask_blocks(mask, required) {
            eval.denies.push(describe_deny(&sid, mask, required));
        }
    }
    Ok(eval)
}

fn cancel_install(reason: impl fmt::Display) -> anyhow::Error {
    anyhow!("已取消 service install：{reason}")
}

fn short_detail(s: &str, max_chars: usize) -> String {
    let mut out: String = s.chars().take(max_chars).collect();
    if s.chars().count() > max_chars {
        out.push('…');
    }
    out
}

fn icacls_exe_path() -> PathBuf {
    let root = std::env::var_os("SystemRoot")
        .or_else(|| std::env::var_os("windir"))
        .unwrap_or_else(|| "C:\\Windows".into());
    PathBuf::from(root).join("System32").join("icacls.exe")
}

/// 只调用 `icacls <path> /grant "*S-1-5-20:<rights>"` 追加最小 ALLOW ACE。
fn icacls_grant(path: &Path, rights: &str) -> Result<()> {
    let exe = icacls_exe_path();
    if !exe.is_file() {
        bail!("找不到 icacls.exe（{}）", exe.display());
    }
    let mut cmd = Command::new(&exe);
    cmd.arg(path);
    cmd.arg("/grant");
    cmd.arg(format!("{ACL_GRANT_SID}:{rights}"));
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    cmd.creation_flags(CREATE_NO_WINDOW);
    let output = cmd
        .output()
        .with_context(|| format!("无法启动 icacls.exe（{}）", exe.display()))?;
    if !output.status.success() {
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        let detail = short_detail(format!("{} {}", stdout.trim(), stderr.trim()).trim(), 500);
        bail!(
            "icacls /grant 失败（退出码 {}）：{detail}",
            output.status.code().unwrap_or(-1)
        );
    }
    Ok(())
}

/// 读取 DACL 并校验不存在阻断性 DENY；返回检查结果。
fn inspect_or_cancel(
    path: &Path,
    required: u32,
    role: &str,
    access_desc: &str,
) -> Result<AclEvaluation> {
    let eval = evaluate_path_acl(path, required).map_err(|e| {
        cancel_install(format!(
            "无法检查{role} {} 的 ACL：{e}。未修改任何 ACL；请检查路径权限后重试。",
            path.display()
        ))
    })?;
    if !eval.denies.is_empty() {
        return Err(cancel_install(format!(
            "{role} {} 存在可能阻止 NETWORK SERVICE {access_desc} 的 DENY ACE（{}）。未修改任何 ACL；请按上面列出的受托方 SID 手动移除或调整该 DENY ACE 后重试（DENY 若继承自祖先目录，需在来源对象上处理；仅对子对象执行 /remove:d 往往无效；显式 ACE 可用管理员 icacls \"{}\" /remove:d \"<上面的 SID>\"）。",
            path.display(),
            eval.denies.join("；"),
            path.display()
        )));
    }
    Ok(eval)
}

/// 确保 NETWORK SERVICE 能够读取配置文件和可执行文件（以及穿越其祖先目录）。
///
/// 保守的最小增量策略，详见模块文档：
/// 1. **只读检查**配置、exe 及其祖先目录的 DACL（含继承 ACE）；有阻断性 DENY、
///    无法读 ACL、或不认识的 ACE 类型 → 返回 `已取消 service install：...`，
///    **不修改任何 ACL**（父目录和继承关系也从不动）。
/// 2. 只有在全部检查通过后，才对文件本身补 `*S-1-5-20` 的 `(R)` / `(RX)`
///    ALLOW（已覆盖则跳过），写完重新读 DACL 复核。不删 DENY、不改继承、
///    不写父目录、不递归、不授予写权限。
///
/// 本函数不打开 SCM（便于非管理员在自有临时文件上测试）；`install` 会在调用它
/// 之前先以 `SC_MANAGER_CREATE_SERVICE` 打开 SCM。
pub fn ensure_service_file_access(spec: &InstallSpec) -> Result<()> {
    let plan = plan_service_file_access(spec)?;

    // --- 阶段 1：只读检查（有阻断性 DENY 会在改动 ACL 之前取消） ---
    let config_eval = inspect_or_cancel(&plan.config_file, NEED_CONFIG, "配置文件", "读取")?;
    let exe_eval = inspect_or_cancel(&plan.executable, NEED_EXE, "可执行文件", "读取/执行")?;
    for dir in &plan.ancestor_dirs {
        let _ = inspect_or_cancel(dir, NEED_TRAVERSE, "祖先目录", "遍历")?;
    }

    // --- 阶段 2：仅在缺失时追加最小 ALLOW ACE，并复核 ---
    for (path, rights, required, eval, role, access_desc) in [
        (
            &plan.config_file,
            "(R)",
            NEED_CONFIG,
            config_eval,
            "配置文件",
            "读取",
        ),
        (
            &plan.executable,
            "(RX)",
            NEED_EXE,
            exe_eval,
            "可执行文件",
            "读取/执行",
        ),
    ] {
        if eval.network_service_allow {
            continue;
        }
        icacls_grant(path, rights).map_err(|e| {
            cancel_install(format!(
                "为 NETWORK SERVICE 追加{role} {} 的 {rights} 权限失败：{e}。未创建服务；请以管理员/文件所有者身份检查权限后重试。",
                path.display()
            ))
        })?;
        let after = evaluate_path_acl(path, required).map_err(|e| {
            cancel_install(format!(
                "icacls 返回成功，但复核{role} {} 的 ACL 失败：{e}。未创建服务；请手动检查 ACL。",
                path.display()
            ))
        })?;
        if !after.denies.is_empty() {
            return Err(cancel_install(format!(
                "icacls 返回成功，但复核{role} {} 仍发现 DENY ACE（{}）。未创建服务；请手动检查 ACL。",
                path.display(),
                after.denies.join("；")
            )));
        }
        if !after.network_service_allow {
            return Err(cancel_install(format!(
                "icacls 已返回成功，但复核{role} {} 仍未发现 NETWORK SERVICE 覆盖{access_desc}所需权限（0x{required:08X}）的 ALLOW ACE。未创建服务；请手动检查 ACL。",
                path.display()
            )));
        }
    }
    Ok(())
}

// ===========================================================================
// 宽字符 / Win32 错误辅助
// ===========================================================================

fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn path_to_wide(path: &Path) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    path.as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

fn last_error_code() -> u32 {
    io::Error::last_os_error().raw_os_error().unwrap_or(0) as u32
}

fn last_error_text() -> String {
    let e = io::Error::last_os_error();
    match e.raw_os_error() {
        Some(code) => format!("{}，错误码 {code}", os_error_text(code as u32)),
        None => e.to_string(),
    }
}

fn io_error_text() -> String {
    io::Error::last_os_error().to_string()
}

fn os_error_text(code: u32) -> String {
    io::Error::from_raw_os_error(code as i32).to_string()
}

fn admin_hint() -> &'static str {
    "请以管理员身份运行（在“以管理员身份运行”的终端 / PowerShell 中执行 service 命令）"
}

fn scm_error(action: &str, code: u32) -> anyhow::Error {
    if code == ERROR_ACCESS_DENIED {
        anyhow!("{action}失败：拒绝访问（错误码 5）。{}", admin_hint())
    } else {
        anyhow!("{action}失败：{}（错误码 {code}）", os_error_text(code))
    }
}

fn service_open_error(action: &str, name: &str, code: u32) -> anyhow::Error {
    match code {
        ERROR_SERVICE_DOES_NOT_EXIST => anyhow!(
            "服务 `{name}` 不存在（请先运行 service install --name {name} --config <PATH>；若尚未安装请先安装）"
        ),
        ERROR_ACCESS_DENIED => anyhow!("{action}失败：拒绝访问（错误码 5）。{}", admin_hint()),
        _ => anyhow!(
            "{action}失败：服务 `{name}` 无法打开：{}（错误码 {code}）",
            os_error_text(code)
        ),
    }
}

fn exit_description(status: &ServiceStatus) -> String {
    if status.win32_exit_code == ERROR_SERVICE_SPECIFIC_ERROR {
        format!(
            "Win32 退出码 {}（ERROR_SERVICE_SPECIFIC_ERROR），服务特定退出码 {}",
            status.win32_exit_code, status.service_exit_code
        )
    } else {
        format!(
            "Win32 退出码 {}（0x{:08X}）",
            status.win32_exit_code, status.win32_exit_code
        )
    }
}

// ===========================================================================
// SCM 句柄与基础操作
// ===========================================================================

/// `SC_HANDLE` 的 RAII 包装：`CloseServiceHandle` 对 SCM 句柄与服务句柄都适用。
struct ScHandle(SC_HANDLE);

impl Drop for ScHandle {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                let _ = CloseServiceHandle(self.0);
            }
        }
    }
}

fn open_scm(access: u32) -> Result<ScHandle> {
    let handle = unsafe { OpenSCManagerW(std::ptr::null(), std::ptr::null(), access) };
    if handle.is_null() {
        return Err(scm_error("打开服务控制管理器", last_error_code()));
    }
    Ok(ScHandle(handle))
}

fn open_service(scm: &ScHandle, name: &str, access: u32, action: &str) -> Result<ScHandle> {
    let wide = to_wide(name);
    let handle = unsafe { OpenServiceW(scm.0, wide.as_ptr(), access) };
    if handle.is_null() {
        return Err(service_open_error(action, name, last_error_code()));
    }
    Ok(ScHandle(handle))
}

fn query_handle(handle: &ScHandle) -> Result<ServiceStatus> {
    let mut info = unsafe { std::mem::zeroed::<SERVICE_STATUS_PROCESS>() };
    let mut needed: u32 = 0;
    let ok = unsafe {
        QueryServiceStatusEx(
            handle.0,
            SC_STATUS_PROCESS_INFO,
            &mut info as *mut SERVICE_STATUS_PROCESS as *mut u8,
            size_of::<SERVICE_STATUS_PROCESS>() as u32,
            &mut needed,
        )
    };
    if ok == 0 {
        bail!("QueryServiceStatusEx 失败：{}", last_error_text());
    }
    Ok(ServiceStatus::from_raw(
        info.dwCurrentState,
        info.dwProcessId,
        info.dwWin32ExitCode,
        info.dwServiceSpecificExitCode,
        info.dwWaitHint,
    ))
}

/// 查询服务状态。
pub fn query(name: &str) -> Result<ServiceStatus> {
    validate_service_name(name)?;
    let scm = open_scm(SC_MANAGER_CONNECT)?;
    let handle = open_service(&scm, name, SERVICE_QUERY_STATUS, "查询服务状态")?;
    query_handle(&handle)
}

fn create_service_error(name: &str, code: u32) -> anyhow::Error {
    match code {
        ERROR_SERVICE_EXISTS => anyhow!(
            "服务 `{name}` 已存在（请先运行 service uninstall --name {name} 再安装，或用 --name 指定其他名称）"
        ),
        ERROR_ACCESS_DENIED => anyhow!(
            "创建服务 `{name}` 失败：拒绝访问（错误码 5）。{}",
            admin_hint()
        ),
        ERROR_SERVICE_MARKED_FOR_DELETE => anyhow!(
            "服务 `{name}` 已标记为待删除（错误码 1072）；请稍后重试，或先关闭“服务”管理器窗口"
        ),
        ERROR_INVALID_NAME => anyhow!(
            "创建服务 `{name}` 失败：服务名无效（错误码 123）；请检查 --name"
        ),
        _ => anyhow!(
            "创建服务 `{name}` 失败：{}（错误码 {code}）",
            os_error_text(code)
        ),
    }
}

/// 安装 Windows 服务。
///
/// 顺序：校验 `spec` → 以 `SC_MANAGER_CONNECT | SC_MANAGER_CREATE_SERVICE` 打开
/// SCM（**非管理员在这里失败，且不会触碰 ACL**）→ [`ensure_service_file_access`]
/// → `CreateServiceW`（`SERVICE_WIN32_OWN_PROCESS`、账户
/// `NT AUTHORITY\NetworkService`、密码 NULL、`SERVICE_ERROR_NORMAL`）→
/// `ChangeServiceConfig2W(SERVICE_CONFIG_DESCRIPTION)`。
///
/// 描述写入失败时会删除刚创建的服务（回滚）；`CreateServiceW` 失败时不会留下
/// 服务（此前追加的最小 ALLOW ACE 会保留——它是安全、幂等的增量）。不会尝试
/// 删除 DENY / 改写继承等有风险的 ACL 回滚。
pub fn install(spec: &InstallSpec) -> Result<()> {
    spec.validate()?;

    // 关键：先确认管理员权限（能 CREATE_SERVICE），失败时不触碰任何 ACL。
    let scm = open_scm(SC_MANAGER_CONNECT | SC_MANAGER_CREATE_SERVICE).map_err(|e| {
        cancel_install(format!(
            "无法以管理员权限打开服务控制管理器（CreateService 需要管理员权限）：{e}。尚未修改任何 ACL。"
        ))
    })?;

    // 在动 ACL 之前也先确认同名服务不存在：已存在时直接取消，不追加 ALLOW ACE。
    match service_exists(&scm, &spec.name) {
        Ok(false) => {}
        Ok(true) => {
            return Err(cancel_install(format!(
                "服务 `{}` 已存在（请先运行 service uninstall --name {} 再安装，或用 --name 指定其他名称）；尚未修改任何 ACL。",
                spec.name, spec.name
            )));
        }
        Err(e) => {
            return Err(cancel_install(format!(
                "无法确认服务 `{}` 是否已存在：{e}。尚未修改任何 ACL。",
                spec.name
            )));
        }
    }

    ensure_service_file_access(spec)?;

    let name_w = to_wide(&spec.name);
    let display_w = to_wide(&spec.display_name);
    let command_w = to_wide(&spec.command_line());
    let account_w = to_wide(NETWORK_SERVICE_ACCOUNT);

    let service = unsafe {
        CreateServiceW(
            scm.0,
            name_w.as_ptr(),
            display_w.as_ptr(),
            SERVICE_ALL_ACCESS,
            SERVICE_WIN32_OWN_PROCESS,
            spec.start_mode.as_scm(),
            SERVICE_ERROR_NORMAL,
            command_w.as_ptr(),
            std::ptr::null(),
            std::ptr::null_mut(),
            std::ptr::null(),
            account_w.as_ptr(),
            // 内置 NetworkService 账户：密码必须为 NULL。
            std::ptr::null(),
        )
    };
    if service.is_null() {
        return Err(create_service_error(&spec.name, last_error_code()));
    }
    let service = ScHandle(service);

    // 描述：SERVICE_CONFIG_DESCRIPTION；失败则回滚（删除刚创建的服务）。
    let desc_w = to_wide(&spec.description);
    let description = SERVICE_DESCRIPTIONW {
        lpDescription: desc_w.as_ptr() as *mut u16,
    };
    let ok = unsafe {
        ChangeServiceConfig2W(
            service.0,
            SERVICE_CONFIG_DESCRIPTION,
            &description as *const SERVICE_DESCRIPTIONW as *const c_void,
        )
    };
    if ok == 0 {
        let err = scm_error("设置服务描述 ChangeServiceConfig2W", last_error_code());
        let deleted = unsafe { DeleteService(service.0) };
        if deleted == 0 {
            return Err(anyhow!(
                "服务 `{}` 已创建但{err}；回滚删除也失败（{}），请手动运行 service uninstall --name {}",
                spec.name,
                last_error_text(),
                spec.name
            ));
        }
        return Err(anyhow!(
            "服务 `{}` 已创建但{err}；已回滚删除刚创建的服务",
            spec.name
        ));
    }
    Ok(())
}

/// 停止服务并等待其进入 STOPPED（`uninstall` 与 `stop_service` 共用）。
fn stop_handle(handle: &ScHandle, name: &str, timeout: Duration) -> Result<ServiceStatus> {
    let deadline = Instant::now() + timeout;
    loop {
        let status = query_handle(handle)?;
        match status.state {
            ServiceState::Stopped => return Ok(status),
            ServiceState::Running | ServiceState::Paused => {
                let mut raw = unsafe { std::mem::zeroed::<SERVICE_STATUS>() };
                let ok = unsafe { ControlService(handle.0, SERVICE_CONTROL_STOP, &mut raw) };
                if ok == 0 {
                    let code = last_error_code();
                    match code {
                        ERROR_SERVICE_NOT_ACTIVE => continue,
                        ERROR_SERVICE_CANNOT_ACCEPT_CTRL => {
                            // 可能仍在过渡；等到超时再报错，不强行结束。
                            if Instant::now() >= deadline {
                                bail!(
                                    "停止服务 `{name}` 失败：服务当前不接受停止控制（错误码 1061），状态：{}",
                                    status.state
                                );
                            }
                            std::thread::sleep(SERVICE_POLL_INTERVAL);
                            continue;
                        }
                        _ => return Err(scm_error(&format!("停止服务 `{name}`"), code)),
                    }
                }
            }
            ServiceState::StopPending => {}
            ServiceState::StartPending
            | ServiceState::PausePending
            | ServiceState::ContinuePending => {}
            ServiceState::Unknown(raw) => {
                bail!("服务 `{name}` 处于未知状态（SCM 状态码 {raw}），无法停止")
            }
        }
        let status = query_handle(handle)?;
        if status.state == ServiceState::Stopped {
            return Ok(status);
        }
        if Instant::now() >= deadline {
            bail!(
                "等待服务 `{name}` 停止超时（{} 秒），当前状态：{}",
                timeout.as_secs(),
                status.state
            );
        }
        std::thread::sleep(SERVICE_POLL_INTERVAL);
    }
}

/// 新启动的服务观察到 RUNNING 后，再等一小段“稳定窗口”并复核。
///
/// RUNNING 只表示 dispatcher 已启动、应用 future 已被派生（配置读取/监听绑定
/// 可能稍后才失败）。`start_service` 用它捕获“启动后立刻退出”的情况；它不是
/// 完整的就绪探针——服务仍可能在更晚的时候因运行时错误退出。
fn settle_started(
    handle: &ScHandle,
    name: &str,
    deadline: Instant,
    timeout: Duration,
) -> Result<ServiceStatus> {
    std::thread::sleep(START_SETTLE);
    loop {
        let status = query_handle(handle)?;
        match status.state {
            ServiceState::Running | ServiceState::Paused => return Ok(status),
            ServiceState::Stopped => bail!(
                "服务 `{name}` 启动后立即退出（{}）",
                exit_description(&status)
            ),
            _ => {}
        }
        if Instant::now() >= deadline {
            bail!(
                "等待服务 `{name}` 启动稳定超时（{} 秒），当前状态：{}",
                timeout.as_secs(),
                status.state
            );
        }
        std::thread::sleep(SERVICE_POLL_INTERVAL);
    }
}

/// 停止服务（幂等：已停止直接返回 `STOPPED` 状态）。最多等待
/// [`SERVICE_WAIT_TIMEOUT`]，返回最终 `STOPPED` 状态。
pub fn stop_service(name: &str) -> Result<ServiceStatus> {
    validate_service_name(name)?;
    let scm = open_scm(SC_MANAGER_CONNECT)?;
    let handle = open_service(&scm, name, SERVICE_STOP | SERVICE_QUERY_STATUS, "停止服务")?;
    stop_handle(&handle, name, SERVICE_WAIT_TIMEOUT)
}

/// 启动服务并等待 RUNNING（已在运行或已暂停时幂等返回当前状态）。最多等待
/// [`SERVICE_WAIT_TIMEOUT`]；启动后立即退出则报错并带退出码。
pub fn start_service(name: &str) -> Result<ServiceStatus> {
    validate_service_name(name)?;
    let scm = open_scm(SC_MANAGER_CONNECT)?;
    let handle = open_service(&scm, name, SERVICE_START | SERVICE_QUERY_STATUS, "启动服务")?;
    let timeout = SERVICE_WAIT_TIMEOUT;
    let deadline = Instant::now() + timeout;
    loop {
        let status = query_handle(&handle)?;
        match status.state {
            ServiceState::Running | ServiceState::Paused => return Ok(status),
            ServiceState::Stopped => {
                let ok = unsafe { StartServiceW(handle.0, 0, std::ptr::null()) };
                if ok == 0 {
                    let code = last_error_code();
                    match code {
                        ERROR_SERVICE_ALREADY_RUNNING => continue,
                        ERROR_SERVICE_DISABLED => bail!(
                            "服务 `{name}` 已被禁用（启动类型 disabled），无法启动；请先把启动类型改为 auto/demand（例如 sc config {name} start= demand）"
                        ),
                        _ => return Err(scm_error(&format!("启动服务 `{name}`"), code)),
                    }
                }
                // StartServiceW 成功：等待 Running/Paused；若又回到 Stopped 说明启动失败。
                loop {
                    let status = query_handle(&handle)?;
                    match status.state {
                        ServiceState::Running | ServiceState::Paused => {
                            return settle_started(&handle, name, deadline, timeout);
                        }
                        ServiceState::Stopped => {
                            // 给 SCM 一个轮询周期；仍是 Stopped 则判定启动失败。
                            std::thread::sleep(SERVICE_POLL_INTERVAL);
                            let again = query_handle(&handle)?;
                            if again.state == ServiceState::Stopped {
                                bail!(
                                    "服务 `{name}` 启动失败并已退出（{}）",
                                    exit_description(&again)
                                );
                            }
                            continue;
                        }
                        _ => {}
                    }
                    if Instant::now() >= deadline {
                        bail!(
                            "等待服务 `{name}` 启动超时（{} 秒），当前状态：{}",
                            timeout.as_secs(),
                            status.state
                        );
                    }
                    std::thread::sleep(SERVICE_POLL_INTERVAL);
                }
            }
            ServiceState::StartPending
            | ServiceState::ContinuePending
            | ServiceState::StopPending
            | ServiceState::PausePending => {
                if Instant::now() >= deadline {
                    bail!(
                        "等待服务 `{name}` 启动超时（{} 秒），当前状态：{}",
                        timeout.as_secs(),
                        status.state
                    );
                }
                std::thread::sleep(SERVICE_POLL_INTERVAL);
            }
            ServiceState::Unknown(raw) => {
                bail!("服务 `{name}` 处于未知状态（SCM 状态码 {raw}），无法启动")
            }
        }
    }
}

/// 暂停服务（幂等：已暂停直接返回 `PAUSED` 状态）。等待进入 PAUSED，最多
/// [`SERVICE_WAIT_TIMEOUT`]；期间服务停止则报错。
pub fn pause_service(name: &str) -> Result<ServiceStatus> {
    validate_service_name(name)?;
    let scm = open_scm(SC_MANAGER_CONNECT)?;
    let handle = open_service(
        &scm,
        name,
        SERVICE_PAUSE_CONTINUE | SERVICE_QUERY_STATUS,
        "暂停服务",
    )?;
    let timeout = SERVICE_WAIT_TIMEOUT;
    let deadline = Instant::now() + timeout;
    loop {
        let status = query_handle(&handle)?;
        match status.state {
            ServiceState::Paused => return Ok(status),
            ServiceState::Running => {
                let mut raw = unsafe { std::mem::zeroed::<SERVICE_STATUS>() };
                let ok = unsafe { ControlService(handle.0, SERVICE_CONTROL_PAUSE, &mut raw) };
                if ok == 0 {
                    let code = last_error_code();
                    match code {
                        ERROR_SERVICE_NOT_ACTIVE => continue,
                        ERROR_INVALID_SERVICE_CONTROL => bail!(
                            "暂停服务 `{name}` 失败：服务未启用暂停/继续控制（错误码 1052）"
                        ),
                        ERROR_SERVICE_CANNOT_ACCEPT_CTRL => bail!(
                            "暂停服务 `{name}` 失败：服务未启用暂停/继续控制（错误码 1061）"
                        ),
                        _ => return Err(scm_error(&format!("暂停服务 `{name}`"), code)),
                    }
                }
                loop {
                    let status = query_handle(&handle)?;
                    match status.state {
                        ServiceState::Paused => return Ok(status),
                        ServiceState::Stopped => bail!(
                            "服务 `{name}` 在暂停过程中已停止（{}），无法暂停",
                            exit_description(&status)
                        ),
                        _ => {}
                    }
                    if Instant::now() >= deadline {
                        bail!(
                            "等待服务 `{name}` 进入暂停状态超时（{} 秒），当前状态：{}",
                            timeout.as_secs(),
                            status.state
                        );
                    }
                    std::thread::sleep(SERVICE_POLL_INTERVAL);
                }
            }
            ServiceState::Stopped => bail!(
                "服务 `{name}` 未运行（状态：stopped），无法暂停；请先运行 service start --name {name}"
            ),
            ServiceState::Unknown(raw) => bail!(
                "服务 `{name}` 处于未知状态（SCM 状态码 {raw}），无法暂停"
            ),
            _ => {
                if Instant::now() >= deadline {
                    bail!(
                        "等待服务 `{name}` 进入暂停状态超时（{} 秒），当前状态：{}",
                        timeout.as_secs(),
                        status.state
                    );
                }
                std::thread::sleep(SERVICE_POLL_INTERVAL);
            }
        }
    }
}

/// 继续已暂停的服务（幂等：已在运行直接返回 `RUNNING` 状态）。等待进入 RUNNING，
/// 最多 [`SERVICE_WAIT_TIMEOUT`]。
pub fn continue_service(name: &str) -> Result<ServiceStatus> {
    validate_service_name(name)?;
    let scm = open_scm(SC_MANAGER_CONNECT)?;
    let handle = open_service(
        &scm,
        name,
        SERVICE_PAUSE_CONTINUE | SERVICE_QUERY_STATUS,
        "继续服务",
    )?;
    let timeout = SERVICE_WAIT_TIMEOUT;
    let deadline = Instant::now() + timeout;
    loop {
        let status = query_handle(&handle)?;
        match status.state {
            ServiceState::Running => return Ok(status),
            ServiceState::Paused => {
                let mut raw = unsafe { std::mem::zeroed::<SERVICE_STATUS>() };
                let ok = unsafe { ControlService(handle.0, SERVICE_CONTROL_CONTINUE, &mut raw) };
                if ok == 0 {
                    let code = last_error_code();
                    match code {
                        ERROR_SERVICE_NOT_ACTIVE => continue,
                        ERROR_INVALID_SERVICE_CONTROL => bail!(
                            "继续服务 `{name}` 失败：服务未启用暂停/继续控制（错误码 1052）"
                        ),
                        ERROR_SERVICE_CANNOT_ACCEPT_CTRL => bail!(
                            "继续服务 `{name}` 失败：服务未启用暂停/继续控制（错误码 1061）"
                        ),
                        _ => return Err(scm_error(&format!("继续服务 `{name}`"), code)),
                    }
                }
                loop {
                    let status = query_handle(&handle)?;
                    match status.state {
                        ServiceState::Running => return Ok(status),
                        ServiceState::Stopped => bail!(
                            "服务 `{name}` 在继续过程中已停止（{}），无法继续",
                            exit_description(&status)
                        ),
                        _ => {}
                    }
                    if Instant::now() >= deadline {
                        bail!(
                            "等待服务 `{name}` 恢复运行超时（{} 秒），当前状态：{}",
                            timeout.as_secs(),
                            status.state
                        );
                    }
                    std::thread::sleep(SERVICE_POLL_INTERVAL);
                }
            }
            ServiceState::Stopped => bail!(
                "服务 `{name}` 未运行（状态：stopped），无法继续；请先运行 service start --name {name}"
            ),
            ServiceState::Unknown(raw) => bail!(
                "服务 `{name}` 处于未知状态（SCM 状态码 {raw}），无法继续"
            ),
            _ => {
                if Instant::now() >= deadline {
                    bail!(
                        "等待服务 `{name}` 恢复运行超时（{} 秒），当前状态：{}",
                        timeout.as_secs(),
                        status.state
                    );
                }
                std::thread::sleep(SERVICE_POLL_INTERVAL);
            }
        }
    }
}

fn service_exists(scm: &ScHandle, name: &str) -> Result<bool> {
    let wide = to_wide(name);
    let handle = unsafe { OpenServiceW(scm.0, wide.as_ptr(), SERVICE_QUERY_STATUS) };
    if handle.is_null() {
        let code = last_error_code();
        if code == ERROR_SERVICE_DOES_NOT_EXIST {
            return Ok(false);
        }
        return Err(scm_error("检查服务是否已删除", code));
    }
    unsafe {
        let _ = CloseServiceHandle(handle);
    }
    Ok(true)
}

/// 卸载服务：若在运行（或暂停）则先请求停止并等待 STOPPED，再 `DeleteService`，
/// 最后最多等 [`DELETE_WAIT_TIMEOUT`] 确认服务从 SCM 消失（句柄全部关闭后生效）。
///
/// 服务不存在会返回 `服务 `<name>` 不存在` 的错误（不做静默成功）。停止超时
/// 时不会在服务仍运行时尝试删除（返回错误，可稍后重试）。
pub fn uninstall(name: &str) -> Result<()> {
    validate_service_name(name)?;
    let scm = open_scm(SC_MANAGER_CONNECT)?;
    let handle = open_service(
        &scm,
        name,
        SERVICE_STOP | SERVICE_QUERY_STATUS | windows_sys::Win32::Storage::FileSystem::DELETE,
        "卸载服务",
    )?;

    // 若在运行/暂停则先停止；停止失败直接返回，不删除仍在运行的服务。
    let _ = stop_handle(&handle, name, SERVICE_WAIT_TIMEOUT)
        .with_context(|| format!("卸载服务 `{name}` 失败：无法先停止服务（请稍后重试）"))?;

    let ok = unsafe { DeleteService(handle.0) };
    if ok == 0 {
        let code = last_error_code();
        return Err(match code {
            ERROR_SERVICE_MARKED_FOR_DELETE => anyhow!(
                "卸载服务 `{name}` 失败：服务已标记为待删除（错误码 1072）；请关闭“服务”管理器等仍持有句柄的窗口后重试"
            ),
            ERROR_ACCESS_DENIED => anyhow!(
                "卸载服务 `{name}` 失败：拒绝访问（错误码 5）。{}",
                admin_hint()
            ),
            _ => anyhow!(
                "卸载服务 `{name}` 失败：{}（错误码 {code}）",
                os_error_text(code)
            ),
        });
    }
    // 关闭服务句柄（DeleteService 在所有句柄关闭后才真正完成）。
    drop(handle);

    let deadline = Instant::now() + DELETE_WAIT_TIMEOUT;
    loop {
        if !service_exists(&scm, name)? {
            return Ok(());
        }
        if Instant::now() >= deadline {
            // DeleteService 已成功；服务只是等待其它句柄关闭（如“服务”管理器）。
            tracing::warn!(
                service = name,
                "DeleteService 已成功，但服务仍处于待删除状态（可能有其它进程持有句柄）"
            );
            eprintln!(
                "警告：服务 `{name}` 已由 DeleteService 标记删除，但仍有其它进程（例如“服务”管理器）持有句柄，\
                 服务要等这些句柄关闭后才会从 SCM 完全消失；请关闭相关窗口后重试或确认。"
            );
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

// ===========================================================================
// 进程级协调：shutdown / pause（watch，不丢通知）
// ===========================================================================

struct Globals {
    shutdown: watch::Sender<bool>,
    paused: watch::Sender<bool>,
}

fn globals() -> &'static Globals {
    static GLOBALS: OnceLock<Globals> = OnceLock::new();
    GLOBALS.get_or_init(|| Globals {
        shutdown: watch::channel(false).0,
        paused: watch::channel(false).0,
    })
}

fn shutdown_is_requested() -> bool {
    *globals().shutdown.borrow()
}

/// 触发全局停止（SCM STOP / SHUTDOWN 或应用错误）。用 `send_replace` 写 watch，
/// 不依赖当前是否有接收者，因此不存在“通知早于等待而丢失”。
fn trigger_shutdown() {
    let g = globals();
    let _ = g.shutdown.send_replace(true);
    // 停服务时清除暂停，避免等待暂停的循环被卡住。
    let _ = g.paused.send_replace(false);
}

fn set_paused(paused: bool) {
    let _ = globals().paused.send_replace(paused);
}

/// 等待 SCM 的 STOP / SHUTDOWN 请求（**不丢通知**：若已经请求过会立即返回）。
///
/// 可多次等待、可被 `select!` 取消；每次调用都会新订阅 watch。
pub async fn shutdown_requested() {
    let mut rx = globals().shutdown.subscribe();
    loop {
        if *rx.borrow_and_update() {
            return;
        }
        if rx.changed().await.is_err() {
            // 静态 sender 不会 drop；保守返回，避免永久挂起。
            return;
        }
    }
}

/// 当前是否处于 SCM 暂停态（`SERVICE_CONTROL_PAUSE` 之后、`CONTINUE`/停止之前）。
pub fn is_paused() -> bool {
    *globals().paused.borrow()
}

/// 若当前处于暂停态则等待恢复；未暂停立即返回。
///
/// 返回条件：`SERVICE_CONTROL_CONTINUE` 清除了暂停标志，**或**收到 STOP /
/// SHUTDOWN（会同时清除暂停标志）。因此停服务时不会被暂停等待卡住。应用循环
/// 可写成 `while is_paused() { wait_while_paused().await; }` 或直接
/// `wait_while_paused().await;` 做协作式门控。
pub async fn wait_while_paused() {
    loop {
        let mut rx = globals().paused.subscribe();
        if !*rx.borrow_and_update() {
            return;
        }
        if shutdown_is_requested() {
            return;
        }
        tokio::select! {
            biased;
            _ = shutdown_requested() => return,
            changed = rx.changed() => {
                if changed.is_err() {
                    return;
                }
            }
        }
    }
}

/// 重置进程级 shutdown/pause 状态（测试钩子；正常流程由 `run_service` 调用）。
#[doc(hidden)]
pub fn __test_reset_globals() {
    let g = globals();
    let _ = g.shutdown.send_replace(false);
    let _ = g.paused.send_replace(false);
}

/// 触发一次全局停止（测试钩子）。
#[doc(hidden)]
pub fn __test_trigger_shutdown() {
    trigger_shutdown();
}

/// 设置/清除暂停标志（测试钩子）。
#[doc(hidden)]
pub fn __test_set_paused(paused: bool) {
    set_paused(paused);
}

// ===========================================================================
// run_service：SCM 服务主体
// ===========================================================================

type BoxedAppFuture = Pin<Box<dyn Future<Output = Result<()>> + Send + 'static>>;
type AppFactory = Box<dyn FnOnce() -> BoxedAppFuture + Send + 'static>;

struct ServiceEntry {
    name: String,
    runtime: tokio::runtime::Handle,
    app: AppFactory,
    stop_grace: Duration,
}

static SERVICE_ENTRY: OnceLock<Mutex<Option<ServiceEntry>>> = OnceLock::new();

fn entry_slot() -> &'static Mutex<Option<ServiceEntry>> {
    SERVICE_ENTRY.get_or_init(|| Mutex::new(None))
}

#[derive(Debug)]
enum RunFailure {
    AppError(String),
    AppPanic(String),
    Startup(String),
}

static RUN_FAILURE: OnceLock<Mutex<Option<RunFailure>>> = OnceLock::new();

fn failure_slot() -> &'static Mutex<Option<RunFailure>> {
    RUN_FAILURE.get_or_init(|| Mutex::new(None))
}

fn record_failure(failure: RunFailure) {
    *failure_slot().lock().unwrap_or_else(|e| e.into_inner()) = Some(failure);
}

#[derive(Debug)]
enum AppOutcome {
    Ok,
    Err(String),
    Panic(String),
}

struct RuntimeInner {
    state: ServiceState,
    checkpoint: u32,
    wait_hint_ms: u32,
    win32_exit_code: u32,
    service_exit_code: u32,
    app_done: Option<AppOutcome>,
    stop_requested: bool,
    stop_deadline: Option<Instant>,
    /// STOPPED 只能由 ServiceMain 上报一次；之后控制处理器不得再调用
    /// `SetServiceStatus`（首个 STOPPED 会关闭 SCM 的 RPC 上下文）。
    stopped_reported: bool,
}

struct ServiceRuntime {
    name: String,
    status_handle: AtomicPtr<c_void>,
    inner: Mutex<RuntimeInner>,
    cv: Condvar,
    stop_grace: Duration,
}

impl ServiceRuntime {
    fn new(name: String, stop_grace: Duration) -> Self {
        Self {
            name,
            status_handle: AtomicPtr::new(std::ptr::null_mut()),
            inner: Mutex::new(RuntimeInner {
                state: ServiceState::StartPending,
                checkpoint: 0,
                wait_hint_ms: START_WAIT_HINT_MS,
                win32_exit_code: NO_ERROR,
                service_exit_code: 0,
                app_done: None,
                stop_requested: false,
                stop_deadline: None,
                stopped_reported: false,
            }),
            cv: Condvar::new(),
            stop_grace,
        }
    }

    fn lock_inner(&self) -> MutexGuard<'_, RuntimeInner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn set_status_handle(&self, handle: SERVICE_STATUS_HANDLE) {
        self.status_handle.store(handle, Ordering::Release);
    }

    /// 以当前 `inner` 字段上报 `SetServiceStatus`（调用方持锁）。
    fn report_locked(&self, inner: &RuntimeInner) {
        let handle = self.status_handle.load(Ordering::Acquire);
        if handle.is_null() {
            return;
        }
        let raw_state = inner.state.scm_state().unwrap_or(SERVICE_STOPPED);
        let status = SERVICE_STATUS {
            dwServiceType: SERVICE_WIN32_OWN_PROCESS,
            dwCurrentState: raw_state,
            dwControlsAccepted: inner.state.accepted_controls(),
            dwWin32ExitCode: inner.win32_exit_code,
            dwServiceSpecificExitCode: inner.service_exit_code,
            dwCheckPoint: inner.checkpoint,
            dwWaitHint: inner.wait_hint_ms,
        };
        let ok = unsafe { SetServiceStatus(handle, &status) };
        if ok == 0 {
            tracing::warn!(
                service = %self.name,
                state = inner.state.as_str(),
                error = %last_error_text(),
                "SetServiceStatus 失败"
            );
        }
    }

    /// 控制处理器：只做快速状态转换与置位，不阻塞。
    fn handle_control(&self, control: ServiceControl) -> u32 {
        let mut inner = self.lock_inner();
        // ServiceMain 已上报 STOPPED 后，SCM 的 RPC 上下文已关闭：不再上报。
        if inner.stopped_reported || inner.state == ServiceState::Stopped {
            return NO_ERROR;
        }
        match control {
            ServiceControl::Interrogate => {
                self.report_locked(&inner);
                NO_ERROR
            }
            ServiceControl::ParamChange => {
                tracing::info!(
                    service = %self.name,
                    "收到 SERVICE_CONTROL_PARAMCHANGE；保持当前状态（配置热重载由应用自身负责）"
                );
                self.report_locked(&inner);
                NO_ERROR
            }
            ServiceControl::Pause => {
                if inner.state == ServiceState::Running {
                    set_paused(true);
                    inner.state = ServiceState::Paused;
                    inner.wait_hint_ms = 0;
                    inner.checkpoint = 0;
                    tracing::info!(service = %self.name, "收到 SERVICE_CONTROL_PAUSE，已上报 PAUSED");
                    self.report_locked(&inner);
                    NO_ERROR
                } else {
                    self.report_locked(&inner);
                    if inner.state == ServiceState::Paused {
                        NO_ERROR
                    } else {
                        ERROR_SERVICE_CANNOT_ACCEPT_CTRL
                    }
                }
            }
            ServiceControl::Continue => {
                if inner.state == ServiceState::Paused {
                    set_paused(false);
                    inner.state = ServiceState::Running;
                    inner.wait_hint_ms = 0;
                    inner.checkpoint = 0;
                    tracing::info!(service = %self.name, "收到 SERVICE_CONTROL_CONTINUE，已上报 RUNNING");
                    self.report_locked(&inner);
                    NO_ERROR
                } else {
                    self.report_locked(&inner);
                    if inner.state == ServiceState::Running {
                        NO_ERROR
                    } else {
                        ERROR_SERVICE_CANNOT_ACCEPT_CTRL
                    }
                }
            }
            ServiceControl::Stop | ServiceControl::Shutdown => {
                let is_shutdown = control == ServiceControl::Shutdown;
                if inner.state == ServiceState::Stopped {
                    return NO_ERROR;
                }
                inner.stop_requested = true;
                // 系统关机时 Windows 可能只给约 5 秒（WaitToKillServiceTimeout），
                // 不能按普通 STOP 的 10 秒宽限期等；留 1 秒用于 abort + 上报 STOPPED。
                let grace = if is_shutdown {
                    self.stop_grace.min(SERVICE_SHUTDOWN_GRACE)
                } else {
                    self.stop_grace
                };
                if inner.stop_deadline.is_none() {
                    inner.stop_deadline = Some(Instant::now() + grace);
                    tracing::info!(
                        service = %self.name,
                        shutdown = is_shutdown,
                        grace_secs = grace.as_secs(),
                        "收到 SCM 停止请求，开始优雅停止（全局 shutdown 已置位）"
                    );
                }
                // 先置位全局 shutdown（含清除 paused），应用通过
                // util::shutdown_signal()/shutdown_requested() 感知并自行收尾。
                trigger_shutdown();
                if inner.state != ServiceState::StopPending {
                    inner.state = ServiceState::StopPending;
                    inner.checkpoint = inner.checkpoint.saturating_add(1);
                    inner.wait_hint_ms = grace.as_millis().min(u32::MAX as u128) as u32 + 1_000;
                }
                self.report_locked(&inner);
                self.cv.notify_all();
                NO_ERROR
            }
            ServiceControl::Other(code) => {
                tracing::debug!(service = %self.name, code, "收到未特别处理的 SCM 控制码");
                // HandlerEx 约定：不支持的控制码返回 ERROR_CALL_NOT_IMPLEMENTED。
                ERROR_CALL_NOT_IMPLEMENTED
            }
        }
    }
}

unsafe extern "system" fn service_control_handler(
    control: u32,
    _event_type: u32,
    _event_data: *mut c_void,
    context: *mut c_void,
) -> u32 {
    if context.is_null() {
        return ERROR_INVALID_NAME;
    }
    let runtime = &*(context as *const ServiceRuntime);
    runtime.handle_control(ServiceControl::from_scm(control))
}

fn panic_payload_message(payload: Box<dyn Any + Send>) -> String {
    if let Some(s) = payload.downcast_ref::<&str>() {
        (*s).to_owned()
    } else if let Some(s) = payload.downcast_ref::<String>() {
        s.clone()
    } else {
        "未知 panic 载荷".to_owned()
    }
}

unsafe extern "system" fn service_main(_argc: u32, argv: *mut PWSTR) {
    let entry = match entry_slot().lock() {
        Ok(mut slot) => slot.take(),
        Err(poisoned) => poisoned.into_inner().take(),
    };
    let Some(entry) = entry else {
        tracing::error!("ServiceMain 未找到待运行的服务配置（run_service 未设置或已被调用）");
        return;
    };
    let ServiceEntry {
        name,
        runtime: tokio_handle,
        app,
        stop_grace,
    } = entry;

    // SCM 传给 ServiceMain 的 argv[0] 是服务名；以注册表/服务表里的 name 为准。
    let argv0 = if argv.is_null() {
        String::new()
    } else {
        wide_ptr_to_string(*argv)
    };
    let registered_name = if name.is_empty() { argv0 } else { name };
    let name_w = to_wide(&registered_name);

    let runtime: &'static ServiceRuntime =
        Box::leak(Box::new(ServiceRuntime::new(registered_name, stop_grace)));
    let context = runtime as *const ServiceRuntime as *const c_void;

    let status_handle =
        RegisterServiceCtrlHandlerExW(name_w.as_ptr(), Some(service_control_handler), context);
    if status_handle.is_null() {
        let err = format!("RegisterServiceCtrlHandlerExW 失败：{}", last_error_text());
        tracing::error!(service = %runtime.name, "{err}");
        record_failure(RunFailure::Startup(err));
        return;
    }
    runtime.set_status_handle(status_handle);

    // START_PENDING（checkpoint=1）。若控制处理器在 Register 返回后、本行之前
    // 已经收到早期控制（例如 STOP 把状态改成 STOP_PENDING），不要覆盖它。
    {
        let mut inner = runtime.lock_inner();
        if inner.state == ServiceState::StartPending && !inner.stop_requested {
            inner.checkpoint = 1;
            inner.wait_hint_ms = START_WAIT_HINT_MS;
        }
        runtime.report_locked(&inner);
    }

    // 把应用 future 派生到调用方传入的 Tokio 运行时。
    let app_handle = tokio_handle.spawn(async move {
        let outcome = std::panic::AssertUnwindSafe(async move { app().await })
            .catch_unwind()
            .await;
        let outcome = match outcome {
            Ok(Ok(())) => AppOutcome::Ok,
            Ok(Err(e)) => AppOutcome::Err(format!("{e:#}")),
            Err(payload) => AppOutcome::Panic(panic_payload_message(payload)),
        };
        {
            let mut inner = runtime.lock_inner();
            inner.app_done = Some(outcome);
        }
        // 应用自行结束（或失败）时也唤醒 shutdown 等待者，避免其它任务挂住。
        trigger_shutdown();
        runtime.cv.notify_all();
    });

    // 若启动期间还没收到停止请求，则上报 RUNNING。
    {
        let mut inner = runtime.lock_inner();
        if inner.state == ServiceState::StartPending {
            inner.state = ServiceState::Running;
            inner.checkpoint = 0;
            inner.wait_hint_ms = 0;
            runtime.report_locked(&inner);
            tracing::info!(service = %runtime.name, "服务已进入 RUNNING");
        }
    }

    // 等待应用结束，或停止宽限期耗尽。
    let outcome = loop {
        let mut inner = runtime.lock_inner();
        if let Some(outcome) = inner.app_done.take() {
            break Some(outcome);
        }
        if let Some(deadline) = inner.stop_deadline {
            let now = Instant::now();
            if now >= deadline {
                drop(inner);
                // 宽限期耗尽：abort 应用 future；先记录/日志/唤醒，最后上报 STOPPED。
                app_handle.abort();
                tracing::warn!(
                    service = %runtime.name,
                    grace_secs = runtime.stop_grace.as_secs(),
                    "停止宽限期已到，应用 future 仍未结束，即将 abort 并上报 STOPPED"
                );
                let mut inner = runtime.lock_inner();
                inner.state = ServiceState::Stopped;
                inner.checkpoint = 0;
                inner.wait_hint_ms = 0;
                inner.win32_exit_code = ERROR_SERVICE_SPECIFIC_ERROR;
                inner.service_exit_code = SERVICE_EXIT_CODE_SHUTDOWN_TIMEOUT;
                inner.stop_deadline = None;
                runtime.cv.notify_all();
                // STOPPED 是最后一次 SetServiceStatus。
                runtime.report_locked(&inner);
                inner.stopped_reported = true;
                break None;
            }
            let wait = deadline.saturating_duration_since(now);
            let _ = runtime
                .cv
                .wait_timeout(inner, wait)
                .unwrap_or_else(|e| e.into_inner());
        } else {
            inner = runtime.cv.wait(inner).unwrap_or_else(|e| e.into_inner());
        }
    };

    let Some(outcome) = outcome else {
        // 宽限期耗尽路径已经上报并记录；run_service 返回 Ok。
        return;
    };

    let (win32_exit_code, service_exit_code) = match &outcome {
        AppOutcome::Ok => (NO_ERROR, 0),
        AppOutcome::Err(_) => (ERROR_SERVICE_SPECIFIC_ERROR, SERVICE_EXIT_CODE_APP_ERROR),
        AppOutcome::Panic(_) => (ERROR_SERVICE_SPECIFIC_ERROR, SERVICE_EXIT_CODE_APP_PANIC),
    };

    // 顺序很重要：先记录失败（run_service 在 dispatcher 返回后读取）并写日志，
    // 再唤醒等待者，**最后**上报 STOPPED。SCM 收到 STOPPED 后即可让 dispatcher
    // 返回，之后不能再做任何工作 / 再调用 SetServiceStatus。
    match &outcome {
        AppOutcome::Ok => {
            tracing::info!(service = %runtime.name, "服务应用正常结束，即将上报 STOPPED（退出码 0）");
        }
        AppOutcome::Err(msg) => {
            tracing::error!(
                service = %runtime.name,
                exit_code = service_exit_code,
                error = %msg,
                "服务应用返回错误，即将上报 STOPPED（服务特定退出码 {service_exit_code}）"
            );
            record_failure(RunFailure::AppError(msg.clone()));
        }
        AppOutcome::Panic(msg) => {
            tracing::error!(
                service = %runtime.name,
                exit_code = service_exit_code,
                error = %msg,
                "服务应用 panic，即将上报 STOPPED（服务特定退出码 {service_exit_code}）"
            );
            record_failure(RunFailure::AppPanic(msg.clone()));
        }
    }
    trigger_shutdown();
    runtime.cv.notify_all();
    {
        let mut inner = runtime.lock_inner();
        inner.state = ServiceState::Stopped;
        inner.checkpoint = 0;
        inner.wait_hint_ms = 0;
        inner.win32_exit_code = win32_exit_code;
        inner.service_exit_code = service_exit_code;
        inner.app_done = None;
        inner.stop_deadline = None;
        // 最后一次 SetServiceStatus。
        runtime.report_locked(&inner);
        inner.stopped_reported = true;
    }
}

/// 作为 Windows 服务运行：在**服务主线程**调用 `StartServiceCtrlDispatcherW`，
/// 由 SCM 的 `ServiceMain` 注册 `RegisterServiceCtrlHandlerExW` 控制处理器并把
/// `run()` 派生的 future 跑在 Tokio 运行时上。
///
/// 参数与语义见模块文档；调用契约摘要：
///
/// * 在 `#[tokio::main]`（默认多线程）中调用；`current_thread` 运行时会报错；
///   没有 Tokio 运行时会自建多线程运行时。
/// * 本函数**阻塞**直到服务停止（dispatcher 返回），所以不要在持有锁/gRPC 之类
///   的场景里调用。调用线程通常是 `main` 所在线程（服务主线程）。
/// * 收到 STOP/SHUTDOWN 时置位全局 [`shutdown_requested`]、上报 STOP_PENDING，
///   最多等 [`SERVICE_STOP_GRACE`] 让 `run()` 的 future 优雅结束，再 abort 并
///   上报 STOPPED（[`SERVICE_EXIT_CODE_SHUTDOWN_TIMEOUT`]）。不会在 future 正常
///   重试网络错误时终止它。
/// * `run()` 返回 `Err` / panic 时上报 STOPPED 的 service-specific 退出码并让本
///   函数返回 `Err`；干净停止返回 `Ok(())`。
/// * 不能由 SCM 直接启动时（例如在终端里手动执行 `service run`），
///   `StartServiceCtrlDispatcherW` 会返回 1063，本函数返回带说明的错误。
///
/// 注意：`F: FnOnce() -> Fut` 只会在 SCM 的 `ServiceMain` 里被调用一次。
pub fn run_service<F, Fut>(name: &str, run: F) -> Result<()>
where
    F: FnOnce() -> Fut + Send + 'static,
    Fut: Future<Output = Result<()>> + Send + 'static,
{
    validate_service_name(name)?;

    // 每次 run 都是新服务生命周期：清空可能残留的全局状态。
    __test_reset_globals();
    *failure_slot().lock().unwrap_or_else(|e| e.into_inner()) = None;

    let in_runtime = tokio::runtime::Handle::try_current().is_ok();
    let owned_runtime: Option<tokio::runtime::Runtime>;
    let handle = if in_runtime {
        let current = tokio::runtime::Handle::current();
        if current.runtime_flavor() != tokio::runtime::RuntimeFlavor::MultiThread {
            bail!(
                "run_service 不能在 current_thread Tokio 运行时中调用：StartServiceCtrlDispatcherW \
                 会阻塞主线程，导致应用 future 无法推进。请使用默认的多线程 #[tokio::main]\
                 （multi_thread），或先用 tokio::runtime::Builder::new_multi_thread() 创建运行时。"
            );
        }
        owned_runtime = None;
        current
    } else {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .thread_name("frpx-service")
            .build()
            .context("为 Windows 服务创建 Tokio 多线程运行时失败")?;
        let h = rt.handle().clone();
        owned_runtime = Some(rt);
        h
    };
    let _owned_runtime = owned_runtime; // 保持自建运行时存活到 dispatcher 返回

    {
        let mut slot = entry_slot().lock().unwrap_or_else(|e| e.into_inner());
        if slot.is_some() {
            bail!("run_service 已在本进程中运行（一个服务进程只能承载一个 SCM 服务）");
        }
        *slot = Some(ServiceEntry {
            name: name.to_owned(),
            runtime: handle,
            app: Box::new(move || Box::pin(run()) as BoxedAppFuture),
            stop_grace: SERVICE_STOP_GRACE,
        });
    }

    let name_w = to_wide(name);
    let table = [
        SERVICE_TABLE_ENTRYW {
            lpServiceName: name_w.as_ptr() as *mut u16,
            lpServiceProc: Some(service_main),
        },
        SERVICE_TABLE_ENTRYW {
            lpServiceName: std::ptr::null_mut(),
            lpServiceProc: None,
        },
    ];

    let dispatch = || -> Result<()> {
        let ok = unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) };
        if ok == 0 {
            let code = last_error_code();
            // ServiceMain 若从未被调用，entry 还留在槽里：清掉。
            if let Ok(mut slot) = entry_slot().lock() {
                let _ = slot.take();
            }
            if code == ERROR_FAILED_SERVICE_CONTROLLER_CONNECT {
                bail!(
                    "无法连接 Windows 服务控制管理器（错误码 1063，ERROR_FAILED_SERVICE_CONTROLLER_CONNECT）：\
                     service run 只能由 SCM 作为服务启动，请使用 `service start --name <name>`；\
                     在终端调试请直接以普通模式运行 frpx-server/frpx-client。"
                );
            }
            bail!(
                "StartServiceCtrlDispatcherW 失败：{}（错误码 {code}）",
                os_error_text(code)
            );
        }
        Ok(())
    };

    // 在 Tokio 多线程运行时里：block_in_place 把当前 worker 转为阻塞线程，
    // StartServiceCtrlDispatcherW 占用它；其它 worker 继续驱动 run() 的 future。
    let dispatch_result = if in_runtime {
        tokio::task::block_in_place(dispatch)
    } else {
        dispatch()
    };

    // 无论 dispatcher 正常返回还是失败，都清理 entry（防泄漏到下一次调用）。
    if let Ok(mut slot) = entry_slot().lock() {
        let _ = slot.take();
    }
    dispatch_result?;

    let failure = failure_slot()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .take();
    match failure {
        None => Ok(()),
        Some(RunFailure::AppError(msg)) => Err(anyhow!("Windows 服务应用逻辑失败：{msg}")),
        Some(RunFailure::AppPanic(msg)) => Err(anyhow!("Windows 服务应用逻辑 panic：{msg}")),
        Some(RunFailure::Startup(msg)) => Err(anyhow!("Windows 服务启动失败：{msg}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn account_constant_is_network_service() {
        assert_eq!(NETWORK_SERVICE_ACCOUNT, r"NT AUTHORITY\NetworkService");
        assert_eq!(SID_NETWORK_SERVICE, "S-1-5-20");
        assert_eq!(ACL_GRANT_SID, "*S-1-5-20");
        assert!(
            RELEVANT_TRUSTEE_SIDS.contains(&SID_NETWORK_SERVICE),
            "DENY 检查必须包含 NetworkService 自身 SID"
        );
    }

    #[test]
    fn kind_defaults_and_parse() {
        assert_eq!(ServiceKind::Server.default_name(), "frpx-server");
        assert_eq!(ServiceKind::Client.default_name(), "frpx-client");
        assert_eq!(ServiceKind::Server.default_display_name(), "FrpX Server");
        assert_eq!(ServiceKind::Client.default_display_name(), "FrpX Client");
        assert!(!ServiceKind::Server.default_description().is_empty());
        assert!(ServiceKind::Server.default_description().contains("server"));
        assert!(ServiceKind::Client.default_description().contains("client"));
        assert_eq!(ServiceKind::parse("server"), Some(ServiceKind::Server));
        assert_eq!(ServiceKind::parse("CLIENT"), Some(ServiceKind::Client));
        assert_eq!(ServiceKind::parse("frpx-server"), Some(ServiceKind::Server));
        assert_eq!(ServiceKind::parse("frpx-client"), Some(ServiceKind::Client));
        assert_eq!(ServiceKind::parse("bogus"), None);
        assert_eq!(
            "server".parse::<ServiceKind>().unwrap(),
            ServiceKind::Server
        );
        assert_eq!(ServiceKind::Server.to_string(), "server");
        assert_eq!(ServiceKind::Client.to_string(), "client");
    }

    #[test]
    fn start_mode_mapping_and_parse() {
        assert_eq!(ServiceStartMode::Auto.as_scm(), SERVICE_AUTO_START);
        assert_eq!(ServiceStartMode::Demand.as_scm(), SERVICE_DEMAND_START);
        assert_eq!(ServiceStartMode::Disabled.as_scm(), SERVICE_DISABLED);
        assert_eq!(ServiceStartMode::default(), ServiceStartMode::Auto);
        assert_eq!(ServiceStartMode::Auto.as_str(), "auto");
        assert_eq!(ServiceStartMode::Demand.as_str(), "demand");
        assert_eq!(ServiceStartMode::Disabled.as_str(), "disabled");
        for (raw, want) in [
            ("auto", ServiceStartMode::Auto),
            ("automatic", ServiceStartMode::Auto),
            ("Demand", ServiceStartMode::Demand),
            ("manual", ServiceStartMode::Demand),
            ("disabled", ServiceStartMode::Disabled),
        ] {
            assert_eq!(ServiceStartMode::parse(raw), Some(want), "{raw}");
        }
        assert_eq!(ServiceStartMode::parse("bogus"), None);
        assert_eq!(
            "demand".parse::<ServiceStartMode>().unwrap(),
            ServiceStartMode::Demand
        );
        assert!("bogus".parse::<ServiceStartMode>().is_err());
    }

    #[test]
    fn service_name_validation_accepts_valid_and_rejects_invalid() {
        for good in [
            "frpx-server",
            "frpx-client",
            "my-service",
            "my frpx service",
            "服务一",
            "a_b.c",
        ] {
            validate_service_name(good).unwrap_or_else(|e| panic!("{good:?} 应合法：{e:#}"));
        }
        for bad in [
            "",
            " ",
            " leading",
            "trailing ",
            "-leading",
            "a/b",
            "a\\b",
            "a\"b",
            "bad%name",
            "a\nb",
            "a\tb",
            ".",
            "..",
            "a\0b",
        ] {
            let err = validate_service_name(bad).unwrap_err();
            assert!(
                format!("{err:#}").starts_with("服务名不合法："),
                "{bad:?}: {err:#}"
            );
        }
        let too_long = "a".repeat(MAX_SERVICE_NAME_LEN + 1);
        assert!(validate_service_name(&too_long).is_err());
        let max = "a".repeat(MAX_SERVICE_NAME_LEN);
        validate_service_name(&max).expect("256 个字符应合法");
        // 按 UTF-16 码元计长：emoji 占 2 个码元。
        let emoji = "😀".repeat(MAX_SERVICE_NAME_LEN / 2 + 1);
        assert!(validate_service_name(&emoji).is_err());
    }

    #[test]
    fn display_name_and_description_validation() {
        validate_display_name("FrpX Server").unwrap();
        assert!(validate_display_name("").is_err());
        assert!(validate_display_name("a\nb").is_err());
        assert!(validate_display_name(&"a".repeat(MAX_DISPLAY_NAME_LEN + 1)).is_err());
        assert!(validate_description("").is_err(), "描述也不能为空");
        validate_description("line1\nline2").unwrap();
        assert!(validate_description("a\0b").is_err());
        assert!(validate_description(&"a".repeat(MAX_DESCRIPTION_LEN + 1)).is_err());
    }

    #[test]
    fn command_line_is_quoted_and_handles_spaces() {
        let line = build_service_command_line(
            Path::new(r"C:\Program Files\FrpX Server\frpx server.exe"),
            "my frpx server",
            Path::new(r"C:\Program Data\FrpX\my config.toml"),
        );
        assert_eq!(
            line,
            r#""C:\Program Files\FrpX Server\frpx server.exe" service run --name "my frpx server" --config "C:\Program Data\FrpX\my config.toml""#
        );
        // 固定 CLI 契约：第一个参数是 service，随后 run，再 --name/--config。
        assert!(line.contains("service run --name"));
        assert!(line.ends_with("\""));
        // 无空格时也保持引用，行为一致。
        let simple = build_service_command_line(
            Path::new(r"C:\frpx\frpx-server.exe"),
            "frpx-server",
            Path::new(r"C:\frpx\server.toml"),
        );
        assert_eq!(
            simple,
            r#""C:\frpx\frpx-server.exe" service run --name "frpx-server" --config "C:\frpx\server.toml""#
        );
    }

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "frpx-windows-service-test-{}-{}-{}",
            std::process::id(),
            tag,
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn canonicalize_config_path_requires_existing_file() {
        let dir = temp_dir("canon");
        let file = dir.join("my config.toml");
        std::fs::write(&file, "serverAddr = \"127.0.0.1\"\n").unwrap();
        let got = canonicalize_config_path(&file).unwrap();
        assert_eq!(got, std::fs::canonicalize(&file).unwrap());
        assert!(got.is_absolute());

        let missing = dir.join("no-such.toml");
        let err = canonicalize_config_path(&missing).unwrap_err();
        assert!(format!("{err:#}").contains("配置文件不存在"), "{err:#}");

        let err = canonicalize_config_path(&dir).unwrap_err();
        assert!(format!("{err:#}").contains("不是普通文件"), "{err:#}");
    }

    #[test]
    fn install_spec_defaults_and_overrides() {
        let dir = temp_dir("spec");
        let config = dir.join("server config.toml");
        std::fs::write(&config, "bindPort = 7000\n").unwrap();
        let spec = InstallSpec::new(ServiceKind::Server, &config).unwrap();
        assert_eq!(spec.kind(), ServiceKind::Server);
        assert_eq!(spec.name(), "frpx-server");
        assert_eq!(spec.display_name(), "FrpX Server");
        assert_eq!(spec.start_mode(), ServiceStartMode::Auto);
        assert_eq!(spec.config_path(), std::fs::canonicalize(&config).unwrap());
        assert!(spec.executable().is_file());
        let line = spec.command_line();
        assert!(line.starts_with('"'));
        assert!(line.contains(" service run --name \"frpx-server\" --config \""));

        let spec = spec
            .with_name("my frpx svc")
            .unwrap()
            .with_display_name("My FrpX")
            .with_description("custom description")
            .with_start_mode(ServiceStartMode::Demand);
        assert_eq!(spec.name(), "my frpx svc");
        assert_eq!(spec.display_name(), "My FrpX");
        assert_eq!(spec.description(), "custom description");
        assert_eq!(spec.start_mode(), ServiceStartMode::Demand);
        assert!(spec.command_line().contains("--name \"my frpx svc\""));

        let err = InstallSpec::new(ServiceKind::Client, &config)
            .unwrap()
            .with_name("bad/name")
            .unwrap_err();
        assert!(format!("{err:#}").contains("服务名不合法"));

        // 可执行文件可被替换（测试用临时 exe）。
        let fake_exe = dir.join("fake exe.exe");
        std::fs::write(&fake_exe, b"not really an exe").unwrap();
        let spec = InstallSpec::new(ServiceKind::Client, &config)
            .unwrap()
            .with_executable(&fake_exe);
        assert_eq!(spec.executable(), fake_exe.as_path());
        assert!(spec.command_line().contains("fake exe.exe"));
    }

    #[test]
    fn service_state_mapping_and_transitions() {
        let cases = [
            (1, ServiceState::Stopped, Some(1), "stopped"),
            (2, ServiceState::StartPending, Some(2), "start_pending"),
            (3, ServiceState::StopPending, Some(3), "stop_pending"),
            (4, ServiceState::Running, Some(4), "running"),
            (
                5,
                ServiceState::ContinuePending,
                Some(5),
                "continue_pending",
            ),
            (6, ServiceState::PausePending, Some(6), "pause_pending"),
            (7, ServiceState::Paused, Some(7), "paused"),
        ];
        for (raw, state, back, name) in cases {
            assert_eq!(ServiceState::from_scm_state(raw), state);
            assert_eq!(state.scm_state(), back);
            assert_eq!(state.as_str(), name);
        }
        assert_eq!(ServiceState::from_scm_state(0), ServiceState::Unknown(0));
        assert_eq!(ServiceState::from_scm_state(99), ServiceState::Unknown(99));
        assert_eq!(ServiceState::Unknown(99).scm_state(), None);
        assert_eq!(ServiceState::Unknown(99).as_str(), "unknown");
        assert!(!ServiceState::Unknown(99).is_terminal());

        assert!(ServiceState::Running.is_running());
        assert!(ServiceState::Paused.is_paused());
        assert!(!ServiceState::Paused.is_running());
        for s in [
            ServiceState::StartPending,
            ServiceState::StopPending,
            ServiceState::ContinuePending,
            ServiceState::PausePending,
        ] {
            assert!(s.is_pending());
        }
        assert!(!ServiceState::Running.is_pending());
        assert!(ServiceState::Stopped.is_terminal());
        assert!(!ServiceState::Running.is_terminal());
        assert!(!ServiceState::Unknown(1).is_terminal());

        // accepted_controls：运行/暂停接受全部四类；其它为 0。
        let all = SERVICE_ACCEPT_STOP
            | SERVICE_ACCEPT_SHUTDOWN
            | SERVICE_ACCEPT_PAUSE_CONTINUE
            | SERVICE_ACCEPT_PARAMCHANGE;
        assert_eq!(ServiceState::Running.accepted_controls(), all);
        assert_eq!(ServiceState::Paused.accepted_controls(), all);
        for s in [
            ServiceState::Stopped,
            ServiceState::StartPending,
            ServiceState::StopPending,
            ServiceState::ContinuePending,
            ServiceState::PausePending,
            ServiceState::Unknown(3),
        ] {
            assert_eq!(s.accepted_controls(), 0, "{s}");
        }

        // 控制码映射回环。
        for code in [1u32, 2, 3, 4, 5, 6, 42] {
            let control = ServiceControl::from_scm(code);
            assert_eq!(control.scm_code(), code);
        }
        assert_eq!(ServiceControl::from_scm(1), ServiceControl::Stop);
        assert_eq!(ServiceControl::from_scm(4), ServiceControl::Interrogate);
        assert_eq!(ServiceControl::from_scm(42), ServiceControl::Other(42));

        // 状态机：STOP/SHUTDOWN、PAUSE、CONTINUE。
        assert_eq!(
            ServiceState::Running.after_control(ServiceControl::Stop),
            ServiceState::StopPending
        );
        assert_eq!(
            ServiceState::Paused.after_control(ServiceControl::Stop),
            ServiceState::StopPending
        );
        assert_eq!(
            ServiceState::Paused.after_control(ServiceControl::Shutdown),
            ServiceState::StopPending
        );
        assert_eq!(
            ServiceState::Stopped.after_control(ServiceControl::Stop),
            ServiceState::Stopped
        );
        assert_eq!(
            ServiceState::Unknown(9).after_control(ServiceControl::Stop),
            ServiceState::StopPending
        );
        assert_eq!(
            ServiceState::Running.after_control(ServiceControl::Pause),
            ServiceState::Paused
        );
        assert_eq!(
            ServiceState::Paused.after_control(ServiceControl::Pause),
            ServiceState::Paused
        );
        assert_eq!(
            ServiceState::Stopped.after_control(ServiceControl::Pause),
            ServiceState::Stopped
        );
        assert_eq!(
            ServiceState::Paused.after_control(ServiceControl::Continue),
            ServiceState::Running
        );
        assert_eq!(
            ServiceState::Running.after_control(ServiceControl::Continue),
            ServiceState::Running
        );
        assert_eq!(
            ServiceState::StartPending.after_control(ServiceControl::Continue),
            ServiceState::StartPending
        );
        assert_eq!(
            ServiceState::Running.after_control(ServiceControl::Interrogate),
            ServiceState::Running
        );
        assert_eq!(
            ServiceState::Running.after_control(ServiceControl::ParamChange),
            ServiceState::Running
        );
        assert_eq!(
            ServiceState::Unknown(9).after_control(ServiceControl::Interrogate),
            ServiceState::Unknown(9)
        );

        // accepts_control 与 accepted_controls 一致。
        assert!(ServiceState::Running.accepts_control(ServiceControl::Stop));
        assert!(ServiceState::Running.accepts_control(ServiceControl::Pause));
        assert!(!ServiceState::Paused.accepts_control(ServiceControl::Pause));
        assert!(ServiceState::Paused.accepts_control(ServiceControl::Continue));
        assert!(ServiceState::Running.accepts_control(ServiceControl::Shutdown));
        assert!(ServiceState::Running.accepts_control(ServiceControl::Interrogate));
        assert!(ServiceState::Stopped.accepts_control(ServiceControl::Interrogate));
        assert!(!ServiceState::Stopped.accepts_control(ServiceControl::Stop));
        assert!(!ServiceState::StartPending.accepts_control(ServiceControl::Stop));
        assert!(!ServiceState::Unknown(9).accepts_control(ServiceControl::Stop));
    }

    #[test]
    fn service_status_mapping_exit_codes() {
        // 运行中：pid 原样，退出码 0。
        let running = ServiceStatus::from_raw(4, 4321, 0, 0, 0);
        assert_eq!(running.state, ServiceState::Running);
        assert_eq!(running.pid, 4321);
        assert_eq!(running.exit_code, 0);
        assert!(!running.is_terminal());

        // 正常停止。
        let stopped = ServiceStatus::from_raw(1, 0, 0, 0, 0);
        assert_eq!(stopped.state, ServiceState::Stopped);
        assert!(stopped.is_terminal());
        assert_eq!(stopped.exit_code, 0);

        // 应用错误：win32 = ERROR_SERVICE_SPECIFIC_ERROR (1066)，有效退出码取 specific。
        let failed = ServiceStatus::from_raw(1, 0, ERROR_SERVICE_SPECIFIC_ERROR, 1, 0);
        assert_eq!(failed.win32_exit_code, 1066);
        assert_eq!(failed.service_exit_code, 1);
        assert_eq!(failed.exit_code, 1);

        // 非 service-specific 的 Win32 错误码原样作为有效退出码。
        let win32err = ServiceStatus::from_raw(1, 0, 2, 77, 0);
        assert_eq!(win32err.exit_code, 2);
        assert_eq!(win32err.win32_exit_code, 2);
        assert_eq!(win32err.service_exit_code, 77);

        // 停止中：不是终态，PID 可能仍非零，wait hint 保留。
        let stopping = ServiceStatus::from_raw(3, 999, 0, 0, 10000);
        assert_eq!(stopping.state, ServiceState::StopPending);
        assert!(!stopping.is_terminal());
        assert_eq!(stopping.wait_hint_ms, 10000);
    }

    #[test]
    fn verbatim_prefix_stripping_and_ancestors() {
        assert_eq!(
            strip_verbatim_prefix(Path::new(r"\\?\C:\Work-Station\Rust\a.toml")),
            PathBuf::from(r"C:\Work-Station\Rust\a.toml")
        );
        assert_eq!(
            strip_verbatim_prefix(Path::new(r"\\?\UNC\server\share\dir\a.toml")),
            PathBuf::from(r"\\server\share\dir\a.toml")
        );
        assert_eq!(
            strip_verbatim_prefix(Path::new(r"C:\work\a.toml")),
            PathBuf::from(r"C:\work\a.toml")
        );

        let dirs = ancestor_dirs(Path::new(r"C:\Work-Station\Rust\Rust-Frp\a.toml"));
        assert_eq!(
            dirs,
            vec![
                PathBuf::from(r"C:\Work-Station\Rust\Rust-Frp"),
                PathBuf::from(r"C:\Work-Station\Rust"),
                PathBuf::from(r"C:\Work-Station"),
                PathBuf::from(r"C:\"),
            ]
        );
    }

    #[test]
    fn acl_plan_covers_config_exe_and_ancestors_without_duplicates() {
        let dir = temp_dir("aclplan");
        let sub = dir.join("sub dir");
        std::fs::create_dir_all(&sub).unwrap();
        let config = sub.join("my config.toml");
        let exe = dir.join("fake exe.exe");
        std::fs::write(&config, "x = 1\n").unwrap();
        std::fs::write(&exe, b"exe").unwrap();
        let spec = InstallSpec::new(ServiceKind::Server, &config)
            .unwrap()
            .with_executable(&exe);

        let plan = plan_service_file_access(&spec).unwrap();
        assert!(plan.config_file.ends_with("my config.toml"));
        assert!(plan.executable.ends_with("fake exe.exe"));
        // temp_dir 在 8.3 短路径的 runner 上可能与 InstallSpec::new 规范化后的
        // 真实路径写法不同；按规范化后的目录比较祖先集合。
        let canonical_sub = strip_verbatim_prefix(&std::fs::canonicalize(&sub).unwrap());
        let canonical_dir = strip_verbatim_prefix(&std::fs::canonicalize(&dir).unwrap());
        assert!(
            plan.ancestor_dirs.contains(&canonical_sub),
            "配置的父目录必须被检查"
        );
        assert!(
            plan.ancestor_dirs.contains(&canonical_dir),
            "exe 的父目录必须被检查"
        );
        assert!(
            plan.ancestor_dirs
                .iter()
                .any(|d| d.parent().is_none() || d.as_os_str() == r"C:\"),
            "祖先应一直到盘符根：{:?}",
            plan.ancestor_dirs
        );
        let mut dedup = plan.ancestor_dirs.clone();
        dedup.sort();
        dedup.dedup();
        assert_eq!(dedup.len(), plan.ancestor_dirs.len(), "祖先目录必须去重");

        // 缺失文件在 plan 阶段即报错（不触碰 ACL）。
        let missing = dir.join("missing.toml");
        let spec2 = InstallSpec::new(ServiceKind::Server, &config)
            .unwrap()
            .with_executable(&missing);
        let err = plan_service_file_access(&spec2).unwrap_err();
        assert!(format!("{err:#}").contains("可执行文件不存在"), "{err:#}");
    }

    #[test]
    fn mask_helpers_handle_generic_bits() {
        assert!(mask_covers(FILE_GENERIC_READ, NEED_CONFIG));
        assert!(mask_covers(FILE_GENERIC_EXECUTE, NEED_TRAVERSE));
        assert!(!mask_covers(FILE_GENERIC_READ, NEED_EXE), "纯读不含执行");
        assert!(mask_covers(
            FILE_GENERIC_READ | FILE_GENERIC_EXECUTE,
            NEED_EXE
        ));
        assert!(mask_covers(GENERIC_ALL, NEED_EXE));
        assert!(mask_covers(GENERIC_READ, NEED_CONFIG));
        assert!(!mask_covers(GENERIC_EXECUTE, NEED_CONFIG), "执行不含读数据");
        assert!(mask_covers(FILE_ALL_ACCESS, NEED_TRAVERSE));

        assert!(!mask_blocks(
            0x0000_0040, /* DELETE_CHILD / DC */
            NEED_TRAVERSE
        ));
        assert!(mask_blocks(FILE_GENERIC_READ, NEED_CONFIG));
        assert!(
            mask_blocks(FILE_GENERIC_READ, NEED_EXE),
            "DENY R 会阻止 exe 的读数据"
        );
        assert!(
            !mask_blocks(FILE_GENERIC_READ, NEED_TRAVERSE),
            "DENY R 不阻止目录遍历"
        );
        assert!(mask_blocks(FILE_GENERIC_EXECUTE, NEED_TRAVERSE));
        assert!(mask_blocks(GENERIC_READ, NEED_CONFIG));
        // icacls 的 W = 0x00100116（Write + Synchronize，不含 READ_CONTROL）。
        // 请求 GENERIC_READ 的文件打开需要 SYNCHRONIZE，所以仅挡写的 DENY W
        // 也会让 std::fs::File::open 失败——必须视为与所需权限重叠。
        assert!(
            mask_blocks(0x0010_0116, NEED_CONFIG),
            "DENY W 含 SYNCHRONIZE，会挡住 GENERIC_READ 打开"
        );
        assert!(
            mask_blocks(GENERIC_WRITE, NEED_CONFIG),
            "GENERIC_WRITE 应展开为 FILE_GENERIC_WRITE（含 SYNCHRONIZE/READ_CONTROL）"
        );
        assert!(
            mask_blocks(FILE_GENERIC_WRITE, NEED_EXE),
            "FILE_GENERIC_WRITE 与 NEED_EXE 在 SYNCHRONIZE 上重叠"
        );
        assert!(
            mask_blocks(0x0010_0116, NEED_EXE),
            "DENY W 含 SYNCHRONIZE，也会挡住 exe 的 GENERIC_READ"
        );
        assert!(
            !mask_blocks(0x0000_0040, NEED_CONFIG),
            "DENY DC（仅 DELETE_CHILD）不挡读取"
        );
    }

    // 进程级 globals 的测试共享进程状态：串行化并每次 reset。
    static GLOBAL_TEST_LOCK: Mutex<()> = Mutex::new(());

    #[tokio::test]
    #[allow(clippy::await_holding_lock)]
    async fn globals_pause_and_shutdown_handles_are_never_lost() {
        let _guard = GLOBAL_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        __test_reset_globals();
        assert!(!is_paused());
        // 未暂停：立即返回。
        tokio::time::timeout(Duration::from_secs(1), wait_while_paused())
            .await
            .expect("未暂停时 wait_while_paused 应立即返回");

        // 暂停后 wait 挂起；清除后恢复。
        __test_set_paused(true);
        assert!(is_paused());
        let waiter = tokio::spawn(wait_while_paused());
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(!waiter.is_finished(), "暂停期间 wait_while_paused 不应返回");
        __test_set_paused(false);
        tokio::time::timeout(Duration::from_secs(1), waiter)
            .await
            .expect("清除暂停后 wait 应返回")
            .unwrap();

        // 暂停中触发 shutdown：wait 立即返回，且暂停标志被清除。
        __test_set_paused(true);
        let waiter = tokio::spawn(wait_while_paused());
        tokio::time::sleep(Duration::from_millis(20)).await;
        __test_trigger_shutdown();
        tokio::time::timeout(Duration::from_secs(1), waiter)
            .await
            .expect("停止时 wait_while_paused 应返回")
            .unwrap();
        assert!(!is_paused(), "STOP 必须清除暂停标志");

        // shutdown_requested 不丢通知：触发之后再 await 也立即返回。
        __test_reset_globals();
        __test_trigger_shutdown();
        tokio::time::timeout(Duration::from_secs(1), shutdown_requested())
            .await
            .expect("已触发 shutdown 后 await 应立即返回");

        // 正在等待的 shutdown_requested 会被唤醒。
        __test_reset_globals();
        let waiter = tokio::spawn(shutdown_requested());
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(!waiter.is_finished());
        __test_trigger_shutdown();
        tokio::time::timeout(Duration::from_secs(1), waiter)
            .await
            .expect("trigger 后 shutdown_requested 应返回")
            .unwrap();

        // 事后清理，避免影响同进程其它测试。
        __test_reset_globals();
    }

    #[test]
    fn acl_allow_check_detects_deny_via_temp_file_when_icacls_is_available() {
        // 仅当当前用户能改自有临时文件 DACL 时运行；否则跳过（不把环境限制当失败）。
        let dir = temp_dir("acl-deny");
        let config = dir.join("deny config.toml");
        let exe = dir.join("deny exe.exe");
        std::fs::write(&config, "x = 1\n").unwrap();
        std::fs::write(&exe, b"exe").unwrap();
        let spec = InstallSpec::new(ServiceKind::Server, &config)
            .unwrap()
            .with_executable(&exe);

        let icacls = icacls_exe_path();
        if !icacls.is_file() {
            return;
        }
        // 先给 NetworkService 加一个阻断读取的显式 DENY（文件所有者可以）。
        let status = Command::new(&icacls)
            .arg(&config)
            .arg("/deny")
            .arg("*S-1-5-20:(R)")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .creation_flags(CREATE_NO_WINDOW)
            .status();
        if !matches!(status, Ok(s) if s.success()) {
            return; // 无权限改 ACL 的环境：跳过
        }
        // 注意：把 deny 加到 config 上；此时祖先/ exe 无 deny，唯一阻断来自 config。
        let err = ensure_service_file_access(&spec).unwrap_err();
        let msg = format!("{err:#}");
        assert!(msg.starts_with("已取消 service install："), "{msg}");
        assert!(msg.contains("DENY ACE"), "{msg}");
        assert!(msg.contains("deny config.toml"), "{msg}");

        // 取消时不得追加 ALLOW ACE：枚举 DACL 中不应出现 NetworkService 的 allow。
        let eval = evaluate_path_acl(&config, NEED_CONFIG).unwrap();
        assert!(!eval.denies.is_empty(), "DENY 应仍存在（未删除）");
        assert!(
            !eval.network_service_allow,
            "存在阻断性 DENY 时应在改动 ACL 前取消，不应已追加 ALLOW"
        );
        // 清理（仅移除本测试加的 deny；临时文件保留在 temp）。
        let _ = Command::new(&icacls)
            .arg(&config)
            .arg("/remove:d")
            .arg("*S-1-5-20")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .creation_flags(CREATE_NO_WINDOW)
            .status();
    }
}

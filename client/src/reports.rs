use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    sync::{Arc, Mutex, OnceLock},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    sync::{mpsc, Semaphore},
};

type Pair = (SocketAddr, SocketAddr);
#[derive(Default)]
struct State {
    local_key: Vec<u8>,
    report_key: Vec<u8>,
    peers: Mutex<HashMap<Pair, SocketAddr>>,
    sender: Mutex<Option<mpsc::Sender<IpAddr>>>,
}
static STATE: OnceLock<State> = OnceLock::new();

pub(crate) struct Lease(Pair);
impl Drop for Lease {
    fn drop(&mut self) {
        if let Some(s) = STATE.get() {
            s.peers.lock().unwrap().remove(&self.0);
        }
    }
}

pub(crate) fn track(stream: &tokio::net::TcpStream, addr: &str, port: u16) -> Option<Lease> {
    let state = STATE.get()?;
    let normalize = |addr: SocketAddr| SocketAddr::new(addr.ip().to_canonical(), addr.port());
    let pair = (
        normalize(stream.local_addr().ok()?),
        normalize(stream.peer_addr().ok()?),
    );
    let source = SocketAddr::new(addr.parse::<IpAddr>().ok()?.to_canonical(), port);
    let mut peers = state.peers.lock().unwrap();
    if peers.len() >= 65536 || port == 0 || peers.contains_key(&pair) {
        return None;
    }
    peers.insert(pair, source);
    Some(Lease(pair))
}

pub(crate) fn signed(session: &str, ip: IpAddr) -> String {
    nfrp_common::report_auth::encode(&STATE.get().unwrap().report_key, session, ip)
}

pub(crate) fn subscribe() -> Option<mpsc::Receiver<IpAddr>> {
    let state = STATE.get()?;
    let (tx, rx) = mpsc::channel(128);
    *state.sender.lock().unwrap() = Some(tx);
    Some(rx)
}

async fn response(state: &State, line: &str) -> String {
    let mut args = line.split_ascii_whitespace();
    match (
        args.next(),
        args.next(),
        args.next(),
        args.next(),
        args.next(),
        args.next(),
    ) {
        (Some("BAN"), Some(addr), None, None, None, None) => {
            if let Ok(ip) = addr.parse::<IpAddr>() {
                if state
                    .sender
                    .lock()
                    .unwrap()
                    .as_ref()
                    .is_some_and(|tx| tx.try_send(ip.to_canonical()).is_ok())
                {
                    return "QUEUED\n".into();
                }
                return "UNAVAILABLE\n".into();
            }
        }
        (Some("LOOKUP"), Some(a), Some(b), Some(c), Some(d), None) => {
            if let (Ok(src), Ok(sp), Ok(dst), Ok(dp)) = (
                a.parse::<IpAddr>(),
                b.parse::<u16>(),
                c.parse::<IpAddr>(),
                d.parse::<u16>(),
            ) {
                let pair = (
                    SocketAddr::new(src.to_canonical(), sp),
                    SocketAddr::new(dst.to_canonical(), dp),
                );
                // accept() may wake the local service just before connect() resumes.
                for delay in [0, 1, 2, 4, 8] {
                    if delay != 0 {
                        tokio::time::sleep(Duration::from_millis(delay)).await;
                    }
                    if let Some(peer) = state.peers.lock().unwrap().get(&pair) {
                        return format!("OK {} {}\n", peer.ip(), peer.port());
                    }
                }
                return "UNKNOWN\n".into();
            }
        }
        _ => {}
    }
    "INVALID\n".into()
}

async fn handle<S: AsyncRead + AsyncWrite + Unpin>(mut stream: S) -> std::io::Result<()> {
    use nfrp_common::report_auth as auth;
    let state = STATE.get().unwrap();
    let challenge = auth::challenge();
    stream.write_all(&challenge).await?;
    let mut tag = [0; 32];
    stream.read_exact(&mut tag).await?;
    let mut buf = [0; 192];
    let mut len = 0;
    while len < buf.len() {
        let n = stream.read(&mut buf[len..]).await?;
        if n == 0 {
            break;
        }
        len += n;
        if buf[..len].contains(&b'\n') {
            if !auth::verify(&state.local_key, &[&challenge, &buf[..len]], &tag) {
                return Ok(());
            }
            if let Ok(line) = std::str::from_utf8(&buf[..len]) {
                if let Some(line) = line.strip_suffix('\n').filter(|l| !l.contains('\n')) {
                    let reply = response(STATE.get().unwrap(), line).await;
                    let signature =
                        auth::sign(&state.local_key, &[&challenge, &tag, reply.as_bytes()]);
                    stream.write_all(&signature).await?;
                    stream.write_all(reply.as_bytes()).await?;
                    stream.flush().await?;
                }
            }
            break;
        }
    }
    Ok(())
}

fn serve<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(stream: S, limit: &Arc<Semaphore>) {
    if let Ok(permit) = limit.clone().try_acquire_owned() {
        tokio::spawn(async move {
            let _permit = permit;
            let _ = tokio::time::timeout(Duration::from_secs(1), handle(stream)).await;
        });
    }
}

#[cfg(unix)]
fn listen(path: std::ffi::OsString) -> anyhow::Result<()> {
    use std::{
        fs,
        os::unix::fs::{FileTypeExt, PermissionsExt},
        path::PathBuf,
    };
    use tokio::net::UnixListener;
    let path = PathBuf::from(path);
    anyhow::ensure!(path.is_absolute(), "FRPX_BAN_SOCKET must be absolute");
    let dir = path
        .parent()
        .ok_or_else(|| anyhow::anyhow!("missing socket directory"))?;
    anyhow::ensure!(
        fs::metadata(dir)?.permissions().mode() & 0o022 == 0,
        "use a private socket directory"
    );
    if let Ok(meta) = fs::symlink_metadata(&path) {
        anyhow::ensure!(
            meta.file_type().is_socket(),
            "FRPX_BAN_SOCKET already exists"
        );
        match std::os::unix::net::UnixStream::connect(&path) {
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused => fs::remove_file(&path)?,
            _ => anyhow::bail!("FRPX_BAN_SOCKET in use"),
        }
    }
    let listener = UnixListener::bind(&path)?;
    fs::set_permissions(&path, fs::Permissions::from_mode(0o660))?;
    tokio::spawn(async move {
        let limit = Arc::new(Semaphore::new(64));
        loop {
            match listener.accept().await {
                Ok((stream, _)) => serve(stream, &limit),
                Err(_) => tokio::time::sleep(Duration::from_millis(100)).await,
            }
        }
    });
    Ok(())
}

#[cfg(windows)]
fn pipe(
    path: &std::ffi::OsStr,
    first: bool,
) -> std::io::Result<tokio::net::windows::named_pipe::NamedPipeServer> {
    use windows_sys::Win32::{
        Foundation::LocalFree,
        Security::{
            Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW,
            SECURITY_ATTRIBUTES,
        },
    };
    let acl: Vec<u16> = "D:P(A;;GA;;;OW)(A;;GA;;;SY)(A;;GA;;;BA)\0"
        .encode_utf16()
        .collect();
    let mut descriptor = std::ptr::null_mut();
    // SAFETY: the descriptor stays live until CreateNamedPipeW returns.
    unsafe {
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(
            acl.as_ptr(),
            1,
            &mut descriptor,
            std::ptr::null_mut(),
        ) == 0
        {
            return Err(std::io::Error::last_os_error());
        }
        let mut attrs = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: descriptor,
            bInheritHandle: 0,
        };
        let result = tokio::net::windows::named_pipe::ServerOptions::new()
            .first_pipe_instance(first)
            .reject_remote_clients(true)
            .create_with_security_attributes_raw(path, std::ptr::addr_of_mut!(attrs).cast());
        LocalFree(descriptor);
        result
    }
}

#[cfg(windows)]
fn listen(path: std::ffi::OsString) -> anyhow::Result<()> {
    anyhow::ensure!(
        path.to_string_lossy().starts_with(r"\\.\pipe\"),
        "expected a local named pipe"
    );
    let mut server = pipe(&path, true)?;
    tokio::spawn(async move {
        let limit = Arc::new(Semaphore::new(64));
        loop {
            if server.connect().await.is_err() {
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
            match pipe(&path, false) {
                Ok(next) => serve(std::mem::replace(&mut server, next), &limit),
                Err(e) => {
                    tracing::error!(%e,"cannot accept report pipe");
                    let _ = server.disconnect();
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            }
        }
    });
    Ok(())
}

pub(crate) fn start() -> anyhow::Result<()> {
    if let Some(path) = std::env::var_os("FRPX_BAN_SOCKET") {
        let local_key = nfrp_common::report_auth::key("FRPX_LOCAL_KEY_FILE")?;
        let report_key = nfrp_common::report_auth::key("FRPX_REPORT_KEY_FILE")?;
        anyhow::ensure!(
            local_key != report_key,
            "use separate local and report keys"
        );
        STATE.get_or_init(|| State {
            local_key,
            report_key,
            ..Default::default()
        });
        listen(path)?;
    }
    Ok(())
}

#[cfg(test)]
#[path = "reports_tests.rs"]
mod tests;

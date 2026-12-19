//! Local HTTP gateway for Nginx. The shared index contains DNS names only.
use crate::{
    registry::Registry,
    vhost::{self, VhostOpts, VhostTable},
};
use anyhow::{ensure, Context, Result};
use memmap2::MmapMut;
use std::{
    fs::{File, OpenOptions},
    os::unix::fs::{FileTypeExt, OpenOptionsExt, PermissionsExt},
    path::Path,
    sync::{
        atomic::{AtomicU32, Ordering::SeqCst},
        Arc,
    },
    time::Duration,
};
use tokio::net::UnixListener;

const MAGIC: u32 = 0x46525031;
const SIZE: usize = 16 + 65536 * 256;
struct Index {
    map: MmapMut,
    _lock: File,
}
impl Index {
    fn open(path: &Path) -> Result<Self> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o640)
            .open(path)?;
        file.try_lock()
            .context("FrpX route index is already in use")?;
        let len = file.metadata()?.len();
        ensure!(
            len == 0 || len == SIZE as u64,
            "invalid FrpX route index size"
        );
        if len == 0 {
            file.set_len(SIZE as u64)?;
        }
        // SAFETY: a single writer owns the fixed-size file in a trusted directory.
        let map = unsafe { MmapMut::map_mut(&file)? };
        let index = Self { map, _lock: file };
        let magic = index.word(0).load(SeqCst);
        ensure!(magic == MAGIC || magic == 0, "invalid FrpX route index");
        index.publish(&[], &[], index.invalidate());
        index.heartbeat();
        index.word(0).store(MAGIC, SeqCst);
        Ok(index)
    }

    fn heartbeat(&self) {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as u32;
        self.word(12).store(now, SeqCst);
    }

    fn word(&self, offset: usize) -> &AtomicU32 {
        // SAFETY: page-aligned mapping, four-byte aligned fields and bounded slots.
        assert!(offset <= SIZE - 4 && offset.is_multiple_of(4));
        unsafe { &*self.map.as_ptr().add(offset).cast::<AtomicU32>() }
    }

    // Odd generations delegate lookup to frps until the snapshot catches up.
    fn invalidate(&self) -> u32 {
        let generation = self.word(4);
        let mut old = generation.load(SeqCst);
        loop {
            let next = old.wrapping_add(1) | 1;
            match generation.compare_exchange_weak(old, next, SeqCst, SeqCst) {
                Ok(_) => return next,
                Err(current) => old = current,
            }
        }
    }

    fn publish(&self, names: &[String], previous: &[String], start: u32) {
        // Above capacity, let the authoritative frps router resolve the request.
        if names.len() <= 65536 {
            for (i, name) in names.iter().enumerate() {
                if previous.len() <= 65536 && previous.get(i) == Some(name) {
                    continue;
                }
                let mut row = [0u8; 256];
                row[..name.len()].copy_from_slice(name.as_bytes());
                for j in (0..=name.len()).step_by(4) {
                    self.word(16 + i * 256 + j).store(
                        u32::from_ne_bytes(row[j..j + 4].try_into().unwrap()),
                        std::sync::atomic::Ordering::Relaxed,
                    );
                }
            }
        }
        self.word(8).store(names.len().min(65537) as u32, SeqCst);
        // Keep the index dirty if a newer notification arrived during the scan.
        let _ = self
            .word(4)
            .compare_exchange(start, start.wrapping_add(1), SeqCst, SeqCst);
    }
}

fn socket(dir: &Path, name: &str) -> Result<UnixListener> {
    let path = dir.join(name);
    if let Ok(meta) = path.symlink_metadata() {
        ensure!(
            meta.file_type().is_socket(),
            "expected a Unix socket at {}",
            path.display()
        );
    }
    // Keep the staging name no longer than http.sock, including on deep mounts.
    let mut id = std::process::id();
    let (temp, listener) = loop {
        let temp = dir.join(format!(".{id:08x}"));
        match UnixListener::bind(&temp) {
            Ok(listener) => break (temp, listener),
            Err(e)
                if e.kind() == std::io::ErrorKind::AddrInUse
                    && id.wrapping_sub(std::process::id()) < 64 =>
            {
                id = id.wrapping_add(1)
            }
            Err(e) => return Err(e.into()),
        }
    };
    std::fs::set_permissions(&temp, std::fs::Permissions::from_mode(0o660))?;
    std::fs::rename(&temp, path)?;
    Ok(listener)
}

pub(crate) fn bind(dir: &str, table: &Arc<VhostTable>) -> Result<(UnixListener, UnixListener)> {
    let dir = Path::new(dir);
    ensure!(
        dir.is_absolute() && dir.is_dir(),
        "nginxBridge must be an existing absolute directory"
    );
    let index = Arc::new(Index::open(&dir.join("routes"))?);
    let publisher = Arc::downgrade(&index);
    let listener = socket(dir, "http.sock")?;
    let watch = socket(dir, "watch.sock")?;
    let (tx, rx) = std::sync::mpsc::sync_channel(1);
    let weak = Arc::downgrade(table);
    std::thread::Builder::new()
        .name("frpx-routes".into())
        .spawn(move || {
            let mut previous = Vec::new();
            let mut names: Vec<String> = Vec::new();
            let mut snapshot = Vec::new();
            loop {
                index.heartbeat();
                match rx.recv_timeout(Duration::from_secs(1)) {
                    Err(std::sync::mpsc::RecvTimeoutError::Timeout) => continue,
                    Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
                    Ok(()) => {}
                }
                // Coalesce bursts of registrations without delaying ordinary requests.
                std::thread::sleep(Duration::from_millis(5));
                let _ = rx.try_recv();
                let generation = index.word(4).load(SeqCst);
                if generation & 1 == 0 {
                    continue;
                }
                let Some(routes) = weak.upgrade() else { break };
                routes.http_domains(&mut snapshot);
                drop(routes);
                // Reuse the two generations of name buffers outside the router lock.
                let mut count = 0;
                for route in snapshot.drain(..) {
                    let domain = &route.domain;
                    if domain.is_empty() || domain.len() > 253 || domain.contains('\0') {
                        continue;
                    }
                    if count == names.len() {
                        names.push(String::new());
                    }
                    names[count].clone_from(domain);
                    names[count].make_ascii_lowercase();
                    count += 1;
                }
                names.truncate(count);
                names.sort_unstable();
                names.dedup();
                index.publish(&names, &previous, generation);
                std::mem::swap(&mut previous, &mut names);
            }
            index.publish(&[], &previous, index.invalidate());
        })?;
    table
        .nginx
        .set(Box::new(move || {
            if let Some(index) = publisher.upgrade() {
                index.invalidate();
                let _ = tx.try_send(());
            }
        }))
        .map_err(|_| anyhow::anyhow!("duplicate nginx bridge"))?;
    // Include routes registered between registry attachment and subscription.
    if let Some(notify) = table.nginx.get() {
        notify();
    }
    Ok((listener, watch))
}

pub(crate) async fn run(
    (listener, watch): (UnixListener, UnixListener),
    table: Arc<VhostTable>,
    registry: Arc<Registry>,
    opts: VhostOpts,
) {
    let shutdown = registry.shutdown();
    let mut watches = tokio::task::JoinSet::new();
    loop {
        let accepted = tokio::select! {
            _ = crate::serve::Shutdown::wait_opt(&shutdown) => break,
            _ = watches.join_next(), if !watches.is_empty() => continue,
            accepted = watch.accept() => {
                match accepted {
                    Ok((mut stream, _)) => {
                        watches.spawn(async move {
                            use tokio::io::AsyncReadExt;
                            let _ = stream.read_u8().await;
                        });
                    }
                    Err(e) => {
                        tracing::warn!("FrpX control socket: {e}");
                        tokio::time::sleep(Duration::from_millis(200)).await;
                    }
                }
                continue;
            }
            result = listener.accept() => result,
        };
        let (stream, _) = match accepted {
            Ok(v) => v,
            Err(e) => {
                tracing::warn!("FrpX socket: {e}");
                tokio::time::sleep(Duration::from_millis(200)).await;
                continue;
            }
        };
        let (table, registry, opts) = (table.clone(), registry.clone(), opts.clone());
        let task = async move {
            if let Err(e) = vhost::handle_nginx(stream, table, opts, registry).await {
                tracing::debug!("FrpX HTTP: {e:#}");
            }
        };
        if let Some(s) = &shutdown {
            s.spawn_tracked(task)
        } else {
            tokio::spawn(task);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn name(index: &Index, slot: usize) -> String {
        let bytes: Vec<u8> = (0..64)
            .flat_map(|word| {
                index
                    .word(16 + slot * 256 + word * 4)
                    .load(SeqCst)
                    .to_ne_bytes()
            })
            .take_while(|&byte| byte != 0)
            .collect();
        String::from_utf8(bytes).unwrap()
    }

    #[test]
    fn older_publication_keeps_newer_generation_dirty() {
        let index = Index {
            map: MmapMut::map_anon(SIZE).unwrap(),
            _lock: File::open("/dev/null").unwrap(),
        };
        let first = index.invalidate();
        let second = index.invalidate();
        assert_eq!(first & 1, 1);
        assert_eq!(second, first + 2);

        let previous = vec!["a.example".to_string(), "b.example".to_string()];
        index.publish(&previous, &[], first);
        assert_eq!(index.word(4).load(SeqCst), second);
        assert_eq!(index.word(8).load(SeqCst), 2);

        let current = vec!["a.example".to_string(), "c.example".to_string()];
        index.publish(&current, &previous, second);
        assert_eq!(index.word(4).load(SeqCst), second + 1);
        assert_eq!(index.word(4).load(SeqCst) & 1, 0);
        assert_eq!(index.word(8).load(SeqCst), 2);
        assert_eq!(name(&index, 0), current[0]);
        assert_eq!(name(&index, 1), current[1]);
    }
}

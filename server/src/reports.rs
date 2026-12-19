use std::{
    collections::{HashMap, HashSet, VecDeque},
    net::IpAddr,
    sync::{
        atomic::{AtomicBool, Ordering},
        Mutex, RwLock,
    },
    time::{Duration, Instant},
};

// All entries in a window share one lifetime. Keep both lookup and eviction bounded.
#[derive(Default)]
struct Window {
    entries: HashMap<IpAddr, Instant>,
    order: VecDeque<(IpAddr, Instant)>,
}

impl Window {
    fn add(&mut self, ip: IpAddr, lifetime: u64, capacity: usize) -> bool {
        let now = Instant::now();
        if self
            .entries
            .get(&ip)
            .is_some_and(|expiry| *expiry > now + Duration::from_secs(lifetime / 2))
        {
            return false;
        }
        while self
            .order
            .front()
            .is_some_and(|(_, end)| *end <= now || self.order.len() >= capacity)
        {
            let (old, expiry) = self.order.pop_front().unwrap();
            if self.entries.get(&old) == Some(&expiry) {
                self.entries.remove(&old);
            }
        }
        let end = now + Duration::from_secs(lifetime);
        self.order.push_back((ip, end));
        self.entries.insert(ip, end);
        true
    }
    fn contains(&self, ip: IpAddr) -> bool {
        self.entries
            .get(&ip)
            .is_some_and(|end| *end > Instant::now())
    }
}

#[derive(Default)]
struct Replay {
    ids: HashSet<[u8; 16]>,
    order: VecDeque<([u8; 16], Instant)>,
}
impl Replay {
    fn accept(&mut self, id: [u8; 16]) -> bool {
        let now = Instant::now();
        while self.order.front().is_some_and(|(_, expiry)| *expiry <= now) {
            let (old, _) = self.order.pop_front().unwrap();
            self.ids.remove(&old);
        }
        if self.ids.len() >= 65536 || !self.ids.insert(id) {
            return false;
        }
        self.order.push_back((id, now + Duration::from_secs(61)));
        true
    }
}

pub(crate) struct Reports {
    key: Vec<u8>,
    replay: Mutex<Replay>,
    local: RwLock<Window>,
    active: AtomicBool,
    #[cfg(unix)]
    sink: Option<(std::os::unix::net::UnixDatagram, std::path::PathBuf)>,
}

impl Reports {
    pub(crate) fn load(shared: bool) -> anyhow::Result<Option<Self>> {
        if std::env::var_os("FRPX_REPORT_KEY_FILE").is_none() {
            return Ok(None);
        }
        let key = nfrp_common::report_auth::key("FRPX_REPORT_KEY_FILE")?;
        let path = std::env::var_os("FRPX_HP_SOCKET").map(std::path::PathBuf::from);
        anyhow::ensure!(
            path.is_none() || (cfg!(unix) && shared),
            "FRPX_HP_SOCKET requires Unix and honeypotEnabled"
        );
        #[cfg(unix)]
        let sink = if let Some(p) = path {
            anyhow::ensure!(p.is_absolute(), "FRPX_HP_SOCKET must be absolute");
            let sock = std::os::unix::net::UnixDatagram::unbound()?;
            sock.set_nonblocking(true)?;
            Some((sock, p))
        } else {
            None
        };
        Ok(Some(Self {
            key,
            replay: Mutex::default(),
            local: RwLock::default(),
            active: AtomicBool::new(false),
            #[cfg(unix)]
            sink,
        }))
    }

    pub(crate) fn blocked(&self, ip: IpAddr) -> bool {
        self.active.load(Ordering::Acquire)
            && self.local.read().unwrap().contains(ip.to_canonical())
    }

    pub(crate) fn accept(&self, session: &str, value: &str) {
        let Some((ip, id)) = nfrp_common::report_auth::decode(&self.key, session, value) else {
            return;
        };
        if !self.replay.lock().unwrap().accept(id) {
            return;
        }
        #[cfg(unix)]
        if let Some((sock, path)) = &self.sink {
            let bytes = match ip {
                IpAddr::V4(v) => v.to_ipv6_mapped(),
                IpAddr::V6(v) => v,
            }
            .octets();
            match sock.send_to(&bytes, path) {
                Ok(16) => return,
                _ => tracing::warn!(%ip,"HoneyPot report unavailable, enforcing locally"),
            }
        }
        if self.local.write().unwrap().add(ip, 3600, 65536) {
            self.active.store(true, Ordering::Release);
            tracing::info!(%ip,"FrpX local ban active for 3600 seconds");
        }
    }
}

//! Read-only Linux x86-64 HoneyPot v6 ABI (table.h and table.c).
use anyhow::{ensure, Context, Result};
use memmap2::{MmapOptions, MmapRaw};
use std::net::IpAddr;
use std::sync::atomic::{AtomicU32, Ordering::SeqCst};
use std::time::{SystemTime, UNIX_EPOCH};

const SEQ: usize = 48; // magic + pthread_mutex_t
const HEADS: usize = SEQ + 32 + 65536 * 4 + 4;
const BUCKETS: usize = 1 << 20;
const ROWS: usize = (HEADS + BUCKETS * 4 + 7) & !7;

pub(crate) struct Table {
    map: MmapRaw,
    limit: usize,
}

impl Table {
    pub(crate) fn open(path: &str) -> Result<Self> {
        let file = std::fs::File::open(path)
            .with_context(|| format!("cannot open HoneyPot table {path}"))?;
        ensure!(
            cfg!(all(target_endian = "little", target_pointer_width = "64")),
            "unsupported HoneyPot reader architecture"
        );
        ensure!(
            file.metadata()?.is_file(),
            "expected a regular HoneyPot table file"
        );
        let map = MmapOptions::new()
            .map_raw_read_only(&file)
            .with_context(|| format!("cannot map HoneyPot table {path}"))?;
        ensure!(map.len() >= ROWS, "short HoneyPot header: {path}");
        let mut table = Self { map, limit: 0 };
        ensure!(
            table.key(0) == 0x48504f540006,
            "unsupported HoneyPot version: {path}"
        );
        let cap = u64::from(table.word(SEQ + 4));
        let size = ROWS as u64 + (cap + 4097) * 32 + (cap + 1) * 32;
        ensure!(
            cap > 0 && size == table.map.len() as u64,
            "invalid HoneyPot table layout: {path}"
        );
        table.limit = cap as usize + 4096;
        Ok(table)
    }

    #[inline]
    fn word(&self, offset: usize) -> u32 {
        // SAFETY: aligned header or validated row, never truncated while mapped.
        unsafe { &*self.map.as_ptr().add(offset).cast::<AtomicU32>() }.load(SeqCst)
    }

    #[inline]
    fn key(&self, offset: usize) -> u64 {
        // SAFETY: magic and both key fields in each checked row are 8-byte aligned.
        unsafe {
            &*self
                .map
                .as_ptr()
                .add(offset)
                .cast::<portable_atomic::AtomicU64>()
        }
        .load(SeqCst)
    }

    pub(crate) fn blocked(&self, ip: IpAddr) -> bool {
        self.matches(ip, false)
    }

    pub(crate) fn allowed(&self, ip: IpAddr) -> bool {
        self.matches(ip, true)
    }

    fn matches(&self, ip: IpAddr, allow: bool) -> bool {
        let bytes = match ip {
            IpAddr::V4(v) => v.to_ipv6_mapped(),
            IpAddr::V6(v) => v,
        }
        .octets();
        let [a, b] = [0, 8].map(|i| u64::from_le_bytes(bytes[i..i + 8].try_into().unwrap()));
        let mut v = a ^ b.wrapping_mul(0x9e3779b97f4a7c15);
        v = (v ^ (v >> 32)).wrapping_mul(0xd6e8feb86659fd93);
        let bucket = (v ^ (v >> 32)) as usize & (BUCKETS - 1);
        for _ in 0..8 {
            let seq = self.word(SEQ);
            if seq & 1 != 0 {
                std::hint::spin_loop();
                continue;
            }
            let mut index = self.word(HEADS + bucket * 4) as usize;
            let mut blocked = false;
            for _ in 0..self.limit {
                if index == 0 || index > self.limit {
                    break;
                }
                let row = ROWS + index * 32;
                if self.key(row) == a && self.key(row + 8) == b {
                    let flags = self.word(row + 24);
                    let until = self.word(row + 20);
                    blocked = flags != 0
                        && (flags & 4 != 0) == allow
                        && (until == 0
                            || SystemTime::now()
                                .duration_since(UNIX_EPOCH)
                                .unwrap_or_default()
                                .as_secs()
                                < u64::from(until));
                    break;
                }
                index = self.word(row + 28) as usize;
            }
            if self.word(SEQ) == seq {
                return blocked;
            }
        }
        // Match Nginx's bounded retry policy during concurrent writes.
        false
    }
}

#[cfg(test)]
#[path = "honeypot_tests.rs"]
mod tests;

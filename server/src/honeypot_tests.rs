#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

use super::Table;
use std::ffi::{c_char, c_int, c_uint};
use std::fs::File;
use std::net::IpAddr;
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::fs::FileExt;
use std::time::{SystemTime, UNIX_EPOCH};

// Linux x86-64 table.c ABI. Keep these offsets independent of the reader.
const MAGIC: u64 = 0x48504f540006;
const SEQ: u64 = 48;
const HEADS: u64 = 262228;
const ROWS: u64 = 4456536;
const BUCKETS: u64 = 1 << 20;
const CAP: u64 = 32;
const SIZE: u64 = ROWS + (CAP + 4097) * 32 + (CAP + 1) * 32;
const AUTO: u32 = 1;
const MANUAL: u32 = 2;
const WHITE: u32 = 4;
const PROTOCOL: u32 = 16;

extern "C" {
    fn memfd_create(name: *const c_char, flags: c_uint) -> c_int;
}

struct Fixture {
    file: File,
}

impl Fixture {
    fn empty() -> Self {
        // An anonymous file lets the reader use a real shared mapping without
        // leaving files behind or removing files from the filesystem.
        let fd = unsafe { memfd_create(c"honeypot-test".as_ptr(), 1) };
        assert!(fd >= 0, "memfd_create: {}", std::io::Error::last_os_error());
        let file = unsafe { File::from_raw_fd(fd) };
        Self { file }
    }

    fn new() -> Self {
        let f = Self::empty();
        f.file.set_len(SIZE).unwrap();
        f.write(0, &MAGIC.to_le_bytes());
        f.word(SEQ + 4, CAP as u32);
        f
    }

    fn path(&self) -> String {
        format!("/proc/self/fd/{}", self.file.as_raw_fd())
    }

    fn write(&self, offset: u64, data: &[u8]) {
        self.file.write_all_at(data, offset).unwrap();
    }

    fn word(&self, offset: u64, value: u32) {
        self.write(offset, &value.to_le_bytes());
    }

    fn read_word(&self, offset: u64) -> u32 {
        let mut bytes = [0; 4];
        self.file.read_exact_at(&mut bytes, offset).unwrap();
        u32::from_le_bytes(bytes)
    }

    fn update(&self, change: impl FnOnce()) {
        let seq = self.read_word(SEQ);
        assert_eq!(seq & 1, 0);
        self.word(SEQ, seq.wrapping_add(1));
        change();
        self.word(SEQ, seq.wrapping_add(2));
    }

    fn insert(&self, slot: u64, ip: IpAddr, flags: u32, until: u32) {
        assert!((1..=CAP + 4096).contains(&slot));
        let key = match ip {
            IpAddr::V4(v4) => v4.to_ipv6_mapped().octets(),
            IpAddr::V6(v6) => v6.octets(),
        };
        let a = u64::from_le_bytes(key[..8].try_into().unwrap());
        let b = u64::from_le_bytes(key[8..].try_into().unwrap());
        let mut v = a ^ b.wrapping_mul(0x9e3779b97f4a7c15);
        v = (v ^ (v >> 32)).wrapping_mul(0xd6e8feb86659fd93);
        let head = HEADS + ((v ^ (v >> 32)) & (BUCKETS - 1)) * 4;
        self.update(|| {
            let next = self.read_word(head);
            let mut row = [0; 32];
            row[..16].copy_from_slice(&key);
            row[20..24].copy_from_slice(&until.to_le_bytes());
            row[24..28].copy_from_slice(&flags.to_le_bytes());
            row[28..32].copy_from_slice(&next.to_le_bytes());
            self.write(ROWS + slot * 32, &row);
            self.word(head, slot as u32);
        });
    }

    fn flags(&self, slot: u64, flags: u32, until: u32) {
        self.update(|| {
            let row = ROWS + slot * 32;
            self.word(row + 20, until);
            self.word(row + 24, flags);
        });
    }
}

fn ip(text: &str) -> IpAddr {
    text.parse().unwrap()
}

fn now() -> u32 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as u32
}

#[test]
fn honeypot_observes_live_bans_unbans_and_allowlist() {
    let f = Fixture::new();
    let table = Table::open(&f.path()).unwrap();
    let v4 = ip("192.0.2.10");
    let v6 = ip("2001:db8::10");
    assert!(!table.blocked(v4));
    assert!(!table.blocked(v6));
    f.insert(1, v4, AUTO | PROTOCOL, 0);
    f.insert(CAP + 1, v6, MANUAL, 0);
    assert!(table.blocked(v4));
    assert!(table.blocked(ip("::ffff:192.0.2.10")));
    assert!(table.blocked(v6));
    f.flags(1, 0, 0);
    f.flags(CAP + 1, WHITE, 0);
    assert!(!table.blocked(v4));
    assert!(!table.blocked(v6));
    f.flags(CAP + 1, MANUAL, 0);
    assert!(table.blocked(v6));
}

#[test]
fn honeypot_respects_expiry() {
    let f = Fixture::new();
    let table = Table::open(&f.path()).unwrap();
    let address = ip("2001:db8::20");
    let time = now();
    f.insert(CAP + 1, address, MANUAL, time + 3600);
    assert!(table.blocked(address));
    f.flags(CAP + 1, MANUAL, time.saturating_sub(1));
    assert!(!table.blocked(address));
    f.flags(CAP + 1, WHITE, time + 3600);
    assert!(!table.blocked(address));
    f.flags(CAP + 1, MANUAL, 0);
    assert!(table.blocked(address));
}

#[test]
fn honeypot_follows_bucket_collisions_and_bounds_bad_indices() {
    let f = Fixture::new();
    let table = Table::open(&f.path()).unwrap();
    // These addresses occupy the same bucket in the v6 ABI.
    let first = ip("10.0.86.1");
    let second = ip("10.1.0.23");
    f.insert(1, first, AUTO, 0);
    f.insert(2, second, MANUAL, 0);
    assert!(table.blocked(first));
    assert!(table.blocked(second));
    f.update(|| f.word(ROWS + 2 * 32 + 28, u32::MAX));
    assert!(!table.blocked(first));
    assert!(table.blocked(second));
}

#[test]
fn honeypot_retries_incomplete_updates() {
    let f = Fixture::new();
    let table = Table::open(&f.path()).unwrap();
    let address = ip("192.0.2.30");
    f.insert(1, address, AUTO, 0);
    assert!(table.blocked(address));
    let seq = f.read_word(SEQ);
    f.word(SEQ, seq | 1);
    assert!(!table.blocked(address));
    f.word(SEQ, seq + 2);
    assert!(table.blocked(address));
}

#[test]
fn honeypot_rejects_invalid_files() {
    let empty = Fixture::empty();
    assert!(Table::open(&empty.path()).is_err());
    empty.file.set_len(64).unwrap();
    assert!(Table::open(&empty.path()).is_err());
    let bad_magic = Fixture::new();
    bad_magic.write(0, &0u64.to_le_bytes());
    assert!(Table::open(&bad_magic.path()).is_err());
    let bad_cap = Fixture::new();
    bad_cap.word(SEQ + 4, 0);
    assert!(Table::open(&bad_cap.path()).is_err());
    let wrong_size = Fixture::new();
    wrong_size.file.set_len(SIZE - 1).unwrap();
    assert!(Table::open(&wrong_size.path()).is_err());
    assert!(Table::open("/proc/self/no-such-honeypot-table").is_err());
}

#[test]
fn honeypot_security_context_respects_configuration_and_live_changes() {
    use crate::guard::SecurityContext;
    use nfrp_common::config::parse_server_toml_with_strict;

    let f = Fixture::new();
    let address = ip("192.0.2.40");
    let parse = |enabled: bool, path: &str| {
        let toml = format!("honeypotEnabled = {enabled}\nhoneypotTable = {path:?}\n");
        let config = parse_server_toml_with_strict(&toml, true).unwrap();
        assert_eq!(config.honeypot_enabled, enabled);
        assert_eq!(config.honeypot_table, path);
        config
    };
    let missing = "/proc/self/no-such-honeypot-table";
    let disabled = parse(false, missing);
    assert!(SecurityContext::from_config(&disabled)
        .unwrap()
        .check_ip(address)
        .is_ok());
    assert!(SecurityContext::from_config(&parse(true, missing)).is_err());
    let config = parse(true, &f.path());
    let context = SecurityContext::from_config(&config).unwrap();
    assert!(context.check_ip(address).is_ok());
    f.insert(1, address, AUTO, 0);
    assert!(context.check_ip(address).is_err());
    f.flags(1, WHITE, 0);
    assert!(context.check_ip(address).is_ok());
}

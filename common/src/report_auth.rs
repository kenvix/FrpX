use anyhow::{ensure, Result};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine};
use hmac::{Hmac, Mac};
use sha2::Sha256;
use std::{
    net::IpAddr,
    time::{SystemTime, UNIX_EPOCH},
};

pub fn key(variable: &str) -> Result<Vec<u8>> {
    let path = std::env::var_os(variable).ok_or_else(|| anyhow::anyhow!("missing {variable}"))?;
    let file = std::fs::File::open(path)?;
    use std::io::Read;
    let mut key = Vec::new();
    file.take(131).read_to_end(&mut key)?;
    if key.last() == Some(&b'\n') {
        key.pop();
        if key.last() == Some(&b'\r') {
            key.pop();
        }
    }
    ensure!(
        (32..=128).contains(&key.len()) && key.iter().all(u8::is_ascii_graphic),
        "{variable} requires 32 to 128 printable non-space ASCII bytes"
    );
    Ok(key)
}
pub fn challenge() -> [u8; 32] {
    rand::random()
}
fn mac(key: &[u8], parts: &[&[u8]]) -> Hmac<Sha256> {
    let mut h = Hmac::<Sha256>::new_from_slice(key).expect("HMAC key");
    for part in parts {
        h.update(part);
    }
    h
}
pub fn sign(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    mac(key, parts).finalize().into_bytes().into()
}
pub fn verify(key: &[u8], parts: &[&[u8]], tag: &[u8]) -> bool {
    mac(key, parts).verify_slice(tag).is_ok()
}
fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
pub fn encode(key: &[u8], session: &str, ip: IpAddr) -> String {
    let body = format!(
        "{} {} {}",
        now(),
        B64.encode(rand::random::<[u8; 16]>()),
        ip
    );
    let tag = sign(
        key,
        &[b"frpx.ban.v1\0", session.as_bytes(), b"\0", body.as_bytes()],
    );
    format!("{} {}", body, B64.encode(tag))
}
pub fn decode(key: &[u8], session: &str, wire: &str) -> Option<(IpAddr, [u8; 16])> {
    if wire.len() > 128 {
        return None;
    }
    let (body, tag) = wire.rsplit_once(' ')?;
    let tag = B64.decode(tag).ok()?;
    if !verify(
        key,
        &[b"frpx.ban.v1\0", session.as_bytes(), b"\0", body.as_bytes()],
        &tag,
    ) {
        return None;
    }
    let mut fields = body.split(' ');
    if now().abs_diff(fields.next()?.parse().ok()?) > 30 {
        return None;
    }
    let nonce = B64.decode(fields.next()?).ok()?.try_into().ok()?;
    let ip = fields.next()?.parse::<IpAddr>().ok()?.to_canonical();
    if fields.next().is_some() || ip.is_multicast() || ip.is_unspecified() || ip.is_loopback() {
        return None;
    }
    Some((ip, nonce))
}

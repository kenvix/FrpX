//! 官方 frp `pkg/nathole` 的 UDP 控制报文编解码。
//!
//! 与 `pkg/nathole.EncodeMessage` 一致：先按 golib msg/json 的
//! `[type][i64 len][json]` 打包，再用 `golib/crypto.Encode` 的
//! `PBKDF2-HMAC-SHA1(key, "frp", 64, 16) + AES-128-CFB + 16B IV`
//! 加密。frp 的 client/server service 启动时把 golib 的 `crypto.DefaultSalt`
//! 改成了 `frp`，所以与 frp 控制通道使用同一个盐。

use anyhow::{bail, Context, Result};
use hmac::{Hmac, Mac};
use sha1::Sha1;

use crate::frp::msg::NatHoleSid;

const TYPE_NAT_HOLE_SID: u8 = crate::frp::v1::TYPE_NAT_HOLE_SID;
const SALT: &[u8] = b"frp";

fn derive_key(key: &[u8]) -> [u8; 16] {
    let mut block = [0u8; 20];
    {
        let mut mac = <Hmac<Sha1> as Mac>::new_from_slice(key).expect("HMAC 接受任意长度密钥");
        mac.update(SALT);
        mac.update(&1u32.to_be_bytes());
        block.copy_from_slice(&mac.finalize().into_bytes());
    }
    let mut acc = block;
    for _ in 1..64 {
        let mut mac = <Hmac<Sha1> as Mac>::new_from_slice(key).expect("HMAC 接受任意长度密钥");
        mac.update(&block);
        block.copy_from_slice(&mac.finalize().into_bytes());
        for (a, b) in acc.iter_mut().zip(block.iter()) {
            *a ^= *b;
        }
    }
    let mut out = [0u8; 16];
    out.copy_from_slice(&acc[..16]);
    out
}

pub fn encode_sid(m: &NatHoleSid, key: &[u8]) -> Result<Vec<u8>> {
    let json = serde_json::to_vec(m).context("序列化 NatHoleSid 失败")?;
    let mut payload = crate::frp::v1::encode_msg(TYPE_NAT_HOLE_SID, &json);
    let key = derive_key(key);
    let mut iv = [0u8; 16];
    aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut iv)
        .map_err(|_| anyhow::anyhow!("系统随机数不可用"))?;
    let mut cfb = crate::frp::v1::Cfb::new(&key, &iv);
    cfb.encrypt(&mut payload);
    let mut out = Vec::with_capacity(16 + payload.len());
    out.extend_from_slice(&iv);
    out.extend_from_slice(&payload);
    Ok(out)
}

pub fn decode_sid(data: &[u8], key: &[u8]) -> Result<NatHoleSid> {
    if data.len() < 16 {
        bail!("NatHole 密文太短（{} 字节）", data.len());
    }
    let key = derive_key(key);
    let mut payload = data[16..].to_vec();
    let mut iv = [0u8; 16];
    iv.copy_from_slice(&data[..16]);
    let mut cfb = crate::frp::v1::Cfb::new(&key, &iv);
    cfb.decrypt(&mut payload);
    let Some((ty, json)) =
        crate::frp::v1::take_msg(&mut payload).context("解析 NatHoleSid 帧失败")?
    else {
        bail!("NatHoleSid 帧不完整");
    };
    if ty != TYPE_NAT_HOLE_SID {
        bail!("NatHole 消息类型错误：{ty}");
    }
    serde_json::from_slice(&json).context("解析 NatHoleSid JSON 失败")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sid_encrypt_roundtrip_and_wrong_key_rejected() {
        let m = NatHoleSid {
            transaction_id: "txn".into(),
            sid: "sid".into(),
            response: false,
            nonce: "nonce".into(),
        };
        let raw = encode_sid(&m, b"secret").unwrap();
        let got = decode_sid(&raw, b"secret").unwrap();
        assert_eq!(got.sid, "sid");
        assert_eq!(got.transaction_id, "txn");
        let mut other = raw.clone();
        other[20] ^= 0x80;
        assert!(decode_sid(&other, b"wrong").is_err());
    }

    #[test]
    fn sid_key_matches_frp_service_salt() {
        assert_eq!(derive_key(b"x"), crate::frp::v1::derive_key(b"x"));
        assert_eq!(derive_key(b"x").len(), 16);
    }
}

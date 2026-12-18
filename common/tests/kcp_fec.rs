//! kcp-go v5.6.73 FEC 线格式的 golden 对拍。
//!
//! `fixtures/kcp_fec_vectors.json` 不是手算的：它由 Go 1.25 + kcp-go v5.6.73
//! 的 `newFECEncoder(10, 3, 0)` / `newFECDecoder(10, 3)`（以及
//! klauspost/reedsolomon v1.12.0）实际跑出来。测试把这些字节逐字钉死：
//! 编码器发出的 10 个数据分片 + 3 个校验分片必须与官方完全一致，解码器在
//! 丢掉 2/3 个数据分片后恢复出的原始分片（含 2 字节 size 与补零）也必须一致。
//!
//! 只要这组测试绿，`transport.protocol = "kcp"` 的 FEC 层就与官方 frp
//! v0.72.1 的 kcp-go 同构；真实进程互通的探测见 `C:\t-frp-r27-kcp` 的脚本。

#![cfg(feature = "kcp")]

use nfrp_common::frp::kcp_fec::{
    FecDecoder, FecEncoder, FecPayload, DATA_SHARDS, FEC_HEADER_SIZE_PLUS2, PARITY_SHARDS,
    SHARD_SIZE, TYPE_DATA, TYPE_PARITY,
};
use serde_json::Value;

fn fixture() -> Value {
    serde_json::from_str(include_str!("fixtures/kcp_fec_vectors.json"))
        .expect("fixture 必须是合法 JSON")
}

fn decode_hex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2), "hex 长度必须为偶数");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("合法 hex"))
        .collect()
}

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn hex_list(v: &Value, key: &str) -> Vec<Vec<u8>> {
    v[key]
        .as_array()
        .unwrap_or_else(|| panic!("fixture 缺少数组字段 {key}"))
        .iter()
        .map(|x| decode_hex(x.as_str().expect("数组元素应为 hex 字符串")))
        .collect()
}

fn packets() -> Vec<Vec<u8>> {
    hex_list(&fixture(), "packets")
}

/// 跑一遍解码器：丢弃 `dropped` 里的包下标，返回直接数据与恢复出的原始分片。
type DecodeOutput = (Vec<(usize, Vec<u8>)>, Vec<Vec<u8>>);

fn decode_with_drops(pkts: &[Vec<u8>], dropped: &[usize]) -> DecodeOutput {
    let mut dec = FecDecoder::new();
    let mut direct = Vec::new();
    let mut recovered = Vec::new();
    for (i, p) in pkts.iter().enumerate() {
        if dropped.contains(&i) {
            continue;
        }
        let out = dec.decode(p);
        if let FecPayload::Data(d) = out.payload {
            direct.push((i, d.to_vec()));
        }
        recovered.extend(out.recovered);
    }
    (direct, recovered)
}

#[test]
fn parity_coefficients_match_klauspost_reedsolomon() {
    let v = fixture();
    let expected = hex_list(&v, "coefficients");
    assert_eq!(expected.len(), PARITY_SHARDS);
    let got = nfrp_common::frp::kcp_fec::parity_matrix();
    for (r, row) in expected.iter().enumerate() {
        assert_eq!(
            row.len(),
            DATA_SHARDS,
            "系数矩阵第 {r} 行应有 {DATA_SHARDS} 个字节"
        );
        assert_eq!(
            got[r].as_slice(),
            row.as_slice(),
            "第 {r} 行校验系数与 klauspost/reedsolomon v1.12.0 不一致"
        );
    }
}

#[test]
fn encoder_matches_kcp_go_byte_for_byte() {
    let pkts = packets();
    assert_eq!(pkts.len(), SHARD_SIZE);

    let mut enc = FecEncoder::new();
    let mut wire: Vec<Vec<u8>> = Vec::new();
    for (i, p) in pkts[..DATA_SHARDS].iter().enumerate() {
        assert_eq!(
            nfrp_common::frp::kcp_fec::flag_of(p),
            Some(TYPE_DATA),
            "golden 第 {i} 包应是数据分片"
        );
        // 数据分片里的 KCP 报文从 FEC 头（8 字节）之后开始。
        let produced = enc.encode(&p[FEC_HEADER_SIZE_PLUS2..]);
        if i + 1 < DATA_SHARDS {
            assert_eq!(produced.len(), 1, "未凑满 10 片前只应发数据分片");
        } else {
            assert_eq!(
                produced.len(),
                1 + PARITY_SHARDS,
                "第 10 片后应追加 3 片校验"
            );
        }
        wire.extend(produced);
    }

    assert_eq!(wire.len(), SHARD_SIZE);
    for (i, (got, want)) in wire.iter().zip(pkts.iter()).enumerate() {
        assert_eq!(
            hex(got),
            hex(want),
            "第 {i} 个 FEC 包与 kcp-go 不一致（seqid/type/size/RS 任一字节）"
        );
    }
    assert_eq!(enc.next_seqid(), SHARD_SIZE as u32);
}

#[test]
fn no_loss_passes_all_data_shards_directly() {
    let pkts = packets();
    let mut dec = FecDecoder::new();
    let mut direct = Vec::new();
    let mut recovered = Vec::new();
    for (i, p) in pkts.iter().enumerate() {
        let out = dec.decode(p);
        match out.payload {
            FecPayload::Data(d) => {
                assert!(i < DATA_SHARDS, "只有前 10 个槽位是数据分片");
                direct.push(d.to_vec());
            }
            FecPayload::None => assert!(i >= DATA_SHARDS, "数据分片必须被识别为 Data"),
            FecPayload::Raw(_) => panic!("FEC 包不应被当成裸 KCP"),
        }
        recovered.extend(out.recovered);
    }
    assert_eq!(direct.len(), DATA_SHARDS);
    for (got, want) in direct.iter().zip(pkts[..DATA_SHARDS].iter()) {
        assert_eq!(got.as_slice(), &want[FEC_HEADER_SIZE_PLUS2..]);
    }
    assert!(recovered.is_empty(), "数据全齐时无需恢复");
}

#[test]
fn decoder_recovers_two_missing_data_shards_like_kcp_go() {
    let pkts = packets();
    let expected = hex_list(&fixture(), "recovered_drop_2_data_1_parity");
    assert_eq!(expected.len(), 2);

    // 丢数据分片 2、7 与校验分片 12（seqid 12）。
    let (direct, recovered) = decode_with_drops(&pkts, &[2, 7, 12]);
    assert_eq!(direct.len(), 8, "剩下 8 个数据分片应当直接收到");
    assert_eq!(recovered.len(), expected.len(), "应恢复 2 个数据分片");
    for (i, (got, want)) in recovered.iter().zip(expected.iter()).enumerate() {
        assert_eq!(hex(got), hex(want), "恢复出的第 {i} 个分片与 kcp-go 不一致");
    }
    // 恢复值的布局：[2 字节 size][KCP 报文][补零]。去掉 size/补零后必须等于原包。
    for (i, missing) in [2usize, 7].into_iter().enumerate() {
        let payload =
            nfrp_common::frp::kcp_fec::recovered_payload(&recovered[i]).expect("size 合法");
        assert_eq!(
            payload,
            &pkts[missing][FEC_HEADER_SIZE_PLUS2..],
            "恢复出的 KCP 报文应与原始数据分片 {missing} 一致"
        );
    }
    // 校验分片标记
    assert_eq!(
        nfrp_common::frp::kcp_fec::flag_of(&pkts[12]),
        Some(TYPE_PARITY)
    );
}

#[test]
fn decoder_recovers_three_missing_data_shards_like_kcp_go() {
    let pkts = packets();
    let expected = hex_list(&fixture(), "recovered_drop_3_data");
    assert_eq!(expected.len(), 3);

    // 丢数据分片 0、4、9；13 片里剩下 10 片（7 数据 + 3 校验）。
    let (direct, recovered) = decode_with_drops(&pkts, &[0, 4, 9]);
    assert_eq!(direct.len(), 7);
    assert_eq!(recovered.len(), expected.len(), "3 个缺失数据分片都应恢复");
    for (i, (got, want)) in recovered.iter().zip(expected.iter()).enumerate() {
        assert_eq!(hex(got), hex(want), "恢复出的第 {i} 个分片与 kcp-go 不一致");
    }
    for (i, missing) in [0usize, 4, 9].into_iter().enumerate() {
        let payload =
            nfrp_common::frp::kcp_fec::recovered_payload(&recovered[i]).expect("size 合法");
        assert_eq!(payload, &pkts[missing][FEC_HEADER_SIZE_PLUS2..]);
    }
}

/// 官方编码器在数据间隔 > 500ms 时会跳过校验分片并把 seqid 空出 3 个：
/// 第 0 组只发 seqid 0..9，下一组从 13 开始。解码器必须按 `seqid / 13`
/// 分组，不能假设 seqid 连续。
#[test]
fn decoder_handles_skipped_parity_and_seqid_gap() {
    let v = fixture();
    let group1 = hex_list(&v, "second_group_packets");
    let expected = hex_list(&v, "second_group_recovered");
    assert_eq!(group1.len(), SHARD_SIZE);
    assert_eq!(expected.len(), 2);
    assert_eq!(
        nfrp_common::frp::kcp_fec::seqid_of(&group1[0]),
        Some(SHARD_SIZE as u32),
        "第二组应从 seqid 13 开始（第 0 组跳过了 3 个校验 seqid）"
    );

    // 丢数据分片 1、6 与校验分片 11。
    let (direct, recovered) = decode_with_drops(&group1, &[1, 6, 11]);
    assert_eq!(direct.len(), 8);
    assert_eq!(recovered.len(), 2);
    for (got, want) in recovered.iter().zip(expected.iter()) {
        assert_eq!(hex(got), hex(want), "跳组场景下恢复值与 kcp-go 不一致");
    }
    for (i, missing) in [1usize, 6].into_iter().enumerate() {
        let payload = nfrp_common::frp::kcp_fec::recovered_payload(&recovered[i]).unwrap();
        assert_eq!(payload, &group1[missing][FEC_HEADER_SIZE_PLUS2..]);
    }
}

#[test]
fn bare_kcp_is_passed_through_unchanged() {
    // 取一个真实 golden 数据分片里的 KCP 报文当"裸 KCP"：offset 4..6 是
    // cmd/frg（0x51 0x00），不会被误认成 FEC type。
    let pkts = packets();
    let raw = &pkts[0][FEC_HEADER_SIZE_PLUS2..];
    let mut dec = FecDecoder::new();
    let out = dec.decode(raw);
    assert_eq!(out.payload, FecPayload::Raw(raw));
    assert!(out.recovered.is_empty());
    assert_eq!(dec.pending_groups(), 0, "裸 KCP 不应改动 FEC 分组状态");
}

#[test]
fn parity_only_group_without_recovery_does_not_panic() {
    // 只收到校验分片（例如数据分片全丢）不能恢复，也不能炸。
    let pkts = packets();
    let mut dec = FecDecoder::new();
    let mut rec = 0;
    for p in &pkts[DATA_SHARDS..] {
        let out = dec.decode(p);
        rec += out.recovered.len();
    }
    assert_eq!(rec, 0);
    assert_eq!(dec.pending_groups(), 1);
}

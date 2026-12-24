use super::{apply, scalar};
use std::hint::black_box;
use std::time::Instant;

type Kernel = fn(&mut [u8], &[u8], u8);

const GUARD: u8 = 0xA7;

fn available_kernels() -> Vec<(&'static str, Kernel)> {
    let mut kernels: Vec<(&'static str, Kernel)> = vec![("scalar", scalar), ("apply", apply)];

    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    {
        if std::is_x86_feature_detected!("ssse3") {
            kernels.push(("ssse3", |dst, src, coefficient| unsafe {
                super::ssse3(dst, src, coefficient)
            }));
        }

        if std::is_x86_feature_detected!("avx2") {
            kernels.push(("avx2", |dst, src, coefficient| unsafe {
                super::avx2(dst, src, coefficient)
            }));
        }

        if std::is_x86_feature_detected!("avx512f") && std::is_x86_feature_detected!("avx512bw") {
            kernels.push(("avx512", |dst, src, coefficient| unsafe {
                super::avx512(dst, src, coefficient)
            }));
        }
    }

    #[cfg(target_arch = "aarch64")]
    {
        if std::arch::is_aarch64_feature_detected!("neon") {
            kernels.push(("neon", |dst, src, coefficient| unsafe {
                super::neon(dst, src, coefficient)
            }));
        }
    }

    kernels
}

fn unaligned_offset(buffer: &[u8], minimum: usize) -> usize {
    (minimum..minimum + 64)
        .find(|offset| {
            let address = buffer.as_ptr() as usize + offset;
            address & 63 != 0
        })
        .expect("a byte offset should make the slice unaligned for SIMD widths")
}

fn fill_pattern(bytes: &mut [u8], seed: u8) {
    for (index, byte) in bytes.iter_mut().enumerate() {
        *byte = (index as u8).wrapping_mul(73).wrapping_add(seed);
    }
}

fn check_case(
    len: usize,
    destination_extra: usize,
    src_minimum_offset: usize,
    dst_minimum_offset: usize,
    kernels: &[(&'static str, Kernel)],
) {
    check_case_with_lengths(
        len,
        len + destination_extra,
        src_minimum_offset,
        dst_minimum_offset,
        kernels,
    );
}

fn check_case_with_lengths(
    len: usize,
    destination_len: usize,
    src_minimum_offset: usize,
    dst_minimum_offset: usize,
    kernels: &[(&'static str, Kernel)],
) {
    let mut src_storage = vec![GUARD; len + 160];
    let src_start = unaligned_offset(&src_storage, src_minimum_offset);
    fill_pattern(&mut src_storage[src_start..src_start + len], 0x39);
    let src_snapshot = src_storage.clone();

    let mut destination_initial = vec![GUARD; destination_len + 160];
    let dst_start = unaligned_offset(&destination_initial, dst_minimum_offset);
    fill_pattern(
        &mut destination_initial[dst_start..dst_start + destination_len],
        0xC1,
    );

    let source = &src_storage[src_start..src_start + len];
    let mut expected = destination_initial.clone();
    let mut actuals: Vec<(&'static str, Vec<u8>)> = kernels
        .iter()
        .map(|&(name, _)| (name, destination_initial.clone()))
        .collect();

    for coefficient in 0..=u8::MAX {
        expected.copy_from_slice(&destination_initial);
        scalar(
            &mut expected[dst_start..dst_start + destination_len],
            source,
            coefficient,
        );

        for ((name, kernel), (actual_name, actual)) in kernels.iter().zip(actuals.iter_mut()) {
            debug_assert_eq!(*name, *actual_name);
            actual.copy_from_slice(&destination_initial);
            kernel(
                &mut actual[dst_start..dst_start + destination_len],
                source,
                coefficient,
            );

            if actual.as_slice() != expected.as_slice() {
                let mismatch = actual
                    .iter()
                    .zip(expected.iter())
                    .position(|(actual_byte, expected_byte)| actual_byte != expected_byte)
                    .expect("different buffers must have a differing byte");
                panic!(
                    "{name} disagreed with scalar for len={len}, destination_len={destination_len}, coefficient={coefficient}, byte={mismatch}: expected {}, got {}",
                    expected[mismatch], actual[mismatch]
                );
            }

            assert!(
                src_storage == src_snapshot,
                "{name} changed the input for len={len}, coefficient={coefficient}"
            );
        }
    }
}

#[test]
fn simd_matches_scalar_for_all_coefficients_and_boundaries() {
    let kernels = available_kernels();
    let lengths = [
        0, 1, 2, 3, 7, 15, 16, 17, 31, 32, 33, 47, 63, 64, 65, 95, 127, 128, 129, 255, 257, 511,
        513, 1023, 1024, 1025,
    ];
    let alignment_offsets = [(1, 3), (7, 15), (31, 5)];
    let destination_extras = [0, 1, 17, 65];

    for &len in &lengths {
        for &destination_extra in &destination_extras {
            for &(src_offset, dst_offset) in &alignment_offsets {
                check_case(len, destination_extra, src_offset, dst_offset, &kernels);
            }
        }
    }
}

#[test]
fn simd_preserves_guards_with_smaller_destinations() {
    let kernels = available_kernels();
    let cases = [
        (1, 0),
        (15, 1),
        (16, 15),
        (17, 16),
        (31, 17),
        (32, 31),
        (33, 16),
        (63, 32),
        (64, 33),
        (65, 63),
        (129, 64),
    ];
    let alignment_offsets = [(1, 3), (7, 15), (31, 5)];

    for &(source_len, destination_len) in &cases {
        for &(src_offset, dst_offset) in &alignment_offsets {
            check_case_with_lengths(
                source_len,
                destination_len,
                src_offset,
                dst_offset,
                &kernels,
            );
        }
    }
}

#[test]
#[ignore = "manual SIMD throughput benchmark"]
fn benchmark_fec_simd_throughput() {
    const SIZES: [usize; 4] = [64, 256, 1400, 8192];
    const REPEATS: usize = 7;
    const TARGET_BYTES_PER_REPEAT: usize = 8 * 1024 * 1024;
    const COEFFICIENT: u8 = 0xB7;

    let kernels = available_kernels();
    println!("FEC SIMD throughput, median of {REPEATS} samples");

    for size in SIZES {
        let mut source_storage = vec![GUARD; size + 160];
        let source_start = unaligned_offset(&source_storage, 1);
        fill_pattern(&mut source_storage[source_start..source_start + size], 0x5D);
        let source = &source_storage[source_start..source_start + size];

        let mut destination_storage = vec![GUARD; size + 160];
        let destination_start = unaligned_offset(&destination_storage, 3);
        let mut initial_destination = vec![0u8; size];
        fill_pattern(&mut initial_destination, 0xA9);
        let iterations = (TARGET_BYTES_PER_REPEAT / size).max(1);
        let bytes_processed = size * iterations;

        println!("\n{size} bytes per call:");
        for &(name, kernel) in &kernels {
            let mut rates = Vec::with_capacity(REPEATS);

            for _ in 0..REPEATS {
                destination_storage[destination_start..destination_start + size]
                    .copy_from_slice(&initial_destination);
                let destination =
                    &mut destination_storage[destination_start..destination_start + size];

                let start = Instant::now();
                for _ in 0..iterations {
                    kernel(
                        black_box(&mut *destination),
                        black_box(source),
                        black_box(COEFFICIENT),
                    );
                }
                let elapsed_seconds = start.elapsed().as_secs_f64();
                black_box(&*destination);

                let mebibytes = bytes_processed as f64 / (1024.0 * 1024.0);
                rates.push(mebibytes / elapsed_seconds);
            }

            rates.sort_by(f64::total_cmp);
            println!("  {name:>8}: {:>10.2} MiB/s", rates[REPEATS / 2]);
        }
    }
}

#[test]
fn encode_batch_matches_public_encode_across_sizes_groups_and_paws_wrap() {
    use super::super::{
        FecDecoder, FecEncoder, FecPayload, GROUP_COUNT, MAX_SHARD_SETS, PAWS, SHARD_SIZE,
    };

    let packet_lengths = [
        1400, 32, 1400, 0, 257, 64, 1024, 1, 1400, 17, 15, 1400, 2, 768, 31, 1300, 0, 512, 16,
        1400, 5, 900,
    ];
    let mut batch_encoder = FecEncoder::new();
    let mut public_encoder = FecEncoder::new();
    batch_encoder.next_seqid = PAWS - SHARD_SIZE as u32;
    public_encoder.next_seqid = PAWS - SHARD_SIZE as u32;
    let mut first_group_data = Vec::with_capacity(super::super::DATA_SHARDS);
    let mut first_group_parity = Vec::new();

    for (index, &packet_len) in packet_lengths.iter().enumerate() {
        let mut packet = vec![0; packet_len];
        fill_pattern(&mut packet, index as u8);

        let expected = public_encoder.encode(&packet);
        let actual = batch_encoder.encode_batch(&packet);
        assert_eq!(
            actual,
            expected.as_slice(),
            "batch output differed at input {index} with payload length {packet_len}"
        );
        assert_eq!(batch_encoder.next_seqid, public_encoder.next_seqid);
        if index < super::super::DATA_SHARDS {
            first_group_data.push(expected[0].clone());
            if index + 1 == super::super::DATA_SHARDS {
                first_group_parity.extend(expected[1..].iter().cloned());
            }
        }
    }

    let mut decoder = FecDecoder::new();
    for packet in &first_group_data {
        let decoded = decoder.decode(packet);
        assert!(matches!(decoded.payload, FecPayload::Data(_)));
        assert!(decoded.recovered.is_empty());
    }
    assert_eq!(decoder.pending_groups(), 0);

    for parity in &first_group_parity {
        let decoded = decoder.decode(parity);
        assert_eq!(decoded.payload, FecPayload::None);
        assert!(decoded.recovered.is_empty());
        assert_eq!(decoder.pending_groups(), 0);
    }

    let duplicate = decoder.decode(&first_group_data[0]);
    assert!(matches!(duplicate.payload, FecPayload::Data(_)));
    assert!(duplicate.recovered.is_empty());
    assert_eq!(decoder.pending_groups(), 0);

    let feed_group = |decoder: &mut FecDecoder, group_id: u32| {
        let seqid = group_id * SHARD_SIZE as u32;
        let mut datagram = vec![0u8; super::super::FEC_HEADER_SIZE_PLUS2 + 24];
        datagram[..4].copy_from_slice(&seqid.to_le_bytes());
        datagram[4..6].copy_from_slice(&super::super::TYPE_DATA.to_le_bytes());
        datagram[6..8].copy_from_slice(&26u16.to_le_bytes());
        let decoded = decoder.decode(&datagram);
        assert!(matches!(decoded.payload, FecPayload::Data(_)));
        assert!(decoded.recovered.is_empty());
    };

    let last = GROUP_COUNT - 1;
    let rollover_groups = [0, last, last - 1, last - 2];
    let mut permutation_count = 0;
    for a in 0..rollover_groups.len() {
        for b in 0..rollover_groups.len() {
            for c in 0..rollover_groups.len() {
                for d in 0..rollover_groups.len() {
                    if a == b || a == c || a == d || b == c || b == d || c == d {
                        continue;
                    }
                    let mut window_decoder = FecDecoder::new();
                    for index in [a, b, c, d] {
                        feed_group(&mut window_decoder, rollover_groups[index]);
                        assert!(window_decoder.pending_groups() <= (MAX_SHARD_SETS + 1) as usize);
                    }
                    assert_eq!(
                        window_decoder.pending_groups(),
                        (MAX_SHARD_SETS + 1) as usize
                    );

                    feed_group(&mut window_decoder, last - 3);
                    assert_eq!(
                        window_decoder.pending_groups(),
                        (MAX_SHARD_SETS + 1) as usize
                    );
                    feed_group(&mut window_decoder, 1);
                    assert_eq!(
                        window_decoder.pending_groups(),
                        (MAX_SHARD_SETS + 1) as usize
                    );
                    permutation_count += 1;
                }
            }
        }
    }
    assert_eq!(permutation_count, 24);

    let mut jump_decoder = FecDecoder::new();
    let mut newest = 0;
    feed_group(&mut jump_decoder, newest);
    let jump = GROUP_COUNT / 2 - 1;
    for _ in 0..8 {
        newest = (newest + jump) % GROUP_COUNT;
        feed_group(&mut jump_decoder, newest);
        assert!(jump_decoder.pending_groups() <= (MAX_SHARD_SETS + 1) as usize);
        for age in 1..=MAX_SHARD_SETS {
            let group_id = (newest + GROUP_COUNT - age) % GROUP_COUNT;
            feed_group(&mut jump_decoder, group_id);
            assert!(jump_decoder.pending_groups() <= (MAX_SHARD_SETS + 1) as usize);
        }
        assert_eq!(jump_decoder.pending_groups(), (MAX_SHARD_SETS + 1) as usize);
    }
}

#[test]
#[ignore = "manual FEC encoder throughput benchmark"]
fn benchmark_fec_encoder_and_batch() {
    const PAYLOAD_SIZE: usize = 1400;
    const REPEATS: usize = 7;
    const TARGET_BYTES_PER_REPEAT: usize = 8 * 1024 * 1024;

    let mut packet = vec![0; PAYLOAD_SIZE];
    fill_pattern(&mut packet, 0x5D);
    let iterations = (TARGET_BYTES_PER_REPEAT / PAYLOAD_SIZE).max(1);
    let bytes_processed = PAYLOAD_SIZE * iterations;
    let mebibytes = bytes_processed as f64 / (1024.0 * 1024.0);
    println!("FEC encoder throughput for 1400-byte payloads, median of {REPEATS} samples");

    let mut encode_rates = Vec::with_capacity(REPEATS);
    let mut batch_rates = Vec::with_capacity(REPEATS);
    for _ in 0..REPEATS {
        let mut encoder = super::super::FecEncoder::new();
        let start = Instant::now();
        for _ in 0..iterations {
            let output = encoder.encode(black_box(&packet));
            black_box(&output);
        }
        encode_rates.push(mebibytes / start.elapsed().as_secs_f64());

        let mut encoder = super::super::FecEncoder::new();
        let start = Instant::now();
        for _ in 0..iterations {
            let output = encoder.encode_batch(black_box(&packet));
            black_box(output);
        }
        batch_rates.push(mebibytes / start.elapsed().as_secs_f64());
    }

    encode_rates.sort_by(f64::total_cmp);
    batch_rates.sort_by(f64::total_cmp);
    println!(
        "  {:>12}: {:>10.2} MiB/s",
        "encode",
        encode_rates[REPEATS / 2]
    );
    println!(
        "  {:>12}: {:>10.2} MiB/s",
        "encode_batch",
        batch_rates[REPEATS / 2]
    );
}

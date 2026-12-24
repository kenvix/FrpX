use super::{apply, scalar};
use std::hint::black_box;
use std::time::Instant;

type Kernel = fn(&mut [u8], &[u8], u8);

const GUARD: u8 = 0xA7;

fn available_kernels() -> Vec<(&'static str, Kernel)> {
    let mut kernels: Vec<(&'static str, Kernel)> = vec![("scalar", scalar), ("apply", apply)];

    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    {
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
    let destination_len = len + destination_extra;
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
                    "{name} disagreed with scalar for len={len}, destination_extra={destination_extra}, coefficient={coefficient}, byte={mismatch}: expected {}, got {}",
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

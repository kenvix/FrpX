use std::hint::black_box;
use std::time::Instant;

#[test]
fn mask_helpers_match_scalar_websocket_xor() {
    let key = [0x12, 0x34, 0x56, 0x78];
    let lengths = [
        0, 1, 2, 3, 5, 7, 8, 9, 15, 16, 17, 31, 64, 125, 127, 128, 129, 257,
    ];

    for &len in &lengths {
        for offset in 0..8 {
            let start = 9 + offset;
            let mut actual: Vec<u8> = (0usize..start + len + 11)
                .map(|i| (i.wrapping_mul(73).wrapping_add(41) & 0xff) as u8)
                .collect();
            let mut expected = actual.clone();
            for (i, byte) in expected[start..start + len].iter_mut().enumerate() {
                *byte ^= key[i % 4];
            }

            super::unmask(&mut actual[start..start + len], key);
            assert_eq!(actual, expected, "unmask len={len}, offset={offset}");

            let source_start = 13 + ((offset * 3) % 8);
            let source: Vec<u8> = (0usize..source_start + len + 7)
                .map(|i| (i.wrapping_mul(109).wrapping_add(17) & 0xff) as u8)
                .collect();
            let payload = &source[source_start..source_start + len];
            let prefix_len = 1 + ((offset * 5) % 8);
            let mut output = vec![0xa5; prefix_len];
            let mut expected_output = output.clone();
            expected_output.extend(
                payload
                    .iter()
                    .enumerate()
                    .map(|(i, byte)| byte ^ key[i % 4]),
            );

            super::append_masked(&mut output, payload, key);
            assert_eq!(
                output,
                expected_output,
                "append_masked len={len}, source_offset={}, prefix_len={prefix_len}",
                source_start % 8
            );
        }
    }
}

#[test]
#[ignore = "manual throughput comparison; run with --ignored --nocapture"]
fn benchmark_mask_helpers_against_scalar_loops() {
    const SIZES: [usize; 5] = [32, 125, 1400, 16_384, 65_536];
    const SAMPLES: usize = 7;
    const TARGET_BYTES_PER_SAMPLE: usize = 8 * 1024 * 1024;
    let key = [0x12, 0x34, 0x56, 0x78];
    let prefix = [0x51, 0xa6, 0x0d];

    println!(
        "bytes | unmask scalar MiB/s | unmask helper MiB/s | append scalar MiB/s | append helper MiB/s"
    );
    for len in SIZES {
        let iterations = (TARGET_BYTES_PER_SAMPLE / len).max(256);
        let payload: Vec<u8> = (0..len)
            .map(|i| (i.wrapping_mul(37).wrapping_add(19) & 0xff) as u8)
            .collect();

        let mut scalar_unmask = payload.clone();
        let scalar_unmask_rate = median_mib_per_second(len, iterations, SAMPLES, || {
            for (i, byte) in black_box(&mut scalar_unmask[..]).iter_mut().enumerate() {
                *byte ^= key[i % 4];
            }
            black_box(&scalar_unmask);
        });

        let mut helper_unmask = payload.clone();
        let helper_unmask_rate = median_mib_per_second(len, iterations, SAMPLES, || {
            super::unmask(black_box(&mut helper_unmask[..]), key);
            black_box(&helper_unmask);
        });

        let mut scalar_append = Vec::with_capacity(prefix.len() + len);
        scalar_append.extend_from_slice(&prefix);
        let scalar_append_rate = median_mib_per_second(len, iterations, SAMPLES, || {
            scalar_append.truncate(prefix.len());
            scalar_append.extend(
                black_box(&payload)
                    .iter()
                    .enumerate()
                    .map(|(i, byte)| byte ^ key[i % 4]),
            );
            black_box(&scalar_append);
        });

        let mut helper_append = Vec::with_capacity(prefix.len() + len);
        helper_append.extend_from_slice(&prefix);
        let helper_append_rate = median_mib_per_second(len, iterations, SAMPLES, || {
            helper_append.truncate(prefix.len());
            super::append_masked(&mut helper_append, black_box(&payload), key);
            black_box(&helper_append);
        });

        println!(
            "{len:>5} | {scalar_unmask_rate:>19.1} | {helper_unmask_rate:>18.1} | {scalar_append_rate:>18.1} | {helper_append_rate:>18.1}"
        );
    }
}

fn median_mib_per_second<F>(
    payload_len: usize,
    iterations: usize,
    samples: usize,
    mut operation: F,
) -> f64
where
    F: FnMut(),
{
    for _ in 0..iterations.min(1024) {
        operation();
    }

    let mut rates = Vec::with_capacity(samples);
    for _ in 0..samples {
        let started = Instant::now();
        for _ in 0..iterations {
            operation();
        }
        let seconds = started.elapsed().as_secs_f64();
        rates.push(payload_len as f64 * iterations as f64 / (1024.0 * 1024.0) / seconds);
    }
    rates.sort_by(f64::total_cmp);
    rates[samples / 2]
}

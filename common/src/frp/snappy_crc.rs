/// CRC-32C（Castagnoli）查表。`snap` 1.1.2 的 crc32 模块是私有的，
/// 这里按标准反射多项式实现，避免为几十行代码额外加一个依赖。
const fn crc32c_table() -> [u32; 256] {
    const POLY: u32 = 0x82F6_3B78;
    let mut table = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut c = i as u32;
        let mut k = 0;
        while k < 8 {
            c = if c & 1 != 0 { (c >> 1) ^ POLY } else { c >> 1 };
            k += 1;
        }
        table[i] = c;
        i += 1;
    }
    table
}
const CRC32C_TABLE: [u32; 256] = crc32c_table();

fn portable(data: &[u8]) -> u32 {
    let mut crc = !0u32;
    for &b in data {
        crc = CRC32C_TABLE[((crc ^ b as u32) & 0xff) as usize] ^ (crc >> 8);
    }
    !crc
}

// The framing format uses Castagnoli CRC, the polynomial implemented by
// SSE4.2 CRC32 and Arm CRC32C. Keep the table for all other CPUs.
pub(crate) fn crc32c(data: &[u8]) -> u32 {
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    if is_x86_feature_detected!("sse4.2") {
        // SAFETY: feature detection guards the entire hardware path.
        return unsafe { x86_crc(data) };
    }
    #[cfg(target_arch = "aarch64")]
    if std::arch::is_aarch64_feature_detected!("crc") {
        // SAFETY: the host implements the Arm CRC extension.
        return unsafe { arm_crc(data) };
    }
    portable(data)
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[target_feature(enable = "sse4.2")]
unsafe fn x86_crc(data: &[u8]) -> u32 {
    #[cfg(target_arch = "x86")]
    use std::arch::x86::{_mm_crc32_u32, _mm_crc32_u8};
    #[cfg(target_arch = "x86_64")]
    use std::arch::x86_64::{_mm_crc32_u64, _mm_crc32_u8};

    let mut crc = !0u32;
    #[cfg(target_arch = "x86_64")]
    let (words, tail) = data.as_chunks::<8>();
    #[cfg(target_arch = "x86")]
    let (words, tail) = data.as_chunks::<4>();
    for &word in words {
        #[cfg(target_arch = "x86_64")]
        let next = _mm_crc32_u64(crc.into(), u64::from_le_bytes(word)) as u32;
        #[cfg(target_arch = "x86")]
        let next = _mm_crc32_u32(crc, u32::from_le_bytes(word));
        crc = next;
    }
    for &b in tail {
        crc = _mm_crc32_u8(crc, b);
    }
    !crc
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "crc")]
unsafe fn arm_crc(data: &[u8]) -> u32 {
    use std::arch::aarch64::{__crc32cb, __crc32cd};
    let mut crc = !0u32;
    let (words, tail) = data.as_chunks::<8>();
    for &word in words {
        crc = __crc32cd(crc, u64::from_le_bytes(word));
    }
    for &b in tail {
        crc = __crc32cb(crc, b);
    }
    !crc
}

#[cfg(test)]
mod tests {
    use super::{crc32c, portable};
    use std::hint::black_box;
    use std::time::{Duration, Instant};

    #[test]
    fn crc32c_matches_the_snappy_protocol_vector() {
        let input = b"123456789";
        assert_eq!(portable(input), 0xe306_9283);
        assert_eq!(crc32c(input), 0xe306_9283);
    }

    #[test]
    fn dispatched_crc_matches_portable_for_odd_even_unaligned_inputs_through_64kib() {
        const MAX_LEN: usize = 64 * 1024;
        let mut storage = vec![0u8; MAX_LEN + 8];
        for (index, byte) in storage.iter_mut().enumerate() {
            *byte = (index.wrapping_mul(37).wrapping_add(index >> 3) & 0xff) as u8;
        }

        let mut lengths: Vec<usize> = (0..=1024).collect();
        lengths.extend([
            1023, 1024, 1025, 2047, 2048, 2049, 4095, 4096, 4097, 8191, 8192, 8193, 16_383, 16_384,
            16_385, 32_767, 32_768, 32_769, 65_535, 65_536,
        ]);

        for len in lengths {
            for offset in [1, 2, 3, 5, 7] {
                let data = &storage[offset..offset + len];
                assert_eq!(
                    crc32c(data),
                    portable(data),
                    "CRC mismatch for length {len} at byte offset {offset}"
                );
            }
        }
    }

    fn elapsed<F>(data: &[u8], iterations: usize, checksum: F) -> Duration
    where
        F: Fn(&[u8]) -> u32,
    {
        let started = Instant::now();
        for _ in 0..iterations {
            black_box(checksum(black_box(data)));
        }
        started.elapsed()
    }

    fn median(mut values: Vec<Duration>) -> Duration {
        values.sort_unstable();
        values[values.len() / 2]
    }

    #[test]
    #[ignore = "manual throughput comparison"]
    fn throughput_portable_vs_dispatched_1400_and_65536_byte_inputs() {
        const REPEATS: usize = 7;
        let cases = [(1400usize, 8192usize), (65_536usize, 256usize)];

        for (size, iterations) in cases {
            let data: Vec<u8> = (0..size)
                .map(|index| (index.wrapping_mul(37).wrapping_add(index >> 3) & 0xff) as u8)
                .collect();
            assert_eq!(portable(&data), crc32c(&data));

            let mut portable_samples = Vec::with_capacity(REPEATS);
            let mut dispatched_samples = Vec::with_capacity(REPEATS);
            for _ in 0..REPEATS {
                portable_samples.push(elapsed(&data, iterations, portable));
                dispatched_samples.push(elapsed(&data, iterations, crc32c));
            }

            let portable_median = median(portable_samples);
            let dispatched_median = median(dispatched_samples);
            let total_bytes = (size as u128) * (iterations as u128);
            let portable_mib_s =
                total_bytes as f64 / portable_median.as_secs_f64() / (1024.0 * 1024.0);
            let dispatched_mib_s =
                total_bytes as f64 / dispatched_median.as_secs_f64() / (1024.0 * 1024.0);

            eprintln!(
                "{size} bytes: portable median {:.3?} ({portable_mib_s:.1} MiB/s), dispatched median {:.3?} ({dispatched_mib_s:.1} MiB/s)",
                portable_median, dispatched_median
            );
        }
    }
}

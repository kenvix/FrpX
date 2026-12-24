//! In-place Reed-Solomon shard accumulation for KCP.
use super::gf_mul;

fn scalar(dst: &mut [u8], src: &[u8], coefficient: u8) {
    for (out, &b) in dst.iter_mut().zip(src) {
        *out ^= gf_mul(coefficient, b);
    }
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64"))]
// Each lane shuffles two 16-byte tables. Multiplication distributes
// over XOR, so combining the low and high nibbles gives the product.
static TABLES: [[[u8; 16]; 2]; 256] = {
    let mut tables = [[[0; 16]; 2]; 256];
    let mut c = 0;
    while c < 256 {
        let mut i = 0;
        while i < 16 {
            tables[c][0][i] = gf_mul(c as u8, i as u8);
            tables[c][1][i] = gf_mul(c as u8, (i << 4) as u8);
            i += 1;
        }
        c += 1;
    }
    tables
};

#[cfg(not(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64")))]
pub(super) fn apply(dst: &mut [u8], src: &[u8], coefficient: u8) {
    scalar(dst, src, coefficient);
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
use x86::*;

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
pub(super) fn apply(dst: &mut [u8], src: &[u8], coefficient: u8) {
    type Kernel = unsafe fn(&mut [u8], &[u8], u8);
    static KERNEL: std::sync::OnceLock<Kernel> = std::sync::OnceLock::new();
    if src.len() < 16 {
        return scalar(dst, src, coefficient);
    }
    let kernel = KERNEL.get_or_init(|| {
        if is_x86_feature_detected!("avx512f") && is_x86_feature_detected!("avx512bw") {
            avx512
        } else if is_x86_feature_detected!("avx2") && is_x86_feature_detected!("ssse3") {
            avx2
        } else if is_x86_feature_detected!("ssse3") {
            ssse3
        } else {
            scalar
        }
    });
    // SAFETY: detection checks CPU and OS support for the chosen kernel.
    unsafe { kernel(dst, src, coefficient) }
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
mod x86 {
    use super::{scalar, TABLES};
    #[cfg(target_arch = "x86")]
    use std::arch::x86::*;
    #[cfg(target_arch = "x86_64")]
    use std::arch::x86_64::*;

    #[target_feature(enable = "ssse3")]
    pub(super) unsafe fn ssse3(dst: &mut [u8], src: &[u8], coefficient: u8) {
        let t = &TABLES[coefficient as usize];
        let n = dst.len().min(src.len());
        let mut i = 0;
        // SAFETY: all loads and stores use complete unaligned blocks.
        unsafe {
            let lo = _mm_loadu_si128(t[0].as_ptr().cast());
            let hi = _mm_loadu_si128(t[1].as_ptr().cast());
            let mask = _mm_set1_epi8(15);
            while i + 16 <= n {
                let x = _mm_loadu_si128(src.as_ptr().add(i).cast());
                let p = dst.as_mut_ptr().add(i).cast();
                let l = _mm_shuffle_epi8(lo, _mm_and_si128(x, mask));
                let h = _mm_shuffle_epi8(hi, _mm_and_si128(_mm_srli_epi16::<4>(x), mask));
                _mm_storeu_si128(p, _mm_xor_si128(_mm_loadu_si128(p), _mm_xor_si128(l, h)));
                i += 16;
            }
        }
        scalar(&mut dst[i..], &src[i..], coefficient);
    }

    #[target_feature(enable = "avx2")]
    pub(super) unsafe fn avx2(dst: &mut [u8], src: &[u8], coefficient: u8) {
        let t = &TABLES[coefficient as usize];
        let n = dst.len().min(src.len());
        let mut i = 0;
        // SAFETY: tables contain 16 bytes each. Full blocks fit in both slices.
        unsafe {
            let lo = _mm256_broadcastsi128_si256(_mm_loadu_si128(t[0].as_ptr().cast()));
            let hi = _mm256_broadcastsi128_si256(_mm_loadu_si128(t[1].as_ptr().cast()));
            let mask = _mm256_set1_epi8(15);
            while i + 32 <= n {
                let x = _mm256_loadu_si256(src.as_ptr().add(i).cast());
                let p = dst.as_mut_ptr().add(i).cast();
                let l = _mm256_shuffle_epi8(lo, _mm256_and_si256(x, mask));
                let h = _mm256_shuffle_epi8(hi, _mm256_and_si256(_mm256_srli_epi16::<4>(x), mask));
                let y = _mm256_xor_si256(_mm256_loadu_si256(p), _mm256_xor_si256(l, h));
                _mm256_storeu_si256(p, y);
                i += 32;
            }
        }
        // Keep the last 16-byte block vectorized.
        if n - i >= 16 {
            // SAFETY: the remaining slices contain at least one full block.
            unsafe { ssse3(&mut dst[i..], &src[i..], coefficient) };
        } else {
            scalar(&mut dst[i..], &src[i..], coefficient);
        }
    }

    #[target_feature(enable = "avx512f,avx512bw")]
    pub(super) unsafe fn avx512(dst: &mut [u8], src: &[u8], coefficient: u8) {
        let t = &TABLES[coefficient as usize];
        let n = dst.len().min(src.len());
        let mut i = 0;
        // SAFETY: each table contains 16 bytes. Full vectors fit in both
        // slices and the mask restricts the final vector to the remainder.
        unsafe {
            let lo = _mm512_broadcast_i32x4(_mm_loadu_si128(t[0].as_ptr().cast()));
            let hi = _mm512_broadcast_i32x4(_mm_loadu_si128(t[1].as_ptr().cast()));
            let mask = _mm512_set1_epi8(15);
            while i + 64 <= n {
                let x = _mm512_loadu_si512(src.as_ptr().add(i).cast());
                let p = dst.as_mut_ptr().add(i).cast();
                let l = _mm512_shuffle_epi8(lo, _mm512_and_si512(x, mask));
                let h = _mm512_shuffle_epi8(hi, _mm512_and_si512(_mm512_srli_epi16::<4>(x), mask));
                let y = _mm512_xor_si512(_mm512_loadu_si512(p), _mm512_xor_si512(l, h));
                _mm512_storeu_si512(p, y);
                i += 64;
            }
            if i < n {
                let active = u64::MAX >> (64 - (n - i));
                let x = _mm512_maskz_loadu_epi8(active, src.as_ptr().add(i).cast());
                let p = dst.as_mut_ptr().add(i).cast();
                let l = _mm512_shuffle_epi8(lo, _mm512_and_si512(x, mask));
                let h = _mm512_shuffle_epi8(hi, _mm512_and_si512(_mm512_srli_epi16::<4>(x), mask));
                let y =
                    _mm512_xor_si512(_mm512_maskz_loadu_epi8(active, p), _mm512_xor_si512(l, h));
                _mm512_mask_storeu_epi8(p, active, y);
            }
        }
    }
}

#[cfg(target_arch = "aarch64")]
pub(super) fn apply(dst: &mut [u8], src: &[u8], coefficient: u8) {
    if src.len() >= 16 && std::arch::is_aarch64_feature_detected!("neon") {
        // SAFETY: the current target supports Advanced SIMD.
        unsafe { neon(dst, src, coefficient) }
    } else {
        scalar(dst, src, coefficient);
    }
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
unsafe fn neon(dst: &mut [u8], src: &[u8], coefficient: u8) {
    use std::arch::aarch64::*;
    let t = &TABLES[coefficient as usize];
    let n = dst.len().min(src.len());
    let mut i = 0;
    // SAFETY: each table and each block contains 16 readable bytes;
    // the destination is disjoint and writable for the same length.
    unsafe {
        let lo = vld1q_u8(t[0].as_ptr());
        let hi = vld1q_u8(t[1].as_ptr());
        let mask = vdupq_n_u8(15);
        while i + 16 <= n {
            let x = vld1q_u8(src.as_ptr().add(i));
            let p = dst.as_mut_ptr().add(i);
            let l = vqtbl1q_u8(lo, vandq_u8(x, mask));
            let h = vqtbl1q_u8(hi, vshrq_n_u8::<4>(x));
            vst1q_u8(p, veorq_u8(vld1q_u8(p), veorq_u8(l, h)));
            i += 16;
        }
    }
    scalar(&mut dst[i..], &src[i..], coefficient);
}

#[cfg(test)]
#[path = "fec_simd_tests.rs"]
mod tests;

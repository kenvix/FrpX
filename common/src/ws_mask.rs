//! WebSocket masking for payload slices. The supplied key starts at the first
//! byte of the slice. Each 16-byte block spans four complete mask cycles.
use std::mem::MaybeUninit;

#[inline]
fn repeated(key: [u8; 4]) -> u128 {
    let [a, b, c, d] = key;
    u128::from_ne_bytes([a, b, c, d, a, b, c, d, a, b, c, d, a, b, c, d])
}

#[inline]
pub(crate) fn unmask(data: &mut [u8], key: [u8; 4]) {
    let mask = repeated(key);
    let (blocks, tail) = data.as_chunks_mut::<16>();
    for block in blocks {
        *block = (u128::from_ne_bytes(*block) ^ mask).to_ne_bytes();
    }
    for (i, b) in tail.iter_mut().enumerate() {
        *b ^= key[i & 3];
    }
}

#[inline]
pub(crate) fn append_masked(out: &mut Vec<u8>, payload: &[u8], key: [u8; 4]) {
    let start = out.len();
    out.reserve(payload.len());
    let mask = repeated(key);
    let (blocks, tail) = payload.as_chunks::<16>();
    let (dst, rest) = out.spare_capacity_mut()[..payload.len()].as_chunks_mut::<16>();
    for (output, input) in dst.iter_mut().zip(blocks) {
        *output = (u128::from_ne_bytes(*input) ^ mask)
            .to_ne_bytes()
            .map(MaybeUninit::new);
    }
    for (i, (output, &input)) in rest.iter_mut().zip(tail).enumerate() {
        output.write(input ^ key[i & 3]);
    }
    // SAFETY: both slices have exactly payload.len() bytes. The loops
    // initialize every new byte before exposing it through the vector.
    unsafe { out.set_len(start + payload.len()) };
}

#[cfg(test)]
#[path = "ws_mask_tests.rs"]
mod tests;

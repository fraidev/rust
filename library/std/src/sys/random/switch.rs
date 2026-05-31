//! Random PAL for Horizon.
//!
//! Fills bytes by delegating to a `__switch_random_fill` extern "Rust" symbol
//! that the user crate (typically vendor/nx with the `rand` feature) provides.
//! The expected implementation routes through Horizon's `csrng:a` IPC service
//! — std stays free of the IPC marshalling machinery, while still using real
//! kernel entropy for hashmap seeds, `rand::random`, rustls, peer_id, etc.

#![forbid(unsafe_op_in_unsafe_fn)]

unsafe extern "Rust" {
    fn __switch_random_fill(buf: &mut [u8]);
}

pub fn fill_bytes(bytes: &mut [u8]) {
    // SAFETY: `__switch_random_fill` is provided by the user crate at link
    // time and must obey the same `fn(&mut [u8])` ABI declared above. The
    // canonical impl wraps `nx::rand` → `csrng:a`.
    unsafe { __switch_random_fill(bytes) }
}

pub fn hashmap_random_keys() -> (u64, u64) {
    let mut buf = [0u8; 16];
    fill_bytes(&mut buf);
    let k1 = u64::from_ne_bytes(buf[..8].try_into().unwrap());
    let k2 = u64::from_ne_bytes(buf[8..].try_into().unwrap());
    (k1, k2)
}

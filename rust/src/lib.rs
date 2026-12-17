//! # SIV-ARX-256 — Post-Quantum Misuse-Resistant AEAD
//!
//! Zero-dependency pure-Rust implementation of **SIV-ARX-256**, a deterministic
//! Synthetic-IV (nonce-misuse-resistant) Authenticated Encryption with Associated Data
//! construction built on a 20-round 512-bit Add-Rotate-XOR (ARX) permutation sponge.
//!
//! - **Zero S-box lookup tables** (cache-timing resistant by construction)
//! - **Zero multiply / zero floating-point instructions** in the core cipher
//! - **256-bit keys & 256-bit authentication tags** (128-bit post-quantum Grover security margin)
//! - **Nonce-misuse resistant:** reusing a nonce on two different plaintexts produces
//!   independent synthetic IVs and independent keystreams.
//! - **Constant-time tag comparison & volatile key scrubbing** on exit.
//!
//! > **Security Notice:** SIV-ARX-256 is an open research and reference implementation.
//! > It has not yet undergone an independent third-party cryptographic audit.

use std::hint::black_box;
use std::ptr::write_volatile;
use std::slice;

#[inline(never)]
fn scrub_bytes(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        unsafe {
            write_volatile(b as *mut u8, 0);
        }
    }
}

#[inline(never)]
fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff: u8 = 0;
    for i in 0..32 {
        diff |= black_box(a[i]) ^ black_box(b[i]);
    }
    black_box(diff) == 0
}

#[inline(always)]
fn arx_quarter(a: &mut u64, b: &mut u64, c: &mut u64, d: &mut u64) {
    *a = a.wrapping_add(*b);
    *d ^= *a;
    *d = d.rotate_left(32);
    *c = c.wrapping_add(*d);
    *b ^= *c;
    *b = b.rotate_left(24);
    *a = a.wrapping_add(*b);
    *d ^= *a;
    *d = d.rotate_left(16);
    *c = c.wrapping_add(*d);
    *b ^= *c;
    *b = b.rotate_left(63);
}

/// 20-round 512-bit ARX permutation (8 × 64-bit words, zero S-boxes, zero multiplies).
pub fn arx_permute_20(st: &mut [u64; 8]) {
    const RC: [u64; 20] = [
        0x243f6a8885a308d3, 0x13198a2e03707344, 0xa4093822299f31d0, 0x082efa98ec4e6c89,
        0x452821e638d01377, 0xbe5466cf34e90c6c, 0xc0ac29b7c97c50dd, 0x3f84d5b5b5470917,
        0x9216d5d98979fb1b, 0xd1310ba698dfb5ac, 0x2ffd72dbd01adfb7, 0xb8e1afed6a267e96,
        0xba7c9045f12c7f99, 0x24a19947b3916cf7, 0x0801f2e2858efc16, 0x636920d871574e69,
        0xa458fea3f4933d7e, 0x0d95748f728eb658, 0x718bcd5882154aee, 0x7b54a41dc25a59b5,
    ];
    for &rc in &RC {
        st[0] ^= rc;
        let (mut s0, mut s1, mut s2, mut s3) = (st[0], st[1], st[2], st[3]);
        let (mut s4, mut s5, mut s6, mut s7) = (st[4], st[5], st[6], st[7]);
        arx_quarter(&mut s0, &mut s2, &mut s4, &mut s6);
        arx_quarter(&mut s1, &mut s3, &mut s5, &mut s7);
        arx_quarter(&mut s0, &mut s3, &mut s5, &mut s6);
        arx_quarter(&mut s1, &mut s2, &mut s4, &mut s7);
        *st = [s0, s1, s2, s3, s4, s5, s6, s7];
    }
}

fn absorb_bytes(st: &mut [u64; 8], domain: u64, data: &[u8]) {
    st[7] ^= domain;
    arx_permute_20(st);
    let mut i = 0usize;
    while i < data.len() {
        let mut blk = [0u8; 32];
        let take = (data.len() - i).min(32);
        blk[..take].copy_from_slice(&data[i..i + take]);
        if take < 32 {
            blk[take] = 0x80;
        }
        for w in 0..4 {
            let word = u64::from_le_bytes(blk[w * 8..(w + 1) * 8].try_into().unwrap());
            st[w] ^= word;
        }
        arx_permute_20(st);
        i += 32;
    }
    st[6] ^= data.len() as u64;
    arx_permute_20(st);
}

fn siv_init_key(key: &[u8; 32]) -> [u64; 8] {
    let mut st = [
        0x6a09e667f3bcc908,
        0xbb67ae8584caa73b,
        0x3c6ef372fe94f82b,
        0xa54ff53a5f1d36f1,
        0x510e527fade682d1,
        0x9b05688c2b3e6c1f,
        0x1f83d9abfb41bd6b,
        0x5be0cd19137e2179,
    ];
    for w in 0..4 {
        let kw = u64::from_le_bytes(key[w * 8..(w + 1) * 8].try_into().unwrap());
        st[w] ^= kw;
        st[w + 4] ^= kw.rotate_left(17);
    }
    arx_permute_20(&mut st);
    st
}

fn siv_compute_tag(key: &[u8; 32], nonce: &[u8], aad: &[u8], pt: &[u8]) -> [u8; 32] {
    let mut st = siv_init_key(key);
    absorb_bytes(&mut st, 0x01, nonce);
    absorb_bytes(&mut st, 0x02, aad);
    absorb_bytes(&mut st, 0x03, pt);
    let mut tag = [0u8; 32];
    for w in 0..4 {
        tag[w * 8..(w + 1) * 8].copy_from_slice(&st[w].to_le_bytes());
    }
    tag
}

fn siv_xor_keystream(key: &[u8; 32], tag: &[u8; 32], inp: &[u8], out: &mut [u8]) {
    let mut st = siv_init_key(key);
    absorb_bytes(&mut st, 0x04, tag);
    let mut i = 0usize;
    let mut ctr: u64 = 0;
    while i < inp.len() {
        let mut ks = st;
        ks[5] ^= ctr;
        arx_permute_20(&mut ks);
        let mut blk = [0u8; 32];
        for w in 0..4 {
            blk[w * 8..(w + 1) * 8].copy_from_slice(&ks[w].to_le_bytes());
        }
        let take = (inp.len() - i).min(32);
        for j in 0..take {
            out[i + j] = inp[i + j] ^ blk[j];
        }
        i += take;
        ctr = ctr.wrapping_add(1);
    }
}

/// Safe idiomatic Rust seal API. Returns `(tag_32_bytes, ciphertext)`.
pub fn seal(key: &[u8; 32], nonce: &[u8], aad: &[u8], plaintext: &[u8]) -> ([u8; 32], Vec<u8>) {
    let mut key_copy = *key;
    let tag = siv_compute_tag(&key_copy, nonce, aad, plaintext);
    let mut ct = vec![0u8; plaintext.len()];
    siv_xor_keystream(&key_copy, &tag, plaintext, &mut ct);
    scrub_bytes(&mut key_copy);
    (tag, ct)
}

/// Safe idiomatic Rust open API. Returns `Some(plaintext)` iff authentication succeeds.
pub fn open(
    key: &[u8; 32],
    nonce: &[u8],
    aad: &[u8],
    tag: &[u8; 32],
    ciphertext: &[u8],
) -> Option<Vec<u8>> {
    let mut key_copy = *key;
    let mut pt = vec![0u8; ciphertext.len()];
    siv_xor_keystream(&key_copy, tag, ciphertext, &mut pt);
    let expected = siv_compute_tag(&key_copy, nonce, aad, &pt);
    let ok = ct_eq_32(&expected, tag);
    scrub_bytes(&mut key_copy);
    if !ok {
        scrub_bytes(&mut pt);
        return None;
    }
    Some(pt)
}

/// C-ABI seal function.
/// `key` must be 32 bytes; `out_tag` must be 32 bytes; `out_ct` must have length >= `pt_len`.
/// Returns 0 on success, -1 on null pointer.
#[no_mangle]
pub unsafe extern "C" fn bl_siv_arx256_seal(
    key: *const u8,
    nonce: *const u8,
    nonce_len: usize,
    aad: *const u8,
    aad_len: usize,
    pt: *const u8,
    pt_len: usize,
    out_tag: *mut u8,
    out_ct: *mut u8,
) -> i32 {
    if key.is_null() || out_tag.is_null() || (pt_len > 0 && (pt.is_null() || out_ct.is_null())) {
        return -1;
    }
    let mut key_arr: [u8; 32] = slice::from_raw_parts(key, 32).try_into().unwrap();
    let nonce_sl = if nonce_len > 0 && !nonce.is_null() {
        slice::from_raw_parts(nonce, nonce_len)
    } else {
        &[]
    };
    let aad_sl = if aad_len > 0 && !aad.is_null() {
        slice::from_raw_parts(aad, aad_len)
    } else {
        &[]
    };
    let pt_sl = if pt_len > 0 {
        slice::from_raw_parts(pt, pt_len)
    } else {
        &[]
    };
    let ct_sl = if pt_len > 0 {
        slice::from_raw_parts_mut(out_ct, pt_len)
    } else {
        &mut []
    };

    let tag = siv_compute_tag(&key_arr, nonce_sl, aad_sl, pt_sl);
    siv_xor_keystream(&key_arr, &tag, pt_sl, ct_sl);
    slice::from_raw_parts_mut(out_tag, 32).copy_from_slice(&tag);
    scrub_bytes(&mut key_arr);
    0
}

/// C-ABI open function.
/// Returns 0 on valid tag, -1 on null pointer, -2 on authentication failure (zeroes `out_pt`).
#[no_mangle]
pub unsafe extern "C" fn bl_siv_arx256_open(
    key: *const u8,
    nonce: *const u8,
    nonce_len: usize,
    aad: *const u8,
    aad_len: usize,
    tag: *const u8,
    ct: *const u8,
    ct_len: usize,
    out_pt: *mut u8,
) -> i32 {
    if key.is_null() || tag.is_null() || (ct_len > 0 && (ct.is_null() || out_pt.is_null())) {
        return -1;
    }
    let mut key_arr: [u8; 32] = slice::from_raw_parts(key, 32).try_into().unwrap();
    let tag_arr: [u8; 32] = slice::from_raw_parts(tag, 32).try_into().unwrap();
    let nonce_sl = if nonce_len > 0 && !nonce.is_null() {
        slice::from_raw_parts(nonce, nonce_len)
    } else {
        &[]
    };
    let aad_sl = if aad_len > 0 && !aad.is_null() {
        slice::from_raw_parts(aad, aad_len)
    } else {
        &[]
    };
    let ct_sl = if ct_len > 0 {
        slice::from_raw_parts(ct, ct_len)
    } else {
        &[]
    };
    let pt_sl = if ct_len > 0 {
        slice::from_raw_parts_mut(out_pt, ct_len)
    } else {
        &mut []
    };

    let mut tmp = vec![0u8; ct_len];
    siv_xor_keystream(&key_arr, &tag_arr, ct_sl, &mut tmp);
    let expected = siv_compute_tag(&key_arr, nonce_sl, aad_sl, &tmp);
    let ok = ct_eq_32(&expected, &tag_arr);
    scrub_bytes(&mut key_arr);
    if !ok {
        scrub_bytes(&mut tmp);
        scrub_bytes(pt_sl);
        return -2;
    }
    if ct_len > 0 {
        pt_sl.copy_from_slice(&tmp);
    }
    scrub_bytes(&mut tmp);
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_and_empty_messages() {
        let key = [0x42u8; 32];
        for pt in [
            b"".as_slice(),
            b"a".as_slice(),
            b"BeaconLight Research SIV-ARX-256 post-quantum misuse-resistant AEAD.".as_slice(),
            &[0xABu8; 1024],
        ] {
            let (tag, ct) = seal(&key, b"nonce-01", b"aad-context", pt);
            let dec = open(&key, b"nonce-01", b"aad-context", &tag, &ct).expect("valid open");
            assert_eq!(dec, pt);
        }
    }

    #[test]
    fn tamper_rejection_all_bytes() {
        let key = [0x11u8; 32];
        let pt = b"Zero-S-box constant-time authenticated payload.";
        let (tag, ct) = seal(&key, b"nonce", b"aad", pt);

        for i in 0..ct.len() {
            let mut bad_ct = ct.clone();
            bad_ct[i] ^= 1;
            assert!(open(&key, b"nonce", b"aad", &tag, &bad_ct).is_none());
        }
        for i in 0..32 {
            let mut bad_tag = tag;
            bad_tag[i] ^= 1;
            assert!(open(&key, b"nonce", b"aad", &bad_tag, &ct).is_none());
        }
        assert!(open(&key, b"nonce", b"aad!", &tag, &ct).is_none());
        assert!(open(&key, b"nonce2", b"aad", &tag, &ct).is_none());
    }

    #[test]
    fn nonce_reuse_keystream_independence() {
        let key = [0x77u8; 32];
        let nonce = b"REUSED-NONCE-123";
        let pt1 = b"Message A: identical nonce reuse must not leak XOR of plaintexts.";
        let pt2 = b"Message B: identical nonce reuse must not leak XOR of plaintexts.";
        let (t1, c1) = seal(&key, nonce, b"aad", pt1);
        let (t2, c2) = seal(&key, nonce, b"aad", pt2);
        assert_ne!(t1, t2);
        let diff_bits: u32 = c1.iter().zip(c2.iter()).map(|(a, b)| (a ^ b).count_ones()).sum();
        let frac = diff_bits as f64 / (c1.len() * 8) as f64;
        assert!(frac > 0.35 && frac < 0.65, "nonce-reuse diff fraction out of spec: {frac}");
    }
}

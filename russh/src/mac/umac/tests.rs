#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]

use hex_literal::hex;
use rand::{Rng, RngExt};

use super::*;
use crate::mac::{MACS, Name, UMAC_64, UMAC_64_ETM, UMAC_128, UMAC_128_ETM};

/// The key and nonce of the test vectors of RFC 4418, Appendix.
const KEY: &[u8; 16] = b"abcdefghijklmnop";
const NONCE: u64 = u64::from_be_bytes(*b"bcdefghi");

/// `maxwordrange` of POLY: 2^64 - 2^32 and 2^128 - 2^96.
const BOUND64: u64 = 0u64.wrapping_sub(1 << 32);
const BOUND128: u128 = 0u128.wrapping_sub(1 << 96);

/// The messages of RFC 4418, Appendix, with their 32-, 64- and 96-bit tags,
/// corrected by erratum 3507.
fn rfc_vectors() -> Vec<(&'static str, Vec<u8>, [u8; 4], [u8; 8], [u8; 12])> {
    let a = |n: usize| vec![b'a'; n];
    let abc = |n: usize| b"abc".repeat(n);
    vec![
        (
            "<empty>",
            vec![],
            hex!("113145FB"),
            hex!("6E155FAD26900BE1"),
            hex!("32FEDB100C79AD58F07FF764"),
        ),
        (
            "'a' * 3",
            a(3),
            hex!("3B91D102"),
            hex!("44B5CB542F220104"),
            hex!("185E4FE905CBA7BD85E4C2DC"),
        ),
        (
            "'a' * 2^10",
            a(1 << 10),
            hex!("599B350B"),
            hex!("26BF2F5D60118BD9"),
            hex!("7A54ABE04AF82D60FB298C3C"),
        ),
        (
            "'a' * 2^15",
            a(1 << 15),
            hex!("58DCF532"),
            hex!("27F8EF643B0D118D"),
            hex!("7B136BD911E4B734286EF2BE"),
        ),
        (
            "'a' * 2^20",
            a(1 << 20),
            hex!("DB6364D1"),
            hex!("A4477E87E9F55853"),
            hex!("F8ACFA3AC31CFEEA047F7B11"),
        ),
        // The RFC's tags of this message are wrong; these are the corrected
        // ones of the verified RFC erratum 3507. It is the only vector that
        // reaches the hash under prime(128) of L2-HASH.
        (
            "'a' * 2^25",
            a(1 << 25),
            hex!("85EE5CAE"),
            hex!("FACA46F856E9B45F"),
            hex!("A621C2457C0012E64F3FDAE9"),
        ),
        (
            "'abc' * 1",
            abc(1),
            hex!("ABF3A3A0"),
            hex!("D4D7B9F6BD4FBFCF"),
            hex!("883C3D4B97A61976FFCF2323"),
        ),
        (
            "'abc' * 500",
            abc(500),
            hex!("ABEB3C8B"),
            hex!("D4CF26DDEFD5C01A"),
            hex!("8824A260C53C66A36C9260A6"),
        ),
    ]
}

#[test]
fn the_tags_are_those_of_the_test_vectors_of_rfc_4418() {
    let umac32 = Umac::<4>::new(KEY);
    let umac64 = Umac::<8>::new(KEY);
    let umac96 = Umac::<12>::new(KEY);
    for (name, message, t32, t64, t96) in rfc_vectors() {
        assert_eq!(umac32.tag(NONCE, &message).as_slice(), t32, "UMAC-32 of {name}");
        assert_eq!(umac64.tag(NONCE, &message).as_slice(), t64, "UMAC-64 of {name}");
        assert_eq!(umac96.tag(NONCE, &message).as_slice(), t96, "UMAC-96 of {name}");
    }
}

/// RFC 4418 lists no 128-bit tags. UMAC-128 runs the iterations of UMAC-96
/// and one more, and its pad starts with the pad of UMAC-96 (both are the
/// first bytes of the same AES block), so its first 12 bytes are the 96-bit
/// tag of the RFC.
#[test]
fn the_128_bit_tags_begin_with_the_96_bit_tags_of_rfc_4418() {
    let umac128 = Umac::<16>::new(KEY);
    for (name, message, _, _, t96) in rfc_vectors() {
        assert_eq!(
            &umac128.tag(NONCE, &message).as_slice()[..12],
            t96,
            "UMAC-128 of {name}"
        );
    }
}

#[test]
fn the_derived_keys_are_those_of_rfc_4418() {
    let umac = Umac::<8>::new(KEY);
    // NH keys K_1 ... K_5 and K_256 of iterations 1 and 2.
    let nh = |i: usize, n: usize| umac.l1_key[4 * i + n - 1];
    assert_eq!(
        [nh(0, 1), nh(0, 2), nh(0, 3), nh(0, 4), nh(0, 5), nh(0, 256)],
        [0xACD79B4F, 0x6EDA0D0E, 0x1625B603, 0x84F9FC93, 0xC6DFECA2, 0x0BF0F56C]
    );
    assert_eq!(
        [nh(1, 1), nh(1, 2), nh(1, 3), nh(1, 4), nh(1, 5), nh(1, 256)],
        [0xC6DFECA2, 0x964A710D, 0xAD7EDE4D, 0xA1D3935E, 0x62EC8672, 0x744C294F]
    );
    assert_eq!(
        umac.l2_k64[..2],
        [0x0094B8DD0137BEF8, 0x01036F4D000E7E72]
    );
    assert_eq!(
        umac.l3_k1[0][4..],
        [0x056533C3A8, 0x07591E062E, 0x0C2D30F89D, 0x046786437C]
    );
    assert_eq!(
        umac.l3_k1[1][4..],
        [0x0504BF4D4E, 0x0126E922FF, 0x030C0399E2, 0x04C1CB8FED]
    );
    assert_eq!(umac.l3_k2[..2], [0x2E79F461, 0xA74C03AA]);
}

#[test]
fn the_intermediate_results_are_those_of_rfc_4418() {
    let umac = Umac::<8>::new(KEY);
    let message = b"abc".repeat(500);

    // L1-HASH: two chunks, 1024 and 476 bytes.
    let mut chunks = message.chunks(L1_CHUNK_LEN);
    let a1 = umac.l1_chunk(chunks.next().unwrap());
    let a2 = umac.l1_chunk(chunks.next().unwrap());
    assert_eq!([a1[0], a2[0]], [0xE6096F94EDC45CAC, 0x1BEDCD0E7FDAA906]);
    assert_eq!([a1[1], a2[1]], [0x2665EAD321CFAE79, 0xC82F3B90261641E5]);

    // L2-HASH and L3-HASH of each iteration.
    let mut l2 = [L2Hash::default(), L2Hash::default()];
    for (n, a) in [a1, a2].iter().enumerate() {
        for (i, l2) in l2.iter_mut().enumerate() {
            l2.update(n, a[i], umac.l2_k64[i], umac.l2_k128[i]);
        }
    }
    let b = [
        l2[0].finish(2, umac.l2_k128[0]),
        l2[1].finish(2, umac.l2_k128[1]),
    ];
    assert_eq!(b, [0xA6C537D7986FA4AA, 0x1D79EAF247B394BF]);
    assert_eq!(
        [
            l3_hash(&umac.l3_k1[0], umac.l3_k2[0], b[0]),
            l3_hash(&umac.l3_k1[1], umac.l3_k2[1], b[1]),
        ],
        [0x05F86309, 0xDF9AD858]
    );

    assert_eq!(umac.uhash(&message)[..2], [0x05F86309, 0xDF9AD858]);
    assert_eq!(
        umac.pdf(NONCE).collect::<Vec<_>>(),
        hex!("D13745D4304F1842")
    );
}

/// The four MACs as the transport uses them: key length, tag length, mode,
/// and the sequence number as an 8-byte big-endian nonce.
#[test]
fn the_ssh_macs_tag_the_packet_under_the_sequence_number() {
    let cases: [(Name, usize, bool); 4] = [
        (UMAC_64, 8, false),
        (UMAC_128, 16, false),
        (UMAC_64_ETM, 8, true),
        (UMAC_128_ETM, 16, true),
    ];
    let message = b"abc".repeat(500);
    for (name, tag_len, etm) in cases {
        let algorithm = MACS.get(&name).unwrap();
        assert_eq!(algorithm.key_len(), 16, "{name:?}");
        let mac = algorithm.make_mac(KEY);
        assert_eq!(mac.mac_len(), tag_len, "{name:?}");
        assert_eq!(mac.is_etm(), etm, "{name:?}");

        let mut tag = vec![0; tag_len];
        mac.compute(0x6566_6768, &message, &mut tag);
        assert!(mac.verify(0x6566_6768, &message, &tag), "{name:?}");
        let expected = match tag_len {
            8 => Umac::<8>::new(KEY)
                .tag(0x6566_6768, &message)
                .as_slice()
                .to_vec(),
            _ => Umac::<16>::new(KEY)
                .tag(0x6566_6768, &message)
                .as_slice()
                .to_vec(),
        };
        assert_eq!(tag, expected, "{name:?}");
    }
}

/// A key of another length than 16 bytes is a bug of the caller: it is
/// refused instead of being truncated or padded.
#[test]
fn a_key_of_another_length_is_refused() {
    for name in [UMAC_64, UMAC_128, UMAC_64_ETM, UMAC_128_ETM] {
        let algorithm = MACS.get(&name).unwrap();
        for len in [0, 15, 17, 32] {
            let key = vec![7u8; len];
            let refused =
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| algorithm.make_mac(&key)))
                    .is_err();
            assert!(refused, "{name:?} took a key of {len} bytes");
        }
    }
}

/// The RFC's nonce `bcdefghi` has the high bytes `bcde`. With a nonce whose
/// high bytes are zero, as every sequence number gives, the 64-bit tag
/// differs from the RFC's: the nonce is not truncated to 32 bits.
#[test]
fn the_nonce_is_eight_bytes_wide() {
    let umac = Umac::<8>::new(KEY);
    let message = b"abc";
    assert_eq!(umac.tag(NONCE, message).as_slice(), hex!("D4D7B9F6BD4FBFCF"));
    assert_ne!(
        umac.tag(NONCE & 0xffff_ffff, message).as_slice(),
        hex!("D4D7B9F6BD4FBFCF")
    );
}

fn lengths() -> Vec<usize> {
    vec![
        0, 1, 2, 3, 4, 31, 32, 33, 63, 64, 65, 1023, 1024, 1025, 2047, 2048, 2049, 4096, 32768,
        35000, 262144,
    ]
}

/// A tag verifies for its own message and sequence number only: not for a
/// message with one bit flipped, one byte more or less, another message, or
/// another sequence number, and no other length of tag verifies.
#[test]
fn a_tag_verifies_only_for_its_message_and_sequence_number() {
    let mut rng = rand::rng();
    for name in [UMAC_64, UMAC_128, UMAC_64_ETM, UMAC_128_ETM] {
        let algorithm = MACS.get(&name).unwrap();
        for round in 0..4 {
            let mut key = [0u8; 16];
            rng.fill_bytes(&mut key);
            let mac = algorithm.make_mac(&key);
            let mut lengths = lengths();
            lengths.extend((0..8).map(|_| rng.random_range(0..70_000)));
            for len in lengths {
                let mut message = vec![0u8; len];
                rng.fill_bytes(&mut message);
                let seq: u32 = if round == 0 { u32::MAX } else { rng.random() };
                let mut tag = vec![0u8; mac.mac_len()];
                mac.compute(seq, &message, &mut tag);
                let ctx = format!("{name:?}, {len} bytes, sequence number {seq}");

                assert!(mac.verify(seq, &message, &tag), "{ctx}");
                assert!(!mac.verify(seq.wrapping_add(1), &message, &tag), "{ctx}");
                assert!(!mac.verify(seq ^ 0x8000_0000, &message, &tag), "{ctx}");
                assert!(!mac.verify(seq, &message, &tag[1..]), "{ctx}");
                let mut longer = tag.clone();
                longer.push(0);
                assert!(!mac.verify(seq, &message, &longer), "{ctx}");
                for byte in [0, 1, len / 2, len.saturating_sub(1)] {
                    if byte < len {
                        let bit = rng.random_range(0..8);
                        message[byte] ^= 1 << bit;
                        assert!(!mac.verify(seq, &message, &tag), "{ctx}, bit {byte}.{bit}");
                        message[byte] ^= 1 << bit;
                    }
                }
                let mut extended = message.clone();
                extended.push(0);
                assert!(!mac.verify(seq, &extended, &tag), "{ctx}, one byte more");
                if len > 0 {
                    assert!(
                        !mac.verify(seq, &message[..len - 1], &tag),
                        "{ctx}, one byte less"
                    );
                }
                let mut other = vec![0u8; len];
                rng.fill_bytes(&mut other);
                if other != message {
                    assert!(!mac.verify(seq, &other, &tag), "{ctx}, another message");
                }
                let mut wrong = tag.clone();
                let byte = rng.random_range(0..wrong.len());
                wrong[byte] ^= 1 << rng.random_range(0..8);
                assert!(!mac.verify(seq, &message, &wrong), "{ctx}, a flipped tag bit");
            }
        }
    }
}

/// Zero bytes are padding to NH: a message and the same message with zero
/// bytes appended must still have different tags (the length is hashed).
#[test]
fn trailing_zero_bytes_change_the_tag() {
    let umac = Umac::<16>::new(KEY);
    for len in lengths() {
        let message = vec![0u8; len];
        let mut longer = message.clone();
        longer.push(0);
        assert_ne!(
            umac.tag(7, &message).as_slice(),
            umac.tag(7, &longer).as_slice(),
            "{len} zero bytes"
        );
    }
}

/// `(k * y + m) mod p` by double-and-add, independent of the folding the
/// implementation uses.
fn slow_mul_add_mod(k: u128, y: u128, m: u128, p: u128) -> u128 {
    let add = |a: u128, b: u128| {
        let (s, carry) = a.overflowing_add(b);
        if carry || s >= p {
            s.wrapping_sub(p)
        } else {
            s
        }
    };
    let mut r = 0u128;
    for bit in (0..128).rev() {
        r = add(r, r);
        if (k >> bit) & 1 == 1 {
            r = add(r, y % p);
        }
    }
    add(r, m % p)
}

#[test]
fn the_modular_arithmetic_is_exact() {
    let mut rng = rand::rng();
    let edge64 = [0, 1, 58, 59, 60, P64 - 1, P64, P64 + 1, u64::MAX - 1, u64::MAX];
    for _ in 0..2000 {
        // L2-HASH uses keys below 2^57, but the arithmetic must be exact
        // for any key.
        let k = match rng.random_range(0..3) {
            0 => rng.random::<u64>() & MASK64,
            1 => rng.random(),
            _ => u64::MAX,
        };
        let y = if rng.random() {
            rng.random_range(0..P64)
        } else {
            edge64[rng.random_range(0..edge64.len() - 4)]
        };
        let m = if rng.random() {
            rng.random()
        } else {
            edge64[rng.random_range(0..edge64.len())]
        };
        assert_eq!(
            u128::from(mul_add_mod_p64(k, y, m)),
            slow_mul_add_mod(k.into(), y.into(), m.into(), P64.into()),
            "k {k:#x}, y {y:#x}, m {m:#x}"
        );
        // POLY's handling of words at or above 2^64 - 2^32.
        let expected = if m >= BOUND64 {
            let y = mul_add_mod_p64(k, y, P64 - 1);
            mul_add_mod_p64(k, y, m - 59)
        } else {
            mul_add_mod_p64(k, y, m)
        };
        assert_eq!(poly64(k, y, m), expected, "k {k:#x}, y {y:#x}, m {m:#x}");
    }

    let edge128 = [0, 1, 158, 159, 160, P128 - 1, P128, P128 + 1, u128::MAX - 1, u128::MAX];
    for _ in 0..2000 {
        let k = match rng.random_range(0..3) {
            0 => rng.random::<u128>() & MASK128,
            1 => rng.random(),
            _ => u128::MAX,
        };
        let y = if rng.random() {
            rng.random_range(0..P128)
        } else {
            edge128[rng.random_range(0..edge128.len() - 4)]
        };
        let m = if rng.random() {
            rng.random()
        } else {
            edge128[rng.random_range(0..edge128.len())]
        };
        assert_eq!(
            mul_add_mod_p128(k, y, m),
            slow_mul_add_mod(k, y, m, P128),
            "k {k:#x}, y {y:#x}, m {m:#x}"
        );
        let expected = if m >= BOUND128 {
            let y = mul_add_mod_p128(k, y, P128 - 1);
            mul_add_mod_p128(k, y, m - 159)
        } else {
            mul_add_mod_p128(k, y, m)
        };
        assert_eq!(poly128(k, y, m), expected, "k {k:#x}, y {y:#x}, m {m:#x}");
    }

    // The largest inputs.
    assert_eq!(
        u128::from(mul_add_mod_p64(u64::MAX, u64::MAX, u64::MAX)),
        slow_mul_add_mod(u64::MAX.into(), u64::MAX.into(), u64::MAX.into(), P64.into())
    );
    assert_eq!(
        mul_add_mod_p128(u128::MAX, u128::MAX, u128::MAX),
        slow_mul_add_mod(u128::MAX, u128::MAX, u128::MAX, P128)
    );

    for x in [0, 1, P36 - 1, P36, P36 + 1, (1 << 36) - 1, 1 << 36, u64::MAX] {
        assert_eq!(reduce_p36(x), x % P36, "{x:#x}");
    }
    for _ in 0..2000 {
        let x = rng.random();
        assert_eq!(reduce_p36(x), x % P36, "{x:#x}");
    }
}

/// L2-HASH as RFC 4418, section 5.3.1 writes it, on the whole L1 output.
fn l2_reference(k64: u64, k128: u128, l1: &[u64]) -> u128 {
    let poly64_all = |words: &[u64]| {
        let mut y = 1u64;
        for &m in words {
            if m >= BOUND64 {
                y = mul_add_mod_p64(k64, y, P64 - 1);
                y = mul_add_mod_p64(k64, y, m - 59);
            } else {
                y = mul_add_mod_p64(k64, y, m);
            }
        }
        y
    };
    if l1.len() * 8 <= 1 << 17 {
        return poly64_all(l1).into();
    }
    let (m1, m2) = l1.split_at(POLY64_MAX_CHUNKS);
    let y = poly64_all(m1);
    let mut bytes: Vec<u8> = u128::from(y).to_be_bytes().to_vec();
    bytes.extend(m2.iter().flat_map(|w| w.to_be_bytes()));
    bytes.push(0x80);
    while bytes.len() % 16 != 0 {
        bytes.push(0);
    }
    let mut y = 1u128;
    for word in bytes.chunks(16) {
        let m = u128::from_be_bytes(word.try_into().unwrap());
        if m >= BOUND128 {
            y = mul_add_mod_p128(k128, y, P128 - 1);
            y = mul_add_mod_p128(k128, y, m - 159);
        } else {
            y = mul_add_mod_p128(k128, y, m);
        }
    }
    y
}

/// The streaming L2-HASH around the switch from prime(64) to prime(128),
/// with an even and an odd number of words after it, and with L1 outputs
/// at or above the bound of POLY.
#[test]
fn the_l2_hash_switches_to_prime_128_after_2_pow_14_chunks() {
    let mut rng = rand::rng();
    let k64 = rng.random::<u64>() & MASK64;
    let k128 = rng.random::<u128>() & MASK128;
    for chunks in [
        2,
        POLY64_MAX_CHUNKS - 1,
        POLY64_MAX_CHUNKS,
        POLY64_MAX_CHUNKS + 1,
        POLY64_MAX_CHUNKS + 2,
        POLY64_MAX_CHUNKS + 3,
        POLY64_MAX_CHUNKS + 4,
    ] {
        let l1: Vec<u64> = (0..chunks)
            .map(|n| match n % 7 {
                0 => u64::MAX - rng.random_range(0..u64::from(u32::MAX)),
                _ => rng.random(),
            })
            .collect();
        let mut l2 = L2Hash::default();
        for (n, a) in l1.iter().enumerate() {
            l2.update(n, *a, k64, k128);
        }
        assert_eq!(
            l2.finish(chunks, k128),
            l2_reference(k64, k128, &l1),
            "{chunks} chunks"
        );
    }
}

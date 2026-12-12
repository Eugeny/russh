//! UMAC (RFC 4418) with AES-128, as OpenSSH uses it for
//! `umac-64@openssh.com`, `umac-128@openssh.com` and their
//! encrypt-then-MAC variants.
//!
//! This is written from RFC 4418. The choices the RFC leaves to the user of
//! UMAC are made as OpenSSH makes them:
//!
//! - The key is 16 bytes long (AES-128) and comes from the key exchange like
//!   the key of an HMAC.
//! - The nonce is the packet sequence number as an unsigned 64-bit big-endian
//!   integer (8 bytes).
//! - The message is what the HMAC of the same mode authenticates, without the
//!   sequence number in front: the whole plaintext packet, or for EtM the
//!   packet length and the ciphertext.
//!
//! The implementation does not allocate per packet, runs without branches or
//! table lookups on secret data (beyond what AES does) and compares tags in
//! constant time.

use aes::Aes128;
use aes::cipher::{BlockCipherEncrypt, KeyInit};
use subtle::ConstantTimeEq;
use zeroize::Zeroize;

use super::{Mac, MacAlgorithm};

/// Bytes of the UMAC key (`KEYLEN` of AES-128).
const KEY_LEN: usize = 16;
/// L1-HASH hashes the message in chunks of this many bytes with NH.
const L1_CHUNK_LEN: usize = 1024;
/// NH works on blocks of this many bytes.
const NH_BLOCK_LEN: usize = 32;
/// One iteration per 4 bytes of tag; 4 for the longest tag of 16 bytes.
const MAX_ITERS: usize = 4;
/// 32-bit words of the L1 key: 1024 bytes and 16 more per further iteration.
const L1_KEY_WORDS: usize = (L1_CHUNK_LEN + (MAX_ITERS - 1) * 16) / 4;
/// L2-HASH hashes the first 2^17 bytes of the L1 output, the results of
/// 2^14 chunks, under prime(64), the rest under prime(128).
const POLY64_MAX_CHUNKS: usize = 1 << 14;

/// prime(36) = 2^36 - 5
const P36: u64 = (1 << 36) - 5;
/// prime(64) = 2^64 - 59
const P64: u64 = 0u64.wrapping_sub(59);
/// prime(128) = 2^128 - 159
const P128: u128 = 0u128.wrapping_sub(159);
/// Masks of the L2 keys (`Mask64`, `Mask128`).
const MASK64: u64 = 0x01ff_ffff_01ff_ffff;
const MASK128: u128 = 0x01ff_ffff_01ff_ffff_01ff_ffff_01ff_ffff;

/// A UMAC MAC with a tag of `TAG_LEN` bytes, over the plaintext packet or,
/// with `ETM`, encrypt-then-MAC.
pub struct UmacAlgorithm<const TAG_LEN: usize, const ETM: bool>;

impl<const TAG_LEN: usize, const ETM: bool> MacAlgorithm for UmacAlgorithm<TAG_LEN, ETM> {
    fn key_len(&self) -> usize {
        KEY_LEN
    }

    fn make_mac(&self, mac_key: &[u8]) -> Box<dyn Mac + Send> {
        // The key exchange derives exactly `key_len()` bytes; any other
        // length is a bug, which must not pass as a shorter or padded key.
        assert_eq!(mac_key.len(), KEY_LEN, "a UMAC key is 16 bytes");
        let mut key = [0u8; KEY_LEN];
        key.copy_from_slice(mac_key);
        let mac = Box::new(UmacMac::<TAG_LEN, ETM>(Umac::new(&key)));
        key.zeroize();
        mac
    }
}

struct UmacMac<const TAG_LEN: usize, const ETM: bool>(Umac<TAG_LEN>);

impl<const TAG_LEN: usize, const ETM: bool> Mac for UmacMac<TAG_LEN, ETM> {
    fn mac_len(&self) -> usize {
        TAG_LEN
    }

    fn is_etm(&self) -> bool {
        ETM
    }

    fn compute(&self, sequence_number: u32, payload: &[u8], output: &mut [u8]) {
        let tag = self.0.tag(u64::from(sequence_number), payload);
        for (o, t) in output.iter_mut().zip(tag.iter()) {
            *o = *t;
        }
    }

    fn verify(&self, sequence_number: u32, payload: &[u8], mac: &[u8]) -> bool {
        let tag = self.0.tag(u64::from(sequence_number), payload);
        // The tag length is public; `ct_eq` on slices of another length is
        // false.
        tag.as_slice().ct_eq(mac).into()
    }
}

/// UMAC with a tag of `TAG_LEN` bytes (4, 8, 12 or 16) under one key, with
/// all keys derived in advance.
struct Umac<const TAG_LEN: usize> {
    /// L1 key as 32-bit words (`str2uint` of each 4 bytes). Iteration `i`
    /// uses the 256 words from word `4 * i` on.
    l1_key: [u32; L1_KEY_WORDS],
    /// `k64` of L2-HASH per iteration.
    l2_k64: [u64; MAX_ITERS],
    /// `k128` of L2-HASH per iteration.
    l2_k128: [u128; MAX_ITERS],
    /// `k_1 ... k_8` of L3-HASH (already reduced mod prime(36)) per iteration.
    l3_k1: [[u64; 8]; MAX_ITERS],
    /// `K2` of L3-HASH per iteration.
    l3_k2: [u32; MAX_ITERS],
    /// AES under `K'`, the key of the pad-derivation function.
    pdf: Aes128,
}

impl<const TAG_LEN: usize> Drop for Umac<TAG_LEN> {
    fn drop(&mut self) {
        self.l1_key.zeroize();
        self.l2_k64.zeroize();
        self.l2_k128.zeroize();
        self.l3_k1.iter_mut().for_each(Zeroize::zeroize);
        self.l3_k2.zeroize();
    }
}

impl<const TAG_LEN: usize> Umac<TAG_LEN> {
    const ITERS: usize = TAG_LEN / 4;

    /// Derives all keys of UHASH and the pad from the 16-byte key `key`.
    ///
    /// The KDF of RFC 4418 is AES in counter mode, so the key material of
    /// fewer iterations is a prefix of that of more: the keys of all four
    /// iterations are derived for every tag length, and a shorter tag uses
    /// those of its first iterations.
    fn new(key: &[u8; KEY_LEN]) -> Self {
        const { assert!(TAG_LEN == 4 || TAG_LEN == 8 || TAG_LEN == 12 || TAG_LEN == 16) };

        let aes = Aes128::new(&(*key).into());

        let mut l1 = [0u8; L1_KEY_WORDS * 4];
        kdf(&aes, 1, &mut l1);
        let mut l1_key = [0u32; L1_KEY_WORDS];
        for (w, b) in l1_key.iter_mut().zip(l1.as_chunks::<4>().0) {
            *w = u32::from_be_bytes(*b);
        }
        l1.zeroize();

        let mut l2 = [0u8; MAX_ITERS * 24];
        kdf(&aes, 2, &mut l2);
        let mut l2_k64 = [0u64; MAX_ITERS];
        let mut l2_k128 = [0u128; MAX_ITERS];
        for ((k64, k128), b) in l2_k64
            .iter_mut()
            .zip(l2_k128.iter_mut())
            .zip(l2.as_chunks::<24>().0)
        {
            let (b64, b128) = b.split_at(8);
            *k64 = be_u64(b64) & MASK64;
            *k128 = be_u128(b128) & MASK128;
        }
        l2.zeroize();

        let mut l3 = [0u8; MAX_ITERS * 64];
        kdf(&aes, 3, &mut l3);
        let mut l3_k1 = [[0u64; 8]; MAX_ITERS];
        for (ks, b) in l3_k1.iter_mut().zip(l3.as_chunks::<64>().0) {
            for (k, b) in ks.iter_mut().zip(b.as_chunks::<8>().0) {
                *k = reduce_p36(u64::from_be_bytes(*b));
            }
        }
        l3.zeroize();

        let mut l3b = [0u8; MAX_ITERS * 4];
        kdf(&aes, 4, &mut l3b);
        let mut l3_k2 = [0u32; MAX_ITERS];
        for (k, b) in l3_k2.iter_mut().zip(l3b.as_chunks::<4>().0) {
            *k = u32::from_be_bytes(*b);
        }
        l3b.zeroize();

        let mut kp = [0u8; KEY_LEN];
        kdf(&aes, 0, &mut kp);
        let pdf = Aes128::new(&kp.into());
        kp.zeroize();

        Umac {
            l1_key,
            l2_k64,
            l2_k128,
            l3_k1,
            l3_k2,
            pdf,
        }
    }

    /// UMAC (RFC 4418, section 4.1): the tag of `message` under the 8-byte
    /// nonce `nonce`, in the first `TAG_LEN` bytes of the result.
    fn tag(&self, nonce: u64, message: &[u8]) -> TagBuf<TAG_LEN> {
        let hash = self.uhash(message);
        let pad = self.pdf(nonce);
        let mut tag = [0u8; 16];
        let words = hash.iter().take(Self::ITERS).flat_map(|w| w.to_be_bytes());
        for ((t, h), p) in tag.iter_mut().zip(words).zip(pad) {
            *t = h ^ p;
        }
        TagBuf(tag)
    }

    /// PDF (section 3.3) for an 8-byte nonce.
    fn pdf(&self, nonce: u64) -> impl Iterator<Item = u8> {
        // For 4- and 8-byte tags, several nonces share one AES block: the
        // low bits of the nonce select the part of the block. The nonce is
        // the sequence number, so these branches depend on public data only.
        let index = match TAG_LEN {
            4 => nonce % 4,
            8 => nonce % 2,
            _ => 0,
        };
        // Nonce xor index, zero-padded to the AES block.
        let mut block = aes::Block::from((u128::from(nonce ^ index) << 64).to_be_bytes());
        self.pdf.encrypt_block(&mut block);
        let t: [u8; 16] = block.into();
        #[allow(clippy::cast_possible_truncation)] // index < 4
        t.into_iter().skip(index as usize * TAG_LEN).take(TAG_LEN)
    }

    /// UHASH (section 5.1): one 32-bit word per iteration.
    fn uhash(&self, message: &[u8]) -> [u32; MAX_ITERS] {
        let mut y = [0u32; MAX_ITERS];
        if message.len() <= L1_CHUNK_LEN {
            // L2-HASH is skipped: B = zeroes(8) || A.
            let a = self.l1_chunk(message);
            for (((y, a), k1), k2) in y
                .iter_mut()
                .zip(a)
                .zip(&self.l3_k1)
                .zip(&self.l3_k2)
                .take(Self::ITERS)
            {
                *y = l3_hash(k1, *k2, u128::from(a));
            }
        } else {
            let mut l2: [L2Hash; MAX_ITERS] = Default::default();
            let mut chunks = 0;
            for chunk in message.chunks(L1_CHUNK_LEN) {
                let a = self.l1_chunk(chunk);
                for (((l2, a), k64), k128) in l2
                    .iter_mut()
                    .zip(a)
                    .zip(&self.l2_k64)
                    .zip(&self.l2_k128)
                    .take(Self::ITERS)
                {
                    l2.update(chunks, a, *k64, *k128);
                }
                chunks += 1;
            }
            for ((((y, l2), k128), k1), k2) in y
                .iter_mut()
                .zip(&l2)
                .zip(&self.l2_k128)
                .zip(&self.l3_k1)
                .zip(&self.l3_k2)
                .take(Self::ITERS)
            {
                *y = l3_hash(k1, *k2, l2.finish(chunks, *k128));
            }
        }
        y
    }

    /// The L1-HASH output of one chunk (section 5.2.1), per iteration: NH of
    /// the chunk, zero-padded to 32 bytes, plus its length in bits.
    fn l1_chunk(&self, chunk: &[u8]) -> [u64; MAX_ITERS] {
        let (blocks, rest) = chunk.as_chunks::<NH_BLOCK_LEN>();
        // An empty chunk (only for an empty message) is padded to one block.
        let last = if !rest.is_empty() || blocks.is_empty() {
            let mut last = [0u8; NH_BLOCK_LEN];
            for (d, s) in last.iter_mut().zip(rest) {
                *d = *s;
            }
            Some(last)
        } else {
            None
        };
        let bits = (chunk.len() as u64) * 8;
        let mut y = [0u64; MAX_ITERS];
        for (i, y) in y.iter_mut().enumerate().take(Self::ITERS) {
            let key = self.l1_key.get(4 * i..).unwrap_or_default().as_chunks::<8>().0;
            let mut nh = 0u64;
            for (block, key) in blocks.iter().chain(last.as_ref()).zip(key) {
                nh = nh.wrapping_add(nh_block(block, key));
            }
            *y = nh.wrapping_add(bits);
        }
        y
    }
}

/// The first `TAG_LEN` bytes of a 16-byte buffer.
struct TagBuf<const TAG_LEN: usize>([u8; 16]);

impl<const TAG_LEN: usize> TagBuf<TAG_LEN> {
    fn iter(&self) -> impl Iterator<Item = &u8> {
        self.0.iter().take(TAG_LEN)
    }

    fn as_slice(&self) -> &[u8] {
        self.0.split_at(TAG_LEN).0
    }
}

/// KDF (section 3.2): `out.len()` bytes of AES in counter mode, block `i`
/// (from 1) enciphering `uint2str(index, 8) || uint2str(i, 8)`.
fn kdf(aes: &Aes128, index: u64, out: &mut [u8]) {
    for (i, out) in (1u64..).zip(out.chunks_mut(16)) {
        let mut block = aes::Block::from(((u128::from(index) << 64) | u128::from(i)).to_be_bytes());
        aes.encrypt_block(&mut block);
        for (d, s) in out.iter_mut().zip(block.iter()) {
            *d = *s;
        }
        block.zeroize();
    }
}

/// NH (section 5.2.2) of one 32-byte block. ENDIAN-SWAP followed by
/// `str2uint` reads the message words little-endian.
#[inline(always)]
fn nh_block(block: &[u8; NH_BLOCK_LEN], key: &[u32; 8]) -> u64 {
    let mut s = [0u32; 8];
    for ((s, m), k) in s.iter_mut().zip(block.as_chunks::<4>().0).zip(key) {
        *s = u32::from_le_bytes(*m).wrapping_add(*k);
    }
    let [s0, s1, s2, s3, s4, s5, s6, s7] = s.map(u64::from);
    (s0 * s4)
        .wrapping_add(s1 * s5)
        .wrapping_add(s2 * s6)
        .wrapping_add(s3 * s7)
}

/// The state of L2-HASH (section 5.3.1) of one iteration over the L1 output
/// of the chunks so far.
struct L2Hash {
    /// POLY under prime(64) over the first 2^14 chunks.
    y64: u64,
    /// POLY under prime(128) over `uint2str(y64, 16)` and the later chunks.
    y128: u128,
    /// An L1 output that waits for the second half of its 16-byte word.
    pending: Option<u64>,
}

impl Default for L2Hash {
    fn default() -> Self {
        L2Hash {
            y64: 1,
            y128: 1,
            pending: None,
        }
    }
}

impl L2Hash {
    /// Hashes `a`, the L1 output of the chunk with the index `chunk`. The
    /// branches depend on the message length only.
    fn update(&mut self, chunk: usize, a: u64, k64: u64, k128: u128) {
        if chunk < POLY64_MAX_CHUNKS {
            self.y64 = poly64(k64, self.y64, a);
            return;
        }
        if chunk == POLY64_MAX_CHUNKS {
            self.y128 = poly128(k128, 1, u128::from(self.y64));
        }
        match self.pending.take() {
            None => self.pending = Some(a),
            Some(high) => {
                self.y128 = poly128(k128, self.y128, (u128::from(high) << 64) | u128::from(a));
            }
        }
    }

    /// The L2-HASH result after `chunks` chunks: the remainder under
    /// prime(128) is padded with `0x80` and zeroes to 16 bytes.
    fn finish(&self, chunks: usize, k128: u128) -> u128 {
        if chunks <= POLY64_MAX_CHUNKS {
            return u128::from(self.y64);
        }
        let last = match self.pending {
            Some(high) => (u128::from(high) << 64) | (0x80 << 56),
            None => 0x80 << 120,
        };
        poly128(k128, self.y128, last)
    }
}

/// One word of POLY (section 5.3.2) under prime(64) with the bound
/// 2^64 - 2^32: `y = k * y + m mod p`, or for a word `m` at or above the
/// bound `y = k * (k * y + marker) + (m - offset) mod p`. Both are computed
/// and one is selected without a branch.
fn poly64(k: u64, y: u64, m: u64) -> u64 {
    const MARKER: u64 = P64 - 1;
    const OFFSET: u64 = 0u64.wrapping_sub(P64);
    #[allow(clippy::cast_possible_truncation)]
    let high = ((m >> 32) as u32).ct_eq(&u32::MAX);
    let plain = mul_add_mod_p64(k, y, m);
    let marked = mul_add_mod_p64(k, mul_add_mod_p64(k, y, MARKER), m.wrapping_sub(OFFSET));
    let mask = 0u64.wrapping_sub(u64::from(high.unwrap_u8()));
    (plain & !mask) | (marked & mask)
}

/// `k * y + m mod prime(64)`.
fn mul_add_mod_p64(k: u64, y: u64, m: u64) -> u64 {
    // At most (2^64 - 1)^2 + 2^64 - 1 < 2^128.
    let x = u128::from(k) * u128::from(y) + u128::from(m);
    // 2^64 = 59 mod p: each fold replaces the high half h by 59 * h. After
    // the first x < 2^70 + 2^64, after the second x < 2^64 + 2^12, after
    // the third x < 2^64, so the cast below loses nothing, and x < 2p.
    // (L2-HASH keys are below 2^57, for which two folds would do; the third
    // makes the function exact for any input.)
    let x = (x >> 64) * 59 + (x & u128::from(u64::MAX));
    let x = (x >> 64) * 59 + (x & u128::from(u64::MAX));
    let x = (x >> 64) * 59 + (x & u128::from(u64::MAX));
    #[allow(clippy::cast_possible_truncation)]
    let x = x as u64;
    let (r, borrow) = x.overflowing_sub(P64);
    let keep = 0u64.wrapping_sub(u64::from(borrow));
    (x & keep) | (r & !keep)
}

/// One word of POLY under prime(128) with the bound 2^128 - 2^96, as
/// [`poly64`].
fn poly128(k: u128, y: u128, m: u128) -> u128 {
    const MARKER: u128 = P128 - 1;
    const OFFSET: u128 = 0u128.wrapping_sub(P128);
    #[allow(clippy::cast_possible_truncation)]
    let high = ((m >> 96) as u32).ct_eq(&u32::MAX);
    let plain = mul_add_mod_p128(k, y, m);
    let marked = mul_add_mod_p128(k, mul_add_mod_p128(k, y, MARKER), m.wrapping_sub(OFFSET));
    let mask = 0u128.wrapping_sub(u128::from(high.unwrap_u8()));
    (plain & !mask) | (marked & mask)
}

/// `k * y + m mod prime(128)`, exact for any input.
fn mul_add_mod_p128(k: u128, y: u128, m: u128) -> u128 {
    let (hi, lo) = mul_wide(k, y);
    let (lo, carry) = lo.overflowing_add(m);
    let hi = hi + u128::from(carry);
    // The high half of k * y is at most 2^128 - 2, so adding the carry
    // cannot overflow. 2^128 = 159 mod p: hi * 2^128 + lo = hi * 159 + lo,
    // where hi * 159 has a high half top < 159.
    let (top, low) = mul_wide(hi, 159);
    let (x, carry) = low.overflowing_add(lo);
    let top = top + u128::from(carry);
    let (x, carry) = x.overflowing_add(top * 159);
    // After a carry, x < top * 159 and adding 159 cannot carry again.
    let x = x + u128::from(carry) * 159;
    let (r, borrow) = x.overflowing_sub(P128);
    let keep = 0u128.wrapping_sub(u128::from(borrow));
    (x & keep) | (r & !keep)
}

/// The 256-bit product of `a` and `b` as (high, low) halves.
fn mul_wide(a: u128, b: u128) -> (u128, u128) {
    const LOW: u128 = u64::MAX as u128;
    let (a1, a0) = (a >> 64, a & LOW);
    let (b1, b0) = (b >> 64, b & LOW);
    let (mid, mid_carry) = (a0 * b1).overflowing_add(a1 * b0);
    let (lo, lo_carry) = (a0 * b0).overflowing_add(mid << 64);
    let hi = a1 * b1 + (mid >> 64) + (u128::from(mid_carry) << 64) + u128::from(lo_carry);
    (hi, lo)
}

/// L3-HASH (section 5.4.1) of the 16-byte L2 output `m`.
fn l3_hash(k1: &[u64; 8], k2: u32, m: u128) -> u32 {
    let bytes = m.to_be_bytes();
    let mut y = 0u64;
    // Each product is below 2^52, the sum of eight below 2^55.
    for (m, k) in bytes.as_chunks::<2>().0.iter().zip(k1) {
        y += u64::from(u16::from_be_bytes(*m)) * k;
    }
    #[allow(clippy::cast_possible_truncation)]
    let y = reduce_p36(y) as u32;
    y ^ k2
}

/// `x mod prime(36)` without a branch.
fn reduce_p36(x: u64) -> u64 {
    // 2^36 = 5 mod p: x < 2^36 + 5 * 2^28 < 2p after one fold.
    let x = (x >> 36) * 5 + (x & ((1 << 36) - 1));
    let (r, borrow) = x.overflowing_sub(P36);
    let keep = 0u64.wrapping_sub(u64::from(borrow));
    (x & keep) | (r & !keep)
}

fn be_u64(b: &[u8]) -> u64 {
    let mut a = [0u8; 8];
    for (d, s) in a.iter_mut().zip(b) {
        *d = *s;
    }
    u64::from_be_bytes(a)
}

fn be_u128(b: &[u8]) -> u128 {
    let mut a = [0u8; 16];
    for (d, s) in a.iter_mut().zip(b) {
        *d = *s;
    }
    u128::from_be_bytes(a)
}

#[cfg(test)]
mod tests;

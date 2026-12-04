//! ML-KEM hybrid key exchange on the NIST curves, RFC 10042: `mlkem768nistp256-sha256` and `mlkem1024nistp384-sha384`.
//!
//! `C_INIT = C_PK2 || C_PK1` and `S_REPLY = S_CT2 || S_PK1`: the ML-KEM encapsulation key or ciphertext first, then the
//! ECDH point (SEC1, as RFC 5656; uncompressed when sent, either form accepted). The shared secret is
//! `K = HASH(K_PQ || K_CL)`, where `K_CL` is the ECDH shared point's x-coordinate as a fixed-length big-endian array
//! (RFC 10042, Section 2.4), and `K` enters the exchange hash and the key derivation as a string, not an mpint.

use std::marker::PhantomData;

use byteorder::{BigEndian, ByteOrder};
use elliptic_curve::ecdh::{EphemeralSecret, SharedSecret as EcdhSharedSecret};
use elliptic_curve::point::PointCompression;
use elliptic_curve::sec1::{FromSec1Point, ModulusSize, ToSec1Point};
use elliptic_curve::{AffinePoint, Curve, CurveArithmetic, FieldBytesSize, Generate, PublicKey};
use log::debug;
use ml_kem::array::typenum::Unsigned;
use ml_kem::kem::{Decapsulate, Encapsulate, Kem, KeyExport, KeySizeUser, TryKeyInit};
use ml_kem::{MlKem1024, MlKem768};
use p256::NistP256;
use p384::NistP384;
use sha2::{Digest, Sha256, Sha384};
use ssh_encoding::{Encode, Writer};

use super::{compute_keys, KexAlgorithm, KexAlgorithmImplementor, KexType, SharedSecret};
use crate::mac;
use crate::session::Exchange;
use crate::{cipher, msg, CryptoVec, Error};

pub struct MlKem768NistP256KexType {}

impl KexType for MlKem768NistP256KexType {
    fn make(&self) -> KexAlgorithm {
        MlKemNistPKex::<MlKem768, NistP256, Sha256>::new().into()
    }
}

pub struct MlKem1024NistP384KexType {}

impl KexType for MlKem1024NistP384KexType {
    fn make(&self) -> KexAlgorithm {
        MlKemNistPKex::<MlKem1024, NistP384, Sha384>::new().into()
    }
}

#[doc(hidden)]
pub struct MlKemNistPKex<K: Kem, C: CurveArithmetic, D> {
    mlkem_secret: Option<Box<K::DecapsulationKey>>,
    ecdh_secret: Option<EphemeralSecret<C>>,
    k_pq: Option<ml_kem::kem::SharedKey<K>>,
    k_cl: Option<EcdhSharedSecret<C>>,
    _digest: PhantomData<D>,
}

impl<K: Kem, C: CurveArithmetic, D> MlKemNistPKex<K, C, D> {
    fn new() -> Self {
        MlKemNistPKex {
            mlkem_secret: None,
            ecdh_secret: None,
            k_pq: None,
            k_cl: None,
            _digest: PhantomData,
        }
    }
}

impl<K: Kem, C: CurveArithmetic, D> std::fmt::Debug for MlKemNistPKex<K, C, D> {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(
            f,
            "MlKemNistPKex {{ mlkem_secret: [hidden], ecdh_secret: [hidden], k_pq: [hidden], k_cl: [hidden] }}",
        )
    }
}

/// The length of an encapsulation key of `K`.
fn encapsulation_key_len<K: Kem>() -> usize {
    <K::EncapsulationKey as KeySizeUser>::KeySize::USIZE
}

/// The length of a ciphertext of `K`.
fn ciphertext_len<K: Kem>() -> usize {
    K::CiphertextSize::USIZE
}

/// Whether `len` is the length of a SEC1 point on `C`, uncompressed or compressed.
fn is_point_len<C: Curve>(len: usize) -> bool {
    let field = FieldBytesSize::<C>::USIZE;
    len == 1 + 2 * field || len == 1 + field
}

impl<K, C, D> MlKemNistPKex<K, C, D>
where
    K: Kem,
    C: CurveArithmetic,
    D: Digest,
{
    /// `K = HASH(K_PQ || K_CL)`, `K_CL` the x-coordinate as a fixed-length big-endian array.
    fn shared_secret(&self) -> Result<Vec<u8>, Error> {
        let k_pq = self.k_pq.as_ref().ok_or(Error::KexInit)?;
        let k_cl = self.k_cl.as_ref().ok_or(Error::KexInit)?;
        let mut hasher = D::new();
        hasher.update(k_pq.as_slice());
        hasher.update(k_cl.raw_secret_bytes().as_slice());
        Ok(hasher.finalize().to_vec())
    }
}

impl<K, C, D> KexAlgorithmImplementor for MlKemNistPKex<K, C, D>
where
    K: Kem,
    K::DecapsulationKey: Decapsulate,
    C: Curve + CurveArithmetic + PointCompression,
    FieldBytesSize<C>: ModulusSize,
    AffinePoint<C>: FromSec1Point<C> + ToSec1Point<C>,
    D: Digest,
{
    fn skip_exchange(&self) -> bool {
        false
    }

    fn server_dh(&mut self, exchange: &mut Exchange, payload: &[u8]) -> Result<(), Error> {
        debug!("server_dh (hybrid ML-KEM, NIST curve)");

        if payload.first() != Some(&msg::KEX_HYBRID_INIT) || payload.len() < 5 {
            return Err(Error::Inconsistent);
        }

        #[allow(clippy::indexing_slicing)] // length checked
        let c_init_len = BigEndian::read_u32(&payload[1..5]) as usize;

        if payload.len() < 5 + c_init_len {
            return Err(Error::Inconsistent);
        }

        #[allow(clippy::indexing_slicing)] // length checked
        let c_init = &payload[5..5 + c_init_len];

        // The two public keys' lengths, and FIPS 203's encapsulation key check (RFC 10042, Section 2.1).
        let key_len = encapsulation_key_len::<K>();
        if c_init.len() <= key_len || !is_point_len::<C>(c_init.len() - key_len) {
            return Err(Error::Kex);
        }
        let (c_pk2, c_pk1) = c_init.split_at(key_len);
        let c_pk2 = K::EncapsulationKey::new_from_slice(c_pk2).map_err(|_| Error::Kex)?;
        let c_pk1 = PublicKey::<C>::from_sec1_bytes(c_pk1).map_err(|_| Error::Kex)?;

        let (s_ct2, k_pq) = c_pk2.encapsulate_with_rng(&mut rand::rng());
        let s_secret = EphemeralSecret::<C>::generate_from_rng(&mut rand::rng());
        let k_cl = s_secret.diffie_hellman(&c_pk1);

        exchange.server_ephemeral.clear();
        exchange.server_ephemeral.extend_from_slice(s_ct2.as_slice());
        exchange
            .server_ephemeral
            .extend_from_slice(&s_secret.public_key().to_sec1_bytes());

        self.k_pq = Some(k_pq);
        self.k_cl = Some(k_cl);
        Ok(())
    }

    fn client_dh(
        &mut self,
        client_ephemeral: &mut Vec<u8>,
        writer: &mut impl Writer,
    ) -> Result<(), Error> {
        let (mlkem_secret, mlkem_public) = K::generate_keypair_from_rng(&mut rand::rng());
        let ecdh_secret = EphemeralSecret::<C>::generate_from_rng(&mut rand::rng());

        client_ephemeral.clear();
        client_ephemeral.extend_from_slice(mlkem_public.to_bytes().as_slice());
        client_ephemeral.extend_from_slice(&ecdh_secret.public_key().to_sec1_bytes());

        msg::KEX_HYBRID_INIT.encode(writer)?;
        client_ephemeral.as_slice().encode(writer)?;

        self.mlkem_secret = Some(Box::new(mlkem_secret));
        self.ecdh_secret = Some(ecdh_secret);
        Ok(())
    }

    fn compute_shared_secret(&mut self, remote_pubkey_: &[u8]) -> Result<(), Error> {
        // The reply's two parts' lengths, before decapsulating (RFC 10042, Section 2.1).
        let ct_len = ciphertext_len::<K>();
        if remote_pubkey_.len() <= ct_len || !is_point_len::<C>(remote_pubkey_.len() - ct_len) {
            return Err(Error::Kex);
        }
        let (s_ct2, s_pk1) = remote_pubkey_.split_at(ct_len);
        let s_pk1 = PublicKey::<C>::from_sec1_bytes(s_pk1).map_err(|_| Error::Kex)?;

        let mlkem_secret = self.mlkem_secret.take().ok_or(Error::KexInit)?;
        let k_pq = mlkem_secret
            .decapsulate_slice(s_ct2)
            .map_err(|_| Error::Kex)?;
        let ecdh_secret = self.ecdh_secret.take().ok_or(Error::KexInit)?;
        let k_cl = ecdh_secret.diffie_hellman(&s_pk1);

        self.k_pq = Some(k_pq);
        self.k_cl = Some(k_cl);
        Ok(())
    }

    fn shared_secret_bytes(&self) -> Option<&[u8]> {
        // As for mlkem768x25519: the combined secret is computed in compute_keys; the ECDH part is what is held.
        self.k_cl.as_ref().map(|k| k.raw_secret_bytes().as_slice())
    }

    fn compute_exchange_hash(
        &self,
        key: &[u8],
        exchange: &Exchange,
        buffer: &mut CryptoVec,
    ) -> Result<Vec<u8>, Error> {
        buffer.clear();
        exchange.client_id.encode(buffer)?;
        exchange.server_id.encode(buffer)?;
        exchange.client_kex_init.encode(buffer)?;
        exchange.server_kex_init.encode(buffer)?;

        buffer.extend(key);

        exchange.client_ephemeral.encode(buffer)?;
        exchange.server_ephemeral.encode(buffer)?;

        self.shared_secret()?.as_slice().encode(buffer)?;

        let mut hasher = D::new();
        hasher.update(&buffer);
        Ok(hasher.finalize().to_vec())
    }

    fn compute_keys(
        &self,
        session_id: &[u8],
        exchange_hash: &[u8],
        remote_to_local_cipher: cipher::Name,
        local_to_remote_cipher: cipher::Name,
        remote_to_local_mac: mac::Name,
        local_to_remote_mac: mac::Name,
        is_server: bool,
    ) -> Result<super::cipher::CipherPair, Error> {
        let shared_secret = SharedSecret::from_string(&self.shared_secret()?)?;
        compute_keys::<D>(
            Some(&shared_secret),
            session_id,
            exchange_hash,
            remote_to_local_cipher,
            local_to_remote_cipher,
            remote_to_local_mac,
            local_to_remote_mac,
            is_server,
        )
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    /// A client's INIT and the server's reply over `K`, `C` and `D`: (client, server, exchange).
    fn exchange<K, C, D>() -> (MlKemNistPKex<K, C, D>, MlKemNistPKex<K, C, D>, Exchange)
    where
        K: Kem,
        K::DecapsulationKey: Decapsulate,
        C: Curve + CurveArithmetic + PointCompression,
        FieldBytesSize<C>: ModulusSize,
        AffinePoint<C>: FromSec1Point<C> + ToSec1Point<C>,
        D: Digest,
    {
        let mut client = MlKemNistPKex::<K, C, D>::new();
        let mut server = MlKemNistPKex::<K, C, D>::new();
        let mut init = Vec::new();
        let mut exchange = Exchange {
            client_id: b"SSH-2.0-Test_Client".to_vec(),
            server_id: b"SSH-2.0-Test_Server".to_vec(),
            client_kex_init: bytes::Bytes::from_static(b"client_kex_init"),
            server_kex_init: bytes::Bytes::from_static(b"server_kex_init"),
            client_ephemeral: Vec::new(),
            server_ephemeral: Vec::new(),
            gex: None,
        };
        client
            .client_dh(&mut exchange.client_ephemeral, &mut init)
            .unwrap();
        server.server_dh(&mut exchange, &init).unwrap();
        client
            .compute_shared_secret(&exchange.server_ephemeral)
            .unwrap();
        (client, server, exchange)
    }

    fn agrees<K, C, D>(init_len: usize, reply_len: usize, hash_len: usize)
    where
        K: Kem,
        K::DecapsulationKey: Decapsulate,
        C: Curve + CurveArithmetic + PointCompression,
        FieldBytesSize<C>: ModulusSize,
        AffinePoint<C>: FromSec1Point<C> + ToSec1Point<C>,
        D: Digest,
    {
        let (client, server, exchange) = exchange::<K, C, D>();
        assert_eq!(exchange.client_ephemeral.len(), init_len);
        assert_eq!(exchange.server_ephemeral.len(), reply_len);
        assert_eq!(client.k_pq, server.k_pq);
        assert_eq!(
            client.k_cl.as_ref().unwrap().raw_secret_bytes(),
            server.k_cl.as_ref().unwrap().raw_secret_bytes()
        );
        // K = HASH(K_PQ || K_CL), K_CL the fixed-length x-coordinate.
        let mut k = D::new();
        k.update(client.k_pq.as_ref().unwrap().as_slice());
        k.update(client.k_cl.as_ref().unwrap().raw_secret_bytes().as_slice());
        assert_eq!(client.shared_secret().unwrap(), k.finalize().to_vec());
        assert_eq!(client.shared_secret().unwrap().len(), hash_len);
        let mut buffer = CryptoVec::new();
        let h_client = client
            .compute_exchange_hash(b"host key", &exchange, &mut buffer)
            .unwrap();
        let h_server = server
            .compute_exchange_hash(b"host key", &exchange, &mut buffer)
            .unwrap();
        assert_eq!(h_client, h_server);
        assert_eq!(h_client.len(), hash_len);
    }

    #[test]
    fn mlkem1024nistp384_agrees_with_rfc_lengths_and_sha384() {
        agrees::<MlKem1024, NistP384, Sha384>(1568 + 97, 1568 + 97, 48);
    }

    #[test]
    fn mlkem768nistp256_agrees_with_rfc_lengths_and_sha256() {
        agrees::<MlKem768, NistP256, Sha256>(1184 + 65, 1088 + 65, 32);
    }

    /// The INIT message the server is sent: the ML-KEM key and the point, under `KEX_HYBRID_INIT`.
    fn init(mlkem_key: &[u8], point: &[u8]) -> Vec<u8> {
        let mut message = Vec::new();
        msg::KEX_HYBRID_INIT.encode(&mut message).unwrap();
        [mlkem_key, point].concat().as_slice().encode(&mut message).unwrap();
        message
    }

    fn client_init() -> (Vec<u8>, Vec<u8>) {
        let mut client = MlKemNistPKex::<MlKem1024, NistP384, Sha384>::new();
        let (mut ephemeral, mut message) = (Vec::new(), Vec::new());
        client.client_dh(&mut ephemeral, &mut message).unwrap();
        (ephemeral[..1568].to_vec(), ephemeral[1568..].to_vec())
    }

    fn server_refuses(message: &[u8]) -> bool {
        let mut server = MlKemNistPKex::<MlKem1024, NistP384, Sha384>::new();
        server.server_dh(&mut Exchange::default(), message).is_err()
    }

    #[test]
    fn the_server_refuses_a_malformed_init() {
        let (key, point) = client_init();
        assert!(!server_refuses(&init(&key, &point)));
        // Too short to carry a length, without a panic.
        assert!(server_refuses(&[msg::KEX_HYBRID_INIT, 0, 0]));
        // A length that is not the two keys'.
        assert!(server_refuses(&init(&key, &point[..96])));
        assert!(server_refuses(&init(&key[..1567], &point)));
        // An ML-KEM key with a coefficient not reduced modulo q (FIPS 203, 7.2).
        let mut unreduced = key.clone();
        unreduced[0] = 0xff;
        unreduced[1] |= 0x0f;
        assert!(server_refuses(&init(&unreduced, &point)));
        // A point off the curve.
        let mut off = point.clone();
        off[96] ^= 1;
        assert!(server_refuses(&init(&key, &off)));
    }

    #[test]
    fn the_server_takes_a_compressed_point() {
        let (key, point) = client_init();
        let compressed = PublicKey::<NistP384>::from_sec1_bytes(&point)
            .unwrap()
            .to_sec1_point(true);
        assert_eq!(compressed.as_bytes().len(), 49);
        assert!(!server_refuses(&init(&key, compressed.as_bytes())));
    }

    #[test]
    fn the_client_refuses_a_malformed_reply() {
        let (mut client, _, exchange) = exchange::<MlKem1024, NistP384, Sha384>();
        let reply = exchange.server_ephemeral.clone();
        for bad in [&reply[..100], &reply[..reply.len() - 1], &[]] {
            let mut fresh = MlKemNistPKex::<MlKem1024, NistP384, Sha384>::new();
            fresh
                .client_dh(&mut Vec::new(), &mut Vec::new())
                .unwrap();
            assert!(fresh.compute_shared_secret(bad).is_err());
        }
        let mut off = reply.clone();
        let last = off.len() - 1;
        off[last] ^= 1;
        let mut fresh = MlKemNistPKex::<MlKem1024, NistP384, Sha384>::new();
        fresh.client_dh(&mut Vec::new(), &mut Vec::new()).unwrap();
        assert!(fresh.compute_shared_secret(&off).is_err());
        // Its state is used once.
        assert!(client.compute_shared_secret(&reply).is_err());
    }
}

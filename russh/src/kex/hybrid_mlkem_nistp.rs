//! ML-KEM hybrid key exchange on the NIST curves, RFC 10042: `mlkem768nistp256-sha256` and `mlkem1024nistp384-sha384`.
//!
//! `C_INIT = C_PK2 || C_PK1` and `S_REPLY = S_CT2 || S_PK1`: the ML-KEM encapsulation key or ciphertext first, then the
//! ECDH point (SEC1, as RFC 5656; uncompressed when sent, either form accepted). The shared secret is
//! `K = HASH(K_PQ || K_CL)`, where `K_CL` is the ECDH shared point's x-coordinate as a fixed-length big-endian array
//! (RFC 10042, Section 2.4), and `K` enters the exchange hash and the key derivation as a string, not an mpint.

use std::marker::PhantomData;

use byteorder::{BigEndian, ByteOrder};
use elliptic_curve::ecdh::EphemeralSecret;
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
use zeroize::Zeroizing;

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
    /// `K = HASH(K_PQ || K_CL)`.
    k: Option<CryptoVec>,
    _digest: PhantomData<D>,
}

impl<K: Kem, C: CurveArithmetic, D> MlKemNistPKex<K, C, D> {
    fn new() -> Self {
        MlKemNistPKex {
            mlkem_secret: None,
            ecdh_secret: None,
            k: None,
            _digest: PhantomData,
        }
    }
}

impl<K: Kem, C: CurveArithmetic, D: Digest> MlKemNistPKex<K, C, D> {
    fn set_k(&mut self, k_pq: &[u8], k_cl: &[u8]) {
        let k = Zeroizing::new(D::new().chain_update(k_pq).chain_update(k_cl).finalize());
        self.k = Some(CryptoVec::from_slice(&k));
    }
}

impl<K: Kem, C: CurveArithmetic, D> std::fmt::Debug for MlKemNistPKex<K, C, D> {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(
            f,
            "MlKemNistPKex {{ mlkem_secret: [hidden], ecdh_secret: [hidden], k: [hidden] }}",
        )
    }
}

impl<K, C, D> KexAlgorithmImplementor for MlKemNistPKex<K, C, D>
where
    K: Kem,
    K::DecapsulationKey: Decapsulate,
    C: Curve + CurveArithmetic,
    FieldBytesSize<C>: ModulusSize,
    AffinePoint<C>: FromSec1Point<C> + ToSec1Point<C>,
    D: Digest,
{
    fn skip_exchange(&self) -> bool {
        false
    }

    fn server_dh(&mut self, exchange: &mut Exchange, payload: &[u8]) -> Result<(), Error> {
        debug!("server_dh (hybrid ML-KEM, NIST curve)");

        if payload.first() != Some(&msg::KEX_HYBRID_INIT) {
            return Err(Error::Inconsistent);
        }
        let c_init = payload
            .get(1..5)
            .map(|len| BigEndian::read_u32(len) as usize)
            .and_then(|len| payload.get(5..)?.get(..len))
            .ok_or(Error::Inconsistent)?;

        // C_INIT's length and FIPS 203's encapsulation key check (RFC 10042, Section 2.1).
        // The point's parser checks its own length.
        let (c_pk2, c_pk1) = c_init
            .split_at_checked(<K::EncapsulationKey as KeySizeUser>::KeySize::USIZE)
            .ok_or(Error::Kex)?;
        let c_pk2 = K::EncapsulationKey::new_from_slice(c_pk2).map_err(|_| Error::Kex)?;
        let c_pk1 = PublicKey::<C>::from_sec1_bytes(c_pk1).map_err(|_| Error::Kex)?;

        let (s_ct2, k_pq) = c_pk2.encapsulate_with_rng(&mut rand::rng());
        let k_pq = Zeroizing::new(k_pq);
        let s_secret = EphemeralSecret::<C>::generate_from_rng(&mut rand::rng());
        let k_cl = s_secret.diffie_hellman(&c_pk1);

        exchange.server_ephemeral.clear();
        exchange.server_ephemeral.extend_from_slice(s_ct2.as_slice());
        exchange
            .server_ephemeral
            .extend_from_slice(s_secret.public_key().to_sec1_point(false).as_bytes());

        self.set_k(k_pq.as_slice(), k_cl.raw_secret_bytes());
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
        client_ephemeral
            .extend_from_slice(ecdh_secret.public_key().to_sec1_point(false).as_bytes());

        msg::KEX_HYBRID_INIT.encode(writer)?;
        client_ephemeral.as_slice().encode(writer)?;

        self.mlkem_secret = Some(Box::new(mlkem_secret));
        self.ecdh_secret = Some(ecdh_secret);
        Ok(())
    }

    fn compute_shared_secret(&mut self, remote_pubkey_: &[u8]) -> Result<(), Error> {
        // S_REPLY's length, before decapsulating (RFC 10042, Section 2.1).
        // The point's parser checks its own length.
        let (s_ct2, s_pk1) = remote_pubkey_
            .split_at_checked(K::CiphertextSize::USIZE)
            .ok_or(Error::Kex)?;
        let s_pk1 = PublicKey::<C>::from_sec1_bytes(s_pk1).map_err(|_| Error::Kex)?;

        let mlkem_secret = self.mlkem_secret.take().ok_or(Error::KexInit)?;
        let k_pq = Zeroizing::new(
            mlkem_secret
                .decapsulate_slice(s_ct2)
                .map_err(|_| Error::Kex)?,
        );
        let ecdh_secret = self.ecdh_secret.take().ok_or(Error::KexInit)?;
        let k_cl = ecdh_secret.diffie_hellman(&s_pk1);

        self.set_k(k_pq.as_slice(), k_cl.raw_secret_bytes());
        Ok(())
    }

    fn shared_secret_bytes(&self) -> Option<&[u8]> {
        self.k.as_deref()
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

        self.k.as_deref().ok_or(Error::KexInit)?.encode(buffer)?;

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
        let shared_secret = SharedSecret::from_string(self.k.as_deref().ok_or(Error::KexInit)?)?;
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

    /// A client's INIT and the server's reply over `K`, `C` and `D`: (client, server, exchange, K), K computed here
    /// from the client's own secrets.
    #[allow(clippy::type_complexity)]
    fn exchange<K, C, D>() -> (MlKemNistPKex<K, C, D>, MlKemNistPKex<K, C, D>, Exchange, Vec<u8>)
    where
        K: Kem,
        K::DecapsulationKey: Decapsulate,
        C: Curve + CurveArithmetic,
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
        // K = HASH(K_PQ || K_CL), before the client uses its secrets up.
        let (s_ct2, s_pk1) = exchange
            .server_ephemeral
            .split_at(K::CiphertextSize::USIZE);
        let k_pq = client
            .mlkem_secret
            .as_ref()
            .unwrap()
            .decapsulate_slice(s_ct2)
            .map_err(|_| ())
            .unwrap();
        let s_pk1 = PublicKey::<C>::from_sec1_bytes(s_pk1).unwrap();
        let k_cl = client.ecdh_secret.as_ref().unwrap().diffie_hellman(&s_pk1);
        let k = D::new()
            .chain_update(k_pq.as_slice())
            .chain_update(k_cl.raw_secret_bytes())
            .finalize()
            .to_vec();
        client
            .compute_shared_secret(&exchange.server_ephemeral)
            .unwrap();
        (client, server, exchange, k)
    }

    fn agrees<K, C, D>(init_len: usize, reply_len: usize, hash_len: usize)
    where
        K: Kem,
        K::DecapsulationKey: Decapsulate,
        C: Curve + CurveArithmetic,
        FieldBytesSize<C>: ModulusSize,
        AffinePoint<C>: FromSec1Point<C> + ToSec1Point<C>,
        D: Digest,
    {
        let (client, server, exchange, k) = exchange::<K, C, D>();
        assert_eq!(exchange.client_ephemeral.len(), init_len);
        assert_eq!(exchange.server_ephemeral.len(), reply_len);
        assert_eq!(k.len(), hash_len);
        assert_eq!(client.shared_secret_bytes(), Some(&k[..]));
        assert_eq!(server.shared_secret_bytes(), Some(&k[..]));

        // H = HASH(V_C || V_S || I_C || I_S || K_S || C_INIT || S_REPLY || K), each a string (K_S comes encoded).
        let mut h = Vec::new();
        for field in [
            &exchange.client_id[..],
            &exchange.server_id[..],
            &exchange.client_kex_init[..],
            &exchange.server_kex_init[..],
        ] {
            field.encode(&mut h).unwrap();
        }
        h.extend_from_slice(b"host key");
        for field in [
            &exchange.client_ephemeral[..],
            &exchange.server_ephemeral[..],
            &k[..],
        ] {
            field.encode(&mut h).unwrap();
        }
        let h = D::digest(&h).to_vec();
        let mut buffer = CryptoVec::new();
        for side in [&client, &server] {
            let h_side = side
                .compute_exchange_hash(b"host key", &exchange, &mut buffer)
                .unwrap();
            assert_eq!(h_side, h);
        }
    }

    #[test]
    fn test_mlkem1024nistp384_agrees() {
        agrees::<MlKem1024, NistP384, Sha384>(1568 + 97, 1568 + 97, 48);
    }

    #[test]
    fn test_mlkem768nistp256_agrees() {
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
    fn test_server_refuses_malformed_init() {
        let (key, point) = client_init();
        assert!(!server_refuses(&init(&key, &point)));
        // Too short to carry a length.
        assert!(server_refuses(&[msg::KEX_HYBRID_INIT, 0, 0]));
        // A length past the end of the message.
        assert!(server_refuses(&[msg::KEX_HYBRID_INIT, 0xff, 0xff, 0xff, 0xff, 0]));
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
    fn test_server_accepts_compressed_point() {
        let (key, point) = client_init();
        let compressed = PublicKey::<NistP384>::from_sec1_bytes(&point)
            .unwrap()
            .to_sec1_point(true);
        assert_eq!(compressed.as_bytes().len(), 49);
        assert!(!server_refuses(&init(&key, compressed.as_bytes())));
    }

    #[test]
    fn test_client_refuses_malformed_reply() {
        let (mut client, _, exchange, _) = exchange::<MlKem1024, NistP384, Sha384>();
        let reply = exchange.server_ephemeral.clone();
        let mut off = reply.clone();
        let last = off.len() - 1;
        off[last] ^= 1;
        for bad in [&reply[..100], &reply[..reply.len() - 1], &[], &off[..]] {
            let mut fresh = MlKemNistPKex::<MlKem1024, NistP384, Sha384>::new();
            fresh.client_dh(&mut Vec::new(), &mut Vec::new()).unwrap();
            assert!(fresh.compute_shared_secret(bad).is_err());
        }
        // The client's secrets are used once.
        assert!(client.compute_shared_secret(&reply).is_err());
    }
}

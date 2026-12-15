//! Client authentication with `sk-*` (FIDO) keys through [`SkSigner`], with a
//! software authenticator standing in for the hardware.
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use russh::keys::agent::AgentIdentity;
use russh::keys::signature::Verifier;
#[cfg(feature = "key-ecdsa")]
use russh::keys::sk::SK_FLAG_USER_VERIFICATION;
use russh::keys::sk::{
    SK_FLAG_USER_PRESENCE, SecurityKeyDevice, SkAssertion, SkAuthError, SkError, SkKeyInfo,
    SkSignRequest, SkSigner,
};
use russh::keys::ssh_encoding::{Decode, Decoder};
#[cfg(feature = "key-ecdsa")]
use russh::keys::ssh_key::private::SkEcdsaSha2NistP256;
use russh::keys::ssh_key::private::SkEd25519;
use russh::keys::ssh_key::{self, Algorithm, PrivateKey, Signature, public};
use russh::keys::{PrivateKeyWithHashAlg, PublicKeyOrCertificate};
use russh::{Signer, client, server};
use sha2::{Digest, Sha256};

// ---------------------------------------------------------------------------
// A software FIDO authenticator.
// ---------------------------------------------------------------------------

enum Credential {
    Ed25519(ed25519_dalek::SigningKey),
    #[cfg(feature = "key-ecdsa")]
    P256(p256::ecdsa::SigningKey),
}

#[derive(Debug)]
struct Declined;

/// Behaves like an authenticator: signs
/// `SHA256(application) || flags || counter || clientDataHash`, with the
/// counter increasing on every use.
struct FakeAuthenticator {
    credential: Credential,
    /// The flags the authenticator reports (UP, and UV if it was done).
    auth_flags: u8,
    counter: u32,
    decline: Arc<AtomicBool>,
    /// Make the device return a signature of the wrong size.
    truncate: bool,
    requests: Arc<Mutex<Vec<SkSignRequest>>>,
}

impl FakeAuthenticator {
    fn new(credential: Credential) -> Self {
        Self {
            credential,
            auth_flags: 0x01,
            counter: 40,
            decline: Arc::new(AtomicBool::new(false)),
            truncate: false,
            requests: Default::default(),
        }
    }
}

impl SecurityKeyDevice for FakeAuthenticator {
    type Error = Declined;

    async fn sign(&mut self, req: SkSignRequest) -> Result<SkAssertion, Declined> {
        self.requests.lock().unwrap().push(req.clone());
        if self.decline.load(Ordering::SeqCst) {
            return Err(Declined);
        }
        self.counter += 1;

        let mut signed = Sha256::digest(req.application.as_bytes()).to_vec();
        signed.push(self.auth_flags);
        signed.extend_from_slice(&self.counter.to_be_bytes());
        signed.extend_from_slice(&req.client_data_hash);

        let mut signature = match &self.credential {
            Credential::Ed25519(key) => {
                use ed25519_dalek::Signer;
                key.sign(&signed).to_bytes().to_vec()
            }
            #[cfg(feature = "key-ecdsa")]
            Credential::P256(key) => {
                use p256::ecdsa::signature::Signer;
                let signature: p256::ecdsa::Signature = key.sign(&signed);
                signature.to_der().as_bytes().to_vec() // as WebAuthn returns it
            }
        };
        if self.truncate {
            signature.pop();
        }
        Ok(SkAssertion {
            signature,
            auth_flags: self.auth_flags,
            counter: self.counter,
        })
    }
}

fn ed25519_credential(seed: u8) -> (SkKeyInfo, Credential) {
    let signing = ed25519_dalek::SigningKey::from_bytes(&[seed; 32]);
    let public = public::SkEd25519::new(
        public::Ed25519PublicKey(signing.verifying_key().to_bytes()),
        "ssh:",
    );
    let key =
        PrivateKey::from(SkEd25519::new(public, SK_FLAG_USER_PRESENCE, vec![seed; 64]).unwrap());
    (
        SkKeyInfo::from_private_key(&key).unwrap(),
        Credential::Ed25519(signing),
    )
}

#[cfg(feature = "key-ecdsa")]
fn p256_credential(seed: u8) -> (SkKeyInfo, Credential) {
    let signing = p256::ecdsa::SigningKey::from_slice(&[seed; 32]).unwrap();
    let point = signing.verifying_key().to_sec1_point(false);
    let public::EcdsaPublicKey::NistP256(point) =
        public::EcdsaPublicKey::from_sec1_bytes(point.as_bytes()).unwrap()
    else {
        unreachable!()
    };
    let public = public::SkEcdsaSha2NistP256::new(point, "ssh:");
    let key = PrivateKey::from(
        SkEcdsaSha2NistP256::new(public, SK_FLAG_USER_VERIFICATION, vec![seed; 96]).unwrap(),
    );
    (
        SkKeyInfo::from_private_key(&key).unwrap(),
        Credential::P256(signing),
    )
}

fn credentials() -> Vec<(SkKeyInfo, Credential)> {
    vec![
        ed25519_credential(1),
        #[cfg(feature = "key-ecdsa")]
        p256_credential(2),
    ]
}

// ---------------------------------------------------------------------------
// Server and client plumbing.
// ---------------------------------------------------------------------------

struct AcceptServerKey;

impl client::Handler for AcceptServerKey {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        _server_public_key: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        Ok(true)
    }
}

type Accepted = Arc<Mutex<Vec<(String, Algorithm, ssh_key::PublicKey)>>>;

/// Accepts every key whose signature verified, and remembers it.
struct RecordingServer {
    accepted: Accepted,
}

impl server::Handler for RecordingServer {
    type Error = russh::Error;

    async fn auth_publickey(
        &mut self,
        user: &str,
        public_key: server::VerifiedPublicKey<'_>,
    ) -> Result<server::Auth, Self::Error> {
        self.accepted.lock().unwrap().push((
            user.to_owned(),
            public_key.algorithm.clone(),
            public_key.public_key.clone(),
        ));
        Ok(server::Auth::Accept)
    }
}

async fn connect() -> (client::Handle<AcceptServerKey>, Accepted) {
    let mut server_config = server::Config::default();
    server_config.inactivity_timeout = None;
    server_config.auth_rejection_time = Duration::from_millis(1);
    server_config.auth_rejection_time_initial = Some(Duration::from_millis(1));
    server_config
        .keys
        .push(PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap());
    let server_config = Arc::new(server_config);

    let accepted = Accepted::default();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handler = RecordingServer {
        accepted: accepted.clone(),
    };
    tokio::spawn(async move {
        let (socket, _) = listener.accept().await.unwrap();
        let running = server::run_stream(server_config, socket, handler)
            .await
            .unwrap();
        running.await
    });

    let session = client::connect(Arc::new(client::Config::default()), addr, AcceptServerKey)
        .await
        .unwrap();
    (session, accepted)
}

fn with_timeout<F: std::future::Future>(f: F) -> impl std::future::Future<Output = F::Output> {
    async {
        tokio::time::timeout(Duration::from_secs(20), f)
            .await
            .expect("timed out")
    }
}

// ---------------------------------------------------------------------------
// Tests.
// ---------------------------------------------------------------------------

/// The whole flow, for both algorithms: probe, PK_OK, device, server check.
#[tokio::test]
async fn authenticates_against_a_russh_server() {
    for (info, credential) in credentials() {
        let (mut session, accepted) = connect().await;
        let device = FakeAuthenticator::new(credential);
        let requests = device.requests.clone();
        let public_key = info.public_key.clone();
        let algorithm = public_key.algorithm();
        let mut signer = SkSigner::new(info.clone(), device);

        let result = with_timeout(session.authenticate_publickey_with(
            "alice",
            public_key.clone(),
            None,
            &mut signer,
        ))
        .await
        .unwrap();
        assert!(result.success(), "{algorithm}: {result:?}");

        // The server verified an sk signature and handed us the key.
        let accepted = accepted.lock().unwrap();
        let [(user, accepted_algorithm, accepted_key)] = &accepted[..] else {
            panic!("{algorithm}: expected one accepted key, got {accepted:?}");
        };
        assert_eq!(user, "alice");
        assert_eq!(*accepted_algorithm, algorithm);
        assert_eq!(*accepted_key, public_key);

        // The device was asked once, with what the stub says.
        let requests = requests.lock().unwrap();
        let [request] = &requests[..] else {
            panic!("{algorithm}: expected one request, got {requests:?}");
        };
        assert_eq!(request.algorithm, algorithm);
        assert_eq!(request.application, "ssh:");
        assert_eq!(request.flags, info.flags);
        assert_eq!(request.key_handle, info.key_handle);
        assert_eq!(
            request.client_data_hash[..],
            Sha256::digest(&request.data)[..]
        );
    }
}

/// What the device produced verifies with `ssh-key`'s sk verifier, and the
/// flags and counter the authenticator reported are what is in the signature.
/// Run with many messages so that ECDSA components of every size and with and
/// without the high bit are converted.
#[tokio::test]
async fn signature_verifies_with_ssh_key() {
    for (info, credential) in credentials() {
        let algorithm = info.public_key.algorithm();
        let mut device = FakeAuthenticator::new(credential);
        device.auth_flags = 0x05; // user present and verified
        let identity = AgentIdentity::PublicKey {
            key: info.public_key.clone(),
            comment: String::new(),
        };
        let mut signer = SkSigner::new(info.clone(), device);

        for i in 0..64u32 {
            let to_sign = format!("session id and userauth request {i}").into_bytes();
            let signed = signer
                .auth_sign(&identity, None, to_sign.clone())
                .await
                .unwrap();

            // The data is returned with the signature appended as a string.
            assert!(signed.starts_with(&to_sign));
            let mut reader = Decoder::new(&signed[to_sign.len()..]).unwrap();
            let encoded = Vec::<u8>::decode(&mut reader).unwrap();
            assert_eq!(reader.remaining_len(), 0, "{algorithm}: trailing bytes");

            let signature = Signature::decode(&mut Decoder::new(&encoded[..]).unwrap()).unwrap();
            assert_eq!(signature.algorithm(), algorithm);
            Verifier::verify(&info.public_key, &to_sign, &signature)
                .unwrap_or_else(|e| panic!("{algorithm}: signature {i} rejected: {e}"));

            // Flags then counter, at the end.
            let tail = &signature.as_bytes()[signature.as_bytes().len() - 5..];
            assert_eq!(tail[0], 0x05);
            assert_eq!(u32::from_be_bytes(tail[1..].try_into().unwrap()), 41 + i);

            // And it is not valid for other data.
            assert!(Verifier::verify(&info.public_key, b"other", &signature).is_err());
        }
    }
}

/// What a client does after a signer failed, in the order Tabby does it.
async fn assert_session_usable(session: &mut client::Handle<AcceptServerKey>) {
    with_timeout(async {
        session
            .best_supported_rsa_hash()
            .await
            .expect("best_supported_rsa_hash() failed after the signer's failure");

        let password = session
            .authenticate_password("alice", "wrong")
            .await
            .unwrap();
        assert!(!password.success(), "unexpected result: {password:?}");

        let key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
        let result = session
            .authenticate_publickey("alice", PrivateKeyWithHashAlg::new(Arc::new(key), None))
            .await
            .unwrap();
        assert!(result.success(), "expected success, got {result:?}");
    })
    .await
}

/// The user cancels (or unplugs the device): the error comes back, the session
/// is left usable, and the same signer works on the next attempt.
#[tokio::test]
async fn device_error_leaves_the_session_usable() {
    for (info, credential) in credentials() {
        let algorithm = info.public_key.algorithm();
        let (mut session, accepted) = connect().await;
        let device = FakeAuthenticator::new(credential);
        device.decline.store(true, Ordering::SeqCst);
        let decline = device.decline.clone();
        let public_key = info.public_key.clone();
        let mut signer = SkSigner::new(info, device);

        let err = with_timeout(session.authenticate_publickey_with(
            "alice",
            public_key.clone(),
            None,
            &mut signer,
        ))
        .await
        .unwrap_err();
        assert!(
            matches!(err, SkAuthError::Device(Declined)),
            "{algorithm}: unexpected error: {err:?}"
        );
        assert!(accepted.lock().unwrap().is_empty());

        // Touch the key this time.
        decline.store(false, Ordering::SeqCst);
        let result = with_timeout(session.authenticate_publickey_with(
            "alice",
            public_key,
            None,
            &mut signer,
        ))
        .await
        .unwrap();
        assert!(result.success(), "{algorithm}: {result:?}");
        assert_eq!(accepted.lock().unwrap().len(), 1);
    }
}

#[tokio::test]
async fn device_error_then_another_method() {
    let (info, credential) = ed25519_credential(3);
    let (mut session, _accepted) = connect().await;
    let device = FakeAuthenticator::new(credential);
    device.decline.store(true, Ordering::SeqCst);
    let public_key = info.public_key.clone();
    let mut signer = SkSigner::new(info, device);

    let err =
        with_timeout(session.authenticate_publickey_with("alice", public_key, None, &mut signer))
            .await
            .unwrap_err();
    assert!(matches!(err, SkAuthError::Device(Declined)), "{err:?}");

    assert_session_usable(&mut session).await;
}

/// A signer for another key than the one being authenticated is refused
/// without bothering the device.
#[tokio::test]
async fn key_mismatch_is_refused() {
    let (info, credential) = ed25519_credential(4);
    let (other, _) = ed25519_credential(5);
    let (mut session, _accepted) = connect().await;
    let device = FakeAuthenticator::new(credential);
    let requests = device.requests.clone();
    let mut signer = SkSigner::new(info, device);

    let err = with_timeout(session.authenticate_publickey_with(
        "alice",
        other.public_key,
        None,
        &mut signer,
    ))
    .await
    .unwrap_err();
    assert!(matches!(err, SkAuthError::KeyMismatch), "{err:?}");
    assert!(requests.lock().unwrap().is_empty());

    assert_session_usable(&mut session).await;
}

/// A device that returns garbage is an error, not a signature the server
/// rejects later.
#[tokio::test]
async fn malformed_device_signature_is_an_error() {
    for (info, credential) in credentials() {
        let algorithm = info.public_key.algorithm();
        let (mut session, accepted) = connect().await;
        let mut device = FakeAuthenticator::new(credential);
        device.truncate = true;
        let public_key = info.public_key.clone();
        let mut signer = SkSigner::new(info, device);

        let err = with_timeout(session.authenticate_publickey_with(
            "alice",
            public_key,
            None,
            &mut signer,
        ))
        .await
        .unwrap_err();
        assert!(
            matches!(err, SkAuthError::Signature(SkError::InvalidSignature(_))),
            "{algorithm}: {err:?}"
        );
        assert!(accepted.lock().unwrap().is_empty());

        assert_session_usable(&mut session).await;
    }
}

/// Rendering an error must not reveal the key handle.
#[test]
fn errors_and_requests_do_not_show_the_key_handle() {
    let (info, _) = ed25519_credential(9);
    let request = SkSignRequest {
        algorithm: Algorithm::SkEd25519,
        application: info.application.clone(),
        flags: info.flags,
        key_handle: info.key_handle.clone(),
        data: vec![],
        client_data_hash: [0; 32],
    };
    let shown = format!("{request:?} {info:?}");
    // The handle is 64 bytes of 9.
    assert!(!shown.contains("9, 9, 9"), "{shown}");
}

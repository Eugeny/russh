//! Client authentication with `sk-*` (FIDO) keys through [`SkSigner`], with a
//! software authenticator standing in for the hardware.
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use russh::keys::agent::AgentIdentity;
use russh::keys::signature::Verifier;
use russh::keys::sk::{
    SK_FLAG_USER_PRESENCE, SK_FLAG_USER_VERIFICATION, SecurityKeyDevice, SkAssertion, SkAuthError,
    SkError, SkKeyInfo, SkSignRequest, SkSigner,
};
use russh::keys::ssh_encoding::{self, Decode, Decoder};
use russh::keys::ssh_key::certificate::{Builder, CertType};
#[cfg(feature = "key-ecdsa")]
use russh::keys::ssh_key::private::SkEcdsaSha2NistP256;
use russh::keys::ssh_key::private::SkEd25519;
use russh::keys::ssh_key::{self, Algorithm, Certificate, PrivateKey, Signature, public};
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

impl std::fmt::Display for Declined {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("declined")
    }
}

/// Behaves like an authenticator: signs
/// `SHA256(application) || flags || counter || clientDataHash`, with the
/// counter increasing on every use.
struct FakeAuthenticator {
    credential: Credential,
    /// The flags the authenticator reports: by default, the user was present
    /// and verified, which satisfies every key.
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
            auth_flags: 0x05,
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
    ed25519_credential_with_flags(seed, SK_FLAG_USER_PRESENCE)
}

/// `flags` are the key flags of the stub.
fn ed25519_credential_with_flags(seed: u8, flags: u8) -> (SkKeyInfo, Credential) {
    let signing = ed25519_dalek::SigningKey::from_bytes(&[seed; 32]);
    let public = public::SkEd25519::new(
        public::Ed25519PublicKey(signing.verifying_key().to_bytes()),
        "ssh:",
    );
    let key = PrivateKey::from(SkEd25519::new(public, flags, vec![seed; 64]).unwrap());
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

/// An authentication the server accepted.
#[derive(Debug)]
struct AcceptedAuth {
    user: String,
    algorithm: Algorithm,
    /// The key that signed: the subject key, for a certificate.
    key: public::KeyData,
    /// The certificate, if the user authenticated with one.
    certificate: Option<Certificate>,
}

type Accepted = Arc<Mutex<Vec<AcceptedAuth>>>;

/// Accepts every key or certificate whose signature verified, and remembers
/// it.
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
        self.accepted.lock().unwrap().push(AcceptedAuth {
            user: user.to_owned(),
            algorithm: public_key.algorithm.clone(),
            key: public_key.public_key.key_data().clone(),
            certificate: None,
        });
        Ok(server::Auth::Accept)
    }

    async fn auth_openssh_certificate(
        &mut self,
        user: &str,
        certificate: &Certificate,
    ) -> Result<server::Auth, Self::Error> {
        self.accepted.lock().unwrap().push(AcceptedAuth {
            user: user.to_owned(),
            algorithm: certificate.algorithm(),
            key: certificate.public_key().clone(),
            certificate: Some(certificate.clone()),
        });
        Ok(server::Auth::Accept)
    }
}

/// A user certificate for `subject`, signed by a throwaway CA.
fn user_certificate(subject: &ssh_key::PublicKey) -> Certificate {
    let ca = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let mut builder =
        Builder::new_with_random_nonce(&mut rand::rng(), subject.clone(), now - 60, now + 3600)
            .unwrap();
    builder.cert_type(CertType::User).unwrap();
    builder.valid_principal("alice").unwrap();
    builder.sign(&ca).unwrap()
}

/// The signature `auth_sign` appended to `to_sign`.
fn appended_signature(signed: &[u8], to_sign: &[u8]) -> Signature {
    // The data is returned with the signature appended as a string.
    assert!(signed.starts_with(to_sign));
    let mut reader = Decoder::new(&signed[to_sign.len()..]).unwrap();
    let encoded = Vec::<u8>::decode(&mut reader).unwrap();
    assert_eq!(reader.remaining_len(), 0, "trailing bytes");
    Signature::decode(&mut Decoder::new(&encoded[..]).unwrap()).unwrap()
}

async fn connect() -> (client::Handle<AcceptServerKey>, Accepted) {
    let server_config = Arc::new(server::Config {
        inactivity_timeout: None,
        auth_rejection_time: Duration::from_millis(1),
        auth_rejection_time_initial: Some(Duration::from_millis(1)),
        keys: vec![PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap()],
        ..Default::default()
    });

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

async fn with_timeout<F: std::future::Future>(f: F) -> F::Output {
    tokio::time::timeout(Duration::from_secs(20), f)
        .await
        .expect("timed out")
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
        let [auth] = &accepted[..] else {
            panic!("{algorithm}: expected one accepted key, got {accepted:?}");
        };
        assert_eq!(auth.user, "alice");
        assert_eq!(auth.algorithm, algorithm);
        assert_eq!(auth.key, *public_key.key_data());
        assert!(auth.certificate.is_none());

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

/// The same with an OpenSSH certificate for the security key: the signer is
/// asked for the certificate, signs with its subject key, and the server
/// accepts the certificate.
#[tokio::test]
async fn authenticates_with_a_certificate_against_a_russh_server() {
    for (info, credential) in credentials() {
        let (mut session, accepted) = connect().await;
        let device = FakeAuthenticator::new(credential);
        let requests = device.requests.clone();
        let algorithm = info.public_key.algorithm();
        let certificate = user_certificate(&info.public_key);
        let mut signer = SkSigner::new(info.clone(), device);

        let result = with_timeout(session.authenticate_certificate_with(
            "alice",
            certificate.clone(),
            None,
            &mut signer,
        ))
        .await
        .unwrap();
        assert!(result.success(), "{algorithm}: {result:?}");

        // The server verified the sk signature against the subject key and
        // handed us the certificate.
        let accepted = accepted.lock().unwrap();
        let [auth] = &accepted[..] else {
            panic!("{algorithm}: expected one accepted certificate, got {accepted:?}");
        };
        assert_eq!(auth.user, "alice");
        assert_eq!(auth.algorithm, algorithm);
        assert_eq!(auth.key, *info.public_key.key_data());
        assert_eq!(auth.certificate.as_ref(), Some(&certificate));

        // The device was asked once, as for the key alone, and what it signed
        // is the request that names the certificate.
        let requests = requests.lock().unwrap();
        let [request] = &requests[..] else {
            panic!("{algorithm}: expected one request, got {requests:?}");
        };
        assert_eq!(request.algorithm, algorithm);
        assert_eq!(request.application, "ssh:");
        assert_eq!(request.key_handle, info.key_handle);
        let certificate_type = algorithm.to_certificate_type();
        assert!(
            request
                .data
                .windows(certificate_type.len())
                .any(|window| window == certificate_type.as_bytes()),
            "{algorithm}: {certificate_type} is not in the signed data"
        );
    }
}

/// A certificate for another key is refused like another key, without
/// bothering the device.
#[tokio::test]
async fn certificate_for_another_key_is_refused() {
    let (info, credential) = ed25519_credential(4);
    let (other, _) = ed25519_credential(5);
    let (mut session, accepted) = connect().await;
    let device = FakeAuthenticator::new(credential);
    let requests = device.requests.clone();
    let mut signer = SkSigner::new(info, device);

    let err = with_timeout(session.authenticate_certificate_with(
        "alice",
        user_certificate(&other.public_key),
        None,
        &mut signer,
    ))
    .await
    .unwrap_err();
    assert!(matches!(err, SkAuthError::KeyMismatch), "{err:?}");
    assert!(requests.lock().unwrap().is_empty());
    assert!(accepted.lock().unwrap().is_empty());

    assert_session_usable(&mut session).await;
}

/// What the device produced verifies with `ssh-key`'s sk verifier, and the
/// flags and counter the authenticator reported are what is in the signature.
/// Run with many messages so that ECDSA components with and without the high
/// bit are converted. Components shorter than 32 bytes are too rare to count
/// on here: see `ecdsa_short_components_verify`, and the unit tests of the
/// conversion in `sk.rs`.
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

            let signature = appended_signature(&signed, &to_sign);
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

/// An ECDSA signature with a component shorter than 32 bytes (about one in
/// 128) goes through the DER conversion and still verifies. The fake signs
/// deterministically, so the search always ends on the same message.
#[cfg(feature = "key-ecdsa")]
#[tokio::test]
async fn ecdsa_short_components_verify() {
    let (info, credential) = p256_credential(2);
    let identity = AgentIdentity::from(info.public_key.clone());
    let mut signer = SkSigner::new(info.clone(), FakeAuthenticator::new(credential));

    for i in 0..4096u32 {
        let to_sign = format!("short component search {i}").into_bytes();
        let signed = signer
            .auth_sign(&identity, None, to_sign.clone())
            .await
            .unwrap();
        let signature = appended_signature(&signed, &to_sign);

        // mpint r, mpint s, then the flags and counter.
        let mut reader = Decoder::new(signature.as_bytes()).unwrap();
        let short = (0..2).any(|_| {
            let component = Vec::<u8>::decode(&mut reader).unwrap();
            component.iter().skip_while(|&&b| b == 0).count() < 32
        });
        if short {
            Verifier::verify(&info.public_key, &to_sign, &signature)
                .unwrap_or_else(|e| panic!("signature {i} rejected: {e}"));
            return;
        }
    }
    panic!("no short ECDSA component in 4096 signatures");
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

/// An authenticator that answers without the user presence the key requires
/// is an error here, not an attempt the server rejects.
#[tokio::test]
async fn missing_user_presence_is_refused() {
    let (info, credential) = ed25519_credential(6);
    let (mut session, accepted) = connect().await;
    let mut device = FakeAuthenticator::new(credential);
    device.auth_flags = 0;
    let requests = device.requests.clone();
    let public_key = info.public_key.clone();
    let mut signer = SkSigner::new(info, device);

    let err =
        with_timeout(session.authenticate_publickey_with("alice", public_key, None, &mut signer))
            .await
            .unwrap_err();
    assert!(
        matches!(
            err,
            SkAuthError::Signature(SkError::AuthFlagsMissing {
                required: 0x01,
                returned: 0x00,
            })
        ),
        "{err:?}"
    );
    assert_eq!(requests.lock().unwrap().len(), 1);
    assert!(accepted.lock().unwrap().is_empty());

    assert_session_usable(&mut session).await;
}

/// A `verify-required` key needs the authenticator to report the user
/// verification, and a `no-touch-required` key needs nothing.
#[tokio::test]
async fn user_verification_follows_the_key_flags() {
    // Touched, but no PIN.
    let (info, credential) =
        ed25519_credential_with_flags(7, SK_FLAG_USER_PRESENCE | SK_FLAG_USER_VERIFICATION);
    let identity = AgentIdentity::from(info.public_key.clone());
    let mut device = FakeAuthenticator::new(credential);
    device.auth_flags = 0x01;
    let mut signer = SkSigner::new(info, device);
    let err = signer
        .auth_sign(&identity, None, b"data".to_vec())
        .await
        .unwrap_err();
    assert!(
        matches!(
            err,
            SkAuthError::Signature(SkError::AuthFlagsMissing {
                required: 0x05,
                returned: 0x01,
            })
        ),
        "{err:?}"
    );

    // With the PIN, the same signer goes through.
    signer.device_mut().auth_flags = 0x05;
    signer
        .auth_sign(&identity, None, b"data".to_vec())
        .await
        .unwrap();

    // no-touch-required: nothing to report.
    let (info, credential) = ed25519_credential_with_flags(8, 0);
    let identity = AgentIdentity::from(info.public_key.clone());
    let mut device = FakeAuthenticator::new(credential);
    device.auth_flags = 0;
    let signed = SkSigner::new(info.clone(), device)
        .auth_sign(&identity, None, b"data".to_vec())
        .await
        .unwrap();
    let signature = appended_signature(&signed, b"data");
    Verifier::verify(&info.public_key, b"data", &signature).unwrap();
}

/// The stub and the credential the device signed with are for different keys.
fn mismatched_credentials() -> Vec<(SkKeyInfo, Credential)> {
    vec![
        (ed25519_credential(1).0, ed25519_credential(11).1),
        #[cfg(feature = "key-ecdsa")]
        (p256_credential(2).0, p256_credential(12).1),
    ]
}

/// A device that signs with another credential than the stub's is an error
/// here, not an attempt the server rejects.
#[tokio::test]
async fn device_signing_with_another_key_is_an_error() {
    for (info, credential) in mismatched_credentials() {
        let algorithm = info.public_key.algorithm();
        let (mut session, accepted) = connect().await;
        let device = FakeAuthenticator::new(credential);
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
            matches!(err, SkAuthError::Signature(SkError::VerificationFailed)),
            "{algorithm}: {err:?}"
        );
        assert!(accepted.lock().unwrap().is_empty());

        assert_session_usable(&mut session).await;
    }
}

/// What must not appear anywhere: the handle of `ed25519_credential(9)` is 64
/// bytes of 9, shown here as a list of bytes, in hexadecimal and in base64.
fn assert_handle_hidden(what: &str, shown: &str) {
    for leak in ["9, 9, 9", "090909", "CQkJ"] {
        assert!(
            !shown.contains(leak),
            "{what} shows the key handle: {shown}"
        );
    }
}

/// Rendering an error, a request or the key information must not reveal the
/// key handle. The errors are the ones a signer holding that handle returns.
#[tokio::test]
async fn errors_and_requests_do_not_show_the_key_handle() {
    type Error = SkAuthError<Declined>;
    let to_sign = || b"session id and userauth request".to_vec();
    let (info, _) = ed25519_credential(9);
    let identity = AgentIdentity::from(info.public_key.clone());
    // A signer for the handle, with a device made to fail in `spoil`'s way.
    let signer = |spoil: fn(&mut FakeAuthenticator)| {
        let mut device = FakeAuthenticator::new(ed25519_credential(9).1);
        spoil(&mut device);
        SkSigner::new(info.clone(), device)
    };
    let mut errors: Vec<(&str, Error)> = Vec::new();

    let err = signer(|device| device.decline.store(true, Ordering::SeqCst))
        .auth_sign(&identity, None, to_sign())
        .await
        .unwrap_err();
    assert!(matches!(err, SkAuthError::Device(Declined)), "{err:?}");
    errors.push(("a device error", err));

    let err = signer(|device| device.truncate = true)
        .auth_sign(&identity, None, to_sign())
        .await
        .unwrap_err();
    assert!(
        matches!(err, SkAuthError::Signature(SkError::InvalidSignature(_))),
        "{err:?}"
    );
    errors.push(("a malformed signature", err));

    let err = signer(|device| device.auth_flags = 0)
        .auth_sign(&identity, None, to_sign())
        .await
        .unwrap_err();
    assert!(
        matches!(
            err,
            SkAuthError::Signature(SkError::AuthFlagsMissing { .. })
        ),
        "{err:?}"
    );
    errors.push(("missing flags", err));

    let err = signer(|device| device.credential = ed25519_credential(10).1)
        .auth_sign(&identity, None, to_sign())
        .await
        .unwrap_err();
    assert!(
        matches!(err, SkAuthError::Signature(SkError::VerificationFailed)),
        "{err:?}"
    );
    errors.push(("a signature that does not verify", err));

    let other = AgentIdentity::from(ed25519_credential(10).0.public_key);
    let err = signer(|_| {})
        .auth_sign(&other, None, to_sign())
        .await
        .unwrap_err();
    assert!(matches!(err, SkAuthError::KeyMismatch), "{err:?}");
    errors.push(("a key mismatch", err));

    // The two a signer does not produce on its own.
    errors.push(("a send error", Error::Send(russh::SendError {})));
    errors.push((
        "an encoding error",
        Error::Encoding(ssh_encoding::Error::Length),
    ));

    for (what, err) in &errors {
        assert_handle_hidden(what, &format!("{err} {err:?}"));
        if let SkAuthError::Signature(inner) = err {
            assert_handle_hidden(what, &format!("{inner} {inner:?}"));
        }
    }

    // And neither do the request the device gets and the key information.
    let request = SkSignRequest {
        algorithm: Algorithm::SkEd25519,
        application: "ssh:".to_owned(),
        flags: info.flags,
        key_handle: info.key_handle.clone(),
        data: vec![],
        client_data_hash: [0; 32],
    };
    for (what, shown) in [
        ("the request", format!("{request:?}")),
        ("the key information", format!("{info:?}")),
        ("the key handle", format!("{:?}", info.key_handle)),
    ] {
        assert_handle_hidden(what, &shown);
        assert!(shown.contains("<64 bytes redacted>"), "{what}: {shown}");
    }
}

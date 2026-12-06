#![cfg(not(target_arch = "wasm32"))]
//! A server only authenticates with the algorithms of `Preferred::key`, and
//! refuses the others before any handler hook or signature verification.
use std::borrow::Cow;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use russh::keys::ssh_key::certificate::{Builder, CertType};
use russh::keys::ssh_key::{Algorithm, PrivateKey};
use russh::keys::{Certificate, PrivateKeyWithHashAlg, PublicKeyOrCertificate};
use russh::server::{PublicKeyOffer, VerifiedPublicKey};
use russh::{client, server};

struct AcceptServerKey;

impl client::Handler for AcceptServerKey {
    type Error = russh::Error;

    async fn check_server_key(&mut self, _: &PublicKeyOrCertificate) -> Result<bool, Self::Error> {
        Ok(true)
    }
}

/// Accepts every key and certificate, and counts the hook calls.
#[derive(Clone, Default)]
struct CountingServer {
    hook_calls: Arc<AtomicUsize>,
}

impl server::Handler for CountingServer {
    type Error = russh::Error;

    async fn auth_publickey_offered(
        &mut self,
        _user: &str,
        _offer: PublicKeyOffer<'_>,
    ) -> Result<server::Auth, Self::Error> {
        self.hook_calls.fetch_add(1, Ordering::SeqCst);
        Ok(server::Auth::Accept)
    }

    async fn auth_publickey(
        &mut self,
        _user: &str,
        _key: VerifiedPublicKey<'_>,
    ) -> Result<server::Auth, Self::Error> {
        self.hook_calls.fetch_add(1, Ordering::SeqCst);
        Ok(server::Auth::Accept)
    }

    async fn auth_openssh_certificate(
        &mut self,
        _user: &str,
        _certificate: &Certificate,
    ) -> Result<server::Auth, Self::Error> {
        self.hook_calls.fetch_add(1, Ordering::SeqCst);
        Ok(server::Auth::Accept)
    }
}

enum Credential {
    Key(PrivateKey),
    Certificate { key: PrivateKey, ca: PrivateKey },
}

fn key(algorithm: Algorithm) -> PrivateKey {
    PrivateKey::random(&mut rand::rng(), algorithm).unwrap()
}

/// Authenticates against a server whose `Preferred::key` is Ed25519 only, and
/// returns whether it succeeded and how many handler hooks ran.
async fn login(credential: Credential) -> (bool, usize) {
    let mut config = server::Config::default();
    config.preferred.key = Cow::Owned(vec![Algorithm::Ed25519]);
    config.keys.push(key(Algorithm::Ed25519));
    let config = Arc::new(config);
    let handler = CountingServer::default();
    let hook_calls = handler.hook_calls.clone();

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (socket, _) = listener.accept().await.unwrap();
        if let Ok(session) = server::run_stream(config, socket, handler).await {
            let _ = session.await;
        }
    });

    let mut session = client::connect(Arc::new(client::Config::default()), addr, AcceptServerKey)
        .await
        .unwrap();
    let result = match credential {
        Credential::Key(key) => {
            session
                .authenticate_publickey("alice", PrivateKeyWithHashAlg::new(Arc::new(key), None))
                .await
        }
        Credential::Certificate { key, ca } => {
            let mut builder = Builder::new_with_random_nonce(
                &mut rand::rng(),
                key.public_key().clone(),
                0,
                u64::MAX,
            )
            .unwrap();
            builder.cert_type(CertType::User).unwrap();
            builder.valid_principal("alice").unwrap();
            let cert = builder.sign(&ca).unwrap();
            session
                .authenticate_openssh_cert(
                    "alice",
                    PrivateKeyWithHashAlg::new(Arc::new(key), None),
                    cert,
                )
                .await
        }
    }
    .unwrap();
    (result.success(), hook_calls.load(Ordering::SeqCst))
}

#[tokio::test]
async fn accepts_a_preferred_key() {
    let (success, _) = login(Credential::Key(key(Algorithm::Ed25519))).await;
    assert!(success);
}

#[cfg(feature = "key-ecdsa")]
#[tokio::test]
async fn refuses_another_key_before_the_handler() {
    let p256 = Algorithm::Ecdsa {
        curve: russh::keys::EcdsaCurve::NistP256,
    };
    assert_eq!(login(Credential::Key(key(p256))).await, (false, 0));
}

#[tokio::test]
async fn accepts_a_certificate_from_a_preferred_ca() {
    let credential = Credential::Certificate {
        key: key(Algorithm::Ed25519),
        ca: key(Algorithm::Ed25519),
    };
    let (success, _) = login(credential).await;
    assert!(success);
}

#[cfg(feature = "key-ecdsa")]
#[tokio::test]
async fn refuses_a_certificate_from_another_ca_before_the_handler() {
    let p256 = Algorithm::Ecdsa {
        curve: russh::keys::EcdsaCurve::NistP256,
    };
    let credential = Credential::Certificate {
        key: key(Algorithm::Ed25519),
        ca: key(p256),
    };
    assert_eq!(login(credential).await, (false, 0));
}

#[test]
fn default_preferred_keys_include_security_keys() {
    let preferred = server::Config::default().preferred.key;
    assert!(preferred.contains(&Algorithm::SkEd25519));
    #[cfg(feature = "key-ecdsa")]
    assert!(preferred.contains(&Algorithm::SkEcdsaSha2NistP256));
}

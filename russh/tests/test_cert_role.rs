#![cfg(not(target_arch = "wasm32"))]
//! A certificate is only accepted in the role it was issued for
use std::borrow::Cow;
use std::sync::Arc;

use russh::keys::ssh_key::certificate::{Builder, CertType};
use russh::keys::ssh_key::{Algorithm, PrivateKey};
use russh::keys::{Certificate, PrivateKeyWithHashAlg, PublicKeyOrCertificate};
use russh::{client, server};

struct AcceptServerKey;

impl client::Handler for AcceptServerKey {
    type Error = russh::Error;

    async fn check_server_key(&mut self, _: &PublicKeyOrCertificate) -> Result<bool, Self::Error> {
        Ok(true)
    }
}

struct AcceptCertificates;

impl server::Handler for AcceptCertificates {
    type Error = russh::Error;
    type Data = ();

    async fn auth_openssh_certificate(
        &mut self,
        _user: &str,
        _certificate: &Certificate,
    ) -> Result<server::Auth, Self::Error> {
        Ok(server::Auth::Accept)
    }
}

fn cert(subject: &PrivateKey, cert_type: CertType) -> Certificate {
    let ca = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
    let mut builder =
        Builder::new_with_random_nonce(&mut rand::rng(), subject.public_key().clone(), 0, u64::MAX)
            .unwrap();
    builder.cert_type(cert_type).unwrap();
    builder.valid_principal("alice").unwrap();
    builder.sign(&ca).unwrap()
}

/// Connects a client that offers host certificates to a server presenting
/// `host_cert_type`, then authenticates with a `user_cert_type` certificate.
async fn login(
    host_cert_type: CertType,
    user_cert_type: CertType,
) -> Result<client::AuthResult, russh::Error> {
    let host_key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
    let mut config = server::Config::default();
    config.certificates.push(cert(&host_key, host_cert_type));
    config.keys.push(host_key);
    let config = Arc::new(config);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (socket, _) = listener.accept().await.unwrap();
        if let Ok(session) = server::run_stream(config, socket, AcceptCertificates).await {
            let _ = session.await;
        }
    });

    let mut client_config = client::Config::default();
    client_config.preferred.host_key_certificates = Cow::Owned(vec![Algorithm::Ed25519]);
    let mut session = client::connect(Arc::new(client_config), addr, AcceptServerKey).await?;

    let user_key = Arc::new(PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap());
    let user_cert = cert(&user_key, user_cert_type);
    session
        .authenticate_openssh_cert(
            "alice",
            PrivateKeyWithHashAlg::new(user_key, None),
            user_cert,
        )
        .await
}

#[tokio::test]
async fn certificates_work_in_their_own_role() {
    assert!(
        login(CertType::Host, CertType::User)
            .await
            .unwrap()
            .success()
    );
}

#[tokio::test]
async fn client_rejects_user_certificate_as_host_key() {
    assert!(login(CertType::User, CertType::User).await.is_err());
}

#[tokio::test]
async fn server_rejects_host_certificate_for_user_auth() {
    assert!(
        !login(CertType::Host, CertType::Host)
            .await
            .unwrap()
            .success()
    );
}

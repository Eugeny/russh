#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! `ssh-mldsa44-ed25519` host keys, public key authentication and agent
//! signing (draft-miller-sshm-composite-sigs, enabled by default in OpenSSH 10.6).

use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use russh::keys::agent::client::AgentClient;
use russh::keys::ssh_key::certificate::{Builder, CertType};
use russh::keys::ssh_key::{Algorithm, PrivateKey};
use russh::keys::{Certificate, PrivateKeyWithHashAlg, PublicKeyOrCertificate};
use russh::*;
use tokio::net::TcpListener;

type Seen = Arc<Mutex<Option<Algorithm>>>;

fn random_key(algorithm: Algorithm) -> PrivateKey {
    PrivateKey::random(&mut rand::rng(), algorithm).unwrap()
}

/// Connects a client with default preferences to a server holding
/// `host_keys`. Returns the client, the host key algorithm the client saw
/// and the algorithm the server will record on authentication.
async fn connect(host_keys: Vec<PrivateKey>) -> (client::Handle<TestClient>, Algorithm, Seen) {
    let _ = env_logger::try_init();

    let config = Arc::new(server::Config {
        inactivity_timeout: None,
        auth_rejection_time: std::time::Duration::from_secs(3),
        keys: host_keys,
        ..Default::default()
    });

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let auth_algorithm = Seen::default();
    let server = TestServer {
        auth_algorithm: auth_algorithm.clone(),
    };
    tokio::spawn(async move {
        let (socket, _) = listener.accept().await.unwrap();
        server::run_stream(config, socket, server).await.unwrap();
    });

    let host_key_algorithm = Seen::default();
    let client = TestClient {
        host_key_algorithm: host_key_algorithm.clone(),
    };
    let session = client::connect(Arc::new(client::Config::default()), addr, client)
        .await
        .unwrap();
    let host_key_algorithm = host_key_algorithm.lock().unwrap().clone().unwrap();
    (session, host_key_algorithm, auth_algorithm)
}

#[tokio::test]
async fn mldsa_host_key_is_used_when_it_is_the_only_one() {
    let (session, host_key_algorithm, _) =
        connect(vec![random_key(Algorithm::MlDsa44Ed25519)]).await;
    assert_eq!(host_key_algorithm, Algorithm::MlDsa44Ed25519);
    session
        .disconnect(Disconnect::ByApplication, "", "")
        .await
        .unwrap();
}

#[tokio::test]
async fn ed25519_host_key_stays_preferred() {
    let (session, host_key_algorithm, _) = connect(vec![
        random_key(Algorithm::MlDsa44Ed25519),
        random_key(Algorithm::Ed25519),
    ])
    .await;
    assert_eq!(host_key_algorithm, Algorithm::Ed25519);
    session
        .disconnect(Disconnect::ByApplication, "", "")
        .await
        .unwrap();
}

#[tokio::test]
async fn mldsa_public_key_auth() {
    let (mut session, _, auth_algorithm) = connect(vec![random_key(Algorithm::Ed25519)]).await;
    let user_key = random_key(Algorithm::MlDsa44Ed25519);
    let result = session
        .authenticate_publickey("user", PrivateKeyWithHashAlg::new(Arc::new(user_key), None))
        .await
        .unwrap();
    assert!(result.success());
    assert_eq!(
        auth_algorithm.lock().unwrap().clone(),
        Some(Algorithm::MlDsa44Ed25519)
    );
}

#[tokio::test]
async fn mldsa_certificate_auth() {
    let (mut session, _, auth_algorithm) = connect(vec![random_key(Algorithm::Ed25519)]).await;
    let ca = random_key(Algorithm::Ed25519);
    let user_key = random_key(Algorithm::MlDsa44Ed25519);
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let mut builder = Builder::new_with_random_nonce(
        &mut rand::rng(),
        user_key.public_key().clone(),
        now - 60,
        now + 3600,
    )
    .unwrap();
    builder.cert_type(CertType::User).unwrap();
    builder.valid_principal("user").unwrap();
    let cert = builder.sign(&ca).unwrap();

    let result = session
        .authenticate_openssh_cert(
            "user",
            PrivateKeyWithHashAlg::new(Arc::new(user_key), None),
            cert,
        )
        .await
        .unwrap();
    assert!(result.success());
    assert_eq!(
        auth_algorithm.lock().unwrap().clone(),
        Some(Algorithm::MlDsa44Ed25519)
    );
}

#[derive(Clone)]
struct TestAgent;

impl keys::agent::server::Agent for TestAgent {}

#[tokio::test]
async fn mldsa_public_key_auth_through_agent() {
    let (agent_client, agent_server) = tokio::io::duplex(64 * 1024);
    tokio::spawn(keys::agent::server::serve(
        futures::stream::iter([Ok(agent_server)]),
        TestAgent,
    ));
    let mut agent = AgentClient::connect(agent_client);

    let user_key = random_key(Algorithm::MlDsa44Ed25519);
    agent.add_identity(&user_key, &[]).await.unwrap();
    let identities = agent.request_identities().await.unwrap();
    assert_eq!(identities.len(), 1);
    let public_key = identities[0].public_key().into_owned();
    assert_eq!(public_key.key_data(), user_key.public_key().key_data());

    let (mut session, _, auth_algorithm) = connect(vec![random_key(Algorithm::Ed25519)]).await;
    let result = session
        .authenticate_publickey_with("user", public_key, None, &mut agent)
        .await
        .unwrap();
    assert!(result.success());
    assert_eq!(
        auth_algorithm.lock().unwrap().clone(),
        Some(Algorithm::MlDsa44Ed25519)
    );
}

struct TestServer {
    auth_algorithm: Seen,
}

impl server::Handler for TestServer {
    type Error = russh::Error;

    async fn auth_publickey(
        &mut self,
        _user: &str,
        key: server::VerifiedPublicKey<'_>,
    ) -> Result<server::Auth, Self::Error> {
        *self.auth_algorithm.lock().unwrap() = Some(key.algorithm.clone());
        Ok(server::Auth::Accept)
    }

    async fn auth_openssh_certificate(
        &mut self,
        _user: &str,
        certificate: &Certificate,
    ) -> Result<server::Auth, Self::Error> {
        *self.auth_algorithm.lock().unwrap() = Some(certificate.algorithm());
        Ok(server::Auth::Accept)
    }
}

struct TestClient {
    host_key_algorithm: Seen,
}

impl client::Handler for TestClient {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        server_public_key: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        let algorithm = match server_public_key {
            PublicKeyOrCertificate::PublicKey { key, .. } => key.algorithm(),
            PublicKeyOrCertificate::Certificate(cert) => cert.algorithm(),
        };
        *self.host_key_algorithm.lock().unwrap() = Some(algorithm);
        Ok(true)
    }
}

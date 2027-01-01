#![cfg(feature = "kex-mlkem-nistp")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Integration tests for ML-KEM hybrid key exchange on the NIST curves (RFC 10042).

use std::borrow::Cow;
use std::sync::{Arc, Mutex};

use russh::keys::{PrivateKeyWithHashAlg, PublicKeyOrCertificate};
use russh::*;
use ssh_key::PrivateKey;

/// A whole session over `kex` with a rekey: `kex_done` must see a fresh `K` of `k_len` bytes each time.
async fn handshake_and_rekey(kex: &'static [kex::Name], k_len: usize) {
    let _ = env_logger::try_init();

    let client_key = PrivateKey::random(&mut rand::rng(), ssh_key::Algorithm::Ed25519).unwrap();
    let server_config = Arc::new({
        let mut config = server::Config::default();
        config.inactivity_timeout = None;
        config.auth_rejection_time = std::time::Duration::from_secs(3);
        config.keys =
            vec![PrivateKey::random(&mut rand::rng(), ssh_key::Algorithm::Ed25519).unwrap()];
        config.preferred = Preferred {
            kex: Cow::Borrowed(kex),
            ..Preferred::default()
        };
        config
    });

    let socket = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    tokio::spawn(async move {
        let (socket, _) = socket.accept().await.unwrap();
        server::run_stream(server_config, socket, TestServer {})
            .await
            .unwrap();
    });

    let client_config = Arc::new({
        let mut config = client::Config::default();
        config.preferred = Preferred {
            kex: Cow::Borrowed(kex),
            ..Preferred::default()
        };
        config
    });
    let secrets = Arc::new(Mutex::new(Vec::new()));
    let client = TestClient {
        secrets: secrets.clone(),
    };
    let mut session = client::connect(client_config, addr, client).await.unwrap();
    let auth = session
        .authenticate_publickey(
            "user",
            PrivateKeyWithHashAlg::new(Arc::new(client_key), None),
        )
        .await
        .unwrap();
    assert!(auth.success());

    let mut channel = session.channel_open_session().await.unwrap();
    echo(&mut channel, b"before rekey").await;
    session.rekey_soon().await.unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    echo(&mut channel, b"after rekey").await;

    let secrets = secrets.lock().unwrap().clone();
    assert_eq!(secrets.len(), 2, "initial kex and rekey");
    assert!(secrets.iter().all(|k| k.len() == k_len));
    assert_ne!(secrets.first(), secrets.last());

    channel.eof().await.unwrap();
    session
        .disconnect(Disconnect::ByApplication, "", "")
        .await
        .unwrap();
}

async fn echo(channel: &mut Channel<client::Msg>, data: &[u8]) {
    channel.data(data).await.unwrap();
    match channel.wait().await.unwrap() {
        ChannelMsg::Data { data: echoed } => assert_eq!(&*echoed, data),
        msg => panic!("Unexpected message: {msg:?}"),
    }
}

#[tokio::test]
async fn test_mlkem1024nistp384_handshake_and_rekey() {
    handshake_and_rekey(&[kex::MLKEM1024NISTP384_SHA384], 48).await;
}

#[tokio::test]
async fn test_mlkem768nistp256_handshake_and_rekey() {
    handshake_and_rekey(&[kex::MLKEM768NISTP256_SHA256], 32).await;
}

#[derive(Clone)]
struct TestServer {}

impl server::Handler for TestServer {
    type Error = russh::Error;
    type Data = ();

    async fn auth_publickey(
        &mut self,
        _user: &str,
        _public_key: server::VerifiedPublicKey<'_>,
    ) -> Result<server::Auth, Self::Error> {
        Ok(server::Auth::Accept)
    }

    async fn channel_open_session(
        &mut self,
        _channel: Channel<server::Msg>,
        reply: server::ChannelOpenHandle,
        _session: &mut server::Session,
    ) -> Result<(), Self::Error> {
        reply.accept().await;
        Ok(())
    }

    async fn data(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut server::Session,
    ) -> Result<(), Self::Error> {
        session.data(channel, data.to_vec())?;
        Ok(())
    }
}

struct TestClient {
    secrets: Arc<Mutex<Vec<Vec<u8>>>>,
}

impl client::Handler for TestClient {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        _server_public_key: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        Ok(true)
    }

    async fn kex_done(
        &mut self,
        shared_secret: Option<&[u8]>,
        _names: &Names,
        _session: &mut client::Session,
    ) -> Result<(), Self::Error> {
        let k = shared_secret.expect("hybrid kex exposes K");
        self.secrets.lock().unwrap().push(k.to_vec());
        Ok(())
    }
}

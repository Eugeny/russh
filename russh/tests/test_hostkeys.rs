#![cfg(all(not(target_arch = "wasm32"), feature = "key-ecdsa"))]
#![allow(clippy::unwrap_used)]

use std::sync::Arc;
use std::time::Duration;

use russh::keys::ssh_key::{EcdsaCurve, PublicKey};
use russh::keys::{Algorithm, PrivateKey, PublicKeyOrCertificate};
use russh::{Disconnect, client, server};
use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender, unbounded_channel};

struct TestServer;

impl server::Handler for TestServer {
    type Error = russh::Error;

    async fn auth_password(&mut self, _: &str, _: &str) -> Result<server::Auth, Self::Error> {
        Ok(server::Auth::Accept)
    }

    async fn channel_open_session(
        &mut self,
        _: russh::Channel<server::Msg>,
        reply: server::ChannelOpenHandle,
        _: &mut server::Session,
    ) -> Result<(), Self::Error> {
        reply.accept().await;
        Ok(())
    }
}

struct TestClient {
    announced: UnboundedSender<Vec<PublicKey>>,
}

impl client::Handler for TestClient {
    type Error = russh::Error;

    async fn check_server_key(&mut self, _: &PublicKeyOrCertificate) -> Result<bool, Self::Error> {
        Ok(true)
    }

    async fn openssh_ext_host_keys_announced(
        &mut self,
        keys: Vec<PublicKey>,
        _: &mut client::Session,
    ) -> Result<(), Self::Error> {
        self.announced.send(keys).unwrap();
        Ok(())
    }
}

fn host_keys() -> Vec<PrivateKey> {
    vec![
        PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap(),
        PrivateKey::random(
            &mut rand::rng(),
            Algorithm::Ecdsa {
                curve: EcdsaCurve::NistP384,
            },
        )
        .unwrap(),
    ]
}

async fn connect(
    keys: Vec<PrivateKey>,
    client_config: client::Config,
) -> (
    client::Handle<TestClient>,
    UnboundedReceiver<Vec<PublicKey>>,
) {
    let config = Arc::new(server::Config {
        keys,
        ..Default::default()
    });

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        server::run_stream(config, stream, TestServer)
            .await
            .unwrap();
    });

    let (announced, announced_rx) = unbounded_channel();
    let mut handle = client::connect(Arc::new(client_config), address, TestClient { announced })
        .await
        .unwrap();
    assert!(
        handle
            .authenticate_password("user", "password")
            .await
            .unwrap()
            .success()
    );
    handle.channel_open_session().await.unwrap();
    (handle, announced_rx)
}

async fn next_announcement(announced: &mut UnboundedReceiver<Vec<PublicKey>>) -> Vec<PublicKey> {
    tokio::time::timeout(Duration::from_secs(5), announced.recv())
        .await
        .expect("server announced its host keys")
        .unwrap()
}

async fn assert_announces_every_host_key(client_config: client::Config) {
    let keys = host_keys();
    let expected: Vec<PublicKey> = keys.iter().map(|k| k.public_key().clone()).collect();

    let (handle, mut announced) = connect(keys, client_config).await;

    assert_eq!(next_announcement(&mut announced).await, expected);

    handle
        .disconnect(Disconnect::ByApplication, "", "")
        .await
        .unwrap();
}

#[tokio::test]
async fn server_announces_every_host_key_after_auth() {
    assert_announces_every_host_key(client::Config::default()).await;
}

#[cfg(feature = "flate2")]
#[tokio::test]
async fn server_announces_host_keys_under_delayed_compression() {
    let mut client_config = client::Config::default();
    client_config.preferred.compression =
        std::borrow::Cow::Borrowed(&[russh::compression::ZLIB_LEGACY]);
    assert_announces_every_host_key(client_config).await;
}

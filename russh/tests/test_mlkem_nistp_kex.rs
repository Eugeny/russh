#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Integration tests for ML-KEM hybrid key exchange on the NIST curves (RFC 10042): a whole session, and a rekey, over
//! each method, and a server that knows only the curve still reached by a client that offers the hybrid first.

use std::borrow::Cow;
use std::sync::Arc;

use russh::keys::{PrivateKeyWithHashAlg, PublicKeyOrCertificate};
use russh::*;
use ssh_key::PrivateKey;

/// Connects a client offering `client_kex` to a server offering `server_kex`, authenticates, echoes data over a channel,
/// rekeys if asked, echoes again, and disconnects.
async fn session(client_kex: &'static [kex::Name], server_kex: &'static [kex::Name], rekey: bool) {
    let _ = env_logger::try_init();

    let client_key = PrivateKey::random(&mut rand::rng(), ssh_key::Algorithm::Ed25519).unwrap();

    let server_config = server::Config {
        inactivity_timeout: None,
        auth_rejection_time: std::time::Duration::from_secs(3),
        keys: vec![PrivateKey::random(&mut rand::rng(), ssh_key::Algorithm::Ed25519).unwrap()],
        preferred: Preferred {
            kex: Cow::Borrowed(server_kex),
            ..Preferred::default()
        },
        ..Default::default()
    };
    let server_config = Arc::new(server_config);

    let socket = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    tokio::spawn(async move {
        let (socket, _) = socket.accept().await.unwrap();
        server::run_stream(server_config, socket, TestServer {})
            .await
            .unwrap();
    });

    let client_config = client::Config {
        preferred: Preferred {
            kex: Cow::Borrowed(client_kex),
            ..Preferred::default()
        },
        ..Default::default()
    };
    let mut session = client::connect(Arc::new(client_config), addr, TestClient {})
        .await
        .unwrap();
    let authenticated = session
        .authenticate_publickey(
            std::env::var("USER").unwrap_or("user".to_owned()),
            PrivateKeyWithHashAlg::new(Arc::new(client_key), None),
        )
        .await
        .unwrap()
        .success();
    assert!(authenticated);

    let mut channel = session.channel_open_session().await.unwrap();
    for (round, data) in [(0, &b"before rekey"[..]), (1, &b"after rekey"[..])] {
        if round == 1 {
            if !rekey {
                break;
            }
            session.rekey_soon().await.unwrap();
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        }
        channel.data(data).await.unwrap();
        match channel.wait().await.unwrap() {
            ChannelMsg::Data { data: echoed } => assert_eq!(&*echoed, data),
            msg => panic!("Unexpected message: {msg:?}"),
        }
    }
    channel.eof().await.unwrap();
    session
        .disconnect(Disconnect::ByApplication, "", "")
        .await
        .unwrap();
}

#[tokio::test]
async fn test_mlkem1024nistp384_handshake_and_rekey() {
    session(
        &[kex::MLKEM1024NISTP384_SHA384],
        &[kex::MLKEM1024NISTP384_SHA384],
        true,
    )
    .await;
}

#[tokio::test]
async fn test_mlkem768nistp256_handshake_and_rekey() {
    session(
        &[kex::MLKEM768NISTP256_SHA256],
        &[kex::MLKEM768NISTP256_SHA256],
        true,
    )
    .await;
}

#[tokio::test]
async fn test_mlkem1024nistp384_falls_back_to_the_curve() {
    session(
        &[kex::MLKEM1024NISTP384_SHA384, kex::ECDH_SHA2_NISTP384],
        &[kex::ECDH_SHA2_NISTP384],
        false,
    )
    .await;
}

#[test]
fn test_mlkem_nistp_names_resolve() {
    for name in ["mlkem768nistp256-sha256", "mlkem1024nistp384-sha384"] {
        assert_eq!(
            kex::Name::try_from(name).map(|n| n.as_ref().to_string()),
            Ok(name.to_string())
        );
    }
}

#[derive(Clone)]
struct TestServer {}

impl server::Handler for TestServer {
    type Error = russh::Error;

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

struct TestClient {}

impl client::Handler for TestClient {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        _server_public_key: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        Ok(true)
    }
}

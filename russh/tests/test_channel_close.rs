use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use russh::keys::{PrivateKeyWithHashAlg, PublicKeyOrCertificate};
use russh::server::{self, Auth, ChannelOpenHandle, Msg, Server as _, Session, VerifiedPublicKey};
use russh::{Channel, ChannelId, ChannelMsg, Disconnect, client};
use ssh_key::PrivateKey;
use tokio::net::TcpListener;
use tokio::sync::{Mutex, oneshot};
use tokio::time::timeout;

#[tokio::test]
async fn client_initiated_close_completes_handshake_without_hanging_reader()
-> Result<(), anyhow::Error> {
    let _ = env_logger::try_init();

    let (server_closed_tx, server_closed_rx) = oneshot::channel();
    let (client_closed_tx, client_closed_rx) = oneshot::channel();

    let addr = start_server(ServerBehavior::Echo {
        close_tx: Arc::new(Mutex::new(Some(server_closed_tx))),
    })
    .await?;

    let session = connect(
        addr,
        Client {
            close_tx: Arc::new(Mutex::new(Some(client_closed_tx))),
        },
    )
    .await?;

    let ch1 = session.channel_open_session().await?;
    let ch1_id = ch1.id();
    let (mut read1, write1) = ch1.split();

    let mut ch2 = session.channel_open_session().await?;

    // Client initiates CHANNEL_CLOSE on ch1 while the shared session remains open.
    write1.close().await?;

    // Per RFC 4254 §5.3, the server replies with CHANNEL_CLOSE and the client
    // must process that reply rather than dropping it: the reader receives
    // ChannelMsg::Close followed by None, and both handlers observe channel_close.
    let first_msg = timeout(Duration::from_secs(5), read1.wait())
        .await
        .expect("timed out waiting for peer CHANNEL_CLOSE reply");
    assert!(
        matches!(first_msg, Some(ChannelMsg::Close)),
        "expected Some(ChannelMsg::Close), got {first_msg:?}"
    );

    let after_close = timeout(Duration::from_secs(5), read1.wait())
        .await
        .expect("timed out waiting for closed channel stream to end");
    assert!(
        after_close.is_none(),
        "expected None after ChannelMsg::Close, got {after_close:?}"
    );

    let client_closed_id = timeout(Duration::from_secs(5), client_closed_rx)
        .await
        .expect("timed out waiting for client Handler::channel_close")?;
    assert_eq!(client_closed_id, ch1_id);

    timeout(Duration::from_secs(5), server_closed_rx)
        .await
        .expect("timed out waiting for server Handler::channel_close")?;

    // The second channel and the shared session must continue working normally.
    ch2.data(&b"still alive"[..]).await?;
    let echoed = timeout(Duration::from_secs(5), ch2.wait())
        .await
        .expect("timed out waiting for echo on second channel");
    match echoed {
        Some(ChannelMsg::Data { data }) => assert_eq!(data.as_ref(), b"still alive"),
        other => panic!("expected echoed data on second channel, got {other:?}"),
    }

    timeout(Duration::from_secs(5), session.send_ping())
        .await
        .expect("timed out waiting for keepalive ping")?;

    session
        .disconnect(Disconnect::ByApplication, "", "")
        .await?;
    Ok(())
}

#[tokio::test]
async fn server_initiated_close_completes_handshake_and_notifies_server_handler()
-> Result<(), anyhow::Error> {
    let _ = env_logger::try_init();

    let (server_closed_tx, server_closed_rx) = oneshot::channel();
    let (server_wait_done_tx, server_wait_done_rx) = oneshot::channel();
    let (client_closed_tx, client_closed_rx) = oneshot::channel();

    let addr = start_server(ServerBehavior::CloseFirstChannel {
        closed_first: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        close_tx: Arc::new(Mutex::new(Some(server_closed_tx))),
        wait_done_tx: Arc::new(Mutex::new(Some(server_wait_done_tx))),
    })
    .await?;

    let session = connect(
        addr,
        Client {
            close_tx: Arc::new(Mutex::new(Some(client_closed_tx))),
        },
    )
    .await?;

    let mut ch1 = session.channel_open_session().await?;
    let ch1_id = ch1.id();
    let mut ch2 = session.channel_open_session().await?;

    // Client observes the server's CHANNEL_CLOSE and replies with CHANNEL_CLOSE.
    let first_msg = timeout(Duration::from_secs(5), ch1.wait())
        .await
        .expect("timed out waiting for server-initiated ChannelMsg::Close");
    assert!(
        matches!(first_msg, Some(ChannelMsg::Close)),
        "expected Some(ChannelMsg::Close), got {first_msg:?}"
    );
    let after_close = timeout(Duration::from_secs(5), ch1.wait())
        .await
        .expect("timed out waiting for client channel stream to end");
    assert!(after_close.is_none());

    let client_closed_id = timeout(Duration::from_secs(5), client_closed_rx)
        .await
        .expect("timed out waiting for client Handler::channel_close")?;
    assert_eq!(client_closed_id, ch1_id);

    // Server must process the client's CHANNEL_CLOSE reply instead of dropping it:
    // server-side Channel::wait() finishes and server Handler::channel_close fires.
    timeout(Duration::from_secs(5), server_wait_done_rx)
        .await
        .expect("timed out waiting for server channel reader to receive peer CHANNEL_CLOSE")?;
    timeout(Duration::from_secs(5), server_closed_rx)
        .await
        .expect("timed out waiting for server Handler::channel_close")?;

    // The second channel on the same session continues working normally.
    ch2.data(&b"second channel ok"[..]).await?;
    let echoed = timeout(Duration::from_secs(5), ch2.wait())
        .await
        .expect("timed out waiting for echo on second channel");
    match echoed {
        Some(ChannelMsg::Data { data }) => assert_eq!(data.as_ref(), b"second channel ok"),
        other => panic!("expected echoed data on second channel, got {other:?}"),
    }

    timeout(Duration::from_secs(5), session.send_ping())
        .await
        .expect("timed out waiting for keepalive ping")?;

    session
        .disconnect(Disconnect::ByApplication, "", "")
        .await?;
    Ok(())
}

#[derive(Clone)]
enum ServerBehavior {
    Echo {
        close_tx: Arc<Mutex<Option<oneshot::Sender<ChannelId>>>>,
    },
    CloseFirstChannel {
        closed_first: Arc<std::sync::atomic::AtomicBool>,
        close_tx: Arc<Mutex<Option<oneshot::Sender<ChannelId>>>>,
        wait_done_tx: Arc<Mutex<Option<oneshot::Sender<()>>>>,
    },
}

struct Server {
    behavior: ServerBehavior,
}

impl server::Server for Server {
    type Handler = Self;

    fn new_client(&mut self, _: Option<SocketAddr>) -> Self::Handler {
        Server {
            behavior: self.behavior.clone(),
        }
    }
}

impl server::Handler for Server {
    type Error = anyhow::Error;

    async fn auth_publickey(
        &mut self,
        _: &str,
        _: VerifiedPublicKey<'_>,
    ) -> Result<Auth, Self::Error> {
        Ok(Auth::Accept)
    }

    async fn channel_open_session(
        &mut self,
        mut channel: Channel<Msg>,
        reply: ChannelOpenHandle,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        reply.accept().await;
        if let ServerBehavior::CloseFirstChannel {
            closed_first,
            wait_done_tx,
            ..
        } = &self.behavior
            && !closed_first.swap(true, std::sync::atomic::Ordering::SeqCst)
        {
            let id = channel.id();
            let handle = session.handle();
            let wait_done_tx = wait_done_tx.clone();
            tokio::spawn(async move {
                let _ = handle.close(id).await;
                let mut saw_close = false;
                while let Some(msg) = channel.wait().await {
                    if matches!(msg, ChannelMsg::Close) {
                        saw_close = true;
                    }
                }
                if saw_close && let Some(tx) = wait_done_tx.lock().await.take() {
                    let _ = tx.send(());
                }
            });
        }
        Ok(())
    }

    async fn data(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        session.data(channel, data.to_vec())?;
        Ok(())
    }

    async fn channel_close(
        &mut self,
        channel: ChannelId,
        _: &mut Session,
    ) -> Result<(), Self::Error> {
        let close_tx = match &self.behavior {
            ServerBehavior::Echo { close_tx } => close_tx,
            ServerBehavior::CloseFirstChannel { close_tx, .. } => close_tx,
        };
        if let Some(tx) = close_tx.lock().await.take() {
            let _ = tx.send(channel);
        }
        Ok(())
    }
}

struct Client {
    close_tx: Arc<Mutex<Option<oneshot::Sender<ChannelId>>>>,
}

impl client::Handler for Client {
    type Error = anyhow::Error;

    async fn check_server_key(&mut self, _: &PublicKeyOrCertificate) -> Result<bool, Self::Error> {
        Ok(true)
    }

    async fn channel_close(
        &mut self,
        channel: ChannelId,
        _: &mut client::Session,
    ) -> Result<(), Self::Error> {
        if let Some(tx) = self.close_tx.lock().await.take() {
            let _ = tx.send(channel);
        }
        Ok(())
    }
}

async fn start_server(behavior: ServerBehavior) -> Result<SocketAddr, anyhow::Error> {
    let config = Arc::new(server::Config {
        keys: vec![PrivateKey::random(&mut rand::rng(), ssh_key::Algorithm::Ed25519).unwrap()],
        ..Default::default()
    });
    let listener = TcpListener::bind(("127.0.0.1", 0)).await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        let _ = Server { behavior }.run_on_socket(config, &listener).await;
    });
    Ok(addr)
}

async fn connect(
    addr: SocketAddr,
    handler: Client,
) -> Result<client::Handle<Client>, anyhow::Error> {
    let config = Arc::new(client::Config::default());
    let mut session = client::connect(config, addr, handler).await?;
    let key = Arc::new(PrivateKey::random(&mut rand::rng(), ssh_key::Algorithm::Ed25519).unwrap());
    let auth = session
        .authenticate_publickey("user", PrivateKeyWithHashAlg::new(key, None))
        .await?;
    assert!(auth.success(), "authentication failed");
    Ok(session)
}

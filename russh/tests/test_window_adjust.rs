use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use russh::keys::{PrivateKeyWithHashAlg, PublicKeyOrCertificate};
use russh::server::{self, Auth, Msg, Server as _, Session, VerifiedPublicKey};
use russh::{Channel, ChannelId, ChannelMsg, Disconnect, client};
use ssh_key::PrivateKey;
use tokio::io::{self, AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpSocket;
use tokio::sync::oneshot;
use tokio::time::timeout;

const ROUNDS: usize = 4;

const ADJUSTS: usize = 4;

const SOCKET_BUFFER: u32 = 64 * 1024;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn closing_a_channel_with_its_window_used_up_does_not_stall_the_session()
-> Result<(), anyhow::Error> {
    let _ = env_logger::try_init();

    let addr = start_server().await?;

    for round in 0..ROUNDS {
        let session = connect(addr).await?;
        let channel = session.channel_open_session().await?;
        let (mut read_half, write_half) = channel.split();

        let mut writer = write_half.make_writer();
        let uploading = tokio::spawn(async move {
            let chunk = vec![0u8; 256 * 1024];
            while writer.write_all(&chunk).await.is_ok() {}
        });

        timeout(Duration::from_secs(30), async {
            while let Some(msg) = read_half.wait().await {
                if let ChannelMsg::Close = msg {
                    break;
                }
            }
        })
        .await
        .expect("the server closes the channel");
        uploading.abort();

        timeout(Duration::from_secs(5), session.send_ping())
            .await
            .unwrap_or_else(|_| {
                panic!(
                    "round {round}: the session sent nothing after the server closed a channel \
                     whose window was used up"
                )
            })?;

        session
            .disconnect(Disconnect::ByApplication, "", "")
            .await?;
    }

    Ok(())
}

async fn start_server() -> Result<SocketAddr, anyhow::Error> {
    let config = Arc::new({
        let mut config = server::Config::default();
        config.keys =
            vec![PrivateKey::random(&mut rand::rng(), ssh_key::Algorithm::Ed25519).unwrap()];
        config
    });
    let socket = TcpSocket::new_v4()?;
    socket.set_recv_buffer_size(SOCKET_BUFFER)?;
    socket.bind(([127, 0, 0, 1], 0).into())?;
    let socket = socket.listen(16)?;
    let addr = socket.local_addr()?;
    tokio::spawn(async move { Server::default().run_on_socket(config, &socket).await });
    Ok(addr)
}

async fn connect(addr: SocketAddr) -> Result<client::Handle<Client>, anyhow::Error> {
    let socket = TcpSocket::new_v4()?;
    socket.set_send_buffer_size(SOCKET_BUFFER)?;
    let stream = socket.connect(addr).await?;
    let config = Arc::new(client::Config::default());
    let mut session = client::connect_stream(config, stream, Client).await?;
    let key = Arc::new(PrivateKey::random(&mut rand::rng(), ssh_key::Algorithm::Ed25519).unwrap());
    let auth = session
        .authenticate_publickey("user", PrivateKeyWithHashAlg::new(key, None))
        .await?;
    assert!(auth.success(), "authentication failed");
    Ok(session)
}

#[derive(Default)]
struct Server {
    adjusts: usize,
}

impl server::Server for Server {
    type Handler = Self;

    fn new_client(&mut self, _: Option<SocketAddr>) -> Self::Handler {
        Self::default()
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

    fn adjust_window(&mut self, _: ChannelId, current: u32) -> u32 {
        self.adjusts += 1;
        if self.adjusts < ADJUSTS { current } else { 1 }
    }

    async fn channel_open_session(
        &mut self,
        mut channel: Channel<Msg>,
        reply: server::ChannelOpenHandle,
        _: &mut Session,
    ) -> Result<(), Self::Error> {
        reply.accept().await;
        tokio::spawn(async move {
            loop {
                match timeout(Duration::from_millis(200), channel.wait()).await {
                    Ok(Some(_)) => {}
                    Ok(None) => return,
                    Err(_) => break,
                }
            }
            let _ = channel.close().await;
        });
        Ok(())
    }
}

struct Client;

impl client::Handler for Client {
    type Error = anyhow::Error;

    async fn check_server_key(&mut self, _: &PublicKeyOrCertificate) -> Result<bool, Self::Error> {
        Ok(true)
    }
}

/// Only the first channel uses a manual receive window.
struct Relay {
    initial: u32,
    opened: Option<oneshot::Sender<Channel<Msg>>>,
    blocked_output: Option<(usize, oneshot::Sender<bool>)>,
}

impl server::Handler for Relay {
    type Error = anyhow::Error;

    async fn auth_none(&mut self, _: &str) -> anyhow::Result<Auth> {
        Ok(Auth::Accept)
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<Msg>,
        reply: server::ChannelOpenHandle,
        _: &mut Session,
    ) -> anyhow::Result<()> {
        if let Some(opened) = self.opened.take() {
            reply.accept_with_manual_window(self.initial).await;
            let _ = opened.send(channel);
        } else {
            reply.accept().await;
        }
        Ok(())
    }

    async fn data(&mut self, id: ChannelId, _: &[u8], session: &mut Session) -> anyhow::Result<()> {
        if let Some((bytes, blocked)) = self.blocked_output.take() {
            session.data(id, vec![0; bytes])?;
            let _ = blocked.send(session.has_pending_data(id));
        }
        Ok(())
    }
}

struct RelayConnection {
    client: client::Handle<Client>,
    server: server::Handle,
    incoming: Channel<Msg>,
    outgoing: Channel<client::Msg>,
}

async fn relay_connection(
    initial: u32,
    peer_window: u32,
    blocked_output: Option<(usize, oneshot::Sender<bool>)>,
    server_io: impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + Unpin + 'static,
    client_io: impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + Unpin + 'static,
) -> anyhow::Result<RelayConnection> {
    let (opened, incoming) = oneshot::channel();
    let mut config = server::Config::default();
    config.keys = vec![PrivateKey::random(
        &mut rand::rng(),
        ssh_key::Algorithm::Ed25519,
    )?];
    config.window_size = 8;
    let mut client_config = client::Config::default();
    client_config.window_size = peer_window;
    let (server, client) = tokio::join!(
        server::run_stream(
            Arc::new(config),
            server_io,
            Relay {
                initial,
                opened: Some(opened),
                blocked_output
            }
        ),
        client::connect_stream(Arc::new(client_config), client_io, Client),
    );
    let server = server?.handle();
    let mut client = client?;
    assert!(client.authenticate_none("user").await?.success());
    let outgoing = client.channel_open_session().await?;
    assert_eq!(outgoing.writable_packet_size().await, initial as usize);
    Ok(RelayConnection {
        client,
        server,
        incoming: incoming.await?,
        outgoing,
    })
}

#[tokio::test]
async fn manual_receive_window_stalls_and_resumes_one_channel() -> anyhow::Result<()> {
    timeout(Duration::from_secs(10), async {
        let (a, b) = tokio::io::duplex(8192);
        let RelayConnection {
            client,
            server,
            mut incoming,
            outgoing,
        } = relay_connection(4, 32, None, a, b).await?;
        outgoing.data_bytes(&b"ab"[..]).await?;
        outgoing.extended_data_bytes(1, &b"cd"[..]).await?;
        assert!(matches!(
            incoming.wait().await,
            Some(ChannelMsg::Data { data }) if &data[..] == b"ab"
        ));
        assert!(matches!(
            incoming.wait().await,
            Some(ChannelMsg::ExtendedData { data, ext: 1 }) if &data[..] == b"cd"
        ));
        let other = client.channel_open_session().await?;
        other.data_bytes(&b"abcdefgh"[..]).await?;
        client.send_ping().await?;
        assert_eq!(other.writable_packet_size().await, 8);
        let mut writer = outgoing.make_writer();
        let mut pending = std::pin::pin!(writer.write(b"more"));
        assert!(futures::poll!(&mut pending).is_pending());
        server.adjust_receive_window(incoming.id(), 2).await?;
        assert_eq!(pending.await?, 2);
        client.send_ping().await?;
        assert_eq!(outgoing.writable_packet_size().await, 0);
        Ok(())
    })
    .await?
}

#[tokio::test]
async fn grant_passes_data_blocked_on_the_peer_window() -> anyhow::Result<()> {
    timeout(Duration::from_secs(10), async {
        let (a, b) = tokio::io::duplex(8192);
        let (blocked, pending) = oneshot::channel();
        let relay = relay_connection(1, 0, Some((1, blocked)), a, b).await?;
        relay.outgoing.data_bytes(&b"x"[..]).await?;
        assert!(
            pending.await?,
            "server must have channel output waiting for peer credit"
        );
        let mut writer = relay.outgoing.make_writer();
        let mut write = std::pin::pin!(writer.write(b"more"));
        assert!(futures::poll!(&mut write).is_pending());
        relay
            .server
            .adjust_receive_window(relay.incoming.id(), 2)
            .await?;
        assert_eq!(write.await?, 2);
        Ok(())
    })
    .await?
}

#[tokio::test]
async fn zero_window_grants_and_peer_eof() -> anyhow::Result<()> {
    timeout(Duration::from_secs(10), async {
        let (a, b) = tokio::io::duplex(8192);
        let mut relay = relay_connection(0, 32, None, a, b).await?;
        let id = relay.incoming.id();
        relay.server.adjust_receive_window(id, 3).await?;
        relay.server.adjust_receive_window(id, 2).await?;
        relay.client.send_ping().await?;
        assert_eq!(relay.outgoing.writable_packet_size().await, 5);
        relay.outgoing.eof().await?;
        // The grant can arrive before or after EOF.
        relay.server.adjust_receive_window(id, 1).await?;
        assert!(matches!(relay.incoming.wait().await, Some(ChannelMsg::Eof)));
        relay.client.send_ping().await?;
        let at_eof = relay.outgoing.writable_packet_size().await;
        assert!(matches!(at_eof, 5 | 6));
        relay.server.adjust_receive_window(id, 7).await?;
        relay.server.data(id, &b"reply"[..]).await.unwrap();
        loop {
            match relay.outgoing.wait().await {
                Some(ChannelMsg::WindowAdjusted { .. }) => continue,
                Some(ChannelMsg::Data { data }) => {
                    assert_eq!(data.as_ref(), b"reply");
                    break;
                }
                other => panic!("unexpected channel event {other:?}"),
            }
        }
        assert_eq!(relay.outgoing.writable_packet_size().await, at_eof);
        relay.outgoing.close().await?;
        loop {
            match relay.incoming.wait().await {
                // Reading the reply can replenish the client's receive window.
                Some(ChannelMsg::WindowAdjusted { .. }) => continue,
                Some(ChannelMsg::Close) => break,
                other => panic!("expected channel close, got {other:?}"),
            }
        }
        assert!(matches!(
            relay.server.adjust_receive_window(id, 1).await,
            Err(russh::Error::WrongChannel)
        ));
        Ok(())
    })
    .await?
}

/// Pauses only server-to-client traffic after channel open.
struct PausedOutput {
    from_server: io::ReadHalf<io::SimplexStream>,
    to_client: io::WriteHalf<io::SimplexStream>,
}

impl PausedOutput {
    async fn connect(
        capacity: usize,
        output: Option<(usize, oneshot::Sender<bool>)>,
    ) -> anyhow::Result<(RelayConnection, Self)> {
        let (server_read, client_write) = io::simplex(8192);
        let (from_server, server_write) = io::simplex(capacity);
        let (client_read, to_client) = io::simplex(8192);
        let mut connecting = tokio::spawn(relay_connection(
            4,
            32768,
            output,
            io::join(server_read, server_write),
            io::join(client_read, client_write),
        ));
        let mut pipe = Self {
            from_server,
            to_client,
        };
        let mut buf = [0; 1024];
        loop {
            tokio::select! {
                result = &mut connecting => return Ok((result??, pipe)),
                n = pipe.from_server.read(&mut buf) => {
                    let n = n?;
                    anyhow::ensure!(n > 0, "server closed during handshake");
                    pipe.to_client.write_all(&buf[..n]).await?;
                }
            }
        }
    }

    async fn wait_for_write(&mut self) -> anyhow::Result<()> {
        let byte = self.from_server.read_u8().await?;
        self.to_client.write_u8(byte).await?;
        Ok(())
    }

    fn resume(mut self) {
        tokio::spawn(async move { io::copy(&mut self.from_server, &mut self.to_client).await });
    }
}

#[tokio::test]
async fn channel_can_be_drained_while_grant_waits_for_transport_write() -> anyhow::Result<()> {
    timeout(Duration::from_secs(10), async {
        let (written, queued) = oneshot::channel();
        let (mut relay, mut pipe) = PausedOutput::connect(1024, Some((32768, written))).await?;
        relay.outgoing.data_bytes(&b"held"[..]).await?;
        assert!(!queued.await?, "peer window should admit all 32 KiB");
        pipe.wait_for_write().await?; // Drain one byte to keep the write blocked.
        let mut grant = std::pin::pin!(relay.server.adjust_receive_window(relay.incoming.id(), 2));
        assert!(futures::poll!(&mut grant).is_pending());
        tokio::select! {
            _ = &mut grant => anyhow::bail!("grant completed while transport was blocked"),
            msg = relay.incoming.wait() => assert!(matches!(msg, Some(ChannelMsg::Data { data }) if &data[..] == b"held")),
        }
        pipe.resume();
        grant.await?;
        relay.client.send_ping().await?;
        assert_eq!(relay.outgoing.writable_packet_size().await, 2);
        Ok(())
    }).await?
}

#[tokio::test]
async fn grant_submitted_during_rekey_is_applied_once_afterwards() -> anyhow::Result<()> {
    timeout(Duration::from_secs(10), async {
        let (relay, mut pipe) = PausedOutput::connect(65536, None).await?;
        relay.client.rekey_soon().await?;
        pipe.wait_for_write().await?; // Pause mid-KEXINIT.
        let mut grant = std::pin::pin!(relay.server.adjust_receive_window(relay.incoming.id(), 3));
        assert!(futures::poll!(&mut grant).is_pending());
        tokio::task::yield_now().await;
        assert!(futures::poll!(&mut grant).is_pending());
        pipe.resume();
        grant.await?;
        relay.client.send_ping().await?;
        assert_eq!(relay.outgoing.writable_packet_size().await, 7);
        Ok(())
    })
    .await?
}

//! The receive window of a channel is refilled as its [`Channel`] is read.
//! A channel that nobody reads stalls its peer and no other channel

use std::sync::Arc;
use std::time::Duration;

use russh::keys::PublicKeyOrCertificate;
use russh::server::{self, Auth, Msg, Session};
use russh::{Channel, ChannelMsg, client};
use ssh_key::PrivateKey;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;
use tokio::time::timeout;

const WINDOW: u32 = 64;
const UPLOAD: usize = 4096;

/// Hands every opened channel to the test
struct Server {
    opened: mpsc::UnboundedSender<Channel<Msg>>,
}

impl server::Handler for Server {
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
        reply.accept().await;
        let _ = self.opened.send(channel);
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

struct Connection {
    client: client::Handle<Client>,
    opened: mpsc::UnboundedReceiver<Channel<Msg>>,
}

impl Connection {
    /// Returns both ends of a new session channel
    async fn open(&mut self) -> anyhow::Result<(Channel<client::Msg>, Channel<Msg>)> {
        let outgoing = self.client.channel_open_session().await?;
        let incoming = self.opened.recv().await.expect("server is running");
        Ok((outgoing, incoming))
    }
}

/// Both sides use a receive window of [`WINDOW`] bytes
async fn connect() -> anyhow::Result<Connection> {
    connect_with(WINDOW).await
}

async fn connect_with(window_size: u32) -> anyhow::Result<Connection> {
    let (server_io, client_io) = tokio::io::duplex(65536);
    let (opened_sender, opened) = mpsc::unbounded_channel();
    let mut config = server::Config::default();
    config.keys = vec![PrivateKey::random(
        &mut rand::rng(),
        ssh_key::Algorithm::Ed25519,
    )?];
    config.window_size = window_size;
    let mut client_config = client::Config::default();
    client_config.window_size = window_size;
    let (server, client) = tokio::join!(
        server::run_stream(
            Arc::new(config),
            server_io,
            Server {
                opened: opened_sender
            }
        ),
        client::connect_stream(Arc::new(client_config), client_io, Client),
    );
    tokio::spawn(server?);
    let mut client = client?;
    assert!(client.authenticate_none("user").await?.success());
    Ok(Connection { client, opened })
}

/// Reads channel data until `bytes` have arrived
async fn read<S>(channel: &mut Channel<S>, mut bytes: usize)
where
    S: From<(russh::ChannelId, ChannelMsg)> + Send + Sync + 'static,
{
    while bytes > 0 {
        match channel.wait().await.expect("channel is open") {
            ChannelMsg::Data { data } => bytes -= data.len(),
            _ => continue,
        }
    }
}

fn upload<S>(channel: &Channel<S>) -> tokio::task::JoinHandle<std::io::Result<()>>
where
    S: From<(russh::ChannelId, ChannelMsg)> + Send + Sync + 'static,
{
    let mut writer = channel.make_writer();
    tokio::spawn(async move { writer.write_all(&[0; UPLOAD]).await })
}

#[tokio::test]
async fn unread_server_channel_stalls_only_its_own_peer() -> anyhow::Result<()> {
    timeout(Duration::from_secs(10), async {
        let mut connection = connect().await?;
        let (stalled, mut unread) = connection.open().await?;
        let uploading = upload(&stalled);

        // The second channel completes a whole upload meanwhile
        let (flowing, mut drained) = connection.open().await?;
        let other = upload(&flowing);
        read(&mut drained, UPLOAD).await;
        other.await??;

        connection.client.send_ping().await?;
        assert_eq!(stalled.writable_packet_size().await, 0);
        assert!(!uploading.is_finished());

        // Reading returns the window
        read(&mut unread, UPLOAD).await;
        uploading.await??;
        Ok(())
    })
    .await?
}

#[tokio::test]
async fn dropping_an_unread_channel_releases_its_peer() -> anyhow::Result<()> {
    timeout(Duration::from_secs(10), async {
        let mut connection = connect().await?;
        let (stalled, unread) = connection.open().await?;
        let uploading = upload(&stalled);
        connection.client.send_ping().await?;
        assert!(!uploading.is_finished());

        // Nobody reads the channel now. A handler that only uses callbacks is the same case
        let (read_half, _write_half) = unread.split();
        drop(read_half);
        uploading.await??;
        Ok(())
    })
    .await?
}

#[tokio::test]
async fn async_reader_returns_the_window() -> anyhow::Result<()> {
    timeout(Duration::from_secs(10), async {
        let mut connection = connect().await?;
        let (outgoing, mut incoming) = connection.open().await?;
        let uploading = upload(&outgoing);
        let mut received = vec![0; UPLOAD];
        incoming.make_reader().read_exact(&mut received).await?;
        uploading.await??;
        Ok(())
    })
    .await?
}

#[tokio::test]
async fn unread_client_channel_stalls_the_server() -> anyhow::Result<()> {
    timeout(Duration::from_secs(10), async {
        let mut connection = connect().await?;
        let (mut unread, stalled) = connection.open().await?;
        let downloading = upload(&stalled);

        let (mut drained, flowing) = connection.open().await?;
        let other = upload(&flowing);
        read(&mut drained, UPLOAD).await;
        other.await??;
        assert!(!downloading.is_finished());

        read(&mut unread, UPLOAD).await;
        downloading.await??;
        Ok(())
    })
    .await?
}

/// The window counts bytes and the channel queue counts messages. Packets
/// far smaller than the window must not fill the queue and stall the session
#[tokio::test]
async fn small_packets_to_an_unread_channel_stall_nothing_else() -> anyhow::Result<()> {
    timeout(Duration::from_secs(10), async {
        let mut connection = connect_with(server::Config::default().window_size).await?;
        let (stalled, mut unread) = connection.open().await?;
        let packets = 4 * server::Config::default().channel_buffer_size;
        for _ in 0..packets {
            stalled.data_bytes(bytes::Bytes::from_static(b"x")).await?;
        }

        let (flowing, mut drained) = connection.open().await?;
        let other = upload(&flowing);
        read(&mut drained, UPLOAD).await;
        other.await??;

        // No data was lost. The number of messages does not matter
        read(&mut unread, packets).await;
        Ok(())
    })
    .await?
}

/// Small packets of alternating kinds must not stall the session either
#[tokio::test]
async fn interleaved_small_packets_to_an_unread_channel_stall_nothing_else() -> anyhow::Result<()> {
    timeout(Duration::from_secs(10), async {
        let mut connection = connect_with(server::Config::default().window_size).await?;
        let (stalled, mut unread) = connection.open().await?;
        let pairs = 2 * server::Config::default().channel_buffer_size;
        for _ in 0..pairs {
            stalled.data_bytes(bytes::Bytes::from_static(b"o")).await?;
            stalled
                .extended_data_bytes(1, bytes::Bytes::from_static(b"e"))
                .await?;
        }

        let (flowing, mut drained) = connection.open().await?;
        let other = upload(&flowing);
        read(&mut drained, UPLOAD).await;
        other.await??;

        // The packets arrive unmerged and in order
        let (mut out, mut err) = (0, 0);
        while out + err < 2 * pairs {
            match unread.wait().await.expect("channel is open") {
                ChannelMsg::Data { data } => {
                    assert_eq!(out, err);
                    out += data.len();
                }
                ChannelMsg::ExtendedData { data, ext: 1 } => {
                    err += data.len();
                    assert_eq!(out, err);
                }
                _ => continue,
            }
        }
        Ok(())
    })
    .await?
}

/// Each window that the peer grants for output leaves a notice in the queue of
/// the input. Input that arrives behind many of them must not stall the session
#[tokio::test]
async fn window_adjustments_of_an_unread_channel_stall_nothing() -> anyhow::Result<()> {
    timeout(Duration::from_secs(10), async {
        let mut connection = connect().await?;
        let (mut outgoing, mut unread) = connection.open().await?;
        let adjustments = 2 * server::Config::default().channel_buffer_size;
        for _ in 0..adjustments * WINDOW as usize / UPLOAD {
            let output = upload(&unread);
            read(&mut outgoing, UPLOAD).await;
            output.await??;
        }

        for _ in 0..2 {
            outgoing.data_bytes(bytes::Bytes::from_static(b"x")).await?;
            let output = upload(&unread);
            read(&mut outgoing, UPLOAD).await;
            output.await??;
        }

        read(&mut unread, 2).await;
        Ok(())
    })
    .await?
}

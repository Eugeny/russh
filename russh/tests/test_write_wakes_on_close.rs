use std::future::Future;
use std::sync::Arc;

use russh::keys::PublicKeyOrCertificate;
use russh::{Channel, ChannelId, Disconnect, client, server};
use ssh_key::PrivateKey;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tokio::time::{Duration, timeout};

const DEADLINE: Duration = Duration::from_secs(5);
const PENDING_CHECK: Duration = Duration::from_millis(200);

#[derive(Clone, Copy, Debug)]
enum WritePath {
    MakeWriter,
    Data,
    DataBytes,
}

#[derive(Clone, Copy, Debug)]
enum Close {
    Disconnect,
    Channel,
}

struct Server {
    // Keep the channels alive without reading their data queues.
    channels: Vec<Channel<server::Msg>>,
    opened: mpsc::UnboundedSender<ChannelId>,
    received: mpsc::UnboundedSender<(ChannelId, usize)>,
}

impl server::Handler for Server {
    type Error = russh::Error;

    async fn auth_none(&mut self, _: &str) -> Result<server::Auth, Self::Error> {
        Ok(server::Auth::Accept)
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<server::Msg>,
        reply: server::ChannelOpenHandle,
        _: &mut server::Session,
    ) -> Result<(), Self::Error> {
        let _ = self.opened.send(channel.id());
        self.channels.push(channel);
        reply.accept().await;
        Ok(())
    }

    async fn data(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        _: &mut server::Session,
    ) -> Result<(), Self::Error> {
        let _ = self.received.send((channel, data.len()));
        Ok(())
    }
}

struct Client {
    closed: mpsc::UnboundedSender<ChannelId>,
}

impl client::Handler for Client {
    type Error = russh::Error;

    async fn check_server_key(&mut self, _: &PublicKeyOrCertificate) -> Result<bool, Self::Error> {
        Ok(true)
    }

    async fn channel_close(
        &mut self,
        channel: ChannelId,
        _: &mut client::Session,
    ) -> Result<(), Self::Error> {
        let _ = self.closed.send(channel);
        Ok(())
    }
}

struct Connection {
    server: server::RunningSession<Server>,
    client: client::Handle<Client>,
    server_channel: ChannelId,
    client_channel: ChannelId,
    received: mpsc::UnboundedReceiver<(ChannelId, usize)>,
    closed: mpsc::UnboundedReceiver<ChannelId>,
}

impl Connection {
    async fn open() -> anyhow::Result<(Self, Channel<client::Msg>)> {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await?;
        let addr = listener.local_addr()?;
        let (opened_tx, mut opened_rx) = mpsc::unbounded_channel();
        let (received_tx, received_rx) = mpsc::unbounded_channel();
        let (closed_tx, closed_rx) = mpsc::unbounded_channel();
        let config = Arc::new(server::Config {
            keys: vec![PrivateKey::random(
                &mut rand::rng(),
                ssh_key::Algorithm::Ed25519,
            )?],
            // Auto-refill uses `remaining < target / 2`; a one-byte window
            // never refills, while the session can still process control messages.
            window_size: 1,
            maximum_packet_size: 1,
            ..Default::default()
        });
        let server = async move {
            let (socket, _) = listener.accept().await?;
            server::run_stream(
                config,
                socket,
                Server {
                    channels: Vec::new(),
                    opened: opened_tx,
                    received: received_tx,
                },
            )
            .await
        };
        let client = client::connect(
            Arc::new(client::Config::default()),
            addr,
            Client { closed: closed_tx },
        );
        let (server, mut client) = tokio::try_join!(server, client)?;
        assert!(client.authenticate_none("test").await?.success());
        let channel = client.channel_open_session().await?;
        let server_channel = opened_rx
            .recv()
            .await
            .expect("server did not open a channel");
        let connection = Self {
            server,
            client,
            server_channel,
            client_channel: channel.id(),
            received: received_rx,
            closed: closed_rx,
        };
        Ok((connection, channel))
    }

    async fn disconnect(&mut self) -> anyhow::Result<()> {
        self.server
            .handle()
            .disconnect(
                Disconnect::ByApplication,
                "test disconnect".into(),
                "en".into(),
            )
            .await?;
        (&mut self.server).await?;
        (&mut self.client).await?;
        assert!(self.client.is_closed());
        Ok(())
    }

    async fn close(&mut self, close: Close) -> anyhow::Result<()> {
        match close {
            Close::Disconnect => self.disconnect().await?,
            Close::Channel => {
                self.server
                    .handle()
                    .close(self.server_channel)
                    .await
                    .expect("server could not send CHANNEL_CLOSE");
                assert_eq!(self.closed.recv().await, Some(self.client_channel));
                // A successful new channel proves the connection is still usable.
                let probe = self.client.channel_open_session().await?;
                probe.close().await?;
                assert!(!self.client.is_closed());
            }
        }
        Ok(())
    }
}

async fn assert_write_wakes<E: std::fmt::Debug>(
    connection: &mut Connection,
    path: WritePath,
    close: Close,
    write: impl Future<Output = Result<(), E>>,
) -> anyhow::Result<()> {
    // Retain the same future across both timeouts; do not cancel and retry it.
    tokio::pin!(write);
    assert!(
        timeout(PENDING_CHECK, &mut write).await.is_err(),
        "{path:?}: write should be pending with the remote window exhausted"
    );
    timeout(DEADLINE, connection.close(close))
        .await
        .expect("client did not observe the requested close within 5 seconds")?;
    println!("{path:?}/{close:?}: window exhausted, write pending, close observed");

    let result = timeout(DEADLINE, &mut write).await;
    // Clean up even when the write timed out, without changing its recorded result.
    if matches!(close, Close::Channel) {
        timeout(DEADLINE, connection.disconnect())
            .await
            .expect("connection cleanup timed out")?;
    }
    let result = result.unwrap_or_else(|_| {
        panic!("{path:?}/{close:?}: write stayed pending for 5 seconds after close")
    });
    let error = result.expect_err("write should fail after its channel or connection closes");
    println!("{path:?}/{close:?}: write completed with {error:?}");
    Ok(())
}

async fn run_test(path: WritePath, close: Close) -> anyhow::Result<()> {
    let (mut connection, channel) = timeout(DEADLINE, Connection::open())
        .await
        .expect("SSH setup timed out")?;
    assert_eq!(channel.writable_packet_size().await, 1);

    // Spend the only advertised byte and confirm that the server processed it.
    timeout(DEADLINE, channel.data_bytes(&b"x"[..]))
        .await
        .expect("initial write timed out")?;
    assert_eq!(
        timeout(DEADLINE, connection.received.recv())
            .await
            .expect("server did not receive the initial byte"),
        Some((connection.server_channel, 1))
    );
    assert_eq!(channel.writable_packet_size().await, 0);

    match path {
        WritePath::MakeWriter => {
            let mut writer = channel.make_writer();
            assert_write_wakes(&mut connection, path, close, writer.write_all(b"y")).await
        }
        WritePath::Data => {
            assert_write_wakes(&mut connection, path, close, channel.data(&b"y"[..])).await
        }
        WritePath::DataBytes => {
            assert_write_wakes(&mut connection, path, close, channel.data_bytes(&b"y"[..])).await
        }
    }
}

#[tokio::test]
async fn make_writer_wakes_on_disconnect() -> anyhow::Result<()> {
    run_test(WritePath::MakeWriter, Close::Disconnect).await
}

#[tokio::test]
async fn make_writer_wakes_on_channel_close() -> anyhow::Result<()> {
    run_test(WritePath::MakeWriter, Close::Channel).await
}

#[tokio::test]
async fn data_wakes_on_disconnect() -> anyhow::Result<()> {
    run_test(WritePath::Data, Close::Disconnect).await
}

#[tokio::test]
async fn data_wakes_on_channel_close() -> anyhow::Result<()> {
    run_test(WritePath::Data, Close::Channel).await
}

#[tokio::test]
async fn data_bytes_wakes_on_disconnect() -> anyhow::Result<()> {
    run_test(WritePath::DataBytes, Close::Disconnect).await
}

#[tokio::test]
async fn data_bytes_wakes_on_channel_close() -> anyhow::Result<()> {
    run_test(WritePath::DataBytes, Close::Channel).await
}

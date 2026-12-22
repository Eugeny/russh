use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use anyhow::Context as _;
use bytes::Bytes;
use russh::keys::PublicKeyOrCertificate;
use russh::server::{self, Auth};
use russh::{Channel, ChannelId, ChannelMsg, Disconnect, Error, client};
use ssh_key::PrivateKey;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{mpsc, oneshot};
use tokio::time::timeout;

const BOUND: Duration = Duration::from_secs(10);
const WINDOW: u32 = 4096;
const ACK: &[u8] = b"the sibling channel still works";

type ServerOpen = (Channel<server::Msg>, server::ChannelOpenHandle);
type ClientOpen = (Channel<client::Msg>, client::ChannelOpenHandle);

struct Connection {
    client: client::Handle<Client>,
    server: server::Handle,
    incoming: mpsc::Receiver<ServerOpen>,
    forwarded: mpsc::Receiver<ClientOpen>,
    client_confirmed: mpsc::UnboundedReceiver<()>,
    server_confirmed: mpsc::UnboundedReceiver<()>,
    task: tokio::task::JoinHandle<anyhow::Result<()>>,
}

impl Connection {
    async fn new(client_window: u32, server_window: u32) -> anyhow::Result<Self> {
        Self::with_probe(client_window, server_window, None).await
    }

    async fn with_probe(
        client_window: u32,
        server_window: u32,
        probe: Option<CloseProbe>,
    ) -> anyhow::Result<Self> {
        Self::with_options(client_window, server_window, 16, probe).await
    }

    async fn with_options(
        client_window: u32,
        server_window: u32,
        client_channel_buffer_size: usize,
        probe: Option<CloseProbe>,
    ) -> anyhow::Result<Self> {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let (incoming_tx, incoming) = mpsc::channel(16);
        let (forwarded_tx, forwarded) = mpsc::channel(16);
        let (client_confirmed_tx, client_confirmed) = mpsc::unbounded_channel();
        let (server_confirmed_tx, server_confirmed) = mpsc::unbounded_channel();
        let (handle_tx, handle_rx) = oneshot::channel();
        let task = tokio::spawn(async move {
            let config = Arc::new(server::Config {
                keys: vec![PrivateKey::random(
                    &mut rand::rng(),
                    ssh_key::Algorithm::Ed25519,
                )?],
                window_size: server_window,
                maximum_packet_size: WINDOW,
                channel_buffer_size: 16,
                ..Default::default()
            });
            let session = server::run_stream(
                config,
                server_io,
                Server {
                    incoming: incoming_tx,
                    confirmed: server_confirmed_tx,
                    probe,
                },
            )
            .await?;
            let _ = handle_tx.send(session.handle());
            session.await
        });
        let mut client = client::connect_stream(
            Arc::new(client::Config {
                window_size: client_window,
                maximum_packet_size: WINDOW,
                channel_buffer_size: client_channel_buffer_size,
                ..Default::default()
            }),
            client_io,
            Client {
                forwarded: forwarded_tx,
                confirmed: client_confirmed_tx,
            },
        )
        .await?;
        assert!(client.authenticate_none("user").await?.success());
        Ok(Self {
            client,
            server: handle_rx.await?,
            incoming,
            forwarded,
            client_confirmed,
            server_confirmed,
            task,
        })
    }

    async fn direct_channels(
        &mut self,
    ) -> anyhow::Result<(Channel<client::Msg>, Channel<server::Msg>)> {
        let (client, server) = tokio::join!(
            self.client
                .channel_open_direct_tcpip("127.0.0.1", 9000, "127.0.0.1", 9001),
            async {
                let (channel, reply) = self.incoming.recv().await.context("server stopped")?;
                reply.accept().await;
                Ok::<_, anyhow::Error>(channel)
            }
        );
        Ok((client?, server?))
    }

    async fn finish(self) -> anyhow::Result<()> {
        self.client
            .disconnect(Disconnect::ByApplication, "", "")
            .await?;
        self.task.await??;
        Ok(())
    }
}

async fn echo_sibling(client: &client::Handle<Client>) -> anyhow::Result<()> {
    let mut sibling = client.channel_open_session().await?.into_stream();
    sibling.write_all(ACK).await?;
    sibling.shutdown().await?;
    let mut echoed = Vec::new();
    sibling.read_to_end(&mut echoed).await?;
    assert_eq!(echoed, ACK);
    Ok(())
}

#[tokio::test]
async fn close_wakes_stalled_writers_on_both_sides() -> anyhow::Result<()> {
    timeout(BOUND, async {
        // A zero initial window is legal and cannot be replenished by inbound data.
        let mut connection = Connection::new(0, 0).await?;
        for close_at_server in [false, true] {
            let (client, server) = connection.direct_channels().await?;
            assert_eq!(client.writable_packet_size().await, 0);
            assert_eq!(server.writable_packet_size().await, 0);
            let mut client_writer = client.make_writer();
            let mut server_writer = server.make_writer();
            let upstream = client_writer.write_all(ACK);
            let downstream = server_writer.write_all(ACK);
            tokio::pin!(upstream, downstream);
            assert!(futures::poll!(&mut upstream).is_pending());
            assert!(futures::poll!(&mut downstream).is_pending());
            if close_at_server {
                server.close().await?;
            } else {
                client.close().await?;
            }
            let (upstream, downstream) = tokio::join!(upstream, downstream);
            assert_eq!(upstream.unwrap_err().kind(), io::ErrorKind::BrokenPipe);
            assert_eq!(downstream.unwrap_err().kind(), io::ErrorKind::BrokenPipe);
            connection.client.send_ping().await?;
            let sibling = connection.client.channel_open_session().await?;
            sibling.close().await?;
            connection.client.send_ping().await?;
        }
        connection.finish().await
    })
    .await
    .context("a zero-window writer did not wake after close")?
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reserve_writable_chunk_wakes_reliably_under_concurrent_close() -> anyhow::Result<()> {
    timeout(BOUND, async {
        let mut connection = Connection::new(0, 0).await?;
        for _ in 0..100 {
            let (client, server) = connection.direct_channels().await?;
            let (_, writer) = client.split();
            // data_bytes uses reserve_writable_chunk rather than ChannelTx's AsyncWrite path.
            let writing =
                tokio::spawn(
                    async move { writer.data_bytes(Bytes::from_static(b"blocked")).await },
                );
            tokio::task::yield_now().await;
            server.close().await?;
            assert!(matches!(writing.await?, Err(Error::SendError)));
        }
        connection.client.send_ping().await?;
        connection.finish().await
    })
    .await
    .context("reserve_writable_chunk hung during a concurrent close")?
}

#[tokio::test]
async fn cancelled_open_is_skipped_before_dispatch() -> anyhow::Result<()> {
    timeout(BOUND, async {
        let mut connection = Connection::new(WINDOW, WINDOW).await?;
        let mut opening = Box::pin(connection.client.channel_open_direct_tcpip(
            "127.0.0.1",
            9000,
            "127.0.0.1",
            9001,
        ));
        // The current-thread runtime cannot dispatch the queued command until we yield.
        assert!(futures::poll!(&mut opening).is_pending());
        drop(opening);
        echo_sibling(&connection.client).await?;
        assert!(matches!(
            connection.incoming.try_recv(),
            Err(mpsc::error::TryRecvError::Empty)
        ));

        let mut opening = Box::pin(connection.server.channel_open_forwarded_tcpip(
            "127.0.0.1",
            9000,
            "127.0.0.1",
            9001,
        ));
        assert!(futures::poll!(&mut opening).is_pending());
        drop(opening);
        // A same-sender sibling open is a dispatch barrier for the server's command queue.
        let sibling = connection.server.channel_open_session().await?;
        sibling.close().await?;
        assert!(matches!(
            connection.forwarded.try_recv(),
            Err(mpsc::error::TryRecvError::Empty)
        ));
        echo_sibling(&connection.client).await?;
        connection.finish().await
    })
    .await
    .context("a cancelled queued open reached the peer")?
}

async fn cancel_dispatched_open(confirmation_queued: bool) -> anyhow::Result<()> {
    let mut connection = Connection::new(WINDOW, WINDOW).await?;
    let mut opening = Box::pin(connection.client.channel_open_direct_tcpip(
        "127.0.0.1",
        9000,
        "127.0.0.1",
        9001,
    ));
    let (mut channel, reply) = tokio::select! {
        result = &mut opening => anyhow::bail!("open completed before confirmation: {result:?}"),
        request = connection.incoming.recv() => request.context("server stopped")?,
    };
    if confirmation_queued {
        reply.accept().await;
        // This callback runs after send_open_reply, while opening remains unpolled.
        connection
            .client_confirmed
            .recv()
            .await
            .context("client stopped")?;
        drop(opening);
    } else {
        drop(opening);
        reply.accept().await;
    }
    assert!(matches!(channel.wait().await, Some(ChannelMsg::Close)));
    echo_sibling(&connection.client).await?;

    let mut opening = Box::pin(connection.server.channel_open_forwarded_tcpip(
        "127.0.0.1",
        9000,
        "127.0.0.1",
        9001,
    ));
    let (mut channel, reply) = tokio::select! {
        result = &mut opening => anyhow::bail!("open completed before confirmation: {result:?}"),
        request = connection.forwarded.recv() => request.context("client stopped")?,
    };
    if confirmation_queued {
        reply.accept().await;
        connection
            .server_confirmed
            .recv()
            .await
            .context("server stopped")?;
        drop(opening);
    } else {
        drop(opening);
        reply.accept().await;
    }
    assert!(matches!(channel.wait().await, Some(ChannelMsg::Close)));
    echo_sibling(&connection.client).await?;
    connection.finish().await
}

#[tokio::test]
async fn cancelled_open_closes_late_confirmation() -> anyhow::Result<()> {
    timeout(BOUND, cancel_dispatched_open(false))
        .await
        .context("a late confirmation did not close the cancelled channel")?
}

#[tokio::test]
async fn cancelled_open_closes_already_queued_confirmation() -> anyhow::Result<()> {
    timeout(BOUND, cancel_dispatched_open(true))
        .await
        .context("a queued confirmation did not close the cancelled channel")?
}

#[tokio::test]
async fn cancelled_confirmed_open_with_pending_data_closes_immediately() -> anyhow::Result<()> {
    struct QueueOnConfirmServer {
        incoming: mpsc::Sender<ServerOpen>,
        sessions: mpsc::Sender<Channel<server::Msg>>,
        confirmed: mpsc::UnboundedSender<()>,
        queued: bool,
    }

    impl server::Handler for QueueOnConfirmServer {
        type Error = anyhow::Error;

        async fn auth_none(&mut self, _: &str) -> Result<Auth, Self::Error> {
            Ok(Auth::Accept)
        }

        async fn channel_open_direct_tcpip(
            &mut self,
            channel: Channel<server::Msg>,
            _: &str,
            _: u32,
            _: &str,
            _: u32,
            reply: server::ChannelOpenHandle,
            _: &mut server::Session,
        ) -> Result<(), Self::Error> {
            self.incoming.send((channel, reply)).await?;
            Ok(())
        }

        async fn channel_open_session(
            &mut self,
            channel: Channel<server::Msg>,
            reply: server::ChannelOpenHandle,
            _: &mut server::Session,
        ) -> Result<(), Self::Error> {
            reply.accept().await;
            let _ = self.sessions.send(channel).await;
            Ok(())
        }

        async fn channel_open_confirmation(
            &mut self,
            channel: ChannelId,
            _: u32,
            _: u32,
            session: &mut server::Session,
        ) -> Result<(), Self::Error> {
            // Peer window is 0, so this leaves queued pending_data on the opener.
            if !self.queued {
                self.queued = true;
                session.data(channel, Bytes::from_static(b"queued"))?;
                let _ = self.confirmed.send(());
            }
            Ok(())
        }
    }

    struct QueueOnConfirmClient {
        forwarded: mpsc::Sender<ClientOpen>,
        confirmed: mpsc::UnboundedSender<()>,
        queued: bool,
    }

    impl client::Handler for QueueOnConfirmClient {
        type Error = anyhow::Error;

        async fn check_server_key(
            &mut self,
            _: &PublicKeyOrCertificate,
        ) -> Result<bool, Self::Error> {
            Ok(true)
        }

        async fn channel_open_confirmation(
            &mut self,
            channel: ChannelId,
            _: u32,
            _: u32,
            session: &mut client::Session,
        ) -> Result<(), Self::Error> {
            // Peer window is 0, so this leaves queued pending_data on the opener.
            if !self.queued {
                self.queued = true;
                session.data(channel, Bytes::from_static(b"queued"))?;
                let _ = self.confirmed.send(());
            }
            Ok(())
        }

        async fn server_channel_open_forwarded_tcpip(
            &mut self,
            channel: Channel<client::Msg>,
            _: &str,
            _: u32,
            _: &str,
            _: u32,
            reply: client::ChannelOpenHandle,
            _: &mut client::Session,
        ) -> Result<(), Self::Error> {
            self.forwarded.send((channel, reply)).await?;
            Ok(())
        }
    }

    async fn run_direction(client_opens: bool) -> anyhow::Result<()> {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let (incoming_tx, mut incoming_rx) = mpsc::channel(4);
        let (sessions_tx, mut sessions_rx) = mpsc::channel(4);
        let (forwarded_tx, mut forwarded_rx) = mpsc::channel(4);
        let (client_confirmed_tx, mut client_confirmed_rx) = mpsc::unbounded_channel();
        let (server_confirmed_tx, mut server_confirmed_rx) = mpsc::unbounded_channel();
        let (handle_tx, handle_rx) = oneshot::channel();
        let (client_window, server_window) = if client_opens {
            (WINDOW, 0)
        } else {
            (0, WINDOW)
        };

        let task = tokio::spawn(async move {
            let config = Arc::new(server::Config {
                keys: vec![PrivateKey::random(
                    &mut rand::rng(),
                    ssh_key::Algorithm::Ed25519,
                )?],
                window_size: server_window,
                maximum_packet_size: WINDOW,
                channel_buffer_size: 16,
                ..Default::default()
            });
            let session = server::run_stream(
                config,
                server_io,
                QueueOnConfirmServer {
                    incoming: incoming_tx,
                    sessions: sessions_tx,
                    confirmed: server_confirmed_tx,
                    queued: false,
                },
            )
            .await?;
            let _ = handle_tx.send(session.handle());
            session.await
        });
        let mut client = client::connect_stream(
            Arc::new(client::Config {
                window_size: client_window,
                maximum_packet_size: WINDOW,
                channel_buffer_size: 16,
                ..Default::default()
            }),
            client_io,
            QueueOnConfirmClient {
                forwarded: forwarded_tx,
                confirmed: client_confirmed_tx,
                queued: false,
            },
        )
        .await?;
        assert!(client.authenticate_none("user").await?.success());
        let server = handle_rx.await.context("server handle dropped")?;

        if client_opens {
            let mut opening =
                Box::pin(client.channel_open_direct_tcpip("127.0.0.1", 9000, "127.0.0.1", 9001));
            let (mut peer_channel, reply) = tokio::select! {
                result = &mut opening => anyhow::bail!("open completed before confirm: {result:?}"),
                request = incoming_rx.recv() => request.context("server stopped")?,
            };
            reply.accept().await;
            client_confirmed_rx
                .recv()
                .await
                .context("client confirmation callback did not run")?;
            drop(opening);
            assert!(matches!(peer_channel.wait().await, Some(ChannelMsg::Close)));
        } else {
            let mut opening =
                Box::pin(server.channel_open_forwarded_tcpip("127.0.0.1", 9000, "127.0.0.1", 9001));
            let (mut peer_channel, reply) = tokio::select! {
                result = &mut opening => anyhow::bail!("open completed before confirm: {result:?}"),
                request = forwarded_rx.recv() => request.context("client stopped")?,
            };
            reply.accept().await;
            server_confirmed_rx
                .recv()
                .await
                .context("server confirmation callback did not run")?;
            drop(opening);
            assert!(matches!(peer_channel.wait().await, Some(ChannelMsg::Close)));
        }

        // Neither pending_data nor deferred close may wedge the session loop.
        client.send_ping().await?;
        let mut sibling = client.channel_open_session().await?;
        let server_sibling = sessions_rx.recv().await.context("server stopped")?;
        server_sibling.close().await?;
        assert!(matches!(sibling.wait().await, Some(ChannelMsg::Close)));
        drop(sibling);
        drop(server_sibling);
        client.send_ping().await?;
        client.disconnect(Disconnect::ByApplication, "", "").await?;
        task.await??;
        Ok(())
    }

    timeout(BOUND, async {
        run_direction(true).await?;
        run_direction(false).await
    })
    .await
    .context("cancelling a confirmed open with queued pending_data wedged the session")?
}

#[tokio::test]
async fn inbound_data_after_local_close_never_emits_window_adjust() -> anyhow::Result<()> {
    timeout(BOUND, async {
        for extended in [false, true] {
            let (closed_tx, mut closed_rx) = mpsc::unbounded_channel();
            let adjustments = Arc::new(AtomicUsize::new(0));
            let mut connection = Connection::with_probe(
                1,
                WINDOW,
                Some(CloseProbe {
                    closed: closed_tx,
                    adjustments: adjustments.clone(),
                }),
            )
            .await?;
            let (client, _server) = connection.direct_channels().await?;
            client.data_bytes(Bytes::from_static(b"x")).await?;
            closed_rx
                .recv()
                .await
                .context("server never closed locally")?;
            // The server's pending outbound byte defers CHANNEL_CLOSE on the wire.
            // These packets therefore reach an established but locally closed channel.
            let payload = Bytes::from(vec![0x22; (WINDOW / 2 + 1) as usize]);
            if extended {
                client.extended_data_bytes(1, payload.clone()).await?;
            } else {
                client.data_bytes(payload.clone()).await?;
            }
            connection.client.send_ping().await?;
            assert_eq!(adjustments.load(Ordering::SeqCst), 0);
            assert_eq!(
                client.writable_packet_size().await,
                WINDOW as usize - 1 - payload.len(),
                "post-close input replenished the peer's receive window"
            );
            connection.finish().await?;
        }
        Ok(())
    })
    .await
    .context("post-close input advertised a fresh receive window")?
}

#[tokio::test]
async fn async_read_eof_preserves_exit_status_and_close() -> anyhow::Result<()> {
    timeout(BOUND, async {
        let mut connection = Connection::new(WINDOW, WINDOW).await?;
        let (mut client, server) = connection.direct_channels().await?;
        server.data_bytes(Bytes::from_static(ACK)).await?;
        server.eof().await?;
        {
            let mut reader = client.make_reader();
            let mut received = Vec::new();
            reader.read_to_end(&mut received).await?;
            assert_eq!(received, ACK);
            assert_eq!(reader.read(&mut [0u8; 1]).await?, 0);
            // Send these after observing EOF: the receiver must remain open.
            server.exit_status(7).await?;
            server.close().await?;
        }
        assert!(matches!(
            client.wait().await,
            Some(ChannelMsg::ExitStatus { exit_status: 7 })
        ));
        assert!(matches!(client.wait().await, Some(ChannelMsg::Close)));
        connection.finish().await
    })
    .await
    .context("AsyncRead EOF lost the subsequent exit status or close")?
}

async fn check_eof_read_adapters<S, P>(
    mut channel: Channel<S>,
    mut peer: Channel<P>,
    observe_by_wait: bool,
    into_stream: bool,
) -> anyhow::Result<()>
where
    S: From<(ChannelId, ChannelMsg)> + Send + Sync + 'static,
    P: From<(ChannelId, ChannelMsg)> + Send + Sync + 'static,
{
    peer.eof().await?;
    if observe_by_wait {
        assert!(matches!(channel.wait().await, Some(ChannelMsg::Eof)));
    } else {
        channel.make_reader().read_to_end(&mut Vec::new()).await?;
    }
    // The peer remains half-open: no Close can make these reads finish.
    assert_eq!(channel.make_reader().read(&mut [0u8; 1]).await?, 0);
    if into_stream {
        let mut stream = channel.into_stream();
        assert_eq!(stream.read(&mut [0u8; 1]).await?, 0);
    } else {
        let (mut read_half, write_half) = channel.split();
        assert_eq!(read_half.make_reader().read(&mut [0u8; 1]).await?, 0);
        write_half.close().await?;
    }
    assert!(matches!(peer.wait().await, Some(ChannelMsg::Close)));
    Ok(())
}

#[tokio::test]
async fn eof_survives_channel_read_adapter_changes() -> anyhow::Result<()> {
    timeout(BOUND, async {
        let mut connection = Connection::new(WINDOW, WINDOW).await?;
        for observe_by_wait in [false, true] {
            for into_stream in [false, true] {
                let (client, server) = connection.direct_channels().await?;
                check_eof_read_adapters(client, server, observe_by_wait, into_stream).await?;
                let (client, server) = connection.direct_channels().await?;
                check_eof_read_adapters(server, client, observe_by_wait, into_stream).await?;
            }
        }
        connection.finish().await
    })
    .await
    .context("a recreated channel reader forgot the half-open peer's EOF")?
}

#[tokio::test]
async fn recreated_reader_preserves_post_eof_exit_status_and_close() -> anyhow::Result<()> {
    timeout(BOUND, async {
        let mut connection = Connection::new(WINDOW, WINDOW).await?;
        for observe_by_wait in [false, true] {
            let (mut client, server) = connection.direct_channels().await?;
            server.eof().await?;
            if observe_by_wait {
                assert!(matches!(client.wait().await, Some(ChannelMsg::Eof)));
            } else {
                client.make_reader().read_to_end(&mut Vec::new()).await?;
            }
            server.exit_status(7).await?;
            server.close().await?;
            assert_eq!(client.make_reader().read(&mut [0u8; 1]).await?, 0);
            assert!(matches!(
                client.wait().await,
                Some(ChannelMsg::ExitStatus { exit_status: 7 })
            ));
            assert!(matches!(client.wait().await, Some(ChannelMsg::Close)));
        }
        connection.finish().await
    })
    .await
    .context("a recreated reader consumed post-EOF exit status or close")?
}

#[tokio::test]
async fn channel_stream_eof_with_buffer_size_one_does_not_block_session() -> anyhow::Result<()> {
    timeout(BOUND, async {
        let mut connection = Connection::with_options(WINDOW, WINDOW, 1, None).await?;
        let (client, server) = connection.direct_channels().await?;
        let mut stream = client.into_stream();
        server.eof().await?;
        let mut data = Vec::new();
        stream.read_to_end(&mut data).await?;
        assert!(data.is_empty());

        // Keep `stream` alive after EOF while the peer sends ExitStatus and Close.
        server.exit_status(0).await?;
        server.close().await?;
        assert_eq!(stream.read(&mut [0u8; 1]).await?, 0);

        // Prove the shared SSH session event loop is still responsive.
        connection.client.send_ping().await?;
        let (mut sibling, server_sibling) = connection.direct_channels().await?;
        server_sibling.data_bytes(ACK).await?;
        server_sibling.eof().await?;
        let mut ack = Vec::new();
        sibling.make_reader().read_to_end(&mut ack).await?;
        assert_eq!(ack, ACK);

        drop(stream);
        connection.finish().await
    })
    .await
    .context("ChannelStream EOF left inbound queue open and blocked the session loop")?
}

#[tokio::test]
async fn into_stream_after_observed_eof_with_buffer_size_one_does_not_block_session()
-> anyhow::Result<()> {
    timeout(BOUND, async {
        let mut connection = Connection::with_options(WINDOW, WINDOW, 1, None).await?;
        for observe_by_wait in [false, true] {
            for poll_stream in [false, true] {
                let (mut client, server) = connection.direct_channels().await?;
                server.eof().await?;
                if observe_by_wait {
                    assert!(matches!(client.wait().await, Some(ChannelMsg::Eof)));
                } else {
                    client.make_reader().read_to_end(&mut Vec::new()).await?;
                }

                let mut stream = client.into_stream();
                if poll_stream {
                    assert_eq!(stream.read(&mut [0u8; 1]).await?, 0);
                }

                // Keep `stream` alive after EOF while the peer sends ExitStatus and Close.
                server.exit_status(0).await?;
                server.close().await?;

                // Prove the shared SSH session event loop is still responsive.
                connection.client.send_ping().await?;
                let (mut sibling, server_sibling) = connection.direct_channels().await?;
                server_sibling.data_bytes(ACK).await?;
                server_sibling.eof().await?;
                let mut ack = Vec::new();
                sibling.make_reader().read_to_end(&mut ack).await?;
                assert_eq!(ack, ACK);

                drop(stream);
            }
        }
        connection.finish().await
    })
    .await
    .context("into_stream after observed EOF left inbound queue open and blocked the session")?
}

struct CloseProbe {
    closed: mpsc::UnboundedSender<()>,
    adjustments: Arc<AtomicUsize>,
}

struct Server {
    incoming: mpsc::Sender<ServerOpen>,
    confirmed: mpsc::UnboundedSender<()>,
    probe: Option<CloseProbe>,
}

impl server::Handler for Server {
    type Error = anyhow::Error;

    async fn auth_none(&mut self, _: &str) -> Result<Auth, Self::Error> {
        Ok(Auth::Accept)
    }

    async fn channel_open_direct_tcpip(
        &mut self,
        channel: Channel<server::Msg>,
        _: &str,
        _: u32,
        _: &str,
        _: u32,
        reply: server::ChannelOpenHandle,
        _: &mut server::Session,
    ) -> Result<(), Self::Error> {
        self.incoming.send((channel, reply)).await?;
        Ok(())
    }

    async fn channel_open_session(
        &mut self,
        mut channel: Channel<server::Msg>,
        reply: server::ChannelOpenHandle,
        _: &mut server::Session,
    ) -> Result<(), Self::Error> {
        reply.accept().await;
        tokio::spawn(async move {
            let mut received = Vec::new();
            channel.make_reader().read_to_end(&mut received).await?;
            channel.data_bytes(received).await?;
            channel.eof().await?;
            Ok::<_, anyhow::Error>(())
        });
        Ok(())
    }

    async fn channel_open_confirmation(
        &mut self,
        _: ChannelId,
        _: u32,
        _: u32,
        _: &mut server::Session,
    ) -> Result<(), Self::Error> {
        let _ = self.confirmed.send(());
        Ok(())
    }

    async fn data(
        &mut self,
        channel: ChannelId,
        _: &[u8],
        session: &mut server::Session,
    ) -> Result<(), Self::Error> {
        if let Some(probe) = &self.probe {
            // With a one-byte peer window this leaves one byte pending, deferring wire close.
            session.data(channel, Bytes::from_static(b"xx"))?;
            session.close(channel)?;
            let _ = probe.closed.send(());
        }
        Ok(())
    }

    fn adjust_window(&mut self, _: ChannelId, current: u32) -> u32 {
        if let Some(probe) = &self.probe {
            probe.adjustments.fetch_add(1, Ordering::SeqCst);
        }
        current
    }
}

struct Client {
    forwarded: mpsc::Sender<ClientOpen>,
    confirmed: mpsc::UnboundedSender<()>,
}

impl client::Handler for Client {
    type Error = anyhow::Error;

    async fn check_server_key(&mut self, _: &PublicKeyOrCertificate) -> Result<bool, Self::Error> {
        Ok(true)
    }

    async fn channel_open_confirmation(
        &mut self,
        _: ChannelId,
        _: u32,
        _: u32,
        _: &mut client::Session,
    ) -> Result<(), Self::Error> {
        let _ = self.confirmed.send(());
        Ok(())
    }

    async fn server_channel_open_forwarded_tcpip(
        &mut self,
        channel: Channel<client::Msg>,
        _: &str,
        _: u32,
        _: &str,
        _: u32,
        reply: client::ChannelOpenHandle,
        _: &mut client::Session,
    ) -> Result<(), Self::Error> {
        self.forwarded.send((channel, reply)).await?;
        Ok(())
    }
}

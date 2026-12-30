use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use russh::keys::{PrivateKey, PublicKeyOrCertificate};
use russh::{client, server};
use tokio::io::{AsyncRead, AsyncWrite, DuplexStream, ReadBuf};
use tokio::time::{sleep, timeout};

const KEEPALIVE_INTERVAL: Duration = Duration::from_millis(50);
const TEST_TIMEOUT: Duration = Duration::from_secs(5);

struct AcceptTestServerKey;

impl client::Handler for AcceptTestServerKey {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        _server_public_key: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        Ok(true)
    }
}

struct TestServer;

impl server::Handler for TestServer {
    type Error = russh::Error;

    async fn auth_keyboard_interactive(
        &mut self,
        _user: &str,
        _submethods: &str,
        response: Option<server::Response<'_>>,
    ) -> Result<server::Auth, Self::Error> {
        match response {
            None => Ok(server::Auth::Partial {
                name: "".into(),
                instructions: "".into(),
                prompts: vec![("Code: ".into(), false)].into(),
            }),
            Some(mut response) => {
                if response.next().as_deref() == Some(b"123456") {
                    Ok(server::Auth::Accept)
                } else {
                    Ok(server::Auth::reject())
                }
            }
        }
    }
}

/// Counts how many times a session polls its stream for reading and how many
/// writes it makes. The session loop polls the pending read when it wakes up,
/// so a loop that never sleeps shows as a very large number of reads.
struct CountingStream {
    inner: DuplexStream,
    reads: Arc<AtomicUsize>,
    writes: Arc<AtomicUsize>,
    discard_writes: Arc<AtomicBool>,
}

impl AsyncRead for CountingStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        self.reads.fetch_add(1, Ordering::Relaxed);
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for CountingStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        if self.discard_writes.load(Ordering::Relaxed) {
            return Poll::Ready(Ok(buf.len()));
        }
        let result = Pin::new(&mut self.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(_)) = result {
            self.writes.fetch_add(1, Ordering::Relaxed);
        }
        result
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

struct TestConnection {
    client: client::Handle<AcceptTestServerKey>,
    client_reads: Arc<AtomicUsize>,
    client_writes: Arc<AtomicUsize>,
    server_reads: Arc<AtomicUsize>,
    discard_client_writes: Arc<AtomicBool>,
    server: tokio::task::JoinHandle<Result<(), russh::Error>>,
}

/// Completes key exchange over an in-memory stream and leaves the client unauthenticated.
async fn connect_unauthenticated(
    client_config: client::Config,
    mut server_config: server::Config,
) -> TestConnection {
    server_config.keys.push(
        PrivateKey::random(&mut rand::rng(), russh::keys::ssh_key::Algorithm::Ed25519).unwrap(),
    );
    let server_config = Arc::new(server_config);

    let (client_stream, server_stream) = tokio::io::duplex(64 * 1024);
    let server_reads = Arc::new(AtomicUsize::new(0));
    let stream = CountingStream {
        inner: server_stream,
        reads: server_reads.clone(),
        writes: Arc::default(),
        discard_writes: Arc::default(),
    };
    let server = tokio::spawn(async move {
        let running = server::run_stream(server_config, stream, TestServer)
            .await
            .unwrap();
        running.await
    });

    let client_reads = Arc::new(AtomicUsize::new(0));
    let client_writes = Arc::new(AtomicUsize::new(0));
    let discard_client_writes = Arc::new(AtomicBool::new(false));
    let stream = CountingStream {
        inner: client_stream,
        reads: client_reads.clone(),
        writes: client_writes.clone(),
        discard_writes: discard_client_writes.clone(),
    };
    let client = timeout(
        TEST_TIMEOUT,
        client::connect_stream(Arc::new(client_config), stream, AcceptTestServerKey),
    )
    .await
    .expect("key exchange timed out")
    .unwrap();
    TestConnection {
        client,
        client_reads,
        client_writes,
        server_reads,
        discard_client_writes,
        server,
    }
}

/// Waits until `counter` has grown by `count`.
async fn wait_for(counter: &AtomicUsize, count: usize) {
    let before = counter.load(Ordering::Relaxed);
    while counter.load(Ordering::Relaxed) - before < count {
        sleep(Duration::from_millis(10)).await;
    }
}

async fn authenticate_keyboard_interactive(
    client: &mut client::Handle<AcceptTestServerKey>,
    server_reads: &AtomicUsize,
    read_polls_before_answer: usize,
) {
    timeout(TEST_TIMEOUT, async {
        let prompt = client
            .authenticate_keyboard_interactive_start("alice", None::<String>)
            .await
            .unwrap();
        assert!(
            matches!(
                prompt,
                client::KeyboardInteractiveAuthResponse::InfoRequest { .. }
            ),
            "expected a keyboard-interactive prompt, got {prompt:?}"
        );

        // While the client is silent, the keepalive timer is what wakes the server.
        wait_for(server_reads, read_polls_before_answer).await;
        let result = client
            .authenticate_keyboard_interactive_respond(vec!["123456".into()])
            .await;
        assert!(
            matches!(result, Ok(client::KeyboardInteractiveAuthResponse::Success)),
            "expected keyboard-interactive authentication to succeed, got {result:?}"
        );
    })
    .await
    .expect("keyboard-interactive authentication timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn server_keepalives_allow_a_delayed_keyboard_interactive_answer() {
    let mut config = server::Config::default();
    config.keepalive_interval = Some(KEEPALIVE_INTERVAL);
    let mut connection = connect_unauthenticated(client::Config::default(), config).await;

    authenticate_keyboard_interactive(&mut connection.client, &connection.server_reads, 5).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn server_keepalive_max_applies_after_authentication() {
    let mut config = server::Config::default();
    config.keepalive_interval = Some(KEEPALIVE_INTERVAL);
    config.keepalive_max = 5;
    let mut connection = connect_unauthenticated(client::Config::default(), config).await;
    authenticate_keyboard_interactive(&mut connection.client, &connection.server_reads, 0).await;

    // The signed-in client only writes to answer a keepalive, so more writes
    // than `keepalive_max` show that keepalives are sent, answered and counted.
    timeout(TEST_TIMEOUT, wait_for(&connection.client_writes, 8))
        .await
        .expect("the client did not answer eight keepalives");
    assert!(!connection.server.is_finished());

    // Make the authenticated client stop replying while leaving the stream open.
    connection
        .discard_client_writes
        .store(true, Ordering::Relaxed);
    let result = timeout(TEST_TIMEOUT, connection.server)
        .await
        .expect("server did not enforce keepalive_max")
        .unwrap();
    assert!(
        matches!(result, Err(russh::Error::KeepaliveTimeout)),
        "unexpected server result: {result:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn server_inactivity_timeout_applies_without_spinning_before_authentication() {
    let mut config = server::Config::default();
    config.keepalive_interval = Some(KEEPALIVE_INTERVAL);
    config.keepalive_max = 2;
    config.inactivity_timeout = Some(KEEPALIVE_INTERVAL * 12);
    let connection = connect_unauthenticated(client::Config::default(), config).await;

    let before = connection.server_reads.load(Ordering::Relaxed);
    let result = timeout(TEST_TIMEOUT, connection.server)
        .await
        .expect("server did not enforce inactivity_timeout")
        .unwrap();
    assert!(
        matches!(result, Err(russh::Error::InactivityTimeout)),
        "unexpected server result: {result:?}"
    );
    let polls = connection.server_reads.load(Ordering::Relaxed) - before;
    assert!(
        polls < 100,
        "server loop polled its stream {polls} times before authentication"
    );
}

/// While the client waits before authenticating (e.g. for the user to type a
/// password), an elapsed keepalive timer must be re-armed rather than left
/// expired, or the session loop wakes up continuously and burns a CPU core.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn keepalive_timer_does_not_spin_before_authentication() {
    let _ = env_logger::try_init();

    let mut client_config = client::Config::default();
    client_config.keepalive_interval = Some(KEEPALIVE_INTERVAL);
    let mut server_config = server::Config::default();
    server_config.inactivity_timeout = None;
    let TestConnection {
        client,
        client_reads: reads,
        server,
        ..
    } = connect_unauthenticated(client_config, server_config).await;

    // Key exchange is done but the client has not authenticated, so no
    // keepalives are sent. Let the timer elapse about ten times.
    let before = reads.load(Ordering::Relaxed);
    sleep(KEEPALIVE_INTERVAL * 10).await;
    let polls = reads.load(Ordering::Relaxed) - before;

    // A re-armed timer wakes the loop about once per interval; an expired one
    // wakes it as fast as the runtime can poll it.
    assert!(
        polls < 100,
        "session loop polled the stream {polls} times in {:?} before authentication",
        KEEPALIVE_INTERVAL * 10
    );

    drop(client);
    server.abort();
}

/// Elapsed keepalive timers are not activity: an idle client that has not
/// authenticated still hits its inactivity timeout.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn inactivity_timeout_applies_before_authentication() {
    let _ = env_logger::try_init();

    let mut client_config = client::Config::default();
    client_config.keepalive_interval = Some(KEEPALIVE_INTERVAL);
    client_config.inactivity_timeout = Some(Duration::from_millis(300));
    let mut server_config = server::Config::default();
    server_config.inactivity_timeout = None;
    let TestConnection { client, server, .. } =
        connect_unauthenticated(client_config, server_config).await;

    let result = timeout(TEST_TIMEOUT, client)
        .await
        .expect("session did not end within 5s despite a 300ms inactivity timeout");
    assert!(
        matches!(result, Err(russh::Error::InactivityTimeout)),
        "unexpected session result: {result:?}"
    );

    server.abort();
}

//! Lives in its own test binary because it lowers `RLIMIT_NOFILE` for the
//! whole process.
#![cfg(unix)]

use std::fs::File;
use std::sync::Arc;
use std::time::Duration;

use russh::keys::PrivateKey;
use russh::server::{self, Server as _};
use tokio::io::AsyncReadExt;
use tokio::net::{TcpListener, TcpStream};

struct TestServer;

impl server::Handler for TestServer {
    type Error = russh::Error;
    type Data = ();
}

impl server::Server for TestServer {
    type Handler = Self;

    fn new_client(&mut self, _: Option<std::net::SocketAddr>) -> Self {
        TestServer
    }
}

/// Running out of file descriptors makes `accept()` fail, but the server must
/// keep listening and serve connections again once descriptors are free.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn server_survives_fd_exhaustion() {
    let _ = env_logger::try_init();

    let mut config = server::Config::default();
    config.keys.push(
        PrivateKey::random(&mut rand::rng(), russh::keys::ssh_key::Algorithm::Ed25519).unwrap(),
    );
    let config = Arc::new(config);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move { TestServer.run_on_socket(config, &listener).await });

    // Bound the number of descriptors the loop below has to open.
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `limit` is a valid rlimit for both calls.
    unsafe {
        assert_eq!(libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit), 0);
        limit.rlim_cur = limit.rlim_cur.min(256);
        assert_eq!(libc::setrlimit(libc::RLIMIT_NOFILE, &limit), 0);
    }

    // Use up every descriptor, then free exactly one for the client socket,
    // so that the server has none left to accept the connection with.
    let mut hogs = Vec::new();
    while let Ok(f) = File::open("/dev/null") {
        hogs.push(f);
    }
    hogs.pop();
    let starved = TcpStream::connect(addr).await.unwrap();

    // Let accept() fail a few times.
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(!server.is_finished(), "server stopped on an accept() error");

    // Whether the starved connection survives is up to the OS (macOS closes
    // it), so check with a fresh one.
    drop(starved);
    drop(hogs);
    let mut client = TcpStream::connect(addr).await.unwrap();

    let mut banner = [0u8; 8];
    tokio::time::timeout(Duration::from_secs(5), client.read_exact(&mut banner))
        .await
        .expect("no banner after descriptors were freed")
        .unwrap();
    assert_eq!(&banner, b"SSH-2.0-");

    server.abort();
}

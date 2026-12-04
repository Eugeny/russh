//! `ssh-mldsa44-ed25519` and `ssh-mldsa87-p384` host and user keys.
#![cfg(all(
    not(target_arch = "wasm32"),
    any(feature = "mldsa44-ed25519", feature = "mldsa87-p384")
))]

use std::sync::{Arc, Mutex};

use russh::keys::ssh_key::{Algorithm, PrivateKey, PublicKey};
use russh::keys::{PrivateKeyWithHashAlg, PublicKeyOrCertificate};
use russh::server::{Auth, Msg, Session, VerifiedPublicKey};
use russh::{Channel, ChannelId, client, server};
use tokio::net::TcpListener;

#[derive(Clone, Default)]
struct TestServer {
    verified_user_keys: Arc<Mutex<Vec<(PublicKey, Algorithm)>>>,
}

impl server::Handler for TestServer {
    type Error = russh::Error;

    async fn auth_publickey(
        &mut self,
        _user: &str,
        key: VerifiedPublicKey<'_>,
    ) -> Result<Auth, Self::Error> {
        self.verified_user_keys
            .lock()
            .unwrap()
            .push((key.public_key.clone(), key.algorithm.clone()));
        Ok(Auth::Accept)
    }

    async fn channel_open_session(
        &mut self,
        _channel: Channel<Msg>,
        reply: server::ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        reply.accept().await;
        Ok(())
    }

    async fn exec_request(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        session.channel_success(channel)?;
        session.data(channel, data.to_vec())?;
        session.exit_status_request(channel, 0)?;
        session.eof(channel)?;
        session.close(channel)
    }
}

/// Serves one connection on a fresh port with `host_key` as the only host key.
async fn serve(host_key: PrivateKey, server: TestServer) -> std::net::SocketAddr {
    let mut config = server::Config::default();
    config.keys.push(host_key);
    let config = Arc::new(config);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (socket, _) = listener.accept().await.unwrap();
        let _ = server::run_stream(config, socket, server).await;
    });
    addr
}

struct TestClient {
    expected_host_key: PublicKey,
}

impl client::Handler for TestClient {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        server_public_key: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        Ok(matches!(
            server_public_key,
            PublicKeyOrCertificate::PublicKey { key, .. } if *key == self.expected_host_key
        ))
    }
}

async fn host_and_user_key_session(algorithm: Algorithm) {
    let _ = env_logger::try_init();

    let host_key = PrivateKey::random(&mut rand::rng(), algorithm.clone()).unwrap();
    let user_key = PrivateKey::random(&mut rand::rng(), algorithm.clone()).unwrap();
    let server = TestServer::default();
    let addr = serve(host_key.clone(), server.clone()).await;

    let client = TestClient {
        expected_host_key: host_key.public_key().clone(),
    };
    let mut session = client::connect(Arc::new(client::Config::default()), addr, client)
        .await
        .unwrap();

    let auth = session
        .authenticate_publickey(
            "user",
            PrivateKeyWithHashAlg::new(Arc::new(user_key.clone()), None),
        )
        .await
        .unwrap();
    assert!(auth.success());
    assert_eq!(
        *server.verified_user_keys.lock().unwrap(),
        [(user_key.public_key().clone(), algorithm)]
    );

    session
        .disconnect(russh::Disconnect::ByApplication, "", "")
        .await
        .unwrap();
}

#[cfg(feature = "mldsa44-ed25519")]
#[tokio::test]
async fn mldsa44_ed25519_host_and_user_key() {
    host_and_user_key_session(Algorithm::MlDsa44Ed25519).await;
}

#[cfg(feature = "mldsa87-p384")]
#[tokio::test]
async fn mldsa87_p384_host_and_user_key() {
    host_and_user_key_session(Algorithm::MlDsa87P384).await;
}

/// The OpenSSH client verifies the russh host key against `known_hosts` and
/// authenticates with an ML-DSA user key.
#[cfg(all(unix, feature = "mldsa44-ed25519"))]
#[tokio::test]
async fn openssh_client_uses_mldsa44_ed25519_keys() {
    use std::os::unix::fs::PermissionsExt;

    use russh::keys::ssh_key::LineEnding;
    use tokio::process::Command;

    const ALGORITHM: &str = "ssh-mldsa44-ed25519";

    let _ = env_logger::try_init();

    let supported = Command::new("ssh").args(["-Q", "key"]).output().await;
    if !supported.is_ok_and(|out| {
        String::from_utf8_lossy(&out.stdout)
            .lines()
            .any(|l| l == ALGORITHM)
    }) {
        eprintln!("skipped: `ssh -Q key` does not list {ALGORITHM}");
        return;
    }

    let host_key = PrivateKey::random(&mut rand::rng(), Algorithm::MlDsa44Ed25519).unwrap();
    let user_key = PrivateKey::random(&mut rand::rng(), Algorithm::MlDsa44Ed25519).unwrap();
    let server = TestServer::default();
    let addr = serve(host_key.clone(), server.clone()).await;

    let dir = tempfile::tempdir().unwrap();
    let identity = dir.path().join("id_mldsa44_ed25519");
    std::fs::write(&identity, user_key.to_openssh(LineEnding::LF).unwrap()).unwrap();
    std::fs::set_permissions(&identity, std::fs::Permissions::from_mode(0o600)).unwrap();
    let known_hosts = dir.path().join("known_hosts");
    std::fs::write(
        &known_hosts,
        format!(
            "[127.0.0.1]:{} {}\n",
            addr.port(),
            host_key.public_key().to_openssh().unwrap()
        ),
    )
    .unwrap();

    let output = tokio::time::timeout(
        std::time::Duration::from_secs(30),
        Command::new("ssh")
            .arg("-F")
            .arg("/dev/null")
            .arg("-i")
            .arg(&identity)
            .arg("-o")
            .arg(format!("UserKnownHostsFile={}", known_hosts.display()))
            .args([
                "-o",
                "GlobalKnownHostsFile=/dev/null",
                "-o",
                "StrictHostKeyChecking=yes",
                "-o",
                "UpdateHostKeys=no",
                "-o",
                "BatchMode=yes",
                "-o",
                "IdentitiesOnly=yes",
                "-o",
            ])
            .arg(format!("HostKeyAlgorithms={ALGORITHM}"))
            .arg("-o")
            .arg(format!("PubkeyAcceptedAlgorithms={ALGORITHM}"))
            .arg("-p")
            .arg(addr.port().to_string())
            .arg("user@127.0.0.1")
            .arg("hello from openssh")
            .kill_on_drop(true)
            .output(),
    )
    .await
    .unwrap()
    .unwrap();

    assert!(
        output.status.success(),
        "ssh failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(output.stdout, b"hello from openssh");
    assert_eq!(
        *server.verified_user_keys.lock().unwrap(),
        [(user_key.public_key().clone(), Algorithm::MlDsa44Ed25519)]
    );
}

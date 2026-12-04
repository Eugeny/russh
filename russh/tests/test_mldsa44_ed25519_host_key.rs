#![cfg(unix)]

use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use russh::{Channel, ChannelId, server};
use tokio::net::TcpListener;
use tokio::process::Command;
use tokio::time::timeout;

#[tokio::test]
#[ignore = "requires OpenSSH with ssh-mldsa44-ed25519 support (e.g. 10.6p2)"]
async fn openssh_hybrid_host_key_and_ed25519_fallback() {
    let dir = tempfile::tempdir().unwrap();
    let mut config = server::Config::default();
    for kind in ["mldsa44-ed25519", "ed25519"] {
        let path = dir.path().join(kind);
        let output = Command::new("ssh-keygen")
            .args(["-q", "-t", kind, "-N", "", "-f"])
            .arg(&path)
            .output()
            .await
            .unwrap();
        assert!(output.status.success(), "{:?}", output);
        config
            .keys
            .push(russh::keys::load_secret_key(path, None).unwrap());
    }
    let config = Arc::new(config);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port().to_string();
    let known_hosts = dir.path().join("known_hosts");

    for kind in ["mldsa44-ed25519", "ed25519"] {
        let public_key = std::fs::read_to_string(dir.path().join(format!("{kind}.pub"))).unwrap();
        // Pin exactly one key at a time, not merely any key from the dual-key server.
        std::fs::write(&known_hosts, format!("[127.0.0.1]:{port} {public_key}")).unwrap();
        let config = Arc::clone(&config);
        let exchange = async {
            let (socket, _) = listener.accept().await.unwrap();
            server::run_stream(config, socket, TestServer)
                .await
                .unwrap()
                .await
                .unwrap();
        };
        let mut ssh = Command::new("ssh");
        ssh.env("LC_ALL", "C")
            .stdin(Stdio::null())
            .kill_on_drop(true)
            .args([
                "-vv",
                "-F",
                "/dev/null",
                "-T",
                "-p",
                &port,
                "-o",
                "BatchMode=yes",
                "-o",
                "StrictHostKeyChecking=yes",
                "-o",
                "GlobalKnownHostsFile=none",
                "-o",
                "UpdateHostKeys=no",
                "-o",
                "PreferredAuthentications=none",
                "-o",
                &format!("HostKeyAlgorithms=ssh-{kind}"),
                "-o",
                &format!("UserKnownHostsFile={}", known_hosts.display()),
                "test@127.0.0.1",
                "ignored",
            ]);
        let (_, output) = timeout(Duration::from_secs(10), async {
            tokio::join!(exchange, ssh.output())
        })
        .await
        .unwrap();
        let output = output.unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "ssh-{kind}: {stderr}");
        assert!(
            stderr
                .lines()
                .any(|line| line == format!("debug1: kex: host key algorithm: ssh-{kind}")),
            "{stderr}"
        );
        // OpenSSH resets packet sequence numbers on NEWKEYS only in strict KEX.
        assert!(stderr.contains("resetting send seqnr"), "{stderr}");
        assert!(stderr.contains("resetting read seqnr"), "{stderr}");
    }
}

struct TestServer;

impl server::Handler for TestServer {
    type Error = russh::Error;

    async fn auth_none(&mut self, _: &str) -> Result<server::Auth, Self::Error> {
        Ok(server::Auth::Accept)
    }

    async fn channel_open_session(
        &mut self,
        _: Channel<server::Msg>,
        reply: server::ChannelOpenHandle,
        _: &mut server::Session,
    ) -> Result<(), Self::Error> {
        reply.accept().await;
        Ok(())
    }

    async fn exec_request(
        &mut self,
        channel: ChannelId,
        _: &[u8],
        session: &mut server::Session,
    ) -> Result<(), Self::Error> {
        session.channel_success(channel)?;
        session.exit_status_request(channel, 0)?;
        session.close(channel)
    }
}

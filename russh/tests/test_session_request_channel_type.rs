//! Session requests such as `exec` are only dispatched on `session` channels

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use russh::keys::{PrivateKey, PublicKeyOrCertificate, ssh_key};
use russh::{Channel, ChannelId, ChannelMsg, client, server};

struct Client;

impl client::Handler for Client {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        _key: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        Ok(true)
    }
}

struct Server {
    execs: Arc<AtomicUsize>,
    channels: Vec<Channel<server::Msg>>,
}

impl server::Handler for Server {
    type Error = russh::Error;
    type Data = ();

    async fn auth_none(&mut self, _user: &str) -> Result<server::Auth, Self::Error> {
        Ok(server::Auth::Accept)
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<server::Msg>,
        reply: server::ChannelOpenHandle,
        _session: &mut server::Session,
    ) -> Result<(), Self::Error> {
        reply.accept().await;
        self.channels.push(channel);
        Ok(())
    }

    async fn channel_open_direct_tcpip(
        &mut self,
        channel: Channel<server::Msg>,
        _host_to_connect: &str,
        _port_to_connect: u32,
        _originator_address: &str,
        _originator_port: u32,
        reply: server::ChannelOpenHandle,
        _session: &mut server::Session,
    ) -> Result<(), Self::Error> {
        reply.accept().await;
        self.channels.push(channel);
        Ok(())
    }

    async fn exec_request(
        &mut self,
        channel: ChannelId,
        _data: &[u8],
        session: &mut server::Session,
    ) -> Result<(), Self::Error> {
        self.execs.fetch_add(1, Ordering::SeqCst);
        session.channel_success(channel)
    }
}

async fn exec_succeeds(mut channel: Channel<client::Msg>) -> bool {
    channel.exec(true, "id").await.unwrap();
    tokio::time::timeout(Duration::from_secs(5), async move {
        loop {
            match channel.wait().await {
                Some(ChannelMsg::Success) => return true,
                Some(ChannelMsg::Failure) => return false,
                Some(_) => continue,
                None => panic!("channel closed without a reply"),
            }
        }
    })
    .await
    .expect("no reply to exec")
}

#[tokio::test]
async fn exec_is_only_dispatched_on_session_channels() {
    let mut config = server::Config::default();
    config
        .keys
        .push(PrivateKey::random(&mut rand::rng(), ssh_key::Algorithm::Ed25519).unwrap());
    let config = Arc::new(config);

    let execs = Arc::new(AtomicUsize::new(0));
    let handler = Server {
        execs: execs.clone(),
        channels: Vec::new(),
    };

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (socket, _) = listener.accept().await.unwrap();
        let session = server::run_stream(config, socket, handler).await.unwrap();
        let _ = session.await;
    });

    let mut handle = client::connect(Arc::new(client::Config::default()), addr, Client)
        .await
        .unwrap();
    assert!(handle.authenticate_none("user").await.unwrap().success());

    let tcpip = handle
        .channel_open_direct_tcpip("127.0.0.1", 80, "127.0.0.1", 40000)
        .await
        .unwrap();
    assert!(
        !exec_succeeds(tcpip).await,
        "exec on a direct-tcpip channel was not refused"
    );
    assert_eq!(
        execs.load(Ordering::SeqCst),
        0,
        "exec_request was called for a direct-tcpip channel"
    );

    let session = handle.channel_open_session().await.unwrap();
    assert!(exec_succeeds(session).await);
    assert_eq!(execs.load(Ordering::SeqCst), 1);
}

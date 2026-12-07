use std::collections::HashMap;
use std::marker::Sync;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use byteorder::{BigEndian, ByteOrder};
use bytes::Bytes;
use futures::future::Future;
use futures::stream::{Stream, StreamExt};
use ssh_encoding::{Decode, Decoder, Encode, Reader};
use ssh_key::{HashAlg, PrivateKey};
use subtle::ConstantTimeEq;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use {std, tokio};

use super::{Constraint, msg};
use crate::CryptoVec;
use crate::helpers::{EncodedExt, sign_with_hash_alg};
use crate::keys::Error;
use crate::keys::key::PrivateKeyWithHashAlg;

const MAX_AGENT_FRAME_LEN: usize = 256 * 1024;

#[derive(Clone)]
#[allow(clippy::type_complexity)]
struct KeyStore(Arc<RwLock<HashMap<Vec<u8>, (Arc<PrivateKey>, Option<Instant>, Vec<Constraint>)>>>);

impl KeyStore {
    fn purge_expired(&self) {
        if let Ok(mut keys) = self.0.write() {
            let now = Instant::now();
            keys.retain(|_, (_, expiry, _)| expiry.is_none_or(|expiry| expiry > now));
        }
    }
}

/// The lock password (empty when unlocked), and the number of consecutive
/// failed unlock attempts
#[derive(Clone, Default)]
struct Lock(Arc<RwLock<CryptoVec>>, Arc<tokio::sync::Mutex<u32>>);

#[allow(missing_docs)]
#[derive(Debug)]
pub enum ServerError<E> {
    E(E),
    Error(Error),
}

pub enum MessageType {
    RequestKeys,
    AddKeys,
    RemoveKeys,
    RemoveAllKeys,
    Sign,
    Lock,
    Unlock,
}

pub trait Agent: Clone + Send + 'static {
    fn confirm(
        self,
        _pk: Arc<PrivateKey>,
    ) -> Box<dyn Future<Output = (Self, bool)> + Unpin + Send> {
        Box::new(futures::future::ready((self, true)))
    }

    fn confirm_request(&self, _msg: MessageType) -> impl Future<Output = bool> + Send {
        async { true }
    }
}

pub async fn serve<S, L, A>(mut listener: L, agent: A) -> Result<(), Error>
where
    S: AsyncRead + AsyncWrite + Send + Sync + Unpin + 'static,
    L: Stream<Item = tokio::io::Result<S>> + Unpin,
    A: Agent + Send + Sync + 'static,
{
    let keys = KeyStore(Arc::new(RwLock::new(HashMap::new())));
    let lock = Lock::default();
    while let Some(Ok(stream)) = listener.next().await {
        russh_util::runtime::spawn(
            (Connection {
                lock: lock.clone(),
                keys: keys.clone(),
                agent: Some(agent.clone()),
                s: stream,
                buf: Vec::new(),
            })
            .run(),
        );
    }
    Ok(())
}

impl Agent for () {
    fn confirm(self, _: Arc<PrivateKey>) -> Box<dyn Future<Output = (Self, bool)> + Unpin + Send> {
        Box::new(futures::future::ready((self, true)))
    }
}

struct Connection<S: AsyncRead + AsyncWrite + Send + 'static, A: Agent> {
    lock: Lock,
    keys: KeyStore,
    agent: Option<A>,
    s: S,
    buf: Vec<u8>,
}

impl<S: AsyncRead + AsyncWrite + Send + Unpin + 'static, A: Agent + Send + Sync + 'static>
    Connection<S, A>
{
    async fn read_frame(&mut self) -> Result<(), Error> {
        self.buf.clear();
        self.buf.resize(4, 0);
        self.s.read_exact(&mut self.buf).await?;

        let len = BigEndian::read_u32(&self.buf) as usize;
        if len > MAX_AGENT_FRAME_LEN {
            return Err(Error::AgentProtocolError);
        }

        self.buf.clear();
        self.buf.resize(len, 0);
        self.s.read_exact(&mut self.buf).await?;
        Ok(())
    }

    async fn run(mut self) -> Result<(), Error> {
        let mut writebuf = Vec::new();
        loop {
            self.read_frame().await?;
            // respond
            writebuf.clear();
            self.respond(&mut writebuf).await?;
            self.s.write_all(&writebuf).await?;
            self.s.flush().await?
        }
    }

    async fn respond(&mut self, writebuf: &mut Vec<u8>) -> Result<(), Error> {
        self.keys.purge_expired();
        let is_locked = {
            if let Ok(password) = self.lock.0.read() {
                !password.is_empty()
            } else {
                true
            }
        };
        writebuf.extend_from_slice(&[0, 0, 0, 0]);
        let agentref = self.agent.as_ref().ok_or(Error::AgentFailure)?;

        match self.buf.split_first() {
            Some((&11, _))
                if !is_locked && agentref.confirm_request(MessageType::RequestKeys).await =>
            {
                // request identities
                if let Ok(keys) = self.keys.0.read() {
                    msg::IDENTITIES_ANSWER.encode(writebuf)?;
                    (keys.len() as u32).encode(writebuf)?;
                    for (k, _) in keys.iter() {
                        k.encode(writebuf)?;
                        "".encode(writebuf)?;
                    }
                } else {
                    msg::FAILURE.encode(writebuf)?
                }
            }
            Some((&13, r)) if !is_locked && agentref.confirm_request(MessageType::Sign).await => {
                let mut r = Decoder::new(r)?;
                // sign request
                let agent = self.agent.take().ok_or(Error::AgentFailure)?;
                let (agent, signed) = self.try_sign(agent, &mut r, writebuf).await?;
                self.agent = Some(agent);
                if signed {
                    return Ok(());
                } else {
                    writebuf.resize(4, 0);
                    writebuf.push(msg::FAILURE)
                }
            }
            Some((&17, r))
                if !is_locked && agentref.confirm_request(MessageType::AddKeys).await =>
            {
                let mut r = Decoder::new(r)?;
                // add identity
                if let Ok(true) = self.add_key(&mut r, false, writebuf).await {
                } else {
                    writebuf.push(msg::FAILURE)
                }
            }
            Some((&18, r))
                if !is_locked && agentref.confirm_request(MessageType::RemoveKeys).await =>
            {
                let mut r = Decoder::new(r)?;
                // remove identity
                if let Ok(true) = self.remove_identity(&mut r) {
                    writebuf.push(msg::SUCCESS)
                } else {
                    writebuf.push(msg::FAILURE)
                }
            }
            Some((&19, _))
                if !is_locked && agentref.confirm_request(MessageType::RemoveAllKeys).await =>
            {
                // remove all identities
                if let Ok(mut keys) = self.keys.0.write() {
                    keys.clear();
                    writebuf.push(msg::SUCCESS)
                } else {
                    writebuf.push(msg::FAILURE)
                }
            }
            Some((&22, r)) if !is_locked && agentref.confirm_request(MessageType::Lock).await => {
                let mut r = Decoder::new(r)?;
                // lock
                if let Ok(()) = self.lock(&mut r) {
                    writebuf.push(msg::SUCCESS)
                } else {
                    writebuf.push(msg::FAILURE)
                }
            }
            Some((&23, r)) if is_locked && agentref.confirm_request(MessageType::Unlock).await => {
                let mut r = Decoder::new(r)?;
                // unlock
                // Held across the delay, so that attempts are throttled
                // across all connections and not per connection
                let mut failures = self.lock.1.lock().await;
                if let Ok(true) = self.unlock(&mut r) {
                    *failures = 0;
                    writebuf.push(msg::SUCCESS)
                } else {
                    *failures = (*failures + 1).min(100);
                    tokio::time::sleep(Duration::from_millis(100) * *failures).await;
                    writebuf.push(msg::FAILURE)
                }
            }
            Some((&25, r))
                if !is_locked && agentref.confirm_request(MessageType::AddKeys).await =>
            {
                let mut r = Decoder::new(r)?;
                // add identity constrained
                if let Ok(true) = self.add_key(&mut r, true, writebuf).await {
                } else {
                    writebuf.push(msg::FAILURE)
                }
            }
            _ => {
                // Message not understood
                writebuf.push(msg::FAILURE)
            }
        }
        let len = writebuf.len() - 4;
        BigEndian::write_u32(&mut writebuf[..], len as u32);
        Ok(())
    }

    fn lock<R: Reader>(&self, r: &mut Decoder<R>) -> Result<(), Error> {
        let password = Bytes::decode(r)?;
        let mut lock = self.lock.0.write().or(Err(Error::AgentFailure))?;
        // Two LOCK requests can both pass `confirm_request`. The second must
        // not append to the stored password
        // An empty password would leave the agent unlocked
        if !lock.is_empty() || password.is_empty() {
            return Err(Error::AgentFailure);
        }
        lock.extend(&password);
        Ok(())
    }

    fn unlock<R: Reader>(&self, r: &mut Decoder<R>) -> Result<bool, Error> {
        let password = Bytes::decode(r)?;
        let mut lock = self.lock.0.write().or(Err(Error::AgentFailure))?;
        // Another connection may have unlocked the agent while this attempt
        // was waiting its turn
        if !lock.is_empty() && bool::from(lock[..].ct_eq(&password)) {
            lock.clear();
            Ok(true)
        } else {
            Ok(false)
        }
    }

    fn remove_identity<R: Reader>(&self, r: &mut Decoder<R>) -> Result<bool, Error> {
        if let Ok(mut keys) = self.keys.0.write() {
            if keys.remove(&Bytes::decode(r)?.to_vec()).is_some() {
                Ok(true)
            } else {
                Ok(false)
            }
        } else {
            Ok(false)
        }
    }

    async fn add_key<R: Reader>(
        &self,
        r: &mut Decoder<R>,
        constrained: bool,
        writebuf: &mut Vec<u8>,
    ) -> Result<bool, Error> {
        let (blob, key_pair) = {
            let private_key =
                ssh_key::private::PrivateKey::new(ssh_key::private::KeypairData::decode(r)?, "")?;
            let _comment = String::decode(r)?;

            (private_key.public_key().key_data().encoded()?, private_key)
        };

        let mut c = Vec::new();
        let mut lifetime = None;
        if constrained {
            while let Ok(t) = u8::decode(r) {
                if t == msg::CONSTRAIN_LIFETIME {
                    if lifetime.is_some() {
                        return Ok(false);
                    }
                    let seconds = u32::decode(r)?;
                    lifetime = Some(seconds);
                    c.push(Constraint::KeyLifetime { seconds });
                } else if t == msg::CONSTRAIN_CONFIRM {
                    if !c.contains(&Constraint::Confirm) {
                        c.push(Constraint::Confirm)
                    }
                } else {
                    return Ok(false);
                }
            }
        }
        let expiry = lifetime
            .and_then(|seconds| Instant::now().checked_add(Duration::from_secs(seconds as u64)));
        self.keys
            .0
            .write()
            .or(Err(Error::AgentFailure))?
            .insert(blob, (Arc::new(key_pair), expiry, c));
        writebuf.push(msg::SUCCESS);
        Ok(true)
    }

    async fn try_sign<R: Reader>(
        &self,
        agent: A,
        r: &mut Decoder<R>,
        writebuf: &mut Vec<u8>,
    ) -> Result<(A, bool), Error> {
        let mut needs_confirm = false;
        let blob = Bytes::decode(r)?.to_vec();
        let key = {
            let k = self.keys.0.read().or(Err(Error::AgentFailure))?;
            if let Some((key, _, constraints)) = k.get(&blob) {
                if constraints.contains(&Constraint::Confirm) {
                    needs_confirm = true;
                }
                key.clone()
            } else {
                return Ok((agent, false));
            }
        };
        let agent = if needs_confirm {
            let (agent, ok) = agent.confirm(key.clone()).await;
            if !ok {
                return Ok((agent, false));
            }
            agent
        } else {
            agent
        };
        // The agent may have been locked, or the key removed or expired,
        // while `confirm_request` or `confirm` was pending. Nothing may await
        // between this check and the signature
        self.keys.purge_expired();
        let locked = self.lock.0.read().map(|p| !p.is_empty()).unwrap_or(true);
        let present = self
            .keys
            .0
            .read()
            .map(|k| k.contains_key(&blob))
            .unwrap_or(false);
        if locked || !present {
            return Ok((agent, false));
        }
        writebuf.push(msg::SIGN_RESPONSE);
        let data = Bytes::decode(r)?;
        let flags = u32::decode(r)?;

        let hash_alg = if flags & msg::SSH_AGENT_RSA_SHA2_256 != 0 {
            Some(HashAlg::Sha256)
        } else if flags & msg::SSH_AGENT_RSA_SHA2_512 != 0 {
            Some(HashAlg::Sha512)
        } else {
            None
        };

        sign_with_hash_alg(&PrivateKeyWithHashAlg::new(key, hash_alg), &data)?.encode(writebuf)?;

        let len = writebuf.len();
        BigEndian::write_u32(writebuf, (len - 4) as u32);

        Ok((agent, true))
    }
}

#[cfg(test)]
mod tests {
    use byteorder::{BigEndian, ByteOrder};
    use tokio::io::AsyncWriteExt;

    use super::{Connection, KeyStore, Lock, MAX_AGENT_FRAME_LEN};
    use crate::keys::Error;

    #[test]
    fn oversized_agent_request_is_rejected_before_allocation() -> std::io::Result<()> {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;

        runtime.block_on(async {
            let (server, mut client) = tokio::io::duplex(64);
            let connection = Connection {
                lock: Lock::default(),
                keys: KeyStore(std::sync::Arc::new(std::sync::RwLock::new(
                    std::collections::HashMap::new(),
                ))),
                agent: Some(()),
                s: server,
                buf: Vec::new(),
            };
            let server = tokio::spawn(async move { connection.run().await });

            let mut frame = [0u8; 4];
            BigEndian::write_u32(&mut frame, (MAX_AGENT_FRAME_LEN + 1) as u32);
            client.write_all(&frame).await?;
            drop(client);

            let err = server.await.expect("server task").unwrap_err();
            assert!(matches!(err, Error::AgentProtocolError));
            Ok::<(), std::io::Error>(())
        })?;

        Ok(())
    }

    #[tokio::test]
    async fn duplicate_confirm_constraints_are_stored_once() {
        use ssh_encoding::{Decoder, Encode};

        let (server, _client) = tokio::io::duplex(64);
        let connection = Connection {
            lock: Lock::default(),
            keys: KeyStore(std::sync::Arc::new(std::sync::RwLock::new(
                std::collections::HashMap::new(),
            ))),
            agent: Some(()),
            s: server,
            buf: Vec::new(),
        };

        let keypair = ssh_key::private::KeypairData::Ed25519(
            ssh_key::private::Ed25519Keypair::from_seed(&[7u8; 32]),
        );
        let mut payload = Vec::new();
        keypair.encode(&mut payload).unwrap();
        String::new().encode(&mut payload).unwrap();
        payload.resize(payload.len() + 10_000, super::msg::CONSTRAIN_CONFIRM);

        let mut writebuf = Vec::new();
        let mut r = Decoder::new(&payload[..]).unwrap();
        assert!(connection.add_key(&mut r, true, &mut writebuf).await.unwrap());

        let keys = connection.keys.0.read().unwrap();
        let (_, _, constraints) = keys.values().next().unwrap();
        assert_eq!(constraints, &[super::Constraint::Confirm]);
    }

    #[tokio::test]
    async fn lifetime_constraint_expires_key_without_a_timer_task() {
        use ssh_encoding::{Decoder, Encode};

        let (server, _client) = tokio::io::duplex(64);
        let mut connection = Connection {
            lock: Lock::default(),
            keys: KeyStore(std::sync::Arc::new(std::sync::RwLock::new(
                std::collections::HashMap::new(),
            ))),
            agent: Some(()),
            s: server,
            buf: Vec::new(),
        };

        let add = |lifetime: u32| {
            let mut payload = Vec::new();
            ssh_key::private::KeypairData::Ed25519(
                ssh_key::private::Ed25519Keypair::from_seed(&[7u8; 32]),
            )
            .encode(&mut payload)
            .unwrap();
            String::new().encode(&mut payload).unwrap();
            payload.push(super::msg::CONSTRAIN_LIFETIME);
            lifetime.encode(&mut payload).unwrap();
            payload
        };

        // A timer task would hold a second reference to the keystore
        let payload = add(3600);
        assert!(
            connection
                .add_key(
                    &mut Decoder::new(&payload[..]).unwrap(),
                    true,
                    &mut Vec::new()
                )
                .await
                .unwrap()
        );
        connection.keys.purge_expired();
        assert_eq!(connection.keys.0.read().unwrap().len(), 1);
        assert_eq!(std::sync::Arc::strong_count(&connection.keys.0), 1);

        let payload = add(0);
        assert!(
            connection
                .add_key(
                    &mut Decoder::new(&payload[..]).unwrap(),
                    true,
                    &mut Vec::new()
                )
                .await
                .unwrap()
        );
        connection.buf = vec![11];
        let mut writebuf = Vec::new();
        connection.respond(&mut writebuf).await.unwrap();
        assert_eq!(writebuf[4], super::msg::IDENTITIES_ANSWER);
        assert_eq!(BigEndian::read_u32(&writebuf[5..9]), 0);
        assert!(connection.keys.0.read().unwrap().is_empty());
    }

    #[tokio::test]
    async fn sign_is_rejected_when_locked_during_confirm() {
        use std::future::Future;
        use std::sync::Arc;

        use ssh_encoding::{Decoder, Encode};
        use tokio::sync::Notify;

        use super::{Agent, Constraint};
        use crate::keys::PrivateKey;

        #[derive(Clone)]
        struct Delayed(Arc<Notify>, Arc<Notify>);
        impl Agent for Delayed {
            fn confirm(
                self,
                _: Arc<PrivateKey>,
            ) -> Box<dyn Future<Output = (Self, bool)> + Unpin + Send> {
                Box::new(Box::pin(async move {
                    self.0.notify_one();
                    self.1.notified().await;
                    (self, true)
                }))
            }
        }

        let entered = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        let lock = Lock::default();
        let (server, _client) = tokio::io::duplex(64);
        let connection = Connection {
            lock: lock.clone(),
            keys: KeyStore(std::sync::Arc::new(std::sync::RwLock::new(
                std::collections::HashMap::new(),
            ))),
            agent: Some(Delayed(entered.clone(), release.clone())),
            s: server,
            buf: Vec::new(),
        };

        let key = PrivateKey::random(&mut rand::rng(), crate::keys::Algorithm::Ed25519)
            .unwrap();
        let blob = key.public_key().to_bytes().unwrap();
        connection.keys.0.write().unwrap().insert(
            blob.clone(),
            (Arc::new(key), None, vec![Constraint::Confirm]),
        );

        let mut payload = Vec::new();
        blob.encode(&mut payload).unwrap();
        b"data".encode(&mut payload).unwrap();
        0u32.encode(&mut payload).unwrap();

        let signer = async {
            let mut writebuf = Vec::new();
            let agent = connection.agent.clone().unwrap();
            connection
                .try_sign(
                    agent,
                    &mut Decoder::new(&payload[..]).unwrap(),
                    &mut writebuf,
                )
                .await
                .unwrap()
                .1
        };
        let locker = async {
            entered.notified().await;
            lock.0.write().unwrap().extend(b"pw");
            release.notify_one();
        };
        let (signed, ()) = tokio::join!(signer, locker);
        assert!(!signed);
    }

    #[tokio::test]
    async fn sign_is_rejected_when_locked_during_confirm_request() {
        use std::future::Future;
        use std::sync::Arc;

        use ssh_encoding::Encode;
        use tokio::sync::Notify;

        use super::{Agent, MessageType, msg};
        use crate::keys::PrivateKey;

        #[derive(Clone)]
        struct Delayed(Arc<Notify>, Arc<Notify>);
        impl Agent for Delayed {
            fn confirm_request(&self, _: MessageType) -> impl Future<Output = bool> + Send {
                async move {
                    self.0.notify_one();
                    self.1.notified().await;
                    true
                }
            }
        }

        let entered = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        let lock = Lock::default();
        let (server, _client) = tokio::io::duplex(64);
        let mut connection = Connection {
            lock: lock.clone(),
            keys: KeyStore(std::sync::Arc::new(std::sync::RwLock::new(
                std::collections::HashMap::new(),
            ))),
            agent: Some(Delayed(entered.clone(), release.clone())),
            s: server,
            buf: Vec::new(),
        };

        // Without a confirm constraint `Agent::confirm` is never called
        let key = PrivateKey::random(&mut rand::rng(), crate::keys::Algorithm::Ed25519)
            .unwrap();
        let blob = key.public_key().to_bytes().unwrap();
        connection.keys.0.write().unwrap().insert(
            blob.clone(),
            (Arc::new(key), None, vec![]),
        );

        connection.buf.push(msg::SIGN_REQUEST);
        blob.encode(&mut connection.buf).unwrap();
        b"data".as_slice().encode(&mut connection.buf).unwrap();
        0u32.encode(&mut connection.buf).unwrap();

        let mut writebuf = Vec::new();
        let signer = async {
            connection.respond(&mut writebuf).await.unwrap();
        };
        let locker = async {
            entered.notified().await;
            lock.0.write().unwrap().extend(b"pw");
            release.notify_one();
        };
        tokio::join!(signer, locker);
        assert_eq!(writebuf, [0, 0, 0, 1, msg::FAILURE]);
    }

    #[test]
    fn lock_does_not_append_to_an_existing_password() {
        use ssh_encoding::{Decoder, Encode};

        let (server, _client) = tokio::io::duplex(64);
        let connection = Connection {
            lock: Lock::default(),
            keys: KeyStore(std::sync::Arc::new(std::sync::RwLock::new(
                std::collections::HashMap::new(),
            ))),
            agent: Some(()),
            s: server,
            buf: Vec::new(),
        };

        let mut payload = Vec::new();
        b"pw".as_slice().encode(&mut payload).unwrap();
        connection
            .lock(&mut Decoder::new(&payload[..]).unwrap())
            .unwrap();
        assert!(
            connection
                .lock(&mut Decoder::new(&payload[..]).unwrap())
                .is_err()
        );
        assert_eq!(&connection.lock.0.read().unwrap()[..], b"pw");
    }

    #[tokio::test]
    async fn empty_lock_password_is_rejected_and_failed_unlocks_are_delayed() {
        use ssh_encoding::Encode;

        use super::msg;

        let (server, _client) = tokio::io::duplex(64);
        let mut connection = Connection {
            lock: Lock::default(),
            keys: KeyStore(std::sync::Arc::new(std::sync::RwLock::new(
                std::collections::HashMap::new(),
            ))),
            agent: Some(()),
            s: server,
            buf: Vec::new(),
        };
        let mut request = async |kind: u8, password: &[u8]| {
            connection.buf = vec![kind];
            password.encode(&mut connection.buf).unwrap();
            let mut writebuf = Vec::new();
            let start = std::time::Instant::now();
            connection.respond(&mut writebuf).await.unwrap();
            (writebuf[4], start.elapsed())
        };
        let delay = std::time::Duration::from_millis(100);

        assert_eq!(request(22, b"").await.0, msg::FAILURE);
        assert_eq!(request(11, b"").await.0, msg::IDENTITIES_ANSWER);

        assert_eq!(request(22, b"pw").await.0, msg::SUCCESS);
        let (reply, elapsed) = request(23, b"no").await;
        assert_eq!(reply, msg::FAILURE);
        assert!(elapsed >= delay);
        let (reply, elapsed) = request(23, b"no").await;
        assert_eq!(reply, msg::FAILURE);
        assert!(elapsed >= delay * 2);
        let (reply, elapsed) = request(23, b"pw").await;
        assert_eq!(reply, msg::SUCCESS);
        assert!(elapsed < delay);
        assert_eq!(request(11, b"").await.0, msg::IDENTITIES_ANSWER);
    }
}

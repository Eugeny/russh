// Copyright 2016 Pierre-Étienne Meunier
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//
use core::str;
use std::cell::RefCell;
use std::time::SystemTime;

use auth::*;
use byteorder::{BigEndian, ByteOrder};
use bytes::Bytes;
use cert::PublicKeyOrCertificate;
use log::{debug, error, info, trace, warn};
use msg;
use signature::Verifier;
use ssh_encoding::{Decode, Decoder, Encode, Reader};
use ssh_key::{PublicKey, Signature};
use tokio::time::Instant;

use super::*;
use crate::helpers::{AlgorithmExt, NameList};
use crate::map_err;
use crate::parsing::{ChannelOpenConfirmation, ChannelType, OpenChannelMessage, ensure_end};

impl Session {
    /// Returns false iff a request was rejected.
    pub(crate) async fn server_read_encrypted<H: Handler + Send>(
        &mut self,
        handler: &mut H,
        pkt: &mut IncomingSshPacket,
    ) -> Result<(), H::Error> {
        self.process_packet(handler, &pkt.buffer).await
    }

    pub(crate) async fn process_packet<H: Handler + Send>(
        &mut self,
        handler: &mut H,
        buf: &[u8],
    ) -> Result<(), H::Error> {
        let rejection_wait_until =
            tokio::time::Instant::now() + self.common.config.auth_rejection_time;
        // Only the request that opens the authentication has a deadline
        // of its own.
        let initial_none_rejection_wait_until = (self.common.auth_attempts == 0).then(|| {
            tokio::time::Instant::now()
                + self
                    .common
                    .config
                    .auth_rejection_time_initial
                    .unwrap_or(self.common.config.auth_rejection_time)
        });

        if self.common.config.max_auth_attempts > 0
            // auth request messages
            && matches!(
                buf.first(),
                Some(&(msg::USERAUTH_REQUEST | msg::USERAUTH_INFO_RESPONSE))
            )
            // with cap exceeded
            && matches!(
                self.common.encrypted.as_ref().map(|e| &e.state),
                Some(EncryptedState::WaitingAuthRequest(a))
                    if a.rejection_count >= self.common.config.max_auth_attempts
            )
        {
            self.common
                .disconnect(Disconnect::ProtocolError, TOO_MANY_FAILURES, "")?;
            return Ok(());
        }

        let Some(enc) = self.common.encrypted.as_mut() else {
            return Err(Error::Inconsistent.into());
        };

        // If we've successfully read a packet.
        match (&mut enc.state, buf.split_first()) {
            (
                EncryptedState::WaitingAuthServiceRequest { accepted, .. },
                Some((&msg::SERVICE_REQUEST, r)),
            ) => {
                let mut r = map_err!(Decoder::new(r))?;
                let request = map_err!(String::decode(&mut r))?;
                map_err!(ensure_end(&r))?;
                debug!("request: {request:?}");
                if request == "ssh-userauth" {
                    let auth_request = server_accept_service(
                        self.common.config.as_ref().methods.clone(),
                        self.common.config.max_auth_attempts,
                        &mut enc.write,
                    )?;
                    *accepted = true;
                    enc.state = EncryptedState::WaitingAuthRequest(auth_request);
                }
                Ok(())
            }
            (EncryptedState::WaitingAuthRequest(_), Some((&msg::USERAUTH_REQUEST, r))) => {
                let mut r = map_err!(Decoder::new(r))?;
                enc.server_read_auth_request(
                    rejection_wait_until,
                    initial_none_rejection_wait_until,
                    handler,
                    buf,
                    &mut r,
                    &mut self.common.auth_user,
                )
                .await?;
                self.common.auth_attempts += 1;
                if exhausted(&enc.state) {
                    self.common
                        .disconnect(Disconnect::ProtocolError, TOO_MANY_FAILURES, "")?;
                    return Ok(());
                }
                if let EncryptedState::InitCompression = enc.state {
                    if enc.client_compression.is_deferred() {
                        enc.client_compression.init_decompress(&mut enc.decompress);
                    }
                    handler.auth_succeeded(self).await?;
                }
                Ok(())
            }
            (EncryptedState::WaitingAuthRequest(auth), Some((&msg::USERAUTH_INFO_RESPONSE, r))) => {
                let mut r = map_err!(Decoder::new(r))?;
                let resp = read_userauth_info_response(
                    rejection_wait_until,
                    handler,
                    &mut enc.write,
                    auth,
                    &self.common.auth_user,
                    &mut r,
                )
                .await?;
                if exhausted(&enc.state) {
                    self.common
                        .disconnect(Disconnect::ProtocolError, TOO_MANY_FAILURES, "")?;
                    return Ok(());
                }
                if resp {
                    enc.state = EncryptedState::InitCompression;
                    if enc.client_compression.is_deferred() {
                        enc.client_compression.init_decompress(&mut enc.decompress);
                    }
                    handler.auth_succeeded(self).await
                } else {
                    Ok(())
                }
            }
            (EncryptedState::InitCompression, Some((msg, r))) => {
                let mut r = map_err!(Decoder::new(r))?;
                if enc.server_compression.is_deferred() {
                    enc.server_compression
                        .init_compress(self.common.packet_writer.compress());
                }
                enc.state = EncryptedState::Authenticated;
                self.server_read_authenticated(handler, *msg, &mut r).await
            }
            (EncryptedState::Authenticated, Some((msg, r))) => {
                let mut r = map_err!(Decoder::new(r))?;
                self.server_read_authenticated(handler, *msg, &mut r).await
            }
            _ => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::borrow::Cow;
    use std::num::Wrapping;
    use std::sync::Arc;

    use bytes::BytesMut;

    use super::*;
    use crate::compression::{Compression, Decompress};
    use crate::helpers::sign_with_hash_alg;
    use crate::kex::{KEXES, NONE as KEX_NONE, SessionKexState};
    use crate::keys::PrivateKeyWithHashAlg;
    use crate::tests::raw_no_crypto::{
        MSG_SERVICE_REQUEST, MSG_USERAUTH_FAILURE, MSG_USERAUTH_REQUEST, RawSession,
        assert_rejected, capture_panics, channel_request_payload, encode_string, pty_req_payload,
        raw_auth_request_signal, raw_channel_request_signal, raw_service_request_signal,
        read_packet, timeout,
    };

    fn password_request(password: &[u8]) -> Vec<u8> {
        let mut auth = vec![MSG_USERAUTH_REQUEST];
        encode_string(&mut auth, b"test");
        encode_string(&mut auth, b"ssh-connection");
        encode_string(&mut auth, b"password");
        auth.push(0); // change = false
        encode_string(&mut auth, password);
        auth
    }

    fn none_request() -> Vec<u8> {
        let mut auth = vec![MSG_USERAUTH_REQUEST];
        encode_string(&mut auth, b"test");
        encode_string(&mut auth, b"ssh-connection");
        encode_string(&mut auth, b"none");
        auth
    }

    /// Asserts that `reply` is the DISCONNECT OpenSSH's sshd sends once
    /// `MaxAuthTries` is reached: reason 2 and its text.
    fn assert_too_many_failures(reply: &[u8]) {
        assert_eq!(reply.first(), Some(&crate::msg::DISCONNECT), "{reply:?}");
        let reason = u32::from_be_bytes(reply[1..5].try_into().unwrap());
        assert_eq!(reason, Disconnect::ProtocolError as u32);
        let len = u32::from_be_bytes(reply[5..9].try_into().unwrap()) as usize;
        assert_eq!(&reply[9..9 + len], TOO_MANY_FAILURES.as_bytes());
    }

    #[tokio::test]
    async fn auth_attempts_capped_at_max() {
        let max = Config::default().max_auth_attempts;

        let mut session = RawSession::connect().await;
        session.service_request().await.unwrap();

        // Each rejected attempt but the last gets a USERAUTH_FAILURE.
        for _ in 1..max {
            session.send_packet(&password_request(b"wrong")).await.unwrap();
            let reply = read_packet(&mut session.stream).await.unwrap();
            assert_eq!(reply.first(), Some(&MSG_USERAUTH_FAILURE));
        }

        // The rejection that reaches the cap is answered with a DISCONNECT
        // instead of a failure, as OpenSSH's sshd ends the connection at
        // MaxAuthTries.
        session.send_packet(&password_request(b"wrong")).await.unwrap();
        let reply = read_packet(&mut session.stream).await.unwrap();
        assert_too_many_failures(&reply);
    }

    #[tokio::test]
    async fn an_initial_none_request_is_not_counted_as_a_failure() {
        struct Refusing;

        impl Handler for Refusing {
            type Error = Error;
        }

        let mut session = test_auth_session();
        session.common.config = Arc::new(Config {
            auth_rejection_time: std::time::Duration::ZERO,
            auth_rejection_time_initial: Some(std::time::Duration::ZERO),
            max_auth_attempts: 3,
            ..Config::default()
        });
        session.common.encrypted.as_mut().unwrap().state =
            EncryptedState::WaitingAuthRequest(AuthRequest::server(
                MethodSet::server_supported(),
                3,
            ));

        // The `none` request that opens the authentication asks for the
        // methods; OpenSSH does not count it.
        session
            .process_packet(&mut Refusing, &none_request())
            .await
            .unwrap();
        for _ in 0..2 {
            session
                .process_packet(&mut Refusing, &password_request(b"wrong"))
                .await
                .unwrap();
        }
        assert!(!session.common.disconnected);
        // A later `none` request counts: here it reaches the cap, and the
        // server disconnects instead of answering.
        session
            .process_packet(&mut Refusing, &none_request())
            .await
            .unwrap();
        assert!(session.common.disconnected);
    }

    /// A session waiting for authentication that rejects without delay.
    fn quick_auth_session() -> Session {
        let mut session = test_auth_session();
        session.common.config = Arc::new(Config {
            auth_rejection_time: std::time::Duration::ZERO,
            auth_rejection_time_initial: Some(std::time::Duration::ZERO),
            ..Config::default()
        });
        session
    }

    fn password_packet(user: &[u8], password: &[u8], new_password: Option<&[u8]>) -> Vec<u8> {
        let mut auth = vec![MSG_USERAUTH_REQUEST];
        encode_string(&mut auth, user);
        encode_string(&mut auth, b"ssh-connection");
        encode_string(&mut auth, b"password");
        auth.push(u8::from(new_password.is_some()));
        encode_string(&mut auth, password);
        if let Some(new_password) = new_password {
            encode_string(&mut auth, new_password);
        }
        auth
    }

    fn offered_methods(session: &Session) -> MethodSet {
        match &session.common.encrypted.as_ref().unwrap().state {
            EncryptedState::WaitingAuthRequest(a) => a.methods.clone(),
            _ => panic!("not waiting for authentication"),
        }
    }

    /// Records what reaches the handler; rejects everything.
    #[derive(Default)]
    struct Recording {
        passwords: Vec<(String, String)>,
        password_bytes: Vec<(Vec<u8>, Vec<u8>)>,
        raw: bool,
    }

    impl Handler for Recording {
        type Error = Error;

        async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, Error> {
            self.passwords.push((user.to_owned(), password.to_owned()));
            Ok(Auth::reject())
        }

        async fn auth_password_bytes(
            &mut self,
            user: &[u8],
            password: &[u8],
        ) -> Result<Auth, Error> {
            if self.raw {
                self.password_bytes.push((user.to_vec(), password.to_vec()));
                return Ok(Auth::reject());
            }
            match (std::str::from_utf8(user), std::str::from_utf8(password)) {
                (Ok(user), Ok(password)) => self.auth_password(user, password).await,
                _ => Ok(Auth::reject()),
            }
        }
    }

    #[tokio::test]
    async fn a_user_name_or_password_that_is_not_utf8_reaches_the_handler_as_bytes() {
        let mut session = quick_auth_session();
        let mut handler = Recording {
            raw: true,
            ..Recording::default()
        };
        session
            .process_packet(&mut handler, &password_packet(b"r\xf6ot", b"pa\xdf", None))
            .await
            .unwrap();
        session
            .process_packet(&mut handler, &password_packet(b"root", b"secret", None))
            .await
            .unwrap();
        assert_eq!(
            handler.password_bytes,
            [
                (b"r\xf6ot".to_vec(), b"pa\xdf".to_vec()),
                (b"root".to_vec(), b"secret".to_vec()),
            ]
        );
    }

    #[tokio::test]
    async fn by_default_only_utf8_reaches_auth_password_and_the_rest_fails() {
        let mut session = quick_auth_session();
        let mut handler = Recording::default();
        // Not UTF-8: a failed attempt, not a dropped connection.
        session
            .process_packet(&mut handler, &password_packet(b"\xff", b"x", None))
            .await
            .unwrap();
        session
            .process_packet(&mut handler, &password_packet(b"root", b"\xff", None))
            .await
            .unwrap();
        session
            .process_packet(&mut handler, &password_packet(b"root", b"secret", None))
            .await
            .unwrap();
        assert_eq!(handler.passwords, [("root".to_owned(), "secret".to_owned())]);
        // Other methods refuse a user name that is not UTF-8 the same way.
        let private = PrivateKey::random(&mut rand::rng(), ssh_key::Algorithm::Ed25519).unwrap();
        let mut probe = publickey_probe_packet("x", private.public_key());
        probe[5] = 0xff; // the user name "x"
        session.process_packet(&mut handler, &probe).await.unwrap();
        assert!(!session.common.disconnected);
    }

    /// Distinct user names are distinct principals, also when they are not
    /// UTF-8 and would read the same after a lossy conversion: a partial
    /// success for one must not carry over to the other.
    #[tokio::test]
    async fn user_names_that_are_not_utf8_are_told_apart() {
        struct FirstFactor;

        impl Handler for FirstFactor {
            type Error = Error;

            async fn auth_password_bytes(
                &mut self,
                _user: &[u8],
                _password: &[u8],
            ) -> Result<Auth, Error> {
                Ok(Auth::Reject {
                    proceed_with_methods: Some(MethodSet::from(&[MethodKind::PublicKey][..])),
                    partial_success: true,
                })
            }
        }

        // "r\u{FFFD}ot" is valid UTF-8 and the lossy reading of both others.
        for other in [&b"r\xfcot"[..], "r\u{FFFD}ot".as_bytes()] {
            let mut session = quick_auth_session();
            session
                .process_packet(&mut FirstFactor, &password_packet(b"r\xf6ot", b"x", None))
                .await
                .unwrap();
            assert_eq!(
                offered_methods(&session),
                MethodSet::from(&[MethodKind::PublicKey][..])
            );

            let mut none = vec![MSG_USERAUTH_REQUEST];
            encode_string(&mut none, other);
            encode_string(&mut none, b"ssh-connection");
            encode_string(&mut none, b"none");
            session.process_packet(&mut FirstFactor, &none).await.unwrap();
            // Another principal starts over with all methods.
            assert!(
                offered_methods(&session).contains(&MethodKind::Password),
                "{other:?} took over the partial success of r\\xf6ot"
            );
        }
    }

    #[tokio::test]
    async fn a_password_change_fails_and_keeps_password_offered() {
        let mut session = quick_auth_session();
        let mut handler = Recording {
            raw: true,
            ..Recording::default()
        };
        session
            .process_packet(
                &mut handler,
                &password_packet(b"root", b"old", Some(b"new")),
            )
            .await
            .unwrap();
        assert!(handler.password_bytes.is_empty());
        assert!(offered_methods(&session).contains(&MethodKind::Password));
    }

    fn auth_packet(user: &[u8], method: &[u8], rest: &[u8]) -> Vec<u8> {
        let mut auth = vec![MSG_USERAUTH_REQUEST];
        encode_string(&mut auth, user);
        encode_string(&mut auth, b"ssh-connection");
        encode_string(&mut auth, method);
        auth.extend_from_slice(rest);
        auth
    }

    fn ed25519_key() -> PublicKey {
        PrivateKey::random(&mut rand::rng(), ssh_key::Algorithm::Ed25519)
            .unwrap()
            .public_key()
            .clone()
    }

    /// The rest of a `publickey` query for `key`, announced as `algorithm`.
    fn publickey_query(algorithm: &[u8], key: &PublicKey) -> Vec<u8> {
        let mut rest = vec![0];
        encode_string(&mut rest, algorithm);
        encode_string(&mut rest, &key.to_bytes().unwrap());
        rest
    }

    /// The rest of a `keyboard-interactive` request.
    fn keyboard_interactive() -> Vec<u8> {
        let mut rest = Vec::new();
        encode_string(&mut rest, b""); // language tag
        encode_string(&mut rest, b""); // submethods
        rest
    }

    /// Requests russh rejects without asking the handler, with the
    /// arguments `Handler::auth_rejected` must see for each.
    fn requests_russh_rejects() -> Vec<(Vec<u8>, Vec<u8>, Vec<u8>, AuthRejection)> {
        let request = |user: &[u8], method: &[u8], rest: &[u8], reason| {
            (
                auth_packet(user, method, rest),
                user.to_vec(),
                method.to_vec(),
                reason,
            )
        };
        let key = ed25519_key();
        vec![
            request(b"root", b"hostbased", b"\0\0\0\0", AuthRejection::Method),
            request(b"root", b"gssapi-with-mic", b"\0\0\0\0", AuthRejection::Method),
            request(b"root", b"gssapi-keyex", b"\0\0\0\0", AuthRejection::Method),
            request(b"root", b"no-such-method", b"\0\0\0\0", AuthRejection::Method),
            request(b"root", b"m\xe9thode", b"\0\0\0\0", AuthRejection::Method),
            (
                password_packet(b"root", b"old", Some(b"new")),
                b"root".to_vec(),
                b"password".to_vec(),
                AuthRejection::PasswordChange,
            ),
            request(
                b"r\xf6ot",
                b"publickey",
                &publickey_query(b"ssh-ed25519", &key),
                AuthRejection::UserNotUtf8,
            ),
            request(
                b"r\xf6ot",
                b"keyboard-interactive",
                &keyboard_interactive(),
                AuthRejection::UserNotUtf8,
            ),
            request(b"r\xf6ot", b"none", b"", AuthRejection::UserNotUtf8),
        ]
    }

    /// Records every rejection and answers it with `answer`; accepts public
    /// key offers if `accept_offers`.
    struct Rejections {
        answer: fn() -> AuthRejectionReply,
        delay: std::time::Duration,
        accept_offers: bool,
        seen: Vec<(Vec<u8>, Vec<u8>, AuthRejection)>,
    }

    impl Rejections {
        fn answering(answer: fn() -> AuthRejectionReply) -> Self {
            Rejections {
                answer,
                delay: std::time::Duration::ZERO,
                accept_offers: false,
                seen: Vec::new(),
            }
        }

        fn reasons(&self) -> Vec<AuthRejection> {
            self.seen.iter().map(|(_, _, reason)| *reason).collect()
        }
    }

    impl Handler for Rejections {
        type Error = Error;

        async fn auth_publickey_offered(
            &mut self,
            _user: &str,
            _offer: PublicKeyOffer<'_>,
        ) -> Result<Auth, Error> {
            Ok(if self.accept_offers {
                Auth::Accept
            } else {
                Auth::reject()
            })
        }

        async fn auth_rejected(
            &mut self,
            user: &[u8],
            method: &[u8],
            reason: AuthRejection,
        ) -> Result<AuthRejectionReply, Error> {
            self.seen.push((user.to_vec(), method.to_vec(), reason));
            tokio::time::sleep(self.delay).await;
            Ok((self.answer)())
        }
    }

    /// Takes the packets the session has written so far.
    fn take_replies(session: &mut Session) -> Vec<Vec<u8>> {
        let write = std::mem::take(&mut session.common.encrypted.as_mut().unwrap().write);
        let mut replies = Vec::new();
        let mut rest = &write[..];
        while !rest.is_empty() {
            let len = u32::from_be_bytes(rest[..4].try_into().unwrap()) as usize;
            replies.push(rest[4..4 + len].to_vec());
            rest = &rest[4 + len..];
        }
        replies
    }

    /// The methods and the partial-success flag of a `USERAUTH_FAILURE`.
    fn failure(reply: &[u8]) -> (String, bool) {
        assert_eq!(reply.first(), Some(&MSG_USERAUTH_FAILURE), "{reply:?}");
        let len = u32::from_be_bytes(reply[1..5].try_into().unwrap()) as usize;
        let methods = String::from_utf8(reply[5..5 + len].to_vec()).unwrap();
        assert_eq!(reply.len(), 5 + len + 1, "{reply:?}");
        (methods, reply[5 + len] != 0)
    }

    fn server_methods() -> String {
        let methods = MethodSet::server_supported();
        NameList::from(&methods).0.join(",")
    }

    #[tokio::test]
    async fn requests_russh_rejects_reach_the_handler() {
        let mut session = quick_auth_session();
        let mut handler = Rejections::answering(AuthRejectionReply::default);
        let mut expected = Vec::new();
        for (packet, user, method, reason) in requests_russh_rejects() {
            session.process_packet(&mut handler, &packet).await.unwrap();
            expected.push((user, method, reason));
        }
        assert_eq!(handler.seen, expected);
        assert!(!session.common.disconnected);
    }

    #[tokio::test]
    async fn by_default_requests_russh_rejects_are_rejected_as_before() {
        struct Default;

        impl Handler for Default {
            type Error = Error;
        }

        let mut session = quick_auth_session();
        for (packet, user, method, _) in requests_russh_rejects() {
            session.process_packet(&mut Default, &packet).await.unwrap();
            let replies = take_replies(&mut session);
            assert_eq!(replies.len(), 1, "{user:?} {method:?}");
            assert_eq!(
                failure(&replies[0]),
                (server_methods(), false),
                "{user:?} {method:?}"
            );
        }
        assert!(!session.common.disconnected);
    }

    #[tokio::test]
    async fn each_request_russh_rejects_is_a_failed_attempt() {
        let mut session = quick_auth_session();
        let mut handler = Rejections::answering(AuthRejectionReply::default);
        for (n, (packet, user, method, _)) in requests_russh_rejects().into_iter().enumerate() {
            session.process_packet(&mut handler, &packet).await.unwrap();
            let replies = take_replies(&mut session);
            assert_eq!(replies.len(), 1, "{user:?} {method:?}");
            assert_eq!(failure(&replies[0]).1, false, "{user:?} {method:?}");
            let EncryptedState::WaitingAuthRequest(ref auth) =
                session.common.encrypted.as_ref().unwrap().state
            else {
                panic!("authenticated by {user:?} {method:?}");
            };
            // Each counts as a failure (the last, a `none` request, would
            // not if it opened the authentication).
            assert_eq!(auth.rejection_count, n + 1, "{user:?} {method:?}");
        }
    }

    /// The handler's own rejections reach `auth_rejected` as well, so it is
    /// the one place for what all rejections share.
    #[tokio::test]
    async fn rejections_by_the_handler_reach_auth_rejected_too() {
        let mut session = quick_auth_session();
        let mut handler = Rejections::answering(AuthRejectionReply::default);
        let key = ed25519_key();
        for packet in [
            auth_packet(b"root", b"none", b""),
            password_packet(b"root", b"secret", None),
            auth_packet(b"root", b"keyboard-interactive", &keyboard_interactive()),
            publickey_probe_packet("root", &key),
        ] {
            session.process_packet(&mut handler, &packet).await.unwrap();
            assert_eq!(take_replies(&mut session).len(), 1);
        }
        let expected: Vec<_> = ["none", "password", "keyboard-interactive", "publickey"]
            .into_iter()
            .map(|method| {
                (
                    b"root".to_vec(),
                    method.as_bytes().to_vec(),
                    AuthRejection::Handler,
                )
            })
            .collect();
        assert_eq!(handler.seen, expected);
    }

    /// A user name or password that is not UTF-8 reaches `auth_rejected`
    /// with its own reason when the default `auth_password_bytes` rejects
    /// it, which is rejected like any failed password.
    #[tokio::test]
    async fn a_password_request_that_is_not_utf8_says_why_it_is_rejected() {
        let mut session = quick_auth_session();
        let mut handler = Rejections::answering(AuthRejectionReply::default);
        session
            .process_packet(&mut handler, &password_packet(b"root", b"pa\xdf", None))
            .await
            .unwrap();
        session
            .process_packet(&mut handler, &password_packet(b"r\xf6ot", b"x", None))
            .await
            .unwrap();
        assert_eq!(
            handler.seen,
            [
                (
                    b"root".to_vec(),
                    b"password".to_vec(),
                    AuthRejection::PasswordNotUtf8
                ),
                (
                    b"r\xf6ot".to_vec(),
                    b"password".to_vec(),
                    AuthRejection::UserNotUtf8
                ),
            ]
        );
        let replies = take_replies(&mut session);
        assert_eq!(replies.len(), 2);
        for reply in &replies {
            let (methods, partial) = failure(reply);
            assert!(!partial);
            assert!(!methods.split(',').any(|m| m == "password"), "{methods}");
        }
        let EncryptedState::WaitingAuthRequest(ref auth) =
            session.common.encrypted.as_ref().unwrap().state
        else {
            panic!("authenticated");
        };
        assert_eq!(auth.rejection_count, 2);
    }

    #[tokio::test]
    async fn a_signature_that_does_not_verify_is_an_invalid_signature() {
        let private = PrivateKey::random(&mut rand::rng(), ssh_key::Algorithm::Ed25519).unwrap();
        let key = private.public_key().clone();
        let mut packet = publickey_signed_packet("root", Arc::new(private), &key);
        *packet.last_mut().unwrap() ^= 1;

        let mut session = test_auth_session();
        let mut handler = Rejections::answering(AuthRejectionReply::default);
        handler.accept_offers = true;
        session.process_packet(&mut handler, &packet).await.unwrap();
        assert_eq!(handler.reasons(), [AuthRejection::InvalidSignature]);
        assert_eq!(handler.seen[0].1, b"publickey");
    }

    #[tokio::test]
    async fn a_certificate_russh_cannot_accept_is_an_invalid_certificate() {
        let ca = PrivateKey::random(&mut rand::rng(), ssh_key::Algorithm::Ed25519).unwrap();
        let certificate = |cert_type, valid_after, valid_before| {
            let user =
                PrivateKey::random(&mut rand::rng(), ssh_key::Algorithm::Ed25519).unwrap();
            let mut builder = ssh_key::certificate::Builder::new_with_random_nonce(
                &mut rand::rng(),
                user.public_key().key_data().clone(),
                valid_after,
                valid_before,
            )
            .unwrap();
            builder.serial(1).unwrap();
            builder.key_id("test").unwrap();
            builder.cert_type(cert_type).unwrap();
            builder.valid_principal("root").unwrap();
            let cert = builder.sign(&ca).unwrap();
            let mut rest = vec![0];
            encode_string(&mut rest, b"ssh-ed25519-cert-v01@openssh.com");
            encode_string(&mut rest, &cert.to_bytes().unwrap());
            auth_packet(b"root", b"publickey", &rest)
        };
        let now = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let host = certificate(ssh_key::certificate::CertType::Host, now - 60, now + 60);
        let expired = certificate(ssh_key::certificate::CertType::User, now - 120, now - 60);

        let mut session = quick_auth_session();
        let mut handler = Rejections::answering(AuthRejectionReply::default);
        handler.accept_offers = true;
        for packet in [host, expired] {
            session.process_packet(&mut handler, &packet).await.unwrap();
            assert_eq!(take_replies(&mut session).len(), 1);
        }
        assert_eq!(
            handler.reasons(),
            [
                AuthRejection::InvalidCertificate,
                AuthRejection::InvalidCertificate
            ]
        );
    }

    #[tokio::test]
    async fn a_keyboard_interactive_response_that_answers_no_request_is_unexpected() {
        let mut session = quick_auth_session();
        let mut handler = Rejections::answering(AuthRejectionReply::default);
        let response = [msg::USERAUTH_INFO_RESPONSE, 0, 0, 0, 0];
        session.process_packet(&mut handler, &response).await.unwrap();
        assert!(!failure(&take_replies(&mut session)[0]).1);
        assert_eq!(
            handler.seen,
            [(
                Vec::new(),
                b"keyboard-interactive".to_vec(),
                AuthRejection::UnexpectedResponse
            )]
        );
    }

    /// A request russh rejects for its user name is still read in full: a
    /// malformed one ends the connection, whatever the user name.
    #[tokio::test]
    async fn a_malformed_request_is_an_error_whatever_the_user_name() {
        let key = ed25519_key();
        let mut publickey = publickey_query(b"ssh-ed25519", &key);
        publickey.push(0);
        let mut keyboard = keyboard_interactive();
        keyboard.push(0);
        let malformed = [
            (&b"publickey"[..], publickey),
            (&b"keyboard-interactive"[..], keyboard),
            (&b"none"[..], vec![0]),
        ];
        for user in [&b"root"[..], &b"r\xf6ot"[..]] {
            for (method, rest) in &malformed {
                let mut session = quick_auth_session();
                let mut handler = Rejections::answering(AuthRejectionReply::default);
                let packet = auth_packet(user, method, rest);
                assert!(
                    session.process_packet(&mut handler, &packet).await.is_err(),
                    "{user:?} {method:?}"
                );
                assert!(handler.seen.is_empty(), "{user:?} {method:?}");
            }
        }
    }

    #[tokio::test]
    async fn the_handler_chooses_the_methods_a_rejection_lists() {
        let mut session = session_with_max_auth_attempts(0);
        let mut handler = Rejections::answering(|| AuthRejectionReply {
            proceed_with_methods: Some(MethodSet::from(
                &[MethodKind::PublicKey, MethodKind::Password][..],
            )),
        });
        let mut requests = requests_russh_rejects();
        requests.push((
            password_packet(b"root", b"\xff", None),
            b"root".to_vec(),
            b"password".to_vec(),
            AuthRejection::PasswordNotUtf8,
        ));
        requests.push((
            password_packet(b"root", b"secret", None),
            b"root".to_vec(),
            b"password".to_vec(),
            AuthRejection::Handler,
        ));
        for (packet, user, method, _) in requests {
            session.process_packet(&mut handler, &packet).await.unwrap();
            let replies = take_replies(&mut session);
            assert_eq!(
                failure(&replies[0]),
                ("publickey,password".to_owned(), false),
                "{user:?} {method:?}"
            );
        }
    }

    /// A session that ends the authentication after `max` failures.
    fn session_with_max_auth_attempts(max: usize) -> Session {
        let mut session = test_auth_session();
        session.common.config = Arc::new(Config {
            auth_rejection_time: std::time::Duration::ZERO,
            auth_rejection_time_initial: Some(std::time::Duration::ZERO),
            max_auth_attempts: max,
            ..Config::default()
        });
        session.common.encrypted.as_mut().unwrap().state = EncryptedState::WaitingAuthRequest(
            AuthRequest::server(MethodSet::server_supported(), max),
        );
        session
    }

    #[tokio::test]
    async fn requests_russh_rejects_count_toward_max_auth_attempts() {
        let mut session = session_with_max_auth_attempts(3);
        let mut handler = Rejections::answering(AuthRejectionReply::default);
        let requests = [
            auth_packet(b"root", b"hostbased", b""),
            password_packet(b"root", b"old", Some(b"new")),
        ];
        for packet in &requests {
            session.process_packet(&mut handler, packet).await.unwrap();
            assert_eq!(failure(&take_replies(&mut session)[0]).1, false);
        }
        assert!(!session.common.disconnected);
        // The third failure reaches the limit: a disconnect, no failure.
        let query = publickey_query(b"ssh-ed25519", &ed25519_key());
        session
            .process_packet(&mut handler, &auth_packet(b"\xff", b"publickey", &query))
            .await
            .unwrap();
        assert!(session.common.disconnected);
        let replies = take_replies(&mut session);
        assert!(
            replies.iter().all(|r| r.first() != Some(&MSG_USERAUTH_FAILURE)),
            "{replies:?}"
        );
        // The handler was asked about the last one too.
        assert_eq!(handler.seen.len(), 3);
    }

    #[tokio::test]
    async fn an_initial_none_request_with_a_user_name_that_is_not_utf8_is_not_counted() {
        let mut session = session_with_max_auth_attempts(2);
        let mut handler = Rejections::answering(AuthRejectionReply::default);
        session
            .process_packet(&mut handler, &auth_packet(b"\xff", b"none", b""))
            .await
            .unwrap();
        session
            .process_packet(&mut handler, &auth_packet(b"root", b"hostbased", b""))
            .await
            .unwrap();
        assert!(!session.common.disconnected);
        // A later `none` request counts.
        session
            .process_packet(&mut handler, &auth_packet(b"\xff", b"none", b""))
            .await
            .unwrap();
        assert!(session.common.disconnected);
    }

    /// With `auth_rejection_time` and `auth_rejection_time_initial` at zero,
    /// a rejection is sent when the handler returns, so the handler alone
    /// decides its time; otherwise russh still pads it.
    #[tokio::test]
    async fn without_a_rejection_time_the_handler_decides_when_a_rejection_is_sent() {
        let handler_delay = std::time::Duration::from_millis(30);
        let padding = std::time::Duration::from_millis(400);
        let query = publickey_query(b"ssh-ed25519", &ed25519_key());
        let packets = [
            auth_packet(b"root", b"none", b""),
            auth_packet(b"root", b"hostbased", b""),
            password_packet(b"root", b"old", Some(b"new")),
            auth_packet(b"\xff", b"publickey", &query),
            password_packet(b"root", b"\xff", None),
            password_packet(b"root", b"secret", None),
            auth_packet(b"root", b"none", b""),
        ];

        let mut session = quick_auth_session();
        let mut handler = Rejections::answering(AuthRejectionReply::default);
        handler.delay = handler_delay;
        for packet in &packets {
            let start = std::time::Instant::now();
            session.process_packet(&mut handler, packet).await.unwrap();
            let elapsed = start.elapsed();
            assert_eq!(take_replies(&mut session).len(), 1);
            // The rejection waits for the handler, but not for any padding.
            assert!(elapsed >= handler_delay, "{elapsed:?} for {packet:?}");
            assert!(elapsed < padding, "{elapsed:?} for {packet:?}");
        }
        assert_eq!(handler.seen.len(), packets.len());

        let mut session = test_auth_session();
        session.common.config = Arc::new(Config {
            auth_rejection_time: padding,
            auth_rejection_time_initial: Some(padding),
            ..Config::default()
        });
        handler.delay = std::time::Duration::ZERO;
        for packet in &packets[1..6] {
            let start = std::time::Instant::now();
            session.process_packet(&mut handler, packet).await.unwrap();
            assert!(start.elapsed() >= padding, "{packet:?}");
        }
    }

    #[tokio::test]
    async fn publickey_probes_do_not_burn_auth_attempts() {
        struct Probe {
            offers: usize,
        }

        impl Handler for Probe {
            type Error = Error;

            async fn auth_publickey_offered(
                &mut self,
                _user: &str,
                _public_key: PublicKeyOffer<'_>,
            ) -> Result<Auth, Self::Error> {
                self.offers += 1;
                Ok(Auth::Accept)
            }
        }

        let private = PrivateKey::random(&mut rand::rng(), ssh_key::Algorithm::Ed25519).unwrap();
        let public = private.public_key().clone();

        let mut session = test_auth_session();
        let max = session.common.config.max_auth_attempts;
        let mut handler = Probe { offers: 0 };

        // Probes are answered with PK_OK, not USERAUTH_FAILURE, so even max+1 of
        // them must not trip the cap; each one must still reach the handler.
        for _ in 0..=max {
            let probe = publickey_probe_packet("alice", &public);
            session.process_packet(&mut handler, &probe).await.unwrap();
        }
        assert_eq!(
            handler.offers,
            max + 1,
            "publickey probes counted toward max_auth_attempts",
        );
    }

    #[tokio::test]
    async fn malformed_pty_req_truncated_modes_rejected_by_server() {
        let (result, panicked) = capture_panics(async {
            timeout(raw_channel_request_signal(|server_channel| {
                pty_req_payload(server_channel, &[Pty::VINTR as u8, 0, 0, 0])
            }))
            .await
        })
        .await;

        assert!(!panicked, "truncated pty terminal modes caused a panic");
        assert_rejected(result, "truncated pty terminal modes crashed or survived");
    }

    #[tokio::test]
    async fn malformed_pty_req_rejects_bytes_after_mode_end() {
        let result = timeout(raw_channel_request_signal(|server_channel| {
            pty_req_payload(server_channel, &[Pty::TTY_OP_END as u8, 0])
        }))
        .await;

        assert_rejected(
            result,
            "server accepted trailing bytes inside pty terminal modes",
        );
    }

    #[tokio::test]
    async fn malformed_pty_req_trailing_bytes_rejected_by_server() {
        let result = timeout(raw_channel_request_signal(|server_channel| {
            let mut payload = pty_req_payload(server_channel, &[Pty::TTY_OP_END as u8]);
            payload.push(0);
            payload
        }))
        .await;

        assert_rejected(result, "server accepted a pty request with trailing bytes");
    }

    #[tokio::test]
    async fn env_request_with_trailing_bytes_rejected_by_server() {
        let result = timeout(raw_channel_request_signal(|server_channel| {
            let mut payload = channel_request_payload(server_channel, b"env");
            encode_string(&mut payload, b"LANG");
            encode_string(&mut payload, b"C");
            payload.push(0);
            payload
        }))
        .await;

        assert_rejected(result, "server accepted an env request with trailing bytes");
    }

    #[tokio::test]
    async fn exec_request_with_trailing_bytes_rejected_by_server() {
        let result = timeout(raw_channel_request_signal(|server_channel| {
            let mut payload = channel_request_payload(server_channel, b"exec");
            encode_string(&mut payload, b"true");
            payload.push(0);
            payload
        }))
        .await;

        assert_rejected(
            result,
            "server accepted an exec request with trailing bytes",
        );
    }

    #[tokio::test]
    async fn signal_request_with_trailing_bytes_rejected_by_server() {
        let result = timeout(raw_channel_request_signal(|server_channel| {
            let mut payload = channel_request_payload(server_channel, b"signal");
            encode_string(&mut payload, b"TERM");
            payload.push(0);
            payload
        }))
        .await;

        assert_rejected(
            result,
            "server accepted a signal request with trailing bytes",
        );
    }

    #[tokio::test]
    async fn service_request_with_trailing_bytes_rejected_by_server() {
        let result = timeout(raw_service_request_signal(|payload| {
            payload.push(MSG_SERVICE_REQUEST);
            encode_string(payload, b"ssh-userauth");
            payload.push(0);
        }))
        .await;

        assert_rejected(
            result,
            "server accepted a service request with trailing bytes",
        );
    }

    #[tokio::test]
    async fn auth_none_with_trailing_bytes_rejected_by_server() {
        let result = timeout(raw_auth_request_signal(|payload| {
            payload.push(MSG_USERAUTH_REQUEST);
            encode_string(payload, b"test");
            encode_string(payload, b"ssh-connection");
            encode_string(payload, b"none");
            payload.push(0);
        }))
        .await;

        assert_rejected(
            result,
            "server accepted a none auth request with trailing bytes",
        );
    }

    #[tokio::test]
    async fn auth_password_with_trailing_bytes_rejected_by_server() {
        let result = timeout(raw_auth_request_signal(|payload| {
            payload.push(MSG_USERAUTH_REQUEST);
            encode_string(payload, b"test");
            encode_string(payload, b"ssh-connection");
            encode_string(payload, b"password");
            payload.push(0);
            encode_string(payload, b"secret");
            payload.push(0);
        }))
        .await;

        assert_rejected(
            result,
            "server accepted a password auth request with trailing bytes",
        );
    }

    #[tokio::test]
    async fn password_change_request_is_parsed_and_rejected_by_server() {
        let mut stream = RawSession::connect().await;
        stream.service_request().await.unwrap();

        let mut payload = Vec::new();
        payload.push(MSG_USERAUTH_REQUEST);
        encode_string(&mut payload, b"test");
        encode_string(&mut payload, b"ssh-connection");
        encode_string(&mut payload, b"password");
        payload.push(1);
        encode_string(&mut payload, b"old-password");
        encode_string(&mut payload, b"new-password");
        stream.send_packet(&payload).await.unwrap();

        let failure = read_packet(&mut stream.stream).await.unwrap();
        assert_eq!(failure.first(), Some(&MSG_USERAUTH_FAILURE));
        assert!(
            !stream.events.lock().unwrap().contains(&"auth_password"),
            "password-change requests should not call normal password auth"
        );
        stream.server_task.abort();
    }

    #[tokio::test]
    async fn signed_publickey_request_cannot_reuse_pk_ok_for_a_different_key() {
        struct Probe {
            pk_ok_key: PublicKey,
            signed_key: PublicKey,
            final_auth_reached_for_signed_key: bool,
        }

        impl Handler for Probe {
            type Error = Error;

            async fn auth_publickey_offered(
                &mut self,
                _user: &str,
                offer: PublicKeyOffer<'_>,
            ) -> Result<Auth, Self::Error> {
                if offer.public_key == &self.pk_ok_key {
                    return Ok(Auth::Accept);
                }
                Ok(Auth::reject())
            }

            async fn auth_publickey(
                &mut self,
                _user: &str,
                key: VerifiedPublicKey<'_>,
            ) -> Result<Auth, Self::Error> {
                if key.public_key == &self.signed_key {
                    self.final_auth_reached_for_signed_key = true;
                }
                Ok(Auth::reject())
            }
        }

        let pk_ok_private =
            PrivateKey::random(&mut rand::rng(), ssh_key::Algorithm::Ed25519).unwrap();
        let signed_private =
            PrivateKey::random(&mut rand::rng(), ssh_key::Algorithm::Ed25519).unwrap();
        let pk_ok_key = pk_ok_private.public_key().clone();
        let signed_key = signed_private.public_key().clone();

        let mut session = test_auth_session();
        let mut handler = Probe {
            pk_ok_key: pk_ok_key.clone(),
            signed_key: signed_key.clone(),
            final_auth_reached_for_signed_key: false,
        };

        let probe = publickey_probe_packet("alice", &pk_ok_key);
        let mut probe = BytesMut::from(probe.as_slice());
        session
            .process_packet(&mut handler, &mut probe)
            .await
            .unwrap();

        let signed = publickey_signed_packet("alice", Arc::new(signed_private), &signed_key);
        let mut signed = BytesMut::from(signed.as_slice());
        session
            .process_packet(&mut handler, &mut signed)
            .await
            .unwrap();

        assert!(
            !handler.final_auth_reached_for_signed_key,
            "signed publickey request reused PK_OK state from a different public key"
        );
    }

    #[cfg(feature = "key-rsa")]
    #[tokio::test]
    async fn signature_algorithm_must_match_requested_algorithm() {
        #[derive(Default)]
        struct AcceptAnyKey {
            authenticated: bool,
        }

        impl Handler for AcceptAnyKey {
            type Error = Error;

            async fn auth_publickey_offered(
                &mut self,
                _user: &str,
                _public_key: PublicKeyOffer<'_>,
            ) -> Result<Auth, Self::Error> {
                Ok(Auth::Accept)
            }

            async fn auth_publickey(
                &mut self,
                _user: &str,
                _public_key: VerifiedPublicKey<'_>,
            ) -> Result<Auth, Self::Error> {
                self.authenticated = true;
                Ok(Auth::Accept)
            }
        }

        let rsa = ssh_key::private::RsaKeypair::random(&mut rand::rng(), 2048).unwrap();
        let private = Arc::new(PrivateKey::from(rsa));

        // Announces rsa-sha2-512, but the signature blob is ssh-rsa (SHA-1).
        let mut session = test_auth_session();
        let mut handler = AcceptAnyKey::default();
        let packet = publickey_signed_packet_as("alice", private.clone(), "rsa-sha2-512", None);
        session.process_packet(&mut handler, &packet).await.unwrap();
        assert!(
            !handler.authenticated,
            "an ssh-rsa (SHA-1) signature was accepted for a request announcing rsa-sha2-512"
        );

        // Same announcement, matching signature: still accepted.
        let mut session = test_auth_session();
        let mut handler = AcceptAnyKey::default();
        let packet = publickey_signed_packet_as(
            "alice",
            private,
            "rsa-sha2-512",
            Some(ssh_key::HashAlg::Sha512),
        );
        session.process_packet(&mut handler, &packet).await.unwrap();
        assert!(handler.authenticated);
    }

    #[cfg(feature = "key-rsa")]
    #[tokio::test]
    async fn publickey_algorithm_is_passed_to_handler() {
        use ssh_key::{Algorithm, HashAlg};

        #[derive(Default)]
        struct Recorder {
            calls: Vec<(&'static str, Algorithm)>,
        }

        impl Handler for Recorder {
            type Error = Error;

            async fn auth_publickey_offered(
                &mut self,
                _user: &str,
                offer: PublicKeyOffer<'_>,
            ) -> Result<Auth, Self::Error> {
                self.calls.push(("offered", offer.algorithm.clone()));
                Ok(Auth::Accept)
            }

            async fn auth_publickey(
                &mut self,
                _user: &str,
                key: VerifiedPublicKey<'_>,
            ) -> Result<Auth, Self::Error> {
                self.calls.push(("verified", key.algorithm.clone()));
                Ok(Auth::Accept)
            }
        }

        let rsa = ssh_key::private::RsaKeypair::random(&mut rand::rng(), 2048).unwrap();
        let private = Arc::new(PrivateKey::from(rsa));
        let public = private.public_key().clone();
        let ssh_rsa = Algorithm::Rsa { hash: None };
        let rsa_sha2_256 = Algorithm::Rsa {
            hash: Some(HashAlg::Sha256),
        };

        // Same key, signed as ssh-rsa (SHA-1).
        let mut session = test_auth_session();
        let mut handler = Recorder::default();
        let packet = publickey_signed_packet_as("alice", private.clone(), "ssh-rsa", None);
        session.process_packet(&mut handler, &packet).await.unwrap();
        assert_eq!(
            handler.calls,
            vec![("offered", ssh_rsa.clone()), ("verified", ssh_rsa)]
        );

        // Same key, signed as rsa-sha2-256.
        let mut session = test_auth_session();
        let mut handler = Recorder::default();
        let packet = publickey_signed_packet_as(
            "alice",
            private,
            "rsa-sha2-256",
            Some(HashAlg::Sha256),
        );
        session.process_packet(&mut handler, &packet).await.unwrap();
        assert_eq!(
            handler.calls,
            vec![
                ("offered", rsa_sha2_256.clone()),
                ("verified", rsa_sha2_256.clone()),
            ]
        );

        // Query without a signature.
        let mut session = test_auth_session();
        let mut handler = Recorder::default();
        let packet = publickey_probe_packet_as("alice", &public, "rsa-sha2-256");
        session.process_packet(&mut handler, &packet).await.unwrap();
        assert_eq!(handler.calls, vec![("offered", rsa_sha2_256)]);
    }

    #[cfg(feature = "key-rsa")]
    #[tokio::test]
    async fn handler_can_refuse_ssh_rsa_and_accept_rsa_sha2() {
        use ssh_key::{Algorithm, HashAlg};

        /// Accepts any key, except when it is used with SHA-1.
        #[derive(Default)]
        struct NoSha1 {
            authenticated: bool,
        }

        impl Handler for NoSha1 {
            type Error = Error;

            async fn auth_publickey_offered(
                &mut self,
                _user: &str,
                offer: PublicKeyOffer<'_>,
            ) -> Result<Auth, Self::Error> {
                if *offer.algorithm == (Algorithm::Rsa { hash: None }) {
                    return Ok(Auth::reject());
                }
                Ok(Auth::Accept)
            }

            async fn auth_publickey(
                &mut self,
                _user: &str,
                _key: VerifiedPublicKey<'_>,
            ) -> Result<Auth, Self::Error> {
                self.authenticated = true;
                Ok(Auth::Accept)
            }
        }

        let rsa = ssh_key::private::RsaKeypair::random(&mut rand::rng(), 2048).unwrap();
        let private = Arc::new(PrivateKey::from(rsa));

        let mut session = test_auth_session();
        let mut handler = NoSha1::default();
        let packet = publickey_signed_packet_as("alice", private.clone(), "ssh-rsa", None);
        session.process_packet(&mut handler, &packet).await.unwrap();
        assert!(!handler.authenticated, "ssh-rsa was accepted");

        let mut session = test_auth_session();
        let mut handler = NoSha1::default();
        let packet = publickey_signed_packet_as(
            "alice",
            private,
            "rsa-sha2-256",
            Some(HashAlg::Sha256),
        );
        session.process_packet(&mut handler, &packet).await.unwrap();
        assert!(handler.authenticated, "rsa-sha2-256 was refused");
    }

    #[tokio::test]
    async fn channel_request_for_unconfirmed_server_open_does_not_call_handler() {
        let mut session = test_authenticated_session();
        let channel = insert_unconfirmed_server_open(&mut session);
        let mut handler = ChannelCallbackProbe::default();

        let mut packet = channel_request_payload(channel.0, b"exec");
        encode_string(&mut packet, b"protected");
        session.process_packet(&mut handler, &packet).await.unwrap();

        assert!(
            !handler.exec_called,
            "exec_request was called before server-open channel confirmation"
        );
    }

    #[tokio::test]
    async fn window_adjust_for_unconfirmed_server_open_does_not_call_handler() {
        let mut session = test_authenticated_session();
        let channel = insert_unconfirmed_server_open(&mut session);
        let mut handler = ChannelCallbackProbe::default();

        let mut packet = Vec::new();
        packet.push(msg::CHANNEL_WINDOW_ADJUST);
        channel.encode(&mut packet).unwrap();
        123u32.encode(&mut packet).unwrap();
        session.process_packet(&mut handler, &packet).await.unwrap();

        assert!(
            !handler.window_adjusted_called,
            "window_adjusted was called before server-open channel confirmation"
        );
    }

    #[tokio::test]
    async fn open_replies_for_established_channel_are_rejected() {
        let mut session = test_authenticated_session();
        let channel = insert_unconfirmed_server_open(&mut session);
        let mut handler = ChannelCallbackProbe::default();

        let mut confirmation = vec![msg::CHANNEL_OPEN_CONFIRMATION];
        for x in [channel.0, 100, 1 << 20, 32768] {
            x.encode(&mut confirmation).unwrap();
        }
        session
            .process_packet(&mut handler, &confirmation)
            .await
            .unwrap();
        assert!(session.common.is_established_channel(channel));

        assert!(
            session
                .process_packet(&mut handler, &confirmation)
                .await
                .is_err(),
            "second CHANNEL_OPEN_CONFIRMATION was accepted"
        );

        let mut failure = vec![msg::CHANNEL_OPEN_FAILURE];
        channel.encode(&mut failure).unwrap();
        2u32.encode(&mut failure).unwrap();
        "".encode(&mut failure).unwrap();
        "".encode(&mut failure).unwrap();
        session.process_packet(&mut handler, &failure).await.unwrap();
        assert!(
            session.common.is_established_channel(channel),
            "CHANNEL_OPEN_FAILURE removed an established channel"
        );
    }

    #[tokio::test]
    async fn peer_close_with_queued_output_ends_channel() {
        let mut session = test_authenticated_session();
        let channel = insert_unconfirmed_server_open(&mut session);
        let mut handler = ChannelCallbackProbe::default();

        // Peer window of 0, so anything we write stays queued.
        let mut confirmation = vec![msg::CHANNEL_OPEN_CONFIRMATION];
        for x in [channel.0, 100, 0, 32768] {
            x.encode(&mut confirmation).unwrap();
        }
        session
            .process_packet(&mut handler, &confirmation)
            .await
            .unwrap();
        session.data(channel, Bytes::from_static(b"queued")).unwrap();
        assert!(session.common.has_any_pending_data());

        let mut close = vec![msg::CHANNEL_CLOSE];
        channel.encode(&mut close).unwrap();
        session.process_packet(&mut handler, &close).await.unwrap();
        assert!(
            !session.common.is_established_channel(channel),
            "peer-closed channel with queued output is still established"
        );
        assert!(!session.common.has_any_pending_data());

        let mut exec = vec![msg::CHANNEL_REQUEST];
        channel.encode(&mut exec).unwrap();
        "exec".encode(&mut exec).unwrap();
        exec.push(0);
        "true".encode(&mut exec).unwrap();
        session.process_packet(&mut handler, &exec).await.unwrap();
        assert!(!handler.exec_called, "exec_request fired after channel_close");
    }

    #[derive(Default)]
    struct ChannelCallbackProbe {
        exec_called: bool,
        window_adjusted_called: bool,
    }

    impl Handler for ChannelCallbackProbe {
        type Error = Error;

        async fn exec_request(
            &mut self,
            _channel: ChannelId,
            _data: &[u8],
            _session: &mut Session,
        ) -> Result<(), Self::Error> {
            self.exec_called = true;
            Ok(())
        }

        async fn window_adjusted(
            &mut self,
            _channel: ChannelId,
            _new_size: u32,
            _session: &mut Session,
        ) -> Result<(), Self::Error> {
            self.window_adjusted_called = true;
            Ok(())
        }
    }

    fn test_authenticated_session() -> Session {
        let mut session = test_auth_session();
        if let Some(enc) = session.common.encrypted.as_mut() {
            enc.state = EncryptedState::Authenticated;
        }
        session
    }

    fn insert_unconfirmed_server_open(session: &mut Session) -> ChannelId {
        let channel = session
            .common
            .encrypted
            .as_mut()
            .expect("test session has encrypted state")
            .new_channel(
                session.common.config.window_size,
                session.common.config.maximum_packet_size,
            );
        let (sender, _receiver) = tokio::sync::mpsc::channel(1);
        session
            .channels
            .insert(channel, crate::channels::ChannelRef::new(sender));
        channel
    }

    fn publickey_probe_packet(user: &str, public_key: &PublicKey) -> Vec<u8> {
        publickey_probe_packet_as(user, public_key, public_key.algorithm().as_str())
    }

    /// A publickey query without a signature, announcing `announced`.
    fn publickey_probe_packet_as(user: &str, public_key: &PublicKey, announced: &str) -> Vec<u8> {
        let mut packet = Vec::new();
        packet.push(msg::USERAUTH_REQUEST);
        user.encode(&mut packet).unwrap();
        "ssh-connection".encode(&mut packet).unwrap();
        "publickey".encode(&mut packet).unwrap();
        0u8.encode(&mut packet).unwrap();
        announced.encode(&mut packet).unwrap();
        public_key.to_bytes().unwrap().encode(&mut packet).unwrap();
        packet
    }

    fn publickey_signed_packet(
        user: &str,
        private_key: Arc<PrivateKey>,
        public_key: &PublicKey,
    ) -> Vec<u8> {
        publickey_signed_packet_as(user, private_key, public_key.algorithm().as_str(), None)
    }

    /// A signed publickey request announcing `announced` as its algorithm,
    /// signed with `hash` (`None` = the key's plain algorithm, `ssh-rsa` for RSA).
    fn publickey_signed_packet_as(
        user: &str,
        private_key: Arc<PrivateKey>,
        announced: &str,
        hash: Option<ssh_key::HashAlg>,
    ) -> Vec<u8> {
        let mut packet = Vec::new();
        packet.push(msg::USERAUTH_REQUEST);
        user.encode(&mut packet).unwrap();
        "ssh-connection".encode(&mut packet).unwrap();
        "publickey".encode(&mut packet).unwrap();
        1u8.encode(&mut packet).unwrap();
        announced.encode(&mut packet).unwrap();
        private_key
            .public_key()
            .to_bytes()
            .unwrap()
            .encode(&mut packet)
            .unwrap();

        let mut signed = Vec::new();
        CryptoVec::new().as_ref().encode(&mut signed).unwrap();
        signed.extend_from_slice(&packet);
        let signature =
            sign_with_hash_alg(&PrivateKeyWithHashAlg::new(private_key, hash), &signed).unwrap();
        signature.encode(&mut packet).unwrap();
        packet
    }

    fn test_auth_session() -> Session {
        let mut config = Config::default();
        config.preferred = Preferred {
            host_key_certificates: Cow::Borrowed(&[]),
            kex: Cow::Owned(vec![KEX_NONE]),
            key: Cow::Owned(vec![ssh_key::Algorithm::Ed25519]),
            cipher: Cow::Owned(vec![cipher::NONE]),
            mac: Cow::Owned(vec![mac::NONE]),
            compression: Cow::Owned(vec![compression::NONE]),
        };
        let config = Arc::new(config);
        let (priority_sender, priority_receiver) = tokio::sync::mpsc::unbounded_channel();
        let (sender, receiver) = tokio::sync::mpsc::channel(1);
        let handle = Handle {
            priority_sender,
            sender,
            channel_buffer_size: config.channel_buffer_size,
        };

        Session {
            target_window_size: config.window_size,
            common: CommonSession {
                packet_writer: PacketWriter::clear(),
                auth_user: String::new(),
                auth_method: None,
                auth_attempts: 0,
                remote_to_local: Box::new(clear::Key),
                encrypted: Some(test_auth_encrypted()),
                config,
                wants_reply: false,
                disconnected: false,
                buffer: Vec::new(),
                strict_kex: false,
                alive_timeouts: 0,
                received_data: false,
                remote_sshid: Vec::new(),
            },
            priority_receiver,
            receiver,
            sender: handle,
            pending_reads: Vec::new(),
            pending_len: 0,
            channels: std::collections::HashMap::new(),
            open_global_requests: std::collections::VecDeque::new(),
            kex: SessionKexState::Idle,
        }
    }

    fn test_auth_encrypted() -> Encrypted {
        Encrypted {
            state: EncryptedState::WaitingAuthRequest(AuthRequest::server(
                MethodSet::server_supported(),
                0,
            )),
            exchange: Some(Exchange::default()),
            kex: KEXES.get(&KEX_NONE).expect("none kex").make(),
            key: 0,
            client_mac: mac::NONE,
            server_mac: mac::NONE,
            session_id: CryptoVec::new(),
            channels: std::collections::HashMap::new(),
            last_channel_id: Wrapping(0),
            write: Vec::new(),
            write_cursor: 0,
            last_rekey: russh_util::time::Instant::now(),
            server_compression: Compression::None,
            client_compression: Compression::None,
            decompress: Decompress::None,
            rekey_wanted: false,
            received_extensions: Vec::new(),
            extension_info_awaiters: std::collections::HashMap::new(),
        }
    }
}

/// The text OpenSSH's `sshd` disconnects with once a connection has failed
/// `MaxAuthTries` times.
const TOO_MANY_FAILURES: &str = "Too many authentication failures";

/// Whether the last rejection reached `max_auth_attempts`.
fn exhausted(state: &EncryptedState) -> bool {
    matches!(state, EncryptedState::WaitingAuthRequest(a) if a.is_exhausted())
}

fn server_accept_service(
    methods: MethodSet,
    max_rejections: usize,
    buffer: &mut Vec<u8>,
) -> Result<AuthRequest, crate::Error> {
    push_packet!(buffer, {
        buffer.push(msg::SERVICE_ACCEPT);
        "ssh-userauth".encode(buffer)?;
    });

    Ok(AuthRequest::server(methods, max_rejections))
}

impl Encrypted {
    /// Returns false iff the request was rejected.
    async fn server_read_auth_request<H: Handler + Send>(
        &mut self,
        mut until: Instant,
        initial_auth_until: Option<Instant>,
        handler: &mut H,
        original_packet: &[u8],
        r: &mut Decoder<&[u8]>,
        auth_user: &mut String,
    ) -> Result<(), H::Error> {
        // https://tools.ietf.org/html/rfc4252#section-5
        // The user name is read as bytes: a client may send one that is not
        // UTF-8, which is a failed attempt, not a reason to drop the
        // connection. Only the "password" method passes it on as it came.
        let user_bytes = map_err!(Bytes::decode(r))?;
        let user_is_utf8 = str::from_utf8(&user_bytes).is_ok();
        let user = String::from_utf8_lossy(&user_bytes).into_owned();
        let service_name = map_err!(String::decode(r))?;
        // The method name is read as bytes as well: one that is not UTF-8 is
        // an unknown method.
        let method = map_err!(Bytes::decode(r))?;
        debug!(
            "name: {user:?} {service_name:?} {:?}",
            String::from_utf8_lossy(&method)
        );

        // OpenSSH's sshd sends the banner on the first auth request. Some
        // clients ignore a banner sent earlier
        #[allow(clippy::collapsible_if)]
        if let EncryptedState::WaitingAuthRequest(ref mut a) = self.state {
            if !std::mem::replace(&mut a.banner_sent, true) {
                if let Some(banner) = handler.authentication_banner().await? {
                    push_packet!(self.write, {
                        self.write.push(msg::USERAUTH_BANNER);
                        map_err!(banner.encode(&mut self.write))?;
                        map_err!("".encode(&mut self.write))?;
                    });
                }
            }
        }

        if service_name == "ssh-connection" {
            {
                let auth_request = if let EncryptedState::WaitingAuthRequest(ref mut a) = self.state
                {
                    a
                } else {
                    unreachable!()
                };
                if auth_request.bind_or_reset_principal(&user_bytes, &service_name) {
                    auth_user.clear();
                }
                auth_request.partial_success = false;
            }

            if method.as_ref() == b"password" {
                let auth_request = if let EncryptedState::WaitingAuthRequest(ref mut a) = self.state
                {
                    a
                } else {
                    unreachable!()
                };
                auth_user.clear();
                auth_user.push_str(&user);
                let change = map_err!(u8::decode(r))? != 0;
                let password = map_err!(Bytes::decode(r))?;
                if change {
                    let _new_password = map_err!(Bytes::decode(r))?;
                }
                map_err!(ensure_end(r))?;
                if change {
                    // A password change is not supported: the request fails
                    // and, as in OpenSSH's sshd, "password" stays offered.
                    auth_user.clear();
                    let rejected = Rejected::counted(&user_bytes, &method, AuthRejection::PasswordChange);
                    reject_request(handler, until, &mut self.write, auth_request, rejected).await?;
                    return Ok(());
                }
                let auth = handler.auth_password_bytes(&user_bytes, &password).await?;
                if let Auth::Accept = auth {
                    server_auth_request_success(&mut self.write);
                    self.state = EncryptedState::InitCompression;
                } else {
                    auth_user.clear();
                    if let Auth::Reject {
                        proceed_with_methods,
                        partial_success,
                    } = auth
                    {
                        auth_request.partial_success = partial_success;
                        match proceed_with_methods {
                            Some(methods) => auth_request.methods = methods,
                            None => {
                                auth_request.methods.remove(MethodKind::Password);
                            }
                        }
                    } else {
                        auth_request.methods.remove(MethodKind::Password);
                    }
                    // The default `auth_password_bytes` rejects a user name
                    // or password that is not UTF-8.
                    let reason = if !user_is_utf8 {
                        AuthRejection::UserNotUtf8
                    } else if str::from_utf8(&password).is_err() {
                        AuthRejection::PasswordNotUtf8
                    } else {
                        AuthRejection::Handler
                    };
                    let rejected = Rejected::counted(&user_bytes, &method, reason);
                    reject_request(handler, until, &mut self.write, auth_request, rejected).await?;
                }
                Ok(())
            } else if method.as_ref() == b"publickey" && !user_is_utf8 {
                // No method but `password` takes a user name that is not
                // UTF-8. The request is still read in full, as for any
                // user: a malformed one ends the connection.
                let is_real = map_err!(u8::decode(r))?;
                let _algorithm = map_err!(String::decode(r))?;
                let _key = map_err!(Bytes::decode(r))?;
                if is_real != 0 {
                    let _signature = map_err!(Bytes::decode(r))?;
                }
                map_err!(ensure_end(r))?;
                let auth_request = if let EncryptedState::WaitingAuthRequest(ref mut a) = self.state
                {
                    a
                } else {
                    unreachable!()
                };
                auth_user.clear();
                let rejected = Rejected::counted(&user_bytes, &method, AuthRejection::UserNotUtf8);
                reject_request(handler, until, &mut self.write, auth_request, rejected).await?;
                Ok(())
            } else if method.as_ref() == b"publickey" {
                self.server_read_auth_request_pk(
                    until,
                    handler,
                    original_packet,
                    auth_user,
                    &user,
                    r,
                )
                .await
            } else if method.as_ref() == b"none" {
                let auth_request = if let EncryptedState::WaitingAuthRequest(ref mut a) = self.state
                {
                    a
                } else {
                    unreachable!()
                };

                until = initial_auth_until.unwrap_or(until);
                map_err!(ensure_end(r))?;
                // As OpenSSH, a `none` request that opens the authentication
                // is a query of the methods, no failure.
                let counted = initial_auth_until.is_none();

                if !user_is_utf8 {
                    auth_user.clear();
                    let rejected = Rejected {
                        counted,
                        ..Rejected::counted(&user_bytes, &method, AuthRejection::UserNotUtf8)
                    };
                    reject_request(handler, until, &mut self.write, auth_request, rejected).await?;
                    return Ok(());
                }

                let auth = handler.auth_none(&user).await?;
                if let Auth::Accept = auth {
                    server_auth_request_success(&mut self.write);
                    self.state = EncryptedState::InitCompression;
                } else {
                    auth_user.clear();
                    if let Auth::Reject {
                        proceed_with_methods,
                        partial_success,
                    } = auth
                    {
                        auth_request.partial_success = partial_success;
                        match proceed_with_methods {
                            Some(methods) => auth_request.methods = methods,
                            None => {
                                auth_request.methods.remove(MethodKind::None);
                            }
                        }
                    } else {
                        auth_request.methods.remove(MethodKind::None);
                    }
                    let rejected = Rejected {
                        counted,
                        ..Rejected::counted(&user_bytes, &method, AuthRejection::Handler)
                    };
                    reject_request(handler, until, &mut self.write, auth_request, rejected).await?;
                }
                Ok(())
            } else if method.as_ref() == b"keyboard-interactive" {
                let auth_request = if let EncryptedState::WaitingAuthRequest(ref mut a) = self.state
                {
                    a
                } else {
                    unreachable!()
                };
                let _ = map_err!(String::decode(r))?; // language_tag, deprecated.
                let submethods = map_err!(String::decode(r))?;
                map_err!(ensure_end(r))?;
                auth_user.clear();
                if !user_is_utf8 {
                    let rejected =
                        Rejected::counted(&user_bytes, &method, AuthRejection::UserNotUtf8);
                    reject_request(handler, until, &mut self.write, auth_request, rejected).await?;
                    return Ok(());
                }
                auth_user.push_str(&user);
                debug!("{submethods:?}");
                auth_request.current = Some(CurrentRequest::KeyboardInteractive {
                    submethods: submethods.to_string(),
                });
                let auth = handler
                    .auth_keyboard_interactive(&user, &submethods, None)
                    .await?;
                if reply_userauth_info_response(
                    until,
                    handler,
                    auth_request,
                    &mut self.write,
                    &user,
                    auth,
                )
                .await?
                {
                    self.state = EncryptedState::InitCompression
                }
                Ok(())
            } else {
                // Other methods of the base specification are insecure or
                // optional: `hostbased`, `gssapi-with-mic`, `gssapi-keyex` and
                // unknown names.
                let auth_request = if let EncryptedState::WaitingAuthRequest(ref mut a) = self.state
                {
                    a
                } else {
                    unreachable!()
                };
                let rejected = Rejected::counted(&user_bytes, &method, AuthRejection::Method);
                reject_request(handler, until, &mut self.write, auth_request, rejected).await?;
                Ok(())
            }
        } else {
            // Unknown service
            Err(Error::Inconsistent.into())
        }
    }
}

thread_local! {
    static SIGNATURE_BUFFER: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
}

impl Encrypted {
    async fn server_read_auth_request_pk<H: Handler + Send>(
        &mut self,
        until: Instant,
        handler: &mut H,
        original_packet: &[u8],
        auth_user: &mut String,
        user: &str,
        r: &mut Decoder<&[u8]>,
    ) -> Result<(), H::Error> {
        let auth_request = if let EncryptedState::WaitingAuthRequest(ref mut a) = self.state {
            a
        } else {
            unreachable!()
        };

        let is_real = map_err!(u8::decode(r))?;

        let pubkey_algo = map_err!(String::decode(r))?;
        let pubkey_key = map_err!(Bytes::decode(r))?;
        let key_or_cert = PublicKeyOrCertificate::decode(&pubkey_algo, &pubkey_key);

        // Parse the public key or certificate
        match key_or_cert {
            Ok(pk_or_cert) => {
                debug!("is_real = {is_real:?}");

                // Handle certificates specifically
                let pubkey = match pk_or_cert {
                    PublicKeyOrCertificate::PublicKey { ref key, .. } => key.clone(),
                    PublicKeyOrCertificate::Certificate(ref cert) => {
                        if !cert.cert_type().is_user() {
                            warn!("Certificate is not a user certificate");
                            reject_request(handler, until, &mut self.write, auth_request, Rejected::counted(user.as_bytes(), b"publickey", AuthRejection::InvalidCertificate)).await?;
                            return Ok(());
                        }

                        // Validate certificate expiration. The bounds are None
                        // for OpenSSH's "always valid" sentinels (PROTOCOL.certkeys),
                        // which skips the corresponding check.
                        let now = SystemTime::now();
                        if cert.valid_after_time().map(|t| now < t).unwrap_or_default()
                            || cert
                                .valid_before_time()
                                .map(|t| now > t)
                                .unwrap_or_default()
                        {
                            warn!("Certificate is expired or not yet valid");
                            reject_request(handler, until, &mut self.write, auth_request, Rejected::counted(user.as_bytes(), b"publickey", AuthRejection::InvalidCertificate)).await?;
                            return Ok(());
                        }

                        // Verify the certificate’s signature
                        if cert.verify_signature().is_err() {
                            warn!("Certificate signature is invalid");
                            reject_request(handler, until, &mut self.write, auth_request, Rejected::counted(user.as_bytes(), b"publickey", AuthRejection::InvalidCertificate)).await?;
                            return Ok(());
                        }

                        // Use certificate's public key for authentication
                        PublicKey::new(cert.public_key().clone(), "")
                    }
                };

                // The algorithm named in the request (RFC 4252 §7). For a
                // certificate, the signature algorithm its type maps to.
                let requested_algo = match pk_or_cert {
                    PublicKeyOrCertificate::PublicKey { .. } => {
                        ssh_key::Algorithm::new(&pubkey_algo)
                    }
                    PublicKeyOrCertificate::Certificate(_) => {
                        ssh_key::Algorithm::new_certificate_ext(&pubkey_algo)
                    }
                };

                if is_real != 0 {
                    // `r` decodes the tail of `original_packet`, so the
                    // signed prefix is everything it has consumed so far.
                    let sig_init_buffer = {
                        let init_len = original_packet.len() - r.remaining_len();
                        #[allow(clippy::indexing_slicing)] // length checked
                        &original_packet[0..init_len]
                    };

                    let accepted_probe_matches = if let Some(CurrentRequest::PublicKey {
                        key,
                        algo,
                        sent_pk_ok,
                    }) = &auth_request.current
                    {
                        *sent_pk_ok
                            && algo.as_slice() == pubkey_algo.as_bytes()
                            && key.as_slice() == pubkey_key.as_ref()
                    } else {
                        false
                    };

                    let encoded_signature = map_err!(Vec::<u8>::decode(r))?;

                    let mut signature_reader =
                        map_err!(Decoder::new(encoded_signature.as_slice()))?;
                    let sig = map_err!(Signature::decode(&mut signature_reader))?;
                    map_err!(ensure_end(&signature_reader))?;
                    map_err!(ensure_end(r))?;

                    // RFC 4252 §7 / RFC 8332 §3: the signature must use the
                    // algorithm named in the request. Otherwise a client can
                    // announce rsa-sha2-512 and sign with ssh-rsa (SHA-1).
                    let algorithm = match requested_algo {
                        Ok(algo) if algo == sig.algorithm() => algo,
                        requested => {
                            debug!("signature algorithm does not match the requested one");
                            auth_user.clear();
                            let reason = if requested.is_ok() {
                                AuthRejection::InvalidSignature
                            } else {
                                AuthRejection::PublicKeyAlgorithm
                            };
                            reject_request(handler, until, &mut self.write, auth_request, Rejected::counted(user.as_bytes(), b"publickey", reason)).await?;
                            return Ok(());
                        }
                    };

                    let is_valid = if accepted_probe_matches && user == auth_user {
                        true
                    } else {
                        auth_user.clear();
                        auth_user.push_str(user);
                        let offer = PublicKeyOffer {
                            public_key: &pubkey,
                            algorithm: &algorithm,
                        };
                        let auth = handler.auth_publickey_offered(user, offer).await?;
                        auth == Auth::Accept
                    };

                    if is_valid {
                        let session_id = self.session_id.as_ref();
                        #[allow(clippy::blocks_in_conditions)]
                        if SIGNATURE_BUFFER.with(|buf| {
                            let mut buf = buf.borrow_mut();
                            buf.clear();
                            map_err!(session_id.encode(&mut *buf))?;
                            buf.extend_from_slice(sig_init_buffer);

                            Ok(Verifier::verify(&pubkey, &buf, &sig).is_ok())
                        })? {
                            debug!("signature verified");
                            let auth = match pk_or_cert {
                                PublicKeyOrCertificate::PublicKey { ref key, .. } => {
                                    let key = VerifiedPublicKey {
                                        public_key: key,
                                        algorithm: &algorithm,
                                    };
                                    handler.auth_publickey(user, key).await?
                                }
                                PublicKeyOrCertificate::Certificate(ref cert) => {
                                    handler.auth_openssh_certificate(user, cert).await?
                                }
                            };

                            if auth == Auth::Accept {
                                server_auth_request_success(&mut self.write);
                                self.state = EncryptedState::InitCompression;
                            } else {
                                if let Auth::Reject {
                                    proceed_with_methods,
                                    partial_success,
                                } = auth
                                {
                                    auth_request.partial_success = partial_success;
                                    if let Some(methods) = proceed_with_methods {
                                        auth_request.methods = methods;
                                    }
                                }
                                auth_user.clear();
                                reject_request(handler, until, &mut self.write, auth_request, Rejected::counted(user.as_bytes(), b"publickey", AuthRejection::Handler)).await?;
                            }
                        } else {
                            debug!("signature wrong");
                            auth_user.clear();
                            reject_request(handler, until, &mut self.write, auth_request, Rejected::counted(user.as_bytes(), b"publickey", AuthRejection::InvalidSignature)).await?;
                        }
                    } else {
                        auth_user.clear();
                        reject_request(handler, until, &mut self.write, auth_request, Rejected::counted(user.as_bytes(), b"publickey", AuthRejection::Handler)).await?;
                    }
                    Ok(())
                } else {
                    map_err!(ensure_end(r))?;
                    auth_user.clear();
                    let Ok(algorithm) = requested_algo else {
                        // Not reached: decoding the key already parsed this
                        // name. A signed request would be rejected anyway.
                        debug!("unknown public key algorithm: {pubkey_algo:?}");
                        reject_request(handler, until, &mut self.write, auth_request, Rejected::counted(user.as_bytes(), b"publickey", AuthRejection::PublicKeyAlgorithm)).await?;
                        return Ok(());
                    };
                    auth_user.push_str(user);
                    let offer = PublicKeyOffer {
                        public_key: &pubkey,
                        algorithm: &algorithm,
                    };
                    let auth = handler.auth_publickey_offered(user, offer).await?;
                    match auth {
                        Auth::Accept => {
                            let mut public_key = Vec::new();
                            public_key.extend_from_slice(&pubkey_key);

                            let mut algo = Vec::new();
                            algo.extend_from_slice(pubkey_algo.as_bytes());
                            debug!("pubkey_key: {pubkey_key:?}");
                            push_packet!(self.write, {
                                self.write.push(msg::USERAUTH_PK_OK);
                                map_err!(pubkey_algo.encode(&mut self.write))?;
                                map_err!(pubkey_key.encode(&mut self.write))?;
                            });

                            auth_request.current = Some(CurrentRequest::PublicKey {
                                key: public_key,
                                algo,
                                sent_pk_ok: true,
                            });
                        }
                        auth => {
                            if let Auth::Reject {
                                proceed_with_methods,
                                partial_success,
                            } = auth
                            {
                                auth_request.partial_success = partial_success;
                                if let Some(methods) = proceed_with_methods {
                                    auth_request.methods = methods;
                                }
                            }
                            auth_user.clear();
                            reject_request(handler, until, &mut self.write, auth_request, Rejected::counted(user.as_bytes(), b"publickey", AuthRejection::Handler)).await?;
                        }
                    }
                    Ok(())
                }
            }
            Err(e) => {
                let reason = match e {
                    ssh_key::Error::AlgorithmUnknown | ssh_key::Error::AlgorithmUnsupported { .. } => {
                        AuthRejection::PublicKeyAlgorithm
                    }
                    ssh_key::Error::CertificateValidation | ssh_key::Error::Time => {
                        AuthRejection::InvalidCertificate
                    }
                    e => return Err(crate::Error::from(e).into()),
                };
                debug!("public key error: {e}");
                reject_request(handler, until, &mut self.write, auth_request, Rejected::counted(user.as_bytes(), b"publickey", reason)).await?;
                Ok(())
            }
        }
    }
}

/// A rejection: the request's user name and method, why russh rejects it,
/// and whether it counts toward `max_auth_attempts`.
struct Rejected<'a> {
    user: &'a [u8],
    method: &'a [u8],
    reason: AuthRejection,
    counted: bool,
}

impl<'a> Rejected<'a> {
    fn counted(user: &'a [u8], method: &'a [u8], reason: AuthRejection) -> Self {
        Rejected {
            user,
            method,
            reason,
            counted: true,
        }
    }
}

/// Rejects a request after `Handler::auth_rejected`, with the methods its
/// reply sets, if any.
async fn reject_request<H: Handler + Send>(
    handler: &mut H,
    until: Instant,
    write: &mut Vec<u8>,
    auth_request: &mut AuthRequest,
    rejected: Rejected<'_>,
) -> Result<(), H::Error> {
    if rejected.reason != AuthRejection::Handler {
        // Only the handler grants a partial success.
        auth_request.partial_success = false;
    }
    let reply = handler
        .auth_rejected(rejected.user, rejected.method, rejected.reason)
        .await?;
    if let Some(methods) = reply.proceed_with_methods {
        auth_request.methods = methods;
    }
    reject(until, write, auth_request, rejected.counted).await?;
    Ok(())
}

/// Sends `USERAUTH_FAILURE`, or nothing once this rejection reaches
/// `max_auth_attempts`: the caller then disconnects, as OpenSSH's `sshd`
/// ends the connection with the failure that reaches `MaxAuthTries`
/// instead of answering it.
async fn reject(
    until: Instant,
    write: &mut Vec<u8>,
    auth_request: &mut AuthRequest,
    counted: bool,
) -> Result<(), Error> {
    debug!("rejecting {auth_request:?}");
    auth_request.current = None;
    if counted && !auth_request.partial_success {
        auth_request.rejection_count += 1;
    }
    if !auth_request.is_exhausted() {
        push_packet!(write, {
            write.push(msg::USERAUTH_FAILURE);
            NameList::from(&auth_request.methods).encode(write)?;
            write.push(auth_request.partial_success as u8);
        });
        debug!("packet pushed");
    }
    tokio::time::sleep_until(until).await;
    Ok(())
}

fn server_auth_request_success(buffer: &mut Vec<u8>) {
    push_packet!(buffer, {
        buffer.push(msg::USERAUTH_SUCCESS);
    })
}

async fn read_userauth_info_response<H: Handler + Send, R: Reader>(
    until: Instant,
    handler: &mut H,
    write: &mut Vec<u8>,
    auth_request: &mut AuthRequest,
    user: &str,
    r: &mut Decoder<R>,
) -> Result<bool, H::Error> {
    if let Some(CurrentRequest::KeyboardInteractive { ref submethods }) = auth_request.current {
        let n = map_err!(u32::decode(r))?;

        // Bound both allocation and iteration by remaining packet data to
        // prevent a malicious client from causing a multi-GB allocation or
        // billions of loop iterations with a crafted count.
        // Each response needs at least 4 bytes (length prefix).
        let max_responses = r.remaining_len().saturating_add(3) / 4;
        let n = (n as usize).min(max_responses);
        let mut responses = Vec::with_capacity(n);
        for _ in 0..n {
            responses.push(Bytes::decode(r).ok())
        }
        map_err!(ensure_end(r))?;

        let auth = handler
            .auth_keyboard_interactive(user, submethods, Some(Response(&mut responses.into_iter())))
            .await?;
        reply_userauth_info_response(until, handler, auth_request, write, user, auth).await
    } else {
        let rejected = Rejected::counted(
            user.as_bytes(),
            b"keyboard-interactive",
            AuthRejection::UnexpectedResponse,
        );
        reject_request(handler, until, write, auth_request, rejected).await?;
        Ok(false)
    }
}

async fn reply_userauth_info_response<H: Handler + Send>(
    until: Instant,
    handler: &mut H,
    auth_request: &mut AuthRequest,
    write: &mut Vec<u8>,
    user: &str,
    auth: Auth,
) -> Result<bool, H::Error> {
    match auth {
        Auth::Accept => {
            server_auth_request_success(write);
            Ok(true)
        }
        Auth::Reject {
            proceed_with_methods,
            partial_success,
        } => {
            if let Some(proceed_with_methods) = proceed_with_methods {
                auth_request.methods = proceed_with_methods;
            }
            auth_request.partial_success = partial_success;
            let rejected = Rejected::counted(
                user.as_bytes(),
                b"keyboard-interactive",
                AuthRejection::Handler,
            );
            reject_request(handler, until, write, auth_request, rejected).await?;
            Ok(false)
        }
        Auth::Partial {
            name,
            instructions,
            prompts,
        } => {
            push_userauth_info_request(write, &name, &instructions, &prompts)?;
            Ok(false)
        }
        Auth::UnsupportedMethod => Err(Error::UnsupportedAuthMethod.into()),
    }
}

fn push_userauth_info_request(
    write: &mut Vec<u8>,
    name: &str,
    instructions: &str,
    prompts: &[(Cow<'static, str>, bool)],
) -> Result<(), Error> {
    push_packet!(write, {
        msg::USERAUTH_INFO_REQUEST.encode(write)?;
        name.encode(write)?;
        instructions.encode(write)?;
        "".encode(write)?; // lang, should be empty
        prompts.len().encode(write)?;
        for &(ref a, b) in prompts.iter() {
            a.as_ref().encode(write)?;
            (b as u8).encode(write)?;
        }
        Ok::<(), crate::Error>(())
    })
}

impl Session {
    async fn server_read_authenticated<H: Handler + Send, R: Reader>(
        &mut self,
        handler: &mut H,
        msg: u8,
        r: &mut Decoder<R>,
    ) -> Result<(), H::Error> {
        match msg {
            msg::CHANNEL_OPEN => self.server_handle_channel_open(handler, r).await,
            msg::CHANNEL_CLOSE => {
                let channel_num = map_err!(ChannelId::decode(r))?;
                map_err!(ensure_end(r))?;
                if !self.common.is_established_channel(channel_num) {
                    return Ok(());
                }
                if let Some(ref mut enc) = self.common.encrypted {
                    // Reply with CHANNEL_CLOSE per RFC 4254 Section 5.3.
                    enc.close_from_peer(channel_num)?;
                }
                // Forward the close to the channel before removing it, so that
                // consumers waiting on `Channel::wait()` receive an explicit
                // `ChannelMsg::Close` instead of just seeing `None`.
                if let Some(chan) = self.channels.get(&channel_num) {
                    chan.send(ChannelMsg::Close).await.unwrap_or(())
                }
                self.channels.remove(&channel_num);
                debug!("handler.channel_close {channel_num:?}");
                handler.channel_close(channel_num, self).await
            }
            msg::CHANNEL_EOF => {
                let channel_num = map_err!(ChannelId::decode(r))?;
                map_err!(ensure_end(r))?;
                if !self.common.is_established_channel(channel_num) {
                    return Ok(());
                }
                if let Some(chan) = self.channels.get(&channel_num) {
                    chan.send(ChannelMsg::Eof).await.unwrap_or(())
                }
                debug!("handler.channel_eof {channel_num:?}");
                handler.channel_eof(channel_num, self).await
            }
            msg::CHANNEL_EXTENDED_DATA | msg::CHANNEL_DATA => {
                let channel_num = map_err!(ChannelId::decode(r))?;
                if !self.common.is_established_channel(channel_num) {
                    return Ok(());
                }

                let ext = if msg == msg::CHANNEL_DATA {
                    None
                } else {
                    Some(map_err!(u32::decode(r))?)
                };
                trace!("handler.data {ext:?} {channel_num:?}");
                let data = map_err!(Bytes::decode(r))?;
                map_err!(ensure_end(r))?;
                let target = self.target_window_size;

                #[allow(clippy::collapsible_if)]
                if let Some(ref mut enc) = self.common.encrypted {
                    if enc.adjust_window_size(channel_num, &data, target)? {
                        let window = handler.adjust_window(channel_num, self.target_window_size);
                        if window > 0 {
                            self.target_window_size = window
                        }
                    }
                }
                self.flush()?;
                if let Some(ext) = ext {
                    if let Some(chan) = self.channels.get(&channel_num) {
                        chan.send(ChannelMsg::ExtendedData {
                            ext,
                            data: data.clone(),
                        })
                        .await
                        .unwrap_or(())
                    }
                    handler.extended_data(channel_num, ext, &data, self).await
                } else {
                    if let Some(chan) = self.channels.get(&channel_num) {
                        chan.send(ChannelMsg::Data { data: data.clone() })
                            .await
                            .unwrap_or(())
                    }
                    handler.data(channel_num, &data, self).await
                }
            }

            msg::CHANNEL_WINDOW_ADJUST => {
                let channel_num = map_err!(ChannelId::decode(r))?;
                let amount = map_err!(u32::decode(r))?;
                map_err!(ensure_end(r))?;
                if !self.common.is_established_channel(channel_num) {
                    return Ok(());
                }
                let mut new_size = 0;
                if let Some(ref mut enc) = self.common.encrypted {
                    let channel = enc
                        .channels
                        .get_mut(&channel_num)
                        .ok_or(Error::Inconsistent)?;
                    new_size = channel.recipient_window_size.saturating_add(amount);
                    channel.recipient_window_size = new_size;
                }
                let is_rekeying = self.kex.active();
                let common = &mut self.common;
                if let Some(enc) = common.encrypted.as_mut() {
                    new_size -= enc.flush_pending_with_writer(
                        &mut common.packet_writer,
                        channel_num,
                        is_rekeying,
                    )? as u32;
                }
                if let Some(chan) = self.channels.get(&channel_num) {
                    chan.window_size().grow(amount).await;
                    // Use try_send to avoid blocking the session loop when channel buffer is full.
                    // WindowAdjusted is informational - the critical side effect (updating
                    // WindowSizeRef and notifying ChannelTx) already happens in grow().
                    let _ = chan.try_send(ChannelMsg::WindowAdjusted { new_size });
                }
                debug!("handler.window_adjusted {channel_num:?}");
                handler.window_adjusted(channel_num, new_size, self).await
            }

            msg::CHANNEL_OPEN_CONFIRMATION => {
                debug!("channel_open_confirmation");
                let msg = ChannelOpenConfirmation::parse(r)?;
                map_err!(ensure_end(r))?;
                let local_id = ChannelId(msg.recipient_channel);

                if !self.common.is_pending_channel_open(local_id) {
                    return Err(Error::Inconsistent.into());
                }
                if let Some(ref mut enc) = self.common.encrypted {
                    if let Some(parameters) = enc.channels.get_mut(&local_id) {
                        parameters.confirm(&msg);
                    } else {
                        // We've not requested this channel, close connection.
                        return Err(Error::Inconsistent.into());
                    }
                } else {
                    return Err(Error::Inconsistent.into());
                };

                if let Some(channel) = self.channels.get(&local_id) {
                    channel
                        .send(ChannelMsg::Open {
                            id: local_id,
                            max_packet_size: msg.maximum_packet_size,
                            window_size: msg.initial_window_size,
                        })
                        .await
                        .unwrap_or(());
                } else {
                    error!("no channel for id {local_id:?}");
                }
                handler
                    .channel_open_confirmation(
                        local_id,
                        msg.maximum_packet_size,
                        msg.initial_window_size,
                        self,
                    )
                    .await
            }

            msg::CHANNEL_REQUEST => {
                let channel_num = map_err!(ChannelId::decode(r))?;
                let req_type = map_err!(String::decode(r))?;
                let wants_reply = map_err!(u8::decode(r))?;
                if let Some(ref mut enc) = self.common.encrypted
                    && let Some(channel) = enc.channels.get_mut(&channel_num)
                {
                    channel.wants_reply = wants_reply != 0;
                }
                if !self.common.is_established_channel(channel_num) {
                    // Request for a channel that was never opened (or whose open
                    // was denied): drop it without invoking any handler callback.
                    return Ok(());
                }
                match req_type.as_str() {
                    "pty-req" => {
                        let term = map_err!(String::decode(r))?;
                        let col_width = map_err!(u32::decode(r))?;
                        let row_height = map_err!(u32::decode(r))?;
                        let pix_width = map_err!(u32::decode(r))?;
                        let pix_height = map_err!(u32::decode(r))?;
                        let mut modes = [(Pty::TTY_OP_END, 0); 130];
                        let mut i = 0;
                        {
                            let mode_string = map_err!(Bytes::decode(r))?;
                            let mut mode_bytes = mode_string.as_ref();
                            while !mode_bytes.is_empty() {
                                #[allow(clippy::indexing_slicing)] // length checked
                                let code = mode_bytes[0];
                                if code == 0 {
                                    if mode_bytes.len() != 1 {
                                        return Err(Error::Inconsistent.into());
                                    }
                                    break;
                                }
                                if mode_bytes.len() < 5 {
                                    return Err(Error::Inconsistent.into());
                                }
                                #[allow(clippy::indexing_slicing)] // length checked
                                let num = BigEndian::read_u32(&mode_bytes[1..5]);
                                debug!("code = {code:?}");
                                if i >= modes.len() {
                                    error!("pty-req: too many pty codes");
                                    return Err(Error::Inconsistent.into());
                                }
                                if let Some(code) = Pty::from_u8(code) {
                                    #[allow(clippy::indexing_slicing)]
                                    // i < modes.len() checked above
                                    {
                                        modes[i] = (code, num);
                                    }
                                } else {
                                    info!("pty-req: unknown pty code {code:?}");
                                }
                                i += 1;

                                #[allow(clippy::indexing_slicing, reason = "length checked")]
                                {
                                    mode_bytes = &mode_bytes[5..];
                                }
                            }
                        }
                        map_err!(ensure_end(r))?;

                        if let Some(chan) = self.channels.get(&channel_num) {
                            // Only the first `i` entries were decoded from the
                            // request; the rest of `modes` is padding and must
                            // not be passed on as if the client had sent it.
                            #[allow(clippy::indexing_slicing)] // `i <= modes.len()` checked above
                            let terminal_modes = modes[..i].to_vec();
                            let _ = chan
                                .send(ChannelMsg::RequestPty {
                                    want_reply: true,
                                    term: term.clone(),
                                    col_width,
                                    row_height,
                                    pix_width,
                                    pix_height,
                                    terminal_modes,
                                })
                                .await;
                        }

                        debug!("handler.pty_request {channel_num:?}");
                        #[allow(clippy::indexing_slicing)] // `modes` length checked
                        handler
                            .pty_request(
                                channel_num,
                                &term,
                                col_width,
                                row_height,
                                pix_width,
                                pix_height,
                                &modes[0..i],
                                self,
                            )
                            .await
                    }
                    "x11-req" => {
                        let single_connection = map_err!(u8::decode(r))? != 0;
                        let x11_auth_protocol = map_err!(String::decode(r))?;
                        let x11_auth_cookie = map_err!(String::decode(r))?;
                        let x11_screen_number = map_err!(u32::decode(r))?;
                        map_err!(ensure_end(r))?;

                        if let Some(chan) = self.channels.get(&channel_num) {
                            let _ = chan
                                .send(ChannelMsg::RequestX11 {
                                    want_reply: true,
                                    single_connection,
                                    x11_authentication_cookie: x11_auth_cookie.clone(),
                                    x11_authentication_protocol: x11_auth_protocol.clone(),
                                    x11_screen_number,
                                })
                                .await;
                        }
                        debug!("handler.x11_request {channel_num:?}");
                        handler
                            .x11_request(
                                channel_num,
                                single_connection,
                                &x11_auth_protocol,
                                &x11_auth_cookie,
                                x11_screen_number,
                                self,
                            )
                            .await
                    }
                    "env" => {
                        let env_variable = map_err!(String::decode(r))?;
                        let env_value = map_err!(String::decode(r))?;
                        map_err!(ensure_end(r))?;

                        if let Some(chan) = self.channels.get(&channel_num) {
                            let _ = chan
                                .send(ChannelMsg::SetEnv {
                                    want_reply: true,
                                    variable_name: env_variable.clone(),
                                    variable_value: env_value.clone(),
                                })
                                .await;
                        }

                        debug!("handler.env_request {channel_num:?}");
                        handler
                            .env_request(channel_num, &env_variable, &env_value, self)
                            .await
                    }
                    "shell" => {
                        map_err!(ensure_end(r))?;
                        if let Some(chan) = self.channels.get(&channel_num) {
                            let _ = chan
                                .send(ChannelMsg::RequestShell { want_reply: true })
                                .await;
                        }
                        debug!("handler.shell_request {channel_num:?}");
                        handler.shell_request(channel_num, self).await
                    }
                    "auth-agent-req@openssh.com" => {
                        map_err!(ensure_end(r))?;
                        if let Some(chan) = self.channels.get(&channel_num) {
                            let _ = chan
                                .send(ChannelMsg::AgentForward { want_reply: true })
                                .await;
                        }
                        debug!("handler.agent_request {channel_num:?}");

                        let response = handler.agent_request(channel_num, self).await?;
                        if response {
                            self.channel_success(channel_num)?
                        } else {
                            self.channel_failure(channel_num)?
                        }
                        Ok(())
                    }
                    "exec" => {
                        let req = map_err!(Bytes::decode(r))?;
                        map_err!(ensure_end(r))?;
                        if let Some(chan) = self.channels.get(&channel_num) {
                            let _ = chan
                                .send(ChannelMsg::Exec {
                                    want_reply: true,
                                    command: req.to_vec(),
                                })
                                .await;
                        }
                        debug!("handler.exec_request {channel_num:?}");
                        handler.exec_request(channel_num, &req, self).await
                    }
                    "subsystem" => {
                        let name = map_err!(String::decode(r))?;
                        map_err!(ensure_end(r))?;

                        if let Some(chan) = self.channels.get(&channel_num) {
                            let _ = chan
                                .send(ChannelMsg::RequestSubsystem {
                                    want_reply: true,
                                    name: name.clone(),
                                })
                                .await;
                        }
                        debug!("handler.subsystem_request {channel_num:?}");
                        handler.subsystem_request(channel_num, &name, self).await
                    }
                    "window-change" => {
                        let col_width = map_err!(u32::decode(r))?;
                        let row_height = map_err!(u32::decode(r))?;
                        let pix_width = map_err!(u32::decode(r))?;
                        let pix_height = map_err!(u32::decode(r))?;
                        map_err!(ensure_end(r))?;

                        if let Some(chan) = self.channels.get(&channel_num) {
                            let _ = chan
                                .send(ChannelMsg::WindowChange {
                                    col_width,
                                    row_height,
                                    pix_width,
                                    pix_height,
                                })
                                .await;
                        }

                        debug!("handler.window_change {channel_num:?}");
                        handler
                            .window_change_request(
                                channel_num,
                                col_width,
                                row_height,
                                pix_width,
                                pix_height,
                                self,
                            )
                            .await
                    }
                    "signal" => {
                        let signal = Sig::from_name(&map_err!(String::decode(r))?);
                        map_err!(ensure_end(r))?;
                        if let Some(chan) = self.channels.get(&channel_num) {
                            chan.send(ChannelMsg::Signal {
                                signal: signal.clone(),
                            })
                            .await
                            .unwrap_or(())
                        }
                        debug!("handler.signal {channel_num:?} {signal:?}");
                        handler.signal(channel_num, signal, self).await
                    }
                    x => {
                        warn!("unknown channel request {x}");
                        self.channel_failure(channel_num)?;
                        Ok(())
                    }
                }
            }
            msg::GLOBAL_REQUEST => {
                let req_type = map_err!(String::decode(r))?;
                self.common.wants_reply = map_err!(u8::decode(r))? != 0;
                match req_type.as_str() {
                    "tcpip-forward" => {
                        let address = map_err!(String::decode(r))?;
                        let port = map_err!(u32::decode(r))?;
                        map_err!(ensure_end(r))?;
                        debug!("handler.tcpip_forward {address:?} {port:?}");
                        let mut returned_port = port;
                        let result = handler
                            .tcpip_forward(&address, &mut returned_port, self)
                            .await?;
                        if result {
                            if self.common.wants_reply
                                && let Some(ref mut enc) = self.common.encrypted
                            {
                                self.common.wants_reply = false;
                                push_packet!(enc.write, {
                                    enc.write.push(msg::REQUEST_SUCCESS);
                                    if port == 0 && returned_port != 0 {
                                        map_err!(returned_port.encode(&mut enc.write))?;
                                    }
                                })
                            }
                        } else {
                            self.request_failure();
                        }
                        Ok(())
                    }
                    "cancel-tcpip-forward" => {
                        let address = map_err!(String::decode(r))?;
                        let port = map_err!(u32::decode(r))?;
                        map_err!(ensure_end(r))?;
                        debug!("handler.cancel_tcpip_forward {address:?} {port:?}");
                        let result = handler.cancel_tcpip_forward(&address, port, self).await?;
                        if result {
                            self.request_success();
                        } else {
                            self.request_failure();
                        }
                        Ok(())
                    }
                    "streamlocal-forward@openssh.com" => {
                        let server_socket_path = map_err!(String::decode(r))?;
                        map_err!(ensure_end(r))?;
                        debug!("handler.streamlocal_forward {server_socket_path:?}");
                        let result = handler
                            .streamlocal_forward(&server_socket_path, self)
                            .await?;
                        if result {
                            self.request_success();
                        } else {
                            self.request_failure();
                        }
                        Ok(())
                    }
                    "cancel-streamlocal-forward@openssh.com" => {
                        let socket_path = map_err!(String::decode(r))?;
                        map_err!(ensure_end(r))?;
                        debug!("handler.cancel_streamlocal_forward {socket_path:?}");
                        let result = handler
                            .cancel_streamlocal_forward(&socket_path, self)
                            .await?;
                        if result {
                            self.request_success();
                        } else {
                            self.request_failure();
                        }
                        Ok(())
                    }
                    _ => {
                        self.request_failure();
                        Ok(())
                    }
                }
            }
            msg::CHANNEL_OPEN_FAILURE => {
                debug!("channel_open_failure");
                let channel_num = map_err!(ChannelId::decode(r))?;
                let reason = ChannelOpenFailure::from_u32(map_err!(u32::decode(r))?)
                    .unwrap_or(ChannelOpenFailure::AdministrativelyProhibited);
                let description = map_err!(String::decode(r))?;
                let language_tag = map_err!(String::decode(r))?;
                map_err!(ensure_end(r))?;

                trace!("Channel open failure description: {description}");
                trace!("Channel open failure language tag: {language_tag}");

                if !self.common.is_pending_channel_open(channel_num) {
                    return Ok(());
                }
                if let Some(ref mut enc) = self.common.encrypted {
                    enc.channels.remove(&channel_num);
                }

                if let Some(channel_sender) = self.channels.remove(&channel_num) {
                    channel_sender
                        .send(ChannelMsg::OpenFailure(reason))
                        .await
                        .map_err(|_| crate::Error::SendError)?;
                }

                Ok(())
            }
            msg::REQUEST_SUCCESS => {
                trace!("Global Request Success");
                match self.open_global_requests.pop_front() {
                    Some(GlobalRequestResponse::Keepalive) => {
                        map_err!(ensure_end(r))?;
                        // ignore keepalives
                    }
                    Some(GlobalRequestResponse::Ping(return_channel)) => {
                        map_err!(ensure_end(r))?;
                        let _ = return_channel.send(());
                    }
                    Some(GlobalRequestResponse::TcpIpForward(return_channel)) => {
                        let result = if r.is_finished() {
                            // If a specific port was requested, the reply has no data
                            Some(0)
                        } else {
                            match u32::decode(r) {
                                Ok(port) => {
                                    if let Err(e) = ensure_end(r) {
                                        error!(
                                            "Error parsing port for TcpIpForward request: {e:?}"
                                        );
                                        None
                                    } else {
                                        Some(port)
                                    }
                                }
                                Err(e) => {
                                    error!("Error parsing port for TcpIpForward request: {e:?}");
                                    None
                                }
                            }
                        };
                        let _ = return_channel.send(result);
                    }
                    Some(GlobalRequestResponse::CancelTcpIpForward(return_channel)) => {
                        map_err!(ensure_end(r))?;
                        let _ = return_channel.send(true);
                    }
                    _ => {
                        error!("Received global request failure for unknown request!")
                    }
                }
                Ok(())
            }
            msg::REQUEST_FAILURE => {
                trace!("global request failure");
                map_err!(ensure_end(r))?;
                match self.open_global_requests.pop_front() {
                    Some(GlobalRequestResponse::Keepalive) => {
                        // ignore keepalives
                    }
                    Some(GlobalRequestResponse::Ping(return_channel)) => {
                        let _ = return_channel.send(());
                    }
                    Some(GlobalRequestResponse::TcpIpForward(return_channel)) => {
                        let _ = return_channel.send(None);
                    }
                    Some(GlobalRequestResponse::CancelTcpIpForward(return_channel)) => {
                        let _ = return_channel.send(false);
                    }
                    _ => {
                        error!("Received global request failure for unknown request!")
                    }
                }
                Ok(())
            }
            m => {
                debug!("unknown message received: {m:?}");
                Ok(())
            }
        }
    }

    async fn server_handle_channel_open<H: Handler + Send, R: Reader>(
        &mut self,
        handler: &mut H,
        r: &mut Decoder<R>,
    ) -> Result<(), H::Error> {
        let msg = OpenChannelMessage::parse(r)?;

        let sender_channel = if let Some(ref mut enc) = self.common.encrypted {
            enc.new_channel_id()
        } else {
            unreachable!()
        };
        let channel_params = ChannelParams {
            recipient_channel: msg.recipient_channel,

            // "sender" is the local end, i.e. we're the sender, the remote is the recipient.
            sender_channel,

            recipient_window_size: msg.recipient_window_size,
            sender_window_size: self.common.config.window_size,
            recipient_maximum_packet_size: msg.recipient_maximum_packet_size,
            sender_maximum_packet_size: self.common.config.maximum_packet_size,
            confirmed: true,
            wants_reply: false,
            pending_data: std::collections::VecDeque::new(),
            pending_eof: false,
            pending_close: false,
        };

        let (channel, channel_ref) = Channel::new(
            sender_channel,
            self.sender.sender.clone(),
            channel_params.recipient_maximum_packet_size,
            channel_params.recipient_window_size,
            self.common.config.channel_buffer_size,
        );

        let pending = PendingChannelOpen {
            recipient_channel: msg.recipient_channel,
            sender_channel,
            window_size: self.common.config.window_size,
            packet_size: self.common.config.maximum_packet_size,
            channel_ref,
            channel_params,
        };
        let reply = ChannelOpenHandle::new(
            self.sender.priority_sender.clone(),
            pending,
            |pending, result| Msg::ChannelOpenReply { pending, result },
        );

        match &msg.typ {
            ChannelType::Session => handler.channel_open_session(channel, reply, self).await,
            ChannelType::X11 {
                originator_address,
                originator_port,
            } => {
                handler
                    .channel_open_x11(channel, originator_address, *originator_port, reply, self)
                    .await
            }
            ChannelType::DirectTcpip(d) => {
                handler
                    .channel_open_direct_tcpip(
                        channel,
                        &d.host_to_connect,
                        d.port_to_connect,
                        &d.originator_address,
                        d.originator_port,
                        reply,
                        self,
                    )
                    .await
            }
            ChannelType::ForwardedTcpIp(d) => {
                handler
                    .channel_open_forwarded_tcpip(
                        channel,
                        &d.host_to_connect,
                        d.port_to_connect,
                        &d.originator_address,
                        d.originator_port,
                        reply,
                        self,
                    )
                    .await
            }
            ChannelType::DirectStreamLocal(d) => {
                handler
                    .channel_open_direct_streamlocal(channel, &d.socket_path, reply, self)
                    .await
            }
            ChannelType::ForwardedStreamLocal(_) => {
                if let Some(ref mut enc) = self.common.encrypted {
                    msg.fail(
                        &mut enc.write,
                        msg::SSH_OPEN_ADMINISTRATIVELY_PROHIBITED,
                        b"Unsupported channel type",
                    )?;
                }
                Ok(())
            }
            ChannelType::AgentForward => {
                if let Some(ref mut enc) = self.common.encrypted {
                    msg.fail(
                        &mut enc.write,
                        msg::SSH_OPEN_ADMINISTRATIVELY_PROHIBITED,
                        b"Unsupported channel type",
                    )?;
                }
                Ok(())
            }
            ChannelType::Unknown { typ } => {
                debug!("unknown channel type: {typ}");
                if let Some(ref mut enc) = self.common.encrypted {
                    msg.unknown_type(&mut enc.write)?;
                }
                Ok(())
            }
        }
    }
}

//! Client-side authentication with FIDO/U2F security keys
//! (`sk-ssh-ed25519@openssh.com` and `sk-ecdsa-sha2-nistp256@openssh.com`),
//! without an SSH agent.
//!
//! This module is hardware-agnostic: the caller supplies the code that talks
//! to the authenticator by implementing [`SecurityKeyDevice`]. Everything else
//! is handled here:
//!
//! * [`SkKeyInfo`] extracts the application, flags and key handle from an
//!   OpenSSH security key stub (the `id_ed25519_sk` file, or what
//!   `ssh-keygen -K` writes for a resident key);
//! * [`SkSigner`] implements [`auth::Signer`](crate::auth::Signer), so it can
//!   be passed to [`Handle::authenticate_publickey_with`][apw] or, with an
//!   OpenSSH certificate for the key, to
//!   [`Handle::authenticate_certificate_with`][acw];
//! * the signature is put in its SSH wire form, including the authenticator
//!   flags and counter, and ECDSA signatures are converted from the DER form
//!   authenticators return ([`ecdsa_der_to_ssh_signature`]);
//! * the authenticator's answer is checked before it is sent, so that a wrong
//!   one is an error here instead of a failed attempt on the server: the
//!   flags it reports must cover what the key requires, and the signature
//!   must verify with the public key (for `sk-ecdsa-sha2-nistp256` keys, only
//!   when russh is built with the `key-ecdsa` feature).
//!
//! [apw]: crate::client::Handle::authenticate_publickey_with
//! [acw]: crate::client::Handle::authenticate_certificate_with
//!
//! # Wire format
//!
//! The signer receives the userauth data buffer and gives it back with the
//! signature appended:
//!
//! ```text
//! uint32  total_len
//! string  algorithm        "sk-ssh-ed25519@openssh.com" or
//!                          "sk-ecdsa-sha2-nistp256@openssh.com"
//! string  inner_signature  Ed25519: the raw 64 bytes
//!                          ECDSA: mpint r || mpint s
//! byte    flags            authenticator data flags (UP 0x01, UV 0x04)
//! uint32  counter          authenticator signature counter
//! ```
//!
//! The authenticator signs
//! `SHA256(application) || flags || counter || SHA256(data)`. A FIDO
//! `getAssertion` with `clientDataHash = SHA256(data)` and
//! `rpId = application` produces exactly that, so no extra cryptography is
//! needed here, only encoding.
//!
//! # Two different `flags`
//!
//! * [`SkKeyInfo::flags`] / [`SkSignRequest::flags`] come from the key stub,
//!   were chosen when the key was created (for example
//!   [`SK_FLAG_USER_VERIFICATION`] when the key was generated with
//!   `-O verify-required`), and tell the device what to ask for.
//! * [`SkAssertion::auth_flags`] is returned by the authenticator (the UP/UV
//!   bits of the authenticator data) and is what goes into the SSH signature.
//!
//! The two meet in one place: every [`SK_FLAG_USER_PRESENCE`] and
//! [`SK_FLAG_USER_VERIFICATION`] bit set in the key flags must also be set in
//! the flags the authenticator returns, or [`SkSigner`] fails with
//! [`SkError::AuthFlagsMissing`]. The server makes the final decision either
//! way.
//!
//! # Example
//!
//! ```no_run
//! use russh::keys::sk::{
//!     SecurityKeyDevice, SkAssertion, SkKeyInfo, SkSignRequest, SkSigner,
//! };
//!
//! /// Talks to the authenticator (CTAP2, WebAuthn, ...).
//! struct MyDevice;
//!
//! impl SecurityKeyDevice for MyDevice {
//!     type Error = std::io::Error;
//!
//!     async fn sign(&mut self, req: SkSignRequest) -> Result<SkAssertion, Self::Error> {
//!         // getAssertion(rpId = req.application,
//!         //              clientDataHash = req.client_data_hash,
//!         //              allowList = [req.key_handle.as_bytes()])
//!         # let _ = req;
//!         Err(std::io::ErrorKind::Unsupported.into())
//!     }
//! }
//!
//! async fn login<H: russh::client::Handler>(
//!     session: &mut russh::client::Handle<H>,
//!     stub: &str,
//! ) -> Result<bool, Box<dyn std::error::Error>> {
//!     let info = SkKeyInfo::from_openssh(stub, None)?;
//!     let public_key = info.public_key.clone();
//!     let mut signer = SkSigner::new(info, MyDevice);
//!     let result = session
//!         .authenticate_publickey_with("user", public_key, None, &mut signer)
//!         .await?;
//!     Ok(result.success())
//! }
//! ```
//!
//! # Security
//!
//! This module never holds a PIN: asking for it belongs to the
//! [`SecurityKeyDevice`] implementation. The key handle is useless without
//! the authenticator, but is still kept in a [`SkKeyHandle`], which is wiped
//! when dropped and redacted from `Debug` output; do not log it either.

use std::future::Future;

use sha2::{Digest, Sha256};
use signature::Verifier;
use ssh_key::private::KeypairData;
use ssh_key::public::KeyData;
use ssh_key::{Algorithm, PrivateKey, PublicKey, Signature};
use thiserror::Error;
use zeroize::Zeroizing;

use crate::auth::Signer;
use crate::helpers::append_signature_blob;
use crate::keys::agent::AgentIdentity;

/// Key flag: the authenticator requires user presence (touch).
pub const SK_FLAG_USER_PRESENCE: u8 = 0x01;
/// Key flag: the authenticator requires user verification (PIN/biometrics).
/// Set on keys created with `-O verify-required`.
pub const SK_FLAG_USER_VERIFICATION: u8 = 0x04;
/// Key flag: the key is a resident (discoverable) credential.
pub const SK_FLAG_RESIDENT: u8 = 0x20;

const ED25519_SIGNATURE_LEN: usize = 64;
const P256_COMPONENT_LEN: usize = 32;

/// An error when handling a security key or a signature coming from one.
#[derive(Debug, Error)]
pub enum SkError {
    /// The key is not a `sk-*` key.
    #[error("not a security key: {0}")]
    NotSecurityKey(Algorithm),
    /// The key is encrypted and no passphrase was supplied.
    #[error("the security key stub is encrypted and needs a passphrase")]
    PassphraseRequired,
    /// The key is encrypted but russh was built without `key-encryption`.
    #[error("the security key stub is encrypted but the `key-encryption` feature is disabled")]
    EncryptionUnsupported,
    /// The key could not be read.
    #[error(transparent)]
    Key(#[from] ssh_key::Error),
    /// The signature returned by the device is malformed.
    #[error("invalid signature from the security key: {0}")]
    InvalidSignature(&'static str),
    /// The authenticator did not report the user presence or verification
    /// that the key requires (see [`SkKeyInfo::flags`]).
    #[error(
        "the security key did not report the user presence or verification the key requires \
         (required flags {required:#04x}, returned {returned:#04x})"
    )]
    AuthFlagsMissing {
        /// The [`SK_FLAG_USER_PRESENCE`] and [`SK_FLAG_USER_VERIFICATION`]
        /// bits of the key flags.
        required: u8,
        /// [`SkAssertion::auth_flags`].
        returned: u8,
    },
    /// The signature returned by the device does not verify with the public
    /// key (typically another credential, or another application, signed).
    #[error("the signature from the security key does not verify with its public key")]
    VerificationFailed,
}

/// A FIDO key handle (credential id).
///
/// It is useless without the authenticator that created it, but is still
/// treated as sensitive: the bytes are wiped when it is dropped (every clone
/// included), and its `Debug` output only shows the length.
#[derive(Clone, PartialEq, Eq)]
pub struct SkKeyHandle(Zeroizing<Vec<u8>>);

impl SkKeyHandle {
    /// Wraps a key handle. Passing a `Vec<u8>` moves it in without a copy
    /// being left behind.
    pub fn new(bytes: impl Into<Vec<u8>>) -> Self {
        Self(Zeroizing::new(bytes.into()))
    }

    /// The key handle, to give to the authenticator.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl AsRef<[u8]> for SkKeyHandle {
    fn as_ref(&self) -> &[u8] {
        self.as_bytes()
    }
}

impl From<Vec<u8>> for SkKeyHandle {
    fn from(bytes: Vec<u8>) -> Self {
        Self::new(bytes)
    }
}

impl From<&[u8]> for SkKeyHandle {
    fn from(bytes: &[u8]) -> Self {
        Self::new(bytes)
    }
}

impl std::fmt::Debug for SkKeyHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "<{} bytes redacted>", self.0.len())
    }
}

/// What is needed from a `sk-*` private key stub to sign with the
/// authenticator that holds the actual private key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SkKeyInfo {
    /// The `sk-*` public key. It carries the FIDO application, see
    /// [`SkKeyInfo::application`].
    pub public_key: PublicKey,
    /// The key flags stored in the stub (for example
    /// [`SK_FLAG_USER_VERIFICATION`]). Not to be confused with the flags the
    /// authenticator returns, see the [module documentation](self).
    pub flags: u8,
    /// The key handle / credential id.
    pub key_handle: SkKeyHandle,
}

impl SkKeyInfo {
    /// The FIDO application (relying party id) of the key, normally
    /// `"ssh:"`.
    ///
    /// It is read from [`public_key`](Self::public_key), where it is part of
    /// what the server verifies, so the two cannot disagree. `None` if
    /// `public_key` is not a `sk-*` key (which [`SkKeyInfo::from_private_key`]
    /// and [`SkKeyInfo::from_openssh`] never produce).
    pub fn application(&self) -> Option<&str> {
        sk_application(self.public_key.key_data())
    }

    /// Extracts the security key information from a decoded `sk-*` private
    /// key. Fails with [`SkError::NotSecurityKey`] for any other key type,
    /// and with [`SkError::PassphraseRequired`] if the key is still encrypted.
    pub fn from_private_key(key: &PrivateKey) -> Result<Self, SkError> {
        if !is_sk_algorithm(&key.algorithm()) {
            return Err(SkError::NotSecurityKey(key.algorithm()));
        }
        let (flags, key_handle) = match key.key_data() {
            KeypairData::SkEd25519(sk) => (sk.flags(), SkKeyHandle::new(sk.key_handle())),
            KeypairData::SkEcdsaSha2NistP256(sk) => {
                (sk.flags(), SkKeyHandle::new(sk.key_handle()))
            }
            _ if key.is_encrypted() => return Err(SkError::PassphraseRequired),
            _ => return Err(SkError::NotSecurityKey(key.algorithm())),
        };
        Ok(Self {
            public_key: key.public_key().clone(),
            flags,
            key_handle,
        })
    }

    /// Parses an OpenSSH private key file (`-----BEGIN OPENSSH PRIVATE KEY-----`)
    /// holding a `sk-*` key, decrypting it with `passphrase` if needed.
    ///
    /// Decryption requires the `key-encryption` feature.
    pub fn from_openssh(pem: &str, passphrase: Option<&[u8]>) -> Result<Self, SkError> {
        let key = PrivateKey::from_openssh(pem)?;
        if !is_sk_algorithm(&key.algorithm()) {
            return Err(SkError::NotSecurityKey(key.algorithm()));
        }
        if !key.is_encrypted() {
            return Self::from_private_key(&key);
        }
        #[cfg(feature = "key-encryption")]
        {
            let passphrase = passphrase.ok_or(SkError::PassphraseRequired)?;
            Self::from_private_key(&key.decrypt(passphrase)?)
        }
        #[cfg(not(feature = "key-encryption"))]
        {
            let _ = passphrase;
            Err(SkError::EncryptionUnsupported)
        }
    }
}

fn is_sk_algorithm(algorithm: &Algorithm) -> bool {
    matches!(
        algorithm,
        Algorithm::SkEd25519 | Algorithm::SkEcdsaSha2NistP256
    )
}

/// The FIDO application of a `sk-*` public key, `None` for any other key.
fn sk_application(key: &KeyData) -> Option<&str> {
    match key {
        KeyData::SkEd25519(sk) => Some(sk.application()),
        KeyData::SkEcdsaSha2NistP256(sk) => Some(sk.application()),
        _ => None,
    }
}

/// A request to the authenticator to sign the SSH userauth data.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SkSignRequest {
    /// [`Algorithm::SkEd25519`] or [`Algorithm::SkEcdsaSha2NistP256`].
    pub algorithm: Algorithm,
    /// The FIDO application (relying party id), normally `"ssh:"`.
    pub application: String,
    /// The key flags from the stub, see [`SkKeyInfo::flags`].
    pub flags: u8,
    /// The key handle / credential id.
    pub key_handle: SkKeyHandle,
    /// The raw SSH userauth data (session id and userauth request).
    pub data: Vec<u8>,
    /// `SHA-256(data)`, the FIDO `clientDataHash`.
    pub client_data_hash: [u8; 32],
}

/// The authenticator's answer to an [`SkSignRequest`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SkAssertion {
    /// The signature over
    /// `SHA256(application) || auth_flags || counter || SHA256(data)`.
    ///
    /// * Ed25519: the raw 64 bytes.
    /// * ECDSA: the ASN.1 DER `ECDSA-Sig-Value`, as returned by FIDO
    ///   authenticators and WebAuthn APIs. (Raw `r || s` is not accepted
    ///   here, as it cannot be told apart from a short DER signature; convert
    ///   it with [`ecdsa_raw_to_ssh_signature`] first if needed.)
    pub signature: Vec<u8>,
    /// The flags byte of the authenticator data (UP `0x01`, UV `0x04`).
    /// It is sent to the server as the signature's `flags`, and must include
    /// the UP/UV bits the key requires ([`SkError::AuthFlagsMissing`]
    /// otherwise).
    pub auth_flags: u8,
    /// The signature counter of the authenticator data.
    pub counter: u32,
}

/// The code that talks to the FIDO authenticator.
pub trait SecurityKeyDevice: Send {
    /// The error type of the device (user cancelled, device removed, wrong
    /// PIN...).
    type Error: Send;

    /// Asks the authenticator to sign `req`. This usually involves waiting for
    /// the user to touch the device, and possibly to enter a PIN.
    fn sign(
        &mut self,
        req: SkSignRequest,
    ) -> impl Future<Output = Result<SkAssertion, Self::Error>> + Send;
}

/// An error returned by [`SkSigner`].
#[derive(Debug, Error)]
pub enum SkAuthError<E> {
    /// The device failed to sign.
    #[error("security key device error: {0}")]
    Device(E),
    /// The session is gone.
    #[error(transparent)]
    Send(#[from] crate::SendError),
    /// The server asked for a signature by a key, or by a certificate for a
    /// key, that is not the configured security key.
    #[error("the key to sign with is not the configured security key")]
    KeyMismatch,
    /// The device's answer was refused: the signature is malformed or does
    /// not verify, or the flags the key requires are missing.
    #[error(transparent)]
    Signature(#[from] SkError),
    /// The signature could not be encoded.
    #[error("could not encode the signature: {0}")]
    Encoding(ssh_encoding::Error),
}

/// An [`auth::Signer`](crate::auth::Signer) for a `sk-*` key, backed by a
/// [`SecurityKeyDevice`].
///
/// See the [module documentation](self) for an example.
pub struct SkSigner<D: SecurityKeyDevice> {
    info: SkKeyInfo,
    device: D,
}

impl<D: SecurityKeyDevice> SkSigner<D> {
    /// Creates a signer for the key described by `info`, signing with
    /// `device`.
    pub fn new(info: SkKeyInfo, device: D) -> Self {
        Self { info, device }
    }

    /// The key this signer signs with.
    pub fn info(&self) -> &SkKeyInfo {
        &self.info
    }

    /// The public key to pass to
    /// [`Handle::authenticate_publickey_with`][crate::client::Handle::authenticate_publickey_with].
    pub fn public_key(&self) -> &PublicKey {
        &self.info.public_key
    }

    /// The device.
    pub fn device(&self) -> &D {
        &self.device
    }

    /// The device, mutably.
    pub fn device_mut(&mut self) -> &mut D {
        &mut self.device
    }

    /// Gives back the key information and the device.
    pub fn into_parts(self) -> (SkKeyInfo, D) {
        (self.info, self.device)
    }
}

impl<D: SecurityKeyDevice> Signer for SkSigner<D> {
    type Error = SkAuthError<D::Error>;

    async fn auth_sign(
        &mut self,
        key: &AgentIdentity,
        _hash_alg: Option<ssh_key::HashAlg>,
        mut to_sign: Vec<u8>,
    ) -> Result<Vec<u8>, Self::Error> {
        // With a certificate, the key that signs is its subject key: the
        // data to sign already names the certificate, and the signature is a
        // plain `sk-*` one, exactly as for the key alone.
        let subject = match key {
            AgentIdentity::PublicKey { key, .. } => key.key_data(),
            AgentIdentity::Certificate { certificate, .. } => certificate.public_key(),
        };
        if subject != self.info.public_key.key_data() {
            return Err(SkAuthError::KeyMismatch);
        }
        // `None` if the configured key is not a `sk-*` key.
        let Some(application) = self.info.application() else {
            return Err(SkAuthError::KeyMismatch);
        };
        let algorithm = self.info.public_key.algorithm();

        let client_data_hash: [u8; 32] = Sha256::digest(&to_sign).into();
        let assertion = self
            .device
            .sign(SkSignRequest {
                algorithm: algorithm.clone(),
                application: application.to_owned(),
                flags: self.info.flags,
                // A copy, as the device takes the request by value; it is
                // wiped when the request is dropped.
                key_handle: self.info.key_handle.clone(),
                data: to_sign.clone(),
                client_data_hash,
            })
            .await
            .map_err(SkAuthError::Device)?;

        check_auth_flags(self.info.flags, assertion.auth_flags)?;
        let inner = match algorithm {
            Algorithm::SkEd25519 => {
                if assertion.signature.len() != ED25519_SIGNATURE_LEN {
                    return Err(
                        SkError::InvalidSignature("an Ed25519 signature must be 64 bytes").into(),
                    );
                }
                assertion.signature
            }
            _ => ecdsa_der_to_ssh_signature(&assertion.signature)?,
        };
        verify_locally(
            &self.info.public_key,
            &to_sign,
            &inner,
            assertion.auth_flags,
            assertion.counter,
        )?;
        append_signature_blob(
            &mut to_sign,
            algorithm.as_str(),
            &inner,
            Some((assertion.auth_flags, assertion.counter)),
        )
        .map_err(SkAuthError::Encoding)?;
        Ok(to_sign)
    }
}

/// Checks that the authenticator reported what the key requires: every
/// [`SK_FLAG_USER_PRESENCE`] and [`SK_FLAG_USER_VERIFICATION`] bit of the key
/// flags must be set in the returned flags (the bits have the same values on
/// both sides). Other bits are ignored on both sides, so a key created with
/// `no-touch-required` does not need user presence, and an authenticator
/// reporting more than was asked is fine.
///
/// The server decides in the end, as with OpenSSH; this only avoids spending
/// an authentication attempt on an answer that cannot be accepted.
fn check_auth_flags(key_flags: u8, auth_flags: u8) -> Result<(), SkError> {
    let required = key_flags & (SK_FLAG_USER_PRESENCE | SK_FLAG_USER_VERIFICATION);
    if auth_flags & required != required {
        return Err(SkError::AuthFlagsMissing {
            required,
            returned: auth_flags,
        });
    }
    Ok(())
}

/// Verifies the signature about to be sent, as the server will: `inner` is
/// the signature in its SSH form, over
/// `SHA256(application) || flags || counter || SHA256(data)`.
///
/// `sk-ecdsa-sha2-nistp256` signatures can only be verified when russh is
/// built with the `key-ecdsa` feature; without it they are left to the
/// server, as a key that could sign should not be refused here.
fn verify_locally(
    public_key: &PublicKey,
    data: &[u8],
    inner: &[u8],
    flags: u8,
    counter: u32,
) -> Result<(), SkError> {
    let algorithm = public_key.algorithm();
    if algorithm == Algorithm::SkEcdsaSha2NistP256 && !cfg!(feature = "key-ecdsa") {
        return Ok(());
    }
    // `ssh-key` keeps the flags and counter after the signature.
    let mut bytes = Vec::with_capacity(inner.len() + 5);
    bytes.extend_from_slice(inner);
    bytes.push(flags);
    bytes.extend_from_slice(&counter.to_be_bytes());
    let signature = Signature::new(algorithm, bytes)
        .map_err(|_| SkError::InvalidSignature("not a valid SSH signature"))?;
    // Not the inherent `PublicKey::verify`, which is for `sshsig` signatures.
    Verifier::verify(public_key, data, &signature).map_err(|_| SkError::VerificationFailed)
}

/// Converts an ASN.1 DER `ECDSA-Sig-Value` (a `SEQUENCE` of two `INTEGER`s,
/// as returned by FIDO authenticators and WebAuthn) for the NIST P-256 curve
/// to the SSH form `mpint r || mpint s`.
///
/// Components shorter than 32 bytes, and the extra leading zero DER adds when
/// the top bit is set, are handled. Malformed DER (wrong tags, bad or
/// non-minimal lengths, trailing bytes, negative, zero or oversized
/// components) is rejected.
pub fn ecdsa_der_to_ssh_signature(der: &[u8]) -> Result<Vec<u8>, SkError> {
    let (body, rest) = read_der(der, 0x30)?;
    if !rest.is_empty() {
        return Err(SkError::InvalidSignature(
            "trailing bytes after the DER signature",
        ));
    }
    let (r, rest) = read_der(body, 0x02)?;
    let (s, rest) = read_der(rest, 0x02)?;
    if !rest.is_empty() {
        return Err(SkError::InvalidSignature(
            "trailing bytes in the DER signature",
        ));
    }
    // A DER INTEGER with the top bit set is negative.
    if [r, s]
        .iter()
        .any(|c| c.first().is_some_and(|b| b & 0x80 != 0))
    {
        return Err(SkError::InvalidSignature(
            "negative ECDSA signature component",
        ));
    }
    ecdsa_components_to_ssh_signature(r, s)
}

/// Converts a raw `r || s` P-256 signature (64 bytes) to the SSH form
/// `mpint r || mpint s`.
pub fn ecdsa_raw_to_ssh_signature(raw: &[u8]) -> Result<Vec<u8>, SkError> {
    if raw.len() != 2 * P256_COMPONENT_LEN {
        return Err(SkError::InvalidSignature(
            "a raw P-256 signature must be 64 bytes",
        ));
    }
    let (r, s) = raw.split_at(P256_COMPONENT_LEN);
    ecdsa_components_to_ssh_signature(r, s)
}

/// Reads one DER element with the given tag: returns its content and what
/// follows it.
fn read_der(input: &[u8], tag: u8) -> Result<(&[u8], &[u8]), SkError> {
    const MALFORMED: SkError = SkError::InvalidSignature("malformed DER signature");
    let (&found, input) = input.split_first().ok_or(MALFORMED)?;
    if found != tag {
        return Err(MALFORMED);
    }
    let (&first, input) = input.split_first().ok_or(MALFORMED)?;
    let (len, input) = match first {
        0..=0x7f => (usize::from(first), input),
        // Long form, only as minimal DER allows it.
        0x81 => {
            let (&len, input) = input.split_first().ok_or(MALFORMED)?;
            if len < 0x80 {
                return Err(MALFORMED);
            }
            (usize::from(len), input)
        }
        _ => return Err(MALFORMED),
    };
    if input.len() < len {
        return Err(MALFORMED);
    }
    Ok(input.split_at(len))
}

/// Encodes two big-endian unsigned integers as `mpint r || mpint s`.
fn ecdsa_components_to_ssh_signature(r: &[u8], s: &[u8]) -> Result<Vec<u8>, SkError> {
    let mut out = Vec::with_capacity(2 * (4 + P256_COMPONENT_LEN + 1));
    push_mpint(&mut out, r)?;
    push_mpint(&mut out, s)?;
    Ok(out)
}

/// Appends the unsigned big-endian integer `be` as an SSH `mpint`.
fn push_mpint(out: &mut Vec<u8>, be: &[u8]) -> Result<(), SkError> {
    let start = be.iter().position(|&b| b != 0);
    let Some(start) = start else {
        return Err(SkError::InvalidSignature("zero ECDSA signature component"));
    };
    let value = be.get(start..).unwrap_or_default();
    if value.len() > P256_COMPONENT_LEN {
        return Err(SkError::InvalidSignature(
            "ECDSA signature component too large",
        ));
    }
    let pad = value.first().is_some_and(|b| b & 0x80 != 0);
    // At most 33 bytes.
    out.extend_from_slice(&((value.len() + usize::from(pad)) as u32).to_be_bytes());
    if pad {
        out.push(0);
    }
    out.extend_from_slice(value);
    Ok(())
}

#[cfg(test)]
mod tests {
    use ssh_encoding::{Decode, Decoder};
    use ssh_key::private::{SkEcdsaSha2NistP256, SkEd25519};
    use ssh_key::public;

    use super::*;

    #[test]
    fn mpint_pads_high_bit_and_strips_leading_zeros() {
        // r: 0x80.. needs a leading zero; s: shorter than 32 bytes.
        let mut r = [0u8; 32];
        r[0] = 0x80;
        r[31] = 1;
        let mut der = vec![0x30, 0, 0x02, 33, 0];
        der.extend_from_slice(&r);
        der.extend_from_slice(&[0x02, 2, 0x12, 0x34]);
        der[1] = (der.len() - 2) as u8;

        let out = ecdsa_der_to_ssh_signature(&der).unwrap();
        let mut expected = vec![0, 0, 0, 33, 0];
        expected.extend_from_slice(&r);
        expected.extend_from_slice(&[0, 0, 0, 2, 0x12, 0x34]);
        assert_eq!(out, expected);
    }

    #[test]
    fn short_components_and_high_bit_without_der_padding_length() {
        // r = 0x01, s = 0x7f
        let out = ecdsa_der_to_ssh_signature(&[0x30, 6, 0x02, 1, 0x01, 0x02, 1, 0x7f]).unwrap();
        assert_eq!(out, [0, 0, 0, 1, 1, 0, 0, 0, 1, 0x7f]);
        // r = 0x0080 (DER pads, SSH too), s = 0x0001
        let out = ecdsa_der_to_ssh_signature(&[0x30, 8, 0x02, 2, 0x00, 0x80, 0x02, 2, 0x00, 0x01])
            .unwrap();
        assert_eq!(out, [0, 0, 0, 2, 0, 0x80, 0, 0, 0, 1, 1]);
    }

    #[test]
    fn full_width_components() {
        // Two 33-byte INTEGERs (a zero, then 32 bytes with the top bit set).
        let mut der = vec![0x30, 70];
        for _ in 0..2 {
            der.extend_from_slice(&[0x02, 33, 0]);
            der.extend_from_slice(&[0xff; 32]);
        }
        let out = ecdsa_der_to_ssh_signature(&der).unwrap();
        assert_eq!(out.len(), 2 * (4 + 33));
    }

    #[test]
    fn long_form_length_with_redundant_leading_zeros() {
        // Not minimal DER, but harmless: leading zeros are stripped. The
        // SEQUENCE body is 134 bytes, so its length uses the long form.
        let mut der = vec![0x30, 0x81, 134];
        for _ in 0..2 {
            der.extend_from_slice(&[0x02, 65]);
            der.extend_from_slice(&[0; 64]);
            der.push(1);
        }
        let out = ecdsa_der_to_ssh_signature(&der).unwrap();
        assert_eq!(out, [0, 0, 0, 1, 1, 0, 0, 0, 1, 1]);
    }

    #[test]
    fn malformed_der_is_rejected() {
        let good = [0x30, 6, 0x02, 1, 0x01, 0x02, 1, 0x02];
        assert!(ecdsa_der_to_ssh_signature(&good).is_ok());
        let bad: &[&[u8]] = &[
            &[],
            &[0x30],
            &[0x30, 6, 0x02, 1, 0x01, 0x02, 1],       // truncated
            &[0x31, 6, 0x02, 1, 0x01, 0x02, 1, 0x02], // wrong sequence tag
            &[0x30, 6, 0x03, 1, 0x01, 0x02, 1, 0x02], // wrong integer tag
            &[0x30, 7, 0x02, 1, 0x01, 0x02, 1, 0x02, 0], // trailing in sequence
            &[0x30, 6, 0x02, 1, 0x01, 0x02, 1, 0x02, 0], // trailing after sequence
            &[0x30, 6, 0x02, 1, 0x01, 0x02, 2, 0x02], // length past the end
            &[0x30, 0x81, 6, 0x02, 1, 0x01, 0x02, 1, 0x02], // non-minimal long form
            &[0x30, 0x82, 0, 6, 0x02, 1, 0x01, 0x02, 1, 0x02], // unsupported long form
            &[0x30, 5, 0x02, 0, 0x02, 1, 0x02],       // empty integer
            &[0x30, 6, 0x02, 1, 0x00, 0x02, 1, 0x02], // zero r
            &[0x30, 6, 0x02, 1, 0x80, 0x02, 1, 0x02], // negative r
        ];
        for der in bad {
            assert!(
                ecdsa_der_to_ssh_signature(der).is_err(),
                "accepted {der:02x?}"
            );
        }
        // Component wider than the curve.
        let mut wide = vec![0x30, 40, 0x02, 33, 1];
        wide.extend_from_slice(&[1; 32]);
        wide.extend_from_slice(&[0x02, 1, 1]);
        wide[1] = (wide.len() - 2) as u8;
        assert!(ecdsa_der_to_ssh_signature(&wide).is_err());
    }

    #[test]
    fn raw_signature_conversion() {
        let mut raw = [0u8; 64];
        raw[0] = 0x80; // r has the top bit set
        raw[31] = 1;
        raw[63] = 2;
        let out = ecdsa_raw_to_ssh_signature(&raw).unwrap();
        assert_eq!(&out[..5], &[0, 0, 0, 33, 0]);
        assert_eq!(&out[out.len() - 5..], &[0, 0, 0, 1, 2][..]);
        // r (33 bytes with the padding) + s (1 byte), each with a length.
        assert_eq!(out.len(), 4 + 33 + 4 + 1);
        assert!(ecdsa_raw_to_ssh_signature(&raw[..63]).is_err());
    }

    fn sk_ed25519_key(flags: u8, handle: &[u8]) -> PrivateKey {
        let public = public::SkEd25519::new(ssh_key::public::Ed25519PublicKey([7; 32]), "ssh:");
        SkEd25519::new(public, flags, handle).unwrap().into()
    }

    fn sk_ecdsa_key(flags: u8, handle: &[u8]) -> PrivateKey {
        // The generator point of P-256, uncompressed.
        let mut point = vec![4];
        point.extend_from_slice(&[
            0x6b, 0x17, 0xd1, 0xf2, 0xe1, 0x2c, 0x42, 0x47, 0xf8, 0xbc, 0xe6, 0xe5, 0x63, 0xa4,
            0x40, 0xf2, 0x77, 0x03, 0x7d, 0x81, 0x2d, 0xeb, 0x33, 0xa0, 0xf4, 0xa1, 0x39, 0x45,
            0xd8, 0x98, 0xc2, 0x96,
        ]);
        point.extend_from_slice(&[
            0x4f, 0xe3, 0x42, 0xe2, 0xfe, 0x1a, 0x7f, 0x9b, 0x8e, 0xe7, 0xeb, 0x4a, 0x7c, 0x0f,
            0x9e, 0x16, 0x2b, 0xce, 0x33, 0x57, 0x6b, 0x31, 0x5e, 0xce, 0xcb, 0xb6, 0x40, 0x68,
            0x37, 0xbf, 0x51, 0xf5,
        ]);
        let ec_point = ssh_key::public::EcdsaPublicKey::from_sec1_bytes(&point).unwrap();
        let ssh_key::public::EcdsaPublicKey::NistP256(ec_point) = ec_point else {
            unreachable!()
        };
        let public = public::SkEcdsaSha2NistP256::new(ec_point, "ssh:");
        SkEcdsaSha2NistP256::new(public, flags, handle)
            .unwrap()
            .into()
    }

    #[test]
    fn parses_sk_ed25519_stub() {
        let key = sk_ed25519_key(
            SK_FLAG_USER_PRESENCE | SK_FLAG_USER_VERIFICATION,
            b"handle-1",
        );
        let pem = key.to_openssh(ssh_key::LineEnding::LF).unwrap();
        let info = SkKeyInfo::from_openssh(&pem, None).unwrap();
        assert_eq!(info.public_key, *key.public_key());
        assert_eq!(info.application(), Some("ssh:"));
        assert_eq!(info.flags, 0x05);
        assert_eq!(info.key_handle.as_bytes(), b"handle-1");
        assert_eq!(info.public_key.algorithm(), Algorithm::SkEd25519);
    }

    #[test]
    fn parses_sk_ecdsa_stub() {
        let key = sk_ecdsa_key(SK_FLAG_USER_PRESENCE, &[0xaa; 100]);
        let pem = key.to_openssh(ssh_key::LineEnding::LF).unwrap();
        let info = SkKeyInfo::from_openssh(&pem, None).unwrap();
        assert_eq!(info.public_key.algorithm(), Algorithm::SkEcdsaSha2NistP256);
        assert_eq!(info.application(), Some("ssh:"));
        assert_eq!(info.flags, 1);
        assert_eq!(info.key_handle.as_bytes(), [0xaa; 100]);
        assert_eq!(SkKeyInfo::from_private_key(&key).unwrap(), info);
    }

    /// The application is the public key's, whatever it is.
    #[test]
    fn application_comes_from_the_public_key() {
        let public = public::SkEd25519::new(
            ssh_key::public::Ed25519PublicKey([7; 32]),
            "ssh:example.org",
        );
        let key: PrivateKey = SkEd25519::new(public, 0, b"h".as_slice()).unwrap().into();
        let mut info = SkKeyInfo::from_private_key(&key).unwrap();
        assert_eq!(info.application(), Some("ssh:example.org"));

        // The fields are public: a key that is not a security key has none.
        info.public_key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519)
            .unwrap()
            .public_key()
            .clone();
        assert_eq!(info.application(), None);
    }

    #[test]
    fn non_sk_key_is_rejected() {
        let key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
        assert!(matches!(
            SkKeyInfo::from_private_key(&key),
            Err(SkError::NotSecurityKey(Algorithm::Ed25519))
        ));
        let pem = key.to_openssh(ssh_key::LineEnding::LF).unwrap();
        assert!(matches!(
            SkKeyInfo::from_openssh(&pem, None),
            Err(SkError::NotSecurityKey(Algorithm::Ed25519))
        ));
        assert!(SkKeyInfo::from_openssh("not a key", None).is_err());
    }

    #[cfg(feature = "key-encryption")]
    #[test]
    fn passphrase_protected_stub() {
        let key = sk_ed25519_key(SK_FLAG_USER_VERIFICATION, b"secret-handle");
        let encrypted = key.encrypt(&mut rand::rng(), b"hunter2").unwrap();
        let pem = encrypted.to_openssh(ssh_key::LineEnding::LF).unwrap();

        assert!(matches!(
            SkKeyInfo::from_openssh(&pem, None),
            Err(SkError::PassphraseRequired)
        ));
        assert!(matches!(
            SkKeyInfo::from_private_key(&encrypted),
            Err(SkError::PassphraseRequired)
        ));
        assert!(SkKeyInfo::from_openssh(&pem, Some(b"wrong")).is_err());

        let info = SkKeyInfo::from_openssh(&pem, Some(b"hunter2")).unwrap();
        assert_eq!(info.key_handle.as_bytes(), b"secret-handle");
        assert_eq!(info.flags, SK_FLAG_USER_VERIFICATION);
    }

    #[test]
    fn debug_output_hides_the_key_handle() {
        let key = sk_ed25519_key(0, &[0xde, 0xad, 0xbe, 0xef]);
        let info = SkKeyInfo::from_private_key(&key).unwrap();
        let shown = format!("{info:?}");
        assert!(shown.contains("redacted"), "{shown}");
        assert!(!shown.contains("222") && !shown.contains("dead"), "{shown}");
        // The handle hides itself, wherever it ends up.
        assert_eq!(format!("{:?}", info.key_handle), "<4 bytes redacted>");
    }

    #[test]
    fn key_handle_conversions() {
        let handle = SkKeyHandle::new(vec![1, 2, 3]);
        assert_eq!(handle.as_bytes(), [1, 2, 3]);
        assert_eq!(handle.as_ref(), [1, 2, 3]);
        assert_eq!(handle, SkKeyHandle::from(vec![1, 2, 3]));
        assert_eq!(handle, SkKeyHandle::from(&[1, 2, 3][..]));
        assert_eq!(handle.clone(), handle);
        assert_ne!(handle, SkKeyHandle::new(vec![1, 2]));
    }

    #[test]
    fn auth_flags_must_cover_what_the_key_requires() {
        const UP: u8 = SK_FLAG_USER_PRESENCE;
        const UV: u8 = SK_FLAG_USER_VERIFICATION;
        // (key flags, returned flags, the missing requirement if refused)
        let cases: &[(u8, u8, Option<u8>)] = &[
            (UP, 0x01, None),
            (UP, 0x00, Some(UP)),
            (UP, 0x04, Some(UP)), // verified, but not present
            (UP | UV, 0x01, Some(UP | UV)),
            (UP | UV, 0x04, Some(UP | UV)),
            (UP | UV, 0x05, None),
            (UV, 0x04, None),     // no-touch-required and verify-required
            (UV, 0x01, Some(UV)),
            (0, 0x00, None),      // no-touch-required
            (0, 0x05, None),
            (UP | SK_FLAG_RESIDENT, 0x01, None), // not something to report
            (UP, 0xc5, None),     // more than was asked
        ];
        for &(key_flags, returned, refused) in cases {
            let result = check_auth_flags(key_flags, returned);
            match refused {
                None => assert!(
                    result.is_ok(),
                    "key {key_flags:#04x}, returned {returned:#04x}: {result:?}"
                ),
                Some(required) => assert!(
                    matches!(
                        result,
                        Err(SkError::AuthFlagsMissing { required: q, returned: r })
                            if q == required && r == returned
                    ),
                    "key {key_flags:#04x}, returned {returned:#04x}: {result:?}"
                ),
            }
        }
    }

    /// Answers every request with the same assertion.
    struct FixedDevice(SkAssertion);

    impl SecurityKeyDevice for FixedDevice {
        type Error = std::convert::Infallible;

        async fn sign(&mut self, _req: SkSignRequest) -> Result<SkAssertion, Self::Error> {
            Ok(self.0.clone())
        }
    }

    /// A well-formed ECDSA signature that verifies with no key is refused
    /// here when it can be checked (`key-ecdsa`), and left to the server
    /// when it cannot.
    #[tokio::test]
    async fn ecdsa_signature_is_verified_when_the_build_can() {
        let key = sk_ecdsa_key(SK_FLAG_USER_PRESENCE, b"handle");
        let info = SkKeyInfo::from_private_key(&key).unwrap();
        let identity = AgentIdentity::from(info.public_key.clone());
        let mut signer = SkSigner::new(
            info,
            FixedDevice(SkAssertion {
                signature: vec![0x30, 6, 0x02, 1, 0x01, 0x02, 1, 0x01], // r = s = 1
                auth_flags: SK_FLAG_USER_PRESENCE,
                counter: 1,
            }),
        );
        let result = signer.auth_sign(&identity, None, b"data".to_vec()).await;
        if cfg!(feature = "key-ecdsa") {
            assert!(
                matches!(
                    result,
                    Err(SkAuthError::Signature(SkError::VerificationFailed))
                ),
                "{result:?}"
            );
        } else {
            let signed = result.unwrap();
            assert!(signed.starts_with(b"data") && signed.len() > 4);
        }
    }

    /// A configured key that is not a security key (possible, as the fields
    /// are public) is refused before the device is asked: the device's
    /// answer here would otherwise be an `InvalidSignature`.
    #[tokio::test]
    async fn a_key_that_is_not_a_security_key_is_refused() {
        let key = sk_ed25519_key(SK_FLAG_USER_PRESENCE, b"handle");
        let mut info = SkKeyInfo::from_private_key(&key).unwrap();
        info.public_key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519)
            .unwrap()
            .public_key()
            .clone();
        let identity = AgentIdentity::from(info.public_key.clone());
        let mut signer = SkSigner::new(
            info,
            FixedDevice(SkAssertion {
                signature: Vec::new(),
                auth_flags: SK_FLAG_USER_PRESENCE,
                counter: 0,
            }),
        );
        let result = signer.auth_sign(&identity, None, b"data".to_vec()).await;
        assert!(matches!(result, Err(SkAuthError::KeyMismatch)), "{result:?}");
    }

    #[test]
    fn signature_blob_vectors() {
        // sk-ssh-ed25519: 64 byte signature, flags 0x05, counter 0x01020304.
        let sig = [0xab; 64];
        let mut data = b"prefix".to_vec();
        append_signature_blob(
            &mut data,
            "sk-ssh-ed25519@openssh.com",
            &sig,
            Some((0x05, 0x0102_0304)),
        )
        .unwrap();
        let mut expected = b"prefix".to_vec();
        expected.extend_from_slice(&(4 + 26 + 4 + 64 + 5u32).to_be_bytes());
        expected.extend_from_slice(&26u32.to_be_bytes());
        expected.extend_from_slice(b"sk-ssh-ed25519@openssh.com");
        expected.extend_from_slice(&64u32.to_be_bytes());
        expected.extend_from_slice(&sig);
        expected.extend_from_slice(&[0x05, 1, 2, 3, 4]);
        assert_eq!(data, expected);

        // sk-ecdsa: inner signature is mpint r || mpint s (here 2 + 3 bytes).
        let inner = [0, 0, 0, 1, 9, 0, 0, 0, 1, 8];
        let mut data = Vec::new();
        append_signature_blob(
            &mut data,
            "sk-ecdsa-sha2-nistp256@openssh.com",
            &inner,
            Some((1, 7)),
        )
        .unwrap();
        let mut expected = Vec::new();
        expected.extend_from_slice(&(4 + 34 + 4 + 10 + 5u32).to_be_bytes());
        expected.extend_from_slice(&34u32.to_be_bytes());
        expected.extend_from_slice(b"sk-ecdsa-sha2-nistp256@openssh.com");
        expected.extend_from_slice(&10u32.to_be_bytes());
        expected.extend_from_slice(&inner);
        expected.extend_from_slice(&[1, 0, 0, 0, 7]);
        assert_eq!(data, expected);

        // Non-sk signatures carry no flags and counter.
        let mut data = Vec::new();
        append_signature_blob(&mut data, "ssh-ed25519", &[1, 2, 3], None).unwrap();
        let mut expected = Vec::new();
        expected.extend_from_slice(&(4 + 11 + 4 + 3u32).to_be_bytes());
        expected.extend_from_slice(&11u32.to_be_bytes());
        expected.extend_from_slice(b"ssh-ed25519");
        expected.extend_from_slice(&[0, 0, 0, 3, 1, 2, 3]);
        assert_eq!(data, expected);
    }

    #[test]
    fn signature_blob_decodes_as_an_ssh_signature() {
        let mut data = Vec::new();
        append_signature_blob(
            &mut data,
            "sk-ssh-ed25519@openssh.com",
            &[0x11; 64],
            Some((0x01, 42)),
        )
        .unwrap();
        let blob = Vec::<u8>::decode(&mut Decoder::new(&data[..]).unwrap()).unwrap();
        let sig = ssh_key::Signature::decode(&mut Decoder::new(&blob[..]).unwrap()).unwrap();
        assert_eq!(sig.algorithm(), Algorithm::SkEd25519);
        // 64 byte signature, then flags and counter.
        assert_eq!(sig.as_bytes().len(), 69);
        assert_eq!(&sig.as_bytes()[64..], &[1, 0, 0, 0, 42]);
    }
}

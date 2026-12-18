//! Authenticates with a FIDO security key (`sk-ssh-ed25519@openssh.com` or
//! `sk-ecdsa-sha2-nistp256@openssh.com`) without an SSH agent.
//!
//! russh does not talk to the authenticator: `PlaceholderDevice` below is
//! where your CTAP2/WebAuthn code goes.
//!
//! Run this example with:
//! cargo run --example client_sk -- -k <path to id_ed25519_sk> <host>
use std::path::PathBuf;
use std::sync::Arc;

use anyhow::{Context, Result, bail};
use clap::Parser;
use russh::keys::sk::{SecurityKeyDevice, SkAssertion, SkKeyInfo, SkSignRequest, SkSigner};
use russh::keys::*;
use russh::*;

#[tokio::main]
async fn main() -> Result<()> {
    env_logger::builder()
        .filter_level(log::LevelFilter::Info)
        .init();
    let cli = Cli::parse();

    // The stub written by `ssh-keygen -t ed25519-sk` (or `ssh-keygen -K`):
    // it holds the key handle, not a private key.
    let stub = std::fs::read_to_string(&cli.private_key)
        .with_context(|| format!("reading {}", cli.private_key.display()))?;
    let passphrase = cli.passphrase.as_deref().map(str::as_bytes);
    let info = SkKeyInfo::from_openssh(&stub, passphrase)?;
    let public_key = info.public_key.clone();
    let mut signer = SkSigner::new(info, PlaceholderDevice);

    let mut session = client::connect(
        Arc::new(client::Config::default()),
        (cli.host.as_str(), cli.port),
        Client,
    )
    .await?;

    let result = session
        .authenticate_publickey_with(&cli.username, public_key, None, &mut signer)
        .await?;
    if !result.success() {
        bail!("authentication failed: {result:?}");
    }
    println!("Authenticated as {}", cli.username);
    session
        .disconnect(Disconnect::ByApplication, "", "en")
        .await?;
    Ok(())
}

/// Replace this with a real authenticator backend.
struct PlaceholderDevice;

impl SecurityKeyDevice for PlaceholderDevice {
    type Error = anyhow::Error;

    async fn sign(&mut self, req: SkSignRequest) -> Result<SkAssertion, Self::Error> {
        // A real device does a FIDO getAssertion with:
        //   rpId           = req.application
        //   clientDataHash = req.client_data_hash
        //   allowList      = [req.key_handle.as_bytes()]
        //   userVerification required if req.flags & SK_FLAG_USER_VERIFICATION != 0
        // and returns the signature (raw for Ed25519, DER for ECDSA) together
        // with the flags and counter of the authenticator data.
        bail!(
            "no authenticator backend: implement SecurityKeyDevice (asked to sign {} bytes for {})",
            req.data.len(),
            req.algorithm
        )
    }
}

struct Client;

impl client::Handler for Client {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        _server_public_key: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        Ok(true)
    }
}

#[derive(clap::Parser)]
#[clap(trailing_var_arg = true)]
pub struct Cli {
    #[clap(index = 1)]
    host: String,

    #[clap(long, short, default_value_t = 22)]
    port: u16,

    #[clap(long, short)]
    username: String,

    #[clap(long, short = 'k')]
    private_key: PathBuf,

    /// Passphrase of the key stub, if it is encrypted
    #[clap(long)]
    passphrase: Option<String>,
}

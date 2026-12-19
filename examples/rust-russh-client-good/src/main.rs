//! A Rust SSH client on russh: connect, verify the host key, log in with a
//! key and run one command, as a deploy tool or agent would.
//!
//! russh offers mlkem768x25519-sha256 first by default from 0.54.6 and 0.55.
//! Since 0.6x the hybrid sits behind the `kex-mlkem` cargo feature, which is
//! a default feature: a build with `default-features = false` drops it.

use std::borrow::Cow;
use std::env;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use russh::client::{self, Handler};
use russh::keys::{self, PrivateKeyWithHashAlg, PublicKeyOrCertificate};
use russh::{ChannelMsg, Preferred};

struct KnownHosts {
    host: String,
    port: u16,
    path: String,
}

impl Handler for KnownHosts {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        server_key: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        let PublicKeyOrCertificate::PublicKey { key, .. } = server_key else {
            return Ok(false);
        };
        Ok(keys::check_known_hosts_path(&self.host, self.port, key, &self.path)?)
    }
}

fn var(name: &str) -> Result<String, String> {
    env::var(name).map_err(|_| format!("{name} is not set"))
}

async fn run() -> Result<u32, Box<dyn std::error::Error>> {
    let host = var("PQASSAY_HOST")?;
    let port: u16 = var("PQASSAY_PORT")?.parse()?;
    let known_hosts = var("PQASSAY_KNOWN_HOSTS")?;

    // Ask only for host key types that known_hosts can verify, as OpenSSH
    // does; the key exchange list stays at russh's defaults.
    let host_key_types: Vec<keys::Algorithm> =
        keys::known_hosts::known_host_keys_path(&host, port, &known_hosts)?
            .into_iter()
            .map(|(_, key)| key.algorithm())
            .collect();
    let config = client::Config {
        inactivity_timeout: Some(Duration::from_secs(10)),
        preferred: Preferred {
            key: Cow::Owned(host_key_types),
            ..Preferred::default()
        },
        ..client::Config::default()
    };
    let handler = KnownHosts { host: host.clone(), port, path: known_hosts };
    let mut session = tokio::time::timeout(
        Duration::from_secs(10),
        client::connect(Arc::new(config), (host.as_str(), port), handler),
    )
    .await??;

    let key = keys::load_secret_key(var("PQASSAY_SSH_KEY")?, None)?;
    let auth = session
        .authenticate_publickey(
            var("PQASSAY_SSH_USER")?,
            PrivateKeyWithHashAlg::new(Arc::new(key), None),
        )
        .await?;
    if !auth.success() {
        return Err("public key authentication failed".into());
    }

    let mut channel = session.channel_open_session().await?;
    channel.exec(true, "true").await?;
    let mut status = None;
    while let Some(message) = channel.wait().await {
        if let ChannelMsg::ExitStatus { exit_status } = message {
            status = Some(exit_status);
        }
    }
    session
        .disconnect(russh::Disconnect::ByApplication, "", "en")
        .await?;
    status.ok_or_else(|| "no exit status".into())
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    match run().await {
        Ok(0) => ExitCode::SUCCESS,
        Ok(status) => {
            eprintln!("remote command exited with {status}");
            ExitCode::FAILURE
        }
        Err(error) => {
            eprintln!("ssh failed: {error}");
            ExitCode::FAILURE
        }
    }
}

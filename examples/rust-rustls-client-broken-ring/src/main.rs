//! A client that calls a TLS service once, as a service calling an API would.
//!
//! The TLS configuration is rustls' default for the crypto provider chosen
//! below. aws-lc-rs, rustls' default provider, offers X25519MLKEM768 first
//! and keeps X25519 and the NIST curves for servers without it.
//!
//! Broken: the provider below is ring, which has no ML-KEM, so the
//! application never uses X25519MLKEM768. rustls marks
//! `ring::default_provider` deprecated ("no support for post-quantum
//! algorithms"), but a deprecation warning does not stop the build. Fix: use
//! `rustls::crypto::aws_lc_rs::default_provider()` and rustls' default
//! features.
use std::io::{Read, Write};
use std::net::TcpStream;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use rustls::crypto::CryptoProvider;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};

// ---- TLS key exchange configuration ---------------------------------------
// The crypto provider decides which key exchange groups rustls offers.
fn provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}
// ----------------------------------------------------------------------------

fn run() -> Result<(), String> {
    let host = std::env::var("PQLITMUS_HOST").map_err(|_| "PQLITMUS_HOST is not set")?;
    let port = std::env::var("PQLITMUS_PORT").map_err(|_| "PQLITMUS_PORT is not set")?;
    let ca_file = std::env::var("PQLITMUS_CA_FILE").map_err(|_| "PQLITMUS_CA_FILE is not set")?;
    let mut roots = RootCertStore::empty();
    for cert in CertificateDer::pem_file_iter(&ca_file).map_err(|e| e.to_string())? {
        roots.add(cert.map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
    }
    let config = ClientConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .with_root_certificates(roots)
        .with_no_client_auth();
    let name = ServerName::try_from(host.clone()).map_err(|e| e.to_string())?;
    let conn = ClientConnection::new(Arc::new(config), name).map_err(|e| e.to_string())?;
    let tcp = TcpStream::connect((host.as_str(), port.parse::<u16>().map_err(|e| e.to_string())?))
        .map_err(|e| e.to_string())?;
    tcp.set_read_timeout(Some(Duration::from_secs(10))).map_err(|e| e.to_string())?;
    let mut tls = StreamOwned::new(conn, tcp);
    // The first write completes the handshake, including the certificate check.
    tls.write_all(b"GET / HTTP/1.0\r\n\r\n").map_err(|e| format!("TLS connection failed: {e}"))?;
    let group = tls.conn.negotiated_key_exchange_group().map(|g| format!("{:?}", g.name()));
    eprintln!("connected: {:?}, group {}", tls.conn.protocol_version(),
              group.unwrap_or_else(|| "unknown".into()));
    let mut response = Vec::new();
    let _ = tls.read_to_end(&mut response);
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{e}");
            ExitCode::FAILURE
        }
    }
}

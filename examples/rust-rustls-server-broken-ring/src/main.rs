//! A small HTTPS-style service on rustls and the standard library.
//!
//! The TLS configuration is rustls' default for the crypto provider chosen
//! below. aws-lc-rs, rustls' default provider, offers X25519MLKEM768 first.
//!
//! Broken: the provider below is ring, which has no ML-KEM, so the
//! application never uses X25519MLKEM768. rustls marks
//! `ring::default_provider` deprecated ("no support for post-quantum
//! algorithms"), but a deprecation warning does not stop the build. Fix: use
//! `rustls::crypto::aws_lc_rs::default_provider()` and rustls' default
//! features.
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::Arc;
use std::time::Duration;

use rustls::crypto::CryptoProvider;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::{ServerConfig, ServerConnection, StreamOwned};

// ---- TLS key exchange configuration ---------------------------------------
// The crypto provider decides which key exchange groups rustls offers.
fn provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}
// ----------------------------------------------------------------------------

fn main() {
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter("/app/cert.pem")
        .expect("cannot open cert.pem")
        .collect::<Result<_, _>>()
        .expect("cannot parse cert.pem");
    let key = PrivateKeyDer::from_pem_file("/app/key.pem").expect("cannot read key.pem");
    let config = ServerConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .expect("no protocol versions")
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .expect("invalid certificate or key");
    let config = Arc::new(config);
    let listener = TcpListener::bind("0.0.0.0:8443").expect("cannot listen on 8443");
    eprintln!("listening on 8443");
    for tcp in listener.incoming().flatten() {
        let config = config.clone();
        std::thread::spawn(move || {
            let _ = tcp.set_read_timeout(Some(Duration::from_secs(10)));
            let conn = match ServerConnection::new(config) {
                Ok(conn) => conn,
                Err(_) => return,
            };
            let mut tls = StreamOwned::new(conn, tcp);
            // Read the request (the handshake happens on the first read),
            // answer once and close.
            let mut buf = [0u8; 4096];
            if tls.read(&mut buf).is_ok() {
                let _ = tls.write_all(b"HTTP/1.0 200 OK\r\n\r\nhello\n");
                tls.conn.send_close_notify();
                let _ = tls.flush();
            }
        });
    }
}

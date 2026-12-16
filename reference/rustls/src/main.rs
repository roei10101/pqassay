//! tls-probe: one TLS handshake with rustls, reported as JSON.
//!
//! This is a pqlitmus reference peer. It connects once to the application
//! under test with rustls' default configuration (aws-lc-rs provider), or
//! with the key exchange groups given by `-groups`, and prints a single JSON
//! object on stdout in the format shared by all non-OpenSSL peers:
//!
//!   {"peer": "...", "ok": true, "version": "TLSv1.3", "group": "X25519MLKEM768",
//!    "cipher": "...", "hello_retry_request": false, "error": ""}
//!
//! The exit status is 0 whenever the result was printed. The certificate is
//! not verified, like `openssl s_client` without -verify_return_error:
//! pqlitmus judges key exchange, not the certificate.

use std::io::Write;
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::Duration;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{aws_lc_rs, CryptoProvider};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{
    ClientConfig, ClientConnection, DigitallySignedStruct, HandshakeKind, NamedGroup,
    ProtocolVersion, SignatureScheme,
};

const PEER: &str = "rustls 0.23.49 (aws-lc-rs)";

#[derive(Default)]
struct Outcome {
    ok: bool,
    version: Option<String>,
    group: Option<String>,
    cipher: Option<String>,
    hello_retry_request: bool,
    error: Option<String>,
}

fn json_string(s: &str) -> String {
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

impl Outcome {
    fn to_json(&self) -> String {
        let mut fields = vec![
            format!("\"peer\":{}", json_string(PEER)),
            format!("\"ok\":{}", self.ok),
        ];
        for (key, value) in [
            ("version", &self.version),
            ("group", &self.group),
            ("cipher", &self.cipher),
        ] {
            if let Some(v) = value {
                fields.push(format!("{}:{}", json_string(key), json_string(v)));
            }
        }
        fields.push(format!("\"hello_retry_request\":{}", self.hello_retry_request));
        if let Some(e) = &self.error {
            fields.push(format!("\"error\":{}", json_string(e)));
        }
        format!("{{{}}}", fields.join(","))
    }
}

/// Names as in the IANA TLS Supported Groups registry (also OpenSSL's names).
fn group_name(group: NamedGroup) -> String {
    match group {
        NamedGroup::X25519 => "X25519".into(),
        NamedGroup::secp256r1 => "secp256r1".into(),
        NamedGroup::secp384r1 => "secp384r1".into(),
        NamedGroup::secp521r1 => "secp521r1".into(),
        NamedGroup::X25519MLKEM768 => "X25519MLKEM768".into(),
        NamedGroup::MLKEM768 => "MLKEM768".into(),
        other => format!("0x{:04x}", u16::from(other)),
    }
}

fn version_name(version: ProtocolVersion) -> String {
    match version {
        ProtocolVersion::TLSv1_3 => "TLSv1.3".into(),
        ProtocolVersion::TLSv1_2 => "TLSv1.2".into(),
        other => format!("0x{:04x}", u16::from(other)),
    }
}

/// Accepts any certificate: this peer tests key exchange only.
#[derive(Debug)]
struct NoVerification(Arc<CryptoProvider>);

impl ServerCertVerifier for NoVerification {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

struct Args {
    connect: String,
    server_name: Option<String>,
    groups: Option<String>,
}

fn parse_args() -> Result<Args, String> {
    let mut args = Args { connect: String::new(), server_name: None, groups: None };
    let mut it = std::env::args().skip(1);
    while let Some(flag) = it.next() {
        let value = it.next().ok_or_else(|| format!("missing value for {flag}"))?;
        match flag.trim_start_matches('-') {
            "connect" => args.connect = value,
            "servername" => args.server_name = Some(value),
            "groups" => args.groups = Some(value),
            _ => return Err(format!("unknown argument {flag}")),
        }
    }
    if args.connect.is_empty() {
        return Err("-connect host:port is required".into());
    }
    Ok(args)
}

fn provider(groups: Option<&str>) -> Result<CryptoProvider, String> {
    let mut provider = aws_lc_rs::default_provider();
    if let Some(list) = groups {
        // Every key exchange group aws-lc-rs implements, enabled by default or not.
        let all = aws_lc_rs::ALL_KX_GROUPS;
        let mut chosen = Vec::new();
        for name in list.split(':') {
            let group = all
                .iter()
                .find(|g| group_name(g.name()).eq_ignore_ascii_case(name))
                .ok_or_else(|| format!("unsupported group {name:?}"))?;
            chosen.push(*group);
        }
        provider.kx_groups = chosen;
    }
    Ok(provider)
}

fn handshake(args: &Args, outcome: &mut Outcome) -> Result<(), String> {
    let host = args
        .connect
        .rsplit_once(':')
        .map(|(h, _)| h.to_string())
        .ok_or("-connect must be host:port")?;
    let name = args.server_name.clone().unwrap_or(host);
    let provider = Arc::new(provider(args.groups.as_deref())?);
    let config = ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(NoVerification(provider)))
        .with_no_client_auth();
    let server_name = ServerName::try_from(name).map_err(|e| e.to_string())?;
    let mut conn =
        ClientConnection::new(Arc::new(config), server_name).map_err(|e| e.to_string())?;

    let addr = args
        .connect
        .to_socket_addrs()
        .map_err(|e| e.to_string())?
        .next()
        .ok_or("could not resolve the server address")?;
    let timeout = Duration::from_secs(10);
    let mut sock = TcpStream::connect_timeout(&addr, timeout).map_err(|e| e.to_string())?;
    sock.set_read_timeout(Some(timeout)).map_err(|e| e.to_string())?;
    sock.set_write_timeout(Some(timeout)).map_err(|e| e.to_string())?;

    while conn.is_handshaking() {
        conn.complete_io(&mut sock).map_err(|e| e.to_string())?;
    }
    outcome.ok = true;
    outcome.version = conn.protocol_version().map(version_name);
    outcome.group = conn.negotiated_key_exchange_group().map(|g| group_name(g.name()));
    outcome.cipher = conn.negotiated_cipher_suite().map(|s| format!("{:?}", s.suite()));
    outcome.hello_retry_request = conn.handshake_kind() == Some(HandshakeKind::FullWithHelloRetryRequest);
    conn.send_close_notify();
    let _ = conn.complete_io(&mut sock);
    Ok(())
}

fn main() {
    let mut outcome = Outcome::default();
    match parse_args() {
        Ok(args) => {
            if let Err(e) = handshake(&args, &mut outcome) {
                outcome.error = Some(e);
            }
        }
        Err(e) => outcome.error = Some(e),
    }
    let mut stdout = std::io::stdout();
    let _ = writeln!(stdout, "{}", outcome.to_json());
}

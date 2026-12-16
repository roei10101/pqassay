//! tls-probe: TLS handshakes with rustls, reported as JSON.
//!
//! This is a pqlitmus reference peer with two modes, both using rustls'
//! default configuration (aws-lc-rs provider) or the key exchange groups
//! given by `-groups`:
//!
//! * client (`-connect host:port`): connects once to the application under
//!   test and prints one JSON object describing the handshake.
//! * server (`-accept port -cert file -key file`): accepts connections from
//!   the application until it is stopped, prints `ACCEPT` on stderr once it
//!   is listening, and prints one JSON object per handshake.
//!
//! The JSON format is shared by all non-OpenSSL peers:
//!
//!   {"peer": "...", "ok": true, "version": "TLSv1.3", "group": "X25519MLKEM768",
//!    "cipher": "...", "hello_retry_request": false, "error": ""}
//!
//! The exit status is 0 whenever a result was printed. In client mode the
//! certificate is not verified, like `openssl s_client` without
//! -verify_return_error: pqlitmus judges key exchange, not the certificate.

use std::io::Write;
use std::net::{TcpListener, TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::Duration;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{aws_lc_rs, CryptoProvider};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::{
    ClientConfig, ClientConnection, Connection, DigitallySignedStruct, HandshakeKind,
    NamedGroup, ProtocolVersion, ServerConfig, ServerConnection, SignatureScheme,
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

#[derive(Default)]
struct Args {
    connect: String,
    server_name: Option<String>,
    groups: Option<String>,
    accept: Option<u16>,
    cert: Option<String>,
    key: Option<String>,
}

fn parse_args() -> Result<Args, String> {
    let mut args = Args::default();
    let mut it = std::env::args().skip(1);
    while let Some(flag) = it.next() {
        let value = it.next().ok_or_else(|| format!("missing value for {flag}"))?;
        match flag.trim_start_matches('-') {
            "connect" => args.connect = value,
            "servername" => args.server_name = Some(value),
            "groups" => args.groups = Some(value),
            "accept" => args.accept = Some(value.parse().map_err(|_| "invalid -accept port")?),
            "cert" => args.cert = Some(value),
            "key" => args.key = Some(value),
            _ => return Err(format!("unknown argument {flag}")),
        }
    }
    if args.connect.is_empty() && args.accept.is_none() {
        return Err("-connect host:port or -accept port is required".into());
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
    describe(&Connection::Client(conn), outcome);
    Ok(())
}

fn describe(conn: &Connection, outcome: &mut Outcome) {
    outcome.ok = true;
    outcome.version = conn.protocol_version().map(version_name);
    outcome.group = conn.negotiated_key_exchange_group().map(|g| group_name(g.name()));
    outcome.cipher = conn.negotiated_cipher_suite().map(|s| format!("{:?}", s.suite()));
    outcome.hello_retry_request =
        conn.handshake_kind() == Some(HandshakeKind::FullWithHelloRetryRequest);
}

/// Server mode: report every handshake until the process is stopped.
fn serve(args: &Args, port: u16) -> Result<(), String> {
    let cert_file = args.cert.as_deref().ok_or("-cert is required with -accept")?;
    let key_file = args.key.as_deref().ok_or("-key is required with -accept")?;
    let certs = CertificateDer::pem_file_iter(cert_file)
        .and_then(|it| it.collect::<Result<Vec<_>, _>>())
        .map_err(|e| format!("{cert_file}: {e}"))?;
    let key = PrivateKeyDer::from_pem_file(key_file).map_err(|e| format!("{key_file}: {e}"))?;
    let provider = Arc::new(provider(args.groups.as_deref())?);
    let config = Arc::new(
        ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| e.to_string())?
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .map_err(|e| e.to_string())?,
    );
    let listener = TcpListener::bind(("0.0.0.0", port)).map_err(|e| e.to_string())?;
    eprintln!("ACCEPT");
    for stream in listener.incoming() {
        let mut outcome = Outcome::default();
        if let Err(e) = stream
            .map_err(|e| e.to_string())
            .and_then(|sock| serve_one(config.clone(), sock, &mut outcome))
        {
            outcome.error = Some(e);
        }
        println!("{}", outcome.to_json());
    }
    Ok(())
}

fn describe_server(conn: &ServerConnection, outcome: &mut Outcome) {
    outcome.ok = true;
    outcome.version = conn.protocol_version().map(version_name);
    outcome.group = conn.negotiated_key_exchange_group().map(|g| group_name(g.name()));
    outcome.cipher = conn.negotiated_cipher_suite().map(|s| format!("{:?}", s.suite()));
    outcome.hello_retry_request =
        conn.handshake_kind() == Some(HandshakeKind::FullWithHelloRetryRequest);
}

/// Behave like `openssl s_server -www` after the handshake: read the
/// client's request (until a blank line, the end of the stream or a short
/// timeout), answer with one line and close. Closing before the client has
/// sent its request would make the client's write fail, which pqlitmus would
/// wrongly blame on the client.
fn answer(conn: &mut ServerConnection, sock: &mut TcpStream) {
    use std::io::Read;
    let _ = sock.set_read_timeout(Some(Duration::from_secs(2)));
    let mut request = Vec::new();
    let mut buf = [0u8; 4096];
    while request.len() < 16384
        && !request.windows(3).any(|w| w == b"\n\r\n")
        && !request.windows(2).any(|w| w == b"\n\n")
    {
        match conn.reader().read(&mut buf) {
            Ok(0) => break,
            Ok(n) => request.extend_from_slice(&buf[..n]),
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                match conn.complete_io(sock) {
                    Ok((0, 0)) | Err(_) => break,
                    Ok(_) => {}
                }
            }
            Err(_) => break,
        }
    }
    let _ = conn.writer().write_all(b"HTTP/1.0 200 OK\r\n\r\npqlitmus tls-probe\n");
    conn.send_close_notify();
    let _ = conn.complete_io(sock);
}

fn serve_one(config: Arc<ServerConfig>, mut sock: TcpStream, outcome: &mut Outcome) -> Result<(), String> {
    let timeout = Some(Duration::from_secs(10));
    sock.set_read_timeout(timeout).map_err(|e| e.to_string())?;
    sock.set_write_timeout(timeout).map_err(|e| e.to_string())?;
    let mut conn = ServerConnection::new(config).map_err(|e| e.to_string())?;
    while conn.is_handshaking() {
        conn.complete_io(&mut sock).map_err(|e| e.to_string())?;
    }
    describe_server(&conn, outcome);
    answer(&mut conn, &mut sock);
    Ok(())
}

fn main() {
    let mut outcome = Outcome::default();
    match parse_args() {
        Ok(Args { accept: Some(port), .. }) => {
            let args = parse_args().expect("parsed above");
            if let Err(e) = serve(&args, port) {
                eprintln!("{e}");
                std::process::exit(2);
            }
            return;
        }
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

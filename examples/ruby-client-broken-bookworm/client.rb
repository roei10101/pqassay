# A Ruby client that opens one TLS connection to a service, as an API client
# would.
#
# Net::HTTP, Faraday's default adapter and HTTParty build on the openssl
# gem's SSLContext, so this covers them: the key exchange groups are those of
# the OpenSSL that Ruby is linked against. OpenSSL 3.5 offers X25519MLKEM768
# first and keeps X25519 and the NIST curves; OpenSSL 3.0 has no post-quantum
# groups.
require "openssl"
require "socket"

host = ENV.fetch("PQASSAY_HOST")
port = Integer(ENV.fetch("PQASSAY_PORT"))
ctx = OpenSSL::SSL::SSLContext.new
ctx.set_params(ca_file: ENV.fetch("PQASSAY_CA_FILE"), verify_mode: OpenSSL::SSL::VERIFY_PEER)

begin
  sock = Socket.tcp(host, port, connect_timeout: 10)
  tls = OpenSSL::SSL::SSLSocket.new(sock, ctx)
  tls.hostname = host
  tls.sync_close = true
  tls.connect
  tls.post_connection_check(host)
  warn "connected: #{tls.ssl_version} (#{OpenSSL::OPENSSL_LIBRARY_VERSION})"
  tls.close
rescue SystemCallError, IOError, OpenSSL::SSL::SSLError => e
  warn "TLS connection failed: #{e.message}"
  exit 1
end

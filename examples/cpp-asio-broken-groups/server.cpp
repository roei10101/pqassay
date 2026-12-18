// A C++ HTTPS service on Boost.Asio with asio::ssl, the usual way to do
// TLS in C++ (also under Boost.Beast, cpprestsdk and many in-house
// servers). asio::ssl is a thin layer over OpenSSL, so the OpenSSL that
// the binary links against decides the key exchange groups.
//
// The groups setting lives in tls_groups.hpp so that the good and broken
// examples differ only there.
#include <boost/asio.hpp>
#include <boost/asio/ssl.hpp>
#include <iostream>
#include <string>

#include "tls_groups.hpp"

namespace asio = boost::asio;
using asio::ip::tcp;

int main() {
    asio::io_context io;
    asio::ssl::context ctx(asio::ssl::context::tls_server);
    ctx.set_options(asio::ssl::context::default_workarounds | asio::ssl::context::no_sslv2 |
                    asio::ssl::context::no_sslv3 | asio::ssl::context::no_tlsv1 |
                    asio::ssl::context::no_tlsv1_1);
    ctx.use_certificate_chain_file("/app/cert.pem");
    ctx.use_private_key_file("/app/key.pem", asio::ssl::context::pem);
    configure_groups(ctx.native_handle());

    tcp::acceptor acceptor(io, tcp::endpoint(tcp::v4(), 8443));
    std::cerr << "listening on 8443 (" << OpenSSL_version(OPENSSL_VERSION) << ")" << std::endl;
    for (;;) {
        asio::ssl::stream<tcp::socket> stream(io, ctx);
        acceptor.accept(stream.lowest_layer());
        boost::system::error_code ec;
        stream.handshake(asio::ssl::stream_base::server, ec);
        if (ec) {
            continue;  // probes with unsupported groups fail here; keep serving
        }
        char buf[1024];
        stream.read_some(asio::buffer(buf), ec);
        const std::string body = "hello from C++\n";
        const std::string resp = "HTTP/1.1 200 OK\r\ncontent-length: " + std::to_string(body.size()) +
                                 "\r\nconnection: close\r\n\r\n" + body;
        asio::write(stream, asio::buffer(resp), ec);
        stream.shutdown(ec);
    }
}

// A TLS server on SwiftNIO with swift-nio-ssl, the TLS layer under Vapor
// and Hummingbird. swift-nio-ssl bundles its own BoringSSL.
import Foundation
import NIOCore
import NIOPosix
import NIOSSL

/// Answers every connection with a fixed HTTP response and closes it.
final class Hello: ChannelInboundHandler, Sendable {
    typealias InboundIn = ByteBuffer
    typealias OutboundOut = ByteBuffer

    func channelRead(context: ChannelHandlerContext, data: NIOAny) {
        let body = "hello from SwiftNIO\n"
        let response = "HTTP/1.1 200 OK\r\ncontent-length: \(body.utf8.count)\r\nconnection: close\r\n\r\n\(body)"
        let buffer = context.channel.allocator.buffer(string: response)
        context.writeAndFlush(NIOAny(buffer)).whenComplete { _ in context.close(promise: nil) }
    }
}

var tls = TLSConfiguration.makeServerConfiguration(
    certificateChain: try NIOSSLCertificate.fromPEMFile("/app/cert.pem").map { .certificate($0) },
    privateKey: .file("/app/key.pem")
)
tls.minimumTLSVersion = .tlsv12
// Like many services, this one takes an optional curve list from its
// configuration (here the TLS_CURVES environment variable). Unset, curves
// stays nil and swift-nio-ssl uses BoringSSL's defaults, which put
// X25519MLKEM768 first.
let curveNames: [String: NIOTLSCurve] = [
    "x25519_mlkem768": .x25519_MLKEM768, "x25519": .x25519,
    "secp256r1": .secp256r1, "secp384r1": .secp384r1,
]
if let list = ProcessInfo.processInfo.environment["TLS_CURVES"] {
    tls.curves = list.split(separator: ",").map { name in
        guard let curve = curveNames[String(name)] else { fatalError("unknown curve \(name)") }
        return curve
    }
}
let sslContext = try NIOSSLContext(configuration: tls)

let group = MultiThreadedEventLoopGroup(numberOfThreads: 1)
let channel = try await ServerBootstrap(group: group)
    .serverChannelOption(.socketOption(.so_reuseaddr), value: 1)
    .childChannelInitializer { channel in
        channel.eventLoop.makeCompletedFuture {
            try channel.pipeline.syncOperations.addHandler(NIOSSLServerHandler(context: sslContext))
            try channel.pipeline.syncOperations.addHandler(Hello())
        }
    }
    .bind(host: "0.0.0.0", port: 8443)
    .get()
print("listening on 8443")
try await channel.closeFuture.get()

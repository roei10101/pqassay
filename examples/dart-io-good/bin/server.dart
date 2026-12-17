// A Dart HTTPS service on dart:io's HttpServer.bindSecure.
//
// dart:io uses the BoringSSL built into the Dart VM, not the system
// OpenSSL, and SecurityContext has no setting for key exchange groups: the
// SDK release alone decides. Dart 3.13.7 and 3.14 offer X25519MLKEM768;
// 3.13.6 and earlier offer X25519 and the NIST curves only.
import 'dart:io';

Future<void> main() async {
  final context = SecurityContext()
    ..useCertificateChain('/app/cert.pem')
    ..usePrivateKey('/app/key.pem');
  final server =
      await HttpServer.bindSecure(InternetAddress.anyIPv4, 8443, context);
  stderr.writeln('listening on 8443 (Dart ${Platform.version})');
  // A failed TLS handshake arrives as an error on the server stream; with
  // `await for` it would end the loop and stop the service.
  server.listen((request) async {
    request.response
      ..headers.contentType = ContentType.text
      ..write('ok\n');
    await request.response.close();
  }, onError: (Object error) => stderr.writeln('connection failed: $error'));
}

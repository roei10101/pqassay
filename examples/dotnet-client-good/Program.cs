// A .NET client that opens one TLS connection to a service. HttpClient
// (SocketsHttpHandler), gRPC and most .NET SDKs use SslStream like this.
// On Linux, SslStream is backed by the system OpenSSL, so the runtime
// image decides the key exchange groups: OpenSSL 3.5 offers X25519MLKEM768
// first, OpenSSL 3.0 has no post-quantum group.
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;

var host = Environment.GetEnvironmentVariable("PQASSAY_HOST")!;
var port = int.Parse(Environment.GetEnvironmentVariable("PQASSAY_PORT")!);
var ca = X509Certificate2.CreateFromPem(File.ReadAllText(Environment.GetEnvironmentVariable("PQASSAY_CA_FILE")!));

try
{
    using var tcp = new TcpClient();
    tcp.ReceiveTimeout = tcp.SendTimeout = 10_000;
    await tcp.ConnectAsync(host, port);
    using var tls = new SslStream(tcp.GetStream());
    var chainPolicy = new X509ChainPolicy
    {
        TrustMode = X509ChainTrustMode.CustomRootTrust,
        RevocationMode = X509RevocationMode.NoCheck,
    };
    chainPolicy.CustomTrustStore.Add(ca);
    await tls.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
    {
        TargetHost = host,
        CertificateChainPolicy = chainPolicy,
    });
    Console.Error.WriteLine($"connected: {tls.SslProtocol}");
    return 0;
}
catch (Exception e)
{
    Console.Error.WriteLine($"TLS connection failed: {e.Message}");
    return 1;
}

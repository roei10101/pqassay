// An ASP.NET Core (Kestrel) HTTPS service on .NET 10.
//
// On Linux, .NET does its TLS through the system's OpenSSL, so whether the
// service gets post-quantum key exchange depends on the base image, not on
// this code: OpenSSL 3.5 (Ubuntu 26.04) offers and prefers X25519MLKEM768 by
// default, OpenSSL 3.0 (Ubuntu 24.04) has no post-quantum groups at all.
// The code leaves the key exchange to OpenSSL's defaults.
using System.Security.Cryptography.X509Certificates;

var builder = WebApplication.CreateBuilder(args);
builder.WebHost.ConfigureKestrel(kestrel =>
{
    kestrel.ListenAnyIP(8443, listen => listen.UseHttps(
        X509Certificate2.CreateFromPemFile("/app/cert.pem", "/app/key.pem")));
});
var app = builder.Build();
app.MapGet("/", () => "hello\n");
app.Run();

// A .NET SSH client on SSH.NET: connect, verify the host key, log in with a
// key and run one command, as a deploy tool or agent would.
//
// SSH.NET implements its own key exchanges (no OpenSSL). It has
// mlkem768x25519-sha256 and sntrup761x25519-sha512 from 2025.0.0; 2024.2.0
// and earlier offer only classical key exchanges.
using Renci.SshNet;

string host = Environment.GetEnvironmentVariable("PQASSAY_HOST")!;
int port = int.Parse(Environment.GetEnvironmentVariable("PQASSAY_PORT")!);
string user = Environment.GetEnvironmentVariable("PQASSAY_SSH_USER")!;
string keyFile = Environment.GetEnvironmentVariable("PQASSAY_SSH_KEY")!;

// known_hosts lines are "<host> <key type> <base64 key>"; any listed key is
// accepted for this single test host.
var knownKeys = File.ReadAllLines(Environment.GetEnvironmentVariable("PQASSAY_KNOWN_HOSTS")!)
    .Select(line => line.Split(' ', StringSplitOptions.RemoveEmptyEntries))
    .Where(fields => fields.Length >= 3 && !fields[0].StartsWith('#'))
    .Select(fields => Convert.FromBase64String(fields[2]))
    .ToList();

try
{
    using var key = new PrivateKeyFile(keyFile);
    using var client = new SshClient(host, port, user, key);
    client.ConnectionInfo.Timeout = TimeSpan.FromSeconds(10);
    client.HostKeyReceived += (_, e) =>
        e.CanTrust = knownKeys.Any(known => known.AsSpan().SequenceEqual(e.HostKey));
    client.Connect();
    Console.Error.WriteLine($"connected: key exchange {client.ConnectionInfo.CurrentKeyExchangeAlgorithm}");
    using var command = client.RunCommand("true");
    return command.ExitStatus == 0 ? 0 : 1;
}
catch (Exception ex)
{
    Console.Error.WriteLine($"ssh failed: {ex.GetType().Name}: {ex.Message}");
    return 1;
}

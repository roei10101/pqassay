# A PowerShell client that calls a service once, as a script or scheduled
# job would.
#
# Invoke-WebRequest and Invoke-RestMethod use .NET's HttpClient, which on
# Linux takes its key exchange groups from the system OpenSSL: OpenSSL 3.5
# offers X25519MLKEM768 first and keeps X25519 and the NIST curves, OpenSSL
# 3.0 has no post-quantum groups. On Windows, Schannel decides instead.
#
# The test CA is trusted through SSL_CERT_FILE, which client.sh sets; .NET on
# Linux reads it when it builds the root store.
$ErrorActionPreference = 'Stop'
$uri = "https://$($env:PQASSAY_HOST):$($env:PQASSAY_PORT)/"
try {
    $null = Invoke-WebRequest -Uri $uri -TimeoutSec 10 -UseBasicParsing
    [Console]::Error.WriteLine("connected: $uri")
} catch {
    [Console]::Error.WriteLine("TLS connection failed: $($_.Exception.Message)")
    exit 1
}

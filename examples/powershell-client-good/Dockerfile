# PowerShell 7.6 on .NET 10, Ubuntu 26.04 images (the -resolute tags):
# OpenSSL 3.5, so Invoke-WebRequest offers X25519MLKEM768 by default.
FROM mcr.microsoft.com/dotnet/sdk:10.0-resolute@sha256:a291396c6f8008e53f2feae3c2b1a5f6e7413207ca56b21e72536e41a6215ac1 AS pwsh

FROM mcr.microsoft.com/dotnet/runtime:10.0-resolute@sha256:60782e3937e2a7a7d4ea8e436adf0b3c4d005736e120702b20f7318b58337c4c
# PowerShell is a framework-dependent .NET tool, so the SDK image's copy runs
# on the smaller runtime image of the same OS.
COPY --from=pwsh /usr/share/powershell /usr/share/powershell
RUN ln -s /usr/share/powershell/pwsh /usr/bin/pwsh
ENV HOME=/tmp POWERSHELL_TELEMETRY_OPTOUT=1 POWERSHELL_UPDATECHECK=Off DOTNET_CLI_TELEMETRY_OPTOUT=1
WORKDIR /app
COPY client.ps1 client.sh ./
USER nobody
ENTRYPOINT ["/app/client.sh"]

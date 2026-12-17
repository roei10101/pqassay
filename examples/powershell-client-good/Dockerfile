# PowerShell 7.6 on .NET 10, Ubuntu 26.04 images (the -resolute tags):
# OpenSSL 3.5, so Invoke-WebRequest offers X25519MLKEM768 by default.
FROM mcr.microsoft.com/dotnet/sdk:10.0-resolute@sha256:a291396c6f8008e53f2feae3c2b1a5f6e7413207ca56b21e72536e41a6215ac1 AS pwsh
# Install PowerShell as a .NET tool, Microsoft's documented install for a
# machine that has .NET, pinned to one release.
RUN dotnet tool install PowerShell --version 7.6.11 --tool-path /opt/powershell

FROM mcr.microsoft.com/dotnet/runtime:10.0-resolute@sha256:60782e3937e2a7a7d4ea8e436adf0b3c4d005736e120702b20f7318b58337c4c
# The tool is framework-dependent, so it runs on the runtime image of the
# same .NET release and OS.
COPY --from=pwsh /opt/powershell /opt/powershell
RUN ln -s /opt/powershell/pwsh /usr/bin/pwsh
ENV HOME=/tmp POWERSHELL_TELEMETRY_OPTOUT=1 POWERSHELL_UPDATECHECK=Off DOTNET_CLI_TELEMETRY_OPTOUT=1
WORKDIR /app
COPY client.ps1 client.sh ./
USER nobody
ENTRYPOINT ["/app/client.sh"]

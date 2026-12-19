# The same PowerShell client on the default .NET 10 tags, which are Ubuntu
# 24.04 (noble): OpenSSL 3.0.13 has no post-quantum key exchange groups, so
# the script offers only classical groups whatever it says.
FROM mcr.microsoft.com/dotnet/sdk:10.0@sha256:1c547a334138af68cb39bc40ac7cb312d805818994691ac7bd4548340947a0fa AS pwsh
# Install PowerShell as a .NET tool, Microsoft's documented install for a
# machine that has .NET, pinned to one release.
RUN dotnet tool install PowerShell --version 7.6.11 --tool-path /opt/powershell

FROM mcr.microsoft.com/dotnet/runtime:10.0@sha256:21d7f7b3d42da24365f872cf2f1ecf2eb7fa06dbe64f4734f8caccf227d9be5a
# The tool is framework-dependent, so it runs on the runtime image of the
# same .NET release and OS.
COPY --from=pwsh /opt/powershell /opt/powershell
RUN ln -s /opt/powershell/pwsh /usr/bin/pwsh
ENV HOME=/tmp POWERSHELL_TELEMETRY_OPTOUT=1 POWERSHELL_UPDATECHECK=Off DOTNET_CLI_TELEMETRY_OPTOUT=1
WORKDIR /app
COPY client.ps1 client.sh ./
USER nobody
ENTRYPOINT ["/app/client.sh"]

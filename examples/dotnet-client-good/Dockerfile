# .NET 10 TLS client (SslStream) on the runtime:10.0-resolute image
# (Ubuntu 26.04, system OpenSSL 3.5).
FROM mcr.microsoft.com/dotnet/sdk:10.0-resolute@sha256:a291396c6f8008e53f2feae3c2b1a5f6e7413207ca56b21e72536e41a6215ac1 AS build
WORKDIR /src
COPY Client.csproj Program.cs ./
RUN dotnet publish -c Release -o /out

FROM mcr.microsoft.com/dotnet/runtime:10.0-resolute@sha256:60782e3937e2a7a7d4ea8e436adf0b3c4d005736e120702b20f7318b58337c4c
WORKDIR /app
COPY --from=build /out/ /app/
# The root file system is read-only under pqassay; .NET writes only to /tmp.
ENV HOME=/tmp DOTNET_CLI_TELEMETRY_OPTOUT=1
USER app
ENTRYPOINT ["dotnet", "/app/Client.dll"]

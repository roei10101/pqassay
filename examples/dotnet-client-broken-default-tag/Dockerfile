# Broken: the same .NET 10 client on runtime:10.0, the default tag (Ubuntu
# 24.04, OpenSSL 3.0). The code and .NET version are right, but OpenSSL 3.0
# has no post-quantum groups. Fix: use the 10.0-resolute tag.
FROM mcr.microsoft.com/dotnet/sdk:10.0-resolute@sha256:a291396c6f8008e53f2feae3c2b1a5f6e7413207ca56b21e72536e41a6215ac1 AS build
WORKDIR /src
COPY Client.csproj Program.cs ./
RUN dotnet publish -c Release -o /out

FROM mcr.microsoft.com/dotnet/runtime:10.0@sha256:21d7f7b3d42da24365f872cf2f1ecf2eb7fa06dbe64f4734f8caccf227d9be5a
WORKDIR /app
COPY --from=build /out/ /app/
# The root file system is read-only under pqassay; .NET writes only to /tmp.
ENV HOME=/tmp DOTNET_CLI_TELEMETRY_OPTOUT=1
USER app
ENTRYPOINT ["dotnet", "/app/Client.dll"]

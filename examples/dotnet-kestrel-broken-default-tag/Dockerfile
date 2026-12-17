# Broken: the same service, upgraded to .NET 10 with the runtime image's
# default tag. aspnet:10.0 is Ubuntu 24.04 ("noble") with OpenSSL 3.0, which
# has no post-quantum groups, so the migration does nothing although the
# code and the .NET version are right. Fix: use the 10.0-resolute tag
# (Ubuntu 26.04, OpenSSL 3.5). The build stage does not matter.
FROM mcr.microsoft.com/dotnet/sdk:10.0-resolute@sha256:a291396c6f8008e53f2feae3c2b1a5f6e7413207ca56b21e72536e41a6215ac1 AS build
WORKDIR /src
COPY Service.csproj Program.cs ./
RUN dotnet publish -c Release -o /out \
 && openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
      -keyout /out/key.pem -out /out/cert.pem -subj /CN=dotnet-kestrel-example -days 3650 \
 && chmod 0444 /out/key.pem

FROM mcr.microsoft.com/dotnet/aspnet:10.0@sha256:58897b6b156e7c62003bc29d3c7f6d1f203e29d018fa30dbe7f2bc9d4bf3e065
WORKDIR /app
COPY --from=build /out/ /app/
# The root file system is read-only under pqlitmus; .NET writes only to /tmp.
ENV HOME=/tmp DOTNET_CLI_TELEMETRY_OPTOUT=1 ASPNETCORE_URLS=
USER app
EXPOSE 8443
ENTRYPOINT ["dotnet", "/app/Service.dll"]

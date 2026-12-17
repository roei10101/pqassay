# ASP.NET Core (Kestrel) HTTPS service on .NET 10. On Linux, .NET uses the
# system OpenSSL; this runtime image is Ubuntu 26.04 ("resolute") with
# OpenSSL 3.5, so X25519MLKEM768 is on by default.
FROM mcr.microsoft.com/dotnet/sdk:10.0-resolute@sha256:a291396c6f8008e53f2feae3c2b1a5f6e7413207ca56b21e72536e41a6215ac1 AS build
WORKDIR /src
COPY Service.csproj Program.cs ./
RUN dotnet publish -c Release -o /out \
 && openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
      -keyout /out/key.pem -out /out/cert.pem -subj /CN=dotnet-kestrel-example -days 3650 \
 && chmod 0444 /out/key.pem

FROM mcr.microsoft.com/dotnet/aspnet:10.0-resolute@sha256:624589046f9171f87f3976dedc1467a3d1ae34898cf3fbe7056e7164b86271eb
WORKDIR /app
COPY --from=build /out/ /app/
# The root file system is read-only under pqlitmus; .NET writes only to /tmp.
ENV HOME=/tmp DOTNET_CLI_TELEMETRY_OPTOUT=1 ASPNETCORE_URLS=
USER app
EXPOSE 8443
ENTRYPOINT ["dotnet", "/app/Service.dll"]

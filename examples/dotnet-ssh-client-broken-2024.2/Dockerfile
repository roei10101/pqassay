# The same .NET SSH client on SSH.NET 2024.2.0, which has no post-quantum
# key exchange: the client offers only classical algorithms.
FROM mcr.microsoft.com/dotnet/sdk:10.0-resolute@sha256:a291396c6f8008e53f2feae3c2b1a5f6e7413207ca56b21e72536e41a6215ac1 AS build
WORKDIR /src
COPY Client.csproj ./
RUN dotnet restore
COPY Program.cs ./
RUN dotnet publish -c Release --no-restore -o /out

FROM mcr.microsoft.com/dotnet/runtime:10.0-resolute@sha256:60782e3937e2a7a7d4ea8e436adf0b3c4d005736e120702b20f7318b58337c4c
WORKDIR /app
COPY --from=build /out/ /app/
ENV HOME=/tmp DOTNET_CLI_TELEMETRY_OPTOUT=1
USER app
ENTRYPOINT ["dotnet", "/app/Client.dll"]

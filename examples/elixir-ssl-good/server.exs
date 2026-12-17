# A TLS server on Erlang/OTP's ssl application, the TLS stack under every
# Elixir and Erlang web server (Phoenix with Bandit or Cowboy, Plug, Ranch).
# Those servers pass their :ssl options straight to it, so the
# supported_groups setting below works the same way in a Phoenix endpoint's
# https: config.
#
# The certificate is a throwaway self-signed one made at start-up.
{:ok, _} = Application.ensure_all_started(:ssl)

key = {:namedCurve, :secp256r1}
opts = [key: key, digest: :sha256]
%{server_config: cert_opts} =
  :public_key.pkix_test_data(%{
    server_chain: %{root: opts, peer: opts},
    client_chain: %{root: opts, peer: opts}
  })
cert_opts = Keyword.take(cert_opts, [:cert, :key, :cacerts])

# Group settings live in tls_groups.exs so the good and broken examples
# differ only there.
{group_opts, _} = Code.eval_file("tls_groups.exs")

tls_opts =
  [versions: [:"tlsv1.3", :"tlsv1.2"], reuseaddr: true, active: false] ++
    cert_opts ++ group_opts

{:ok, listener} = :ssl.listen(8443, tls_opts)
IO.puts("listening on 8443 (OTP #{System.otp_release()}, ssl #{Application.spec(:ssl, :vsn)})")

defmodule Server do
  def accept(listener) do
    {:ok, socket} = :ssl.transport_accept(listener)
    spawn(fn -> serve(socket) end)
    accept(listener)
  end

  defp serve(socket) do
    with {:ok, tls} <- :ssl.handshake(socket, 10_000) do
      _ = :ssl.recv(tls, 0, 5_000)
      :ssl.send(tls, "HTTP/1.1 200 OK\r\ncontent-length: 6\r\nconnection: close\r\n\r\nhello\n")
      :ssl.close(tls)
    end
  end
end

Server.accept(listener)

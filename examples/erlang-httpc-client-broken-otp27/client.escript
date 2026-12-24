#!/usr/bin/env escript
%% One HTTPS request to the reference server with Erlang's default TLS
%% settings; exit 0 only on a 200 response.
main(_) ->
    {ok, _} = application:ensure_all_started([ssl, inets]),
    Host = os:getenv("PQASSAY_HOST"),
    Url = "https://" ++ Host ++ ":" ++ os:getenv("PQASSAY_PORT") ++ "/",
    Tls = [{verify, verify_peer}, {cacertfile, os:getenv("PQASSAY_CA_FILE")},
           {server_name_indication, Host}],
    case httpc:request(get, {Url, []}, [{ssl, Tls}, {timeout, 10000}], []) of
        {ok, {{_, 200, _}, _, _}} -> halt(0);
        Other -> io:format(standard_error, "~p~n", [Other]), halt(1)
    end.

#!/usr/bin/env escript
%% Erlang/OTP SSH daemon on port 2222 with its default algorithms.
main(_) ->
    ok = ssh:start(),
    {ok, _} = ssh:daemon(2222, [{system_dir, "/srv/ssh"},
                                {user_passwords, [{"example", "not-a-secret"}]},
                                {auth_methods, "password"}]),
    receive stop -> ok end.

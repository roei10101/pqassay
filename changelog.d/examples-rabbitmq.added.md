RabbitMQ AMQPS examples: `rabbitmq-good` (RabbitMQ 4.4 on Erlang/OTP 29,
which negotiates X25519MLKEM768 by default) and `rabbitmq-broken-4.1`
(Erlang/OTP 27, no hybrid group). RabbitMQ 4.4 keeps the client's first
key share, so an X25519-first client gets X25519 (key share preference
warning, as for every Erlang server).

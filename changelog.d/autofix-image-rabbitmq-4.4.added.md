Verified fix for RabbitMQ 4.1 to 4.3 images (Erlang/OTP 27, no hybrid
group): the `FROM` line moves to the 4.4 line of the same variant (OTP
29), pinned to its digest. RabbitMQ 3.x is left alone, as moving to 4.x
needs all stable feature flags enabled first.

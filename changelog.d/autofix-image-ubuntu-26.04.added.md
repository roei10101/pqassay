Verified fix for `ubuntu` 20.04, 22.04 and 24.04 base images (OpenSSL 3.0
or older, OpenSSH without ML-KEM): the `FROM` line moves to Ubuntu 26.04
LTS (OpenSSL 3.5, OpenSSH 10.2), pinned to its digest. This fixes TLS and
SSH applications that use the system libraries.

Examples `java-jsch-client-good` and `java-jsch-client-broken-java21`: a
JSch 2.28.9 SSH client on Java 25, and the same client on Java 21
without Bouncy Castle, where JSch drops `mlkem768x25519-sha256` without
an error because nothing implements ML-KEM.

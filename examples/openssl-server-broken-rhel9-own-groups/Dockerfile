# Broken: an OpenSSL 3.5 server on AlmaLinux 9 (a RHEL 9 rebuild) that sets
# its own group list, NIST curves only. The system-wide crypto policy DEFAULT
# also leaves ML-KEM out, but it does not decide here: the -groups option
# replaces OpenSSL's default groups, so switching the policy to DEFAULT:PQ
# would not add X25519MLKEM768. pqassay must not blame (or propose to change)
# the crypto policy; the fix is the server's own group list.
# Registry that serves the Docker official images. The digest pin below makes
# the result identical whichever mirror is used; pqassay switches mirrors
# when one is rate-limited.
ARG PQASSAY_BASE_REGISTRY=mirror.gcr.io/library
FROM ${PQASSAY_BASE_REGISTRY}/almalinux:9@sha256:02df05719ef287ebd0df0a1eedb9172a00bd70703aed7b25660e426b8e0d6047
RUN mkdir -p /srv/tls \
 && openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
      -keyout /srv/tls/key.pem -out /srv/tls/cert.pem \
      -subj /CN=openssl-example -days 3650 \
 && chmod 0444 /srv/tls/key.pem
USER nobody
EXPOSE 8443
ENTRYPOINT ["openssl", "s_server", "-accept", "8443", "-cert", "/srv/tls/cert.pem", "-key", "/srv/tls/key.pem", "-groups", "P-256:P-384", "-www"]

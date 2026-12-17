# Broken: Envoy 1.39 (BoringSSL), the release before 1.40, with the same
# envoy.yaml as envoy-good (no ecdh_curves). Envoy 1.39 and earlier
# default to X25519 and P-256 only (checked on 1.34 to 1.39), so the hybrid
# is never negotiated although BoringSSL implements it. Fix: upgrade to
# 1.40, or list it: ecdh_curves: [X25519MLKEM768, X25519, P-256, P-384].
FROM mirror.gcr.io/envoyproxy/envoy:v1.39.6@sha256:1fde8efee875e4e4f6a39a90fe49d9338e1caacce5762034ef9fb4bbb9ad6aed
RUN mkdir -p /etc/envoy/tls \
 && openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
      -keyout /etc/envoy/tls/key.pem -out /etc/envoy/tls/cert.pem \
      -subj /CN=envoy-example -days 3650 \
 && chmod 0444 /etc/envoy/tls/key.pem
COPY envoy.yaml /etc/envoy/pqassay.yaml
USER envoy
EXPOSE 8443
ENTRYPOINT ["envoy", "-c", "/etc/envoy/pqassay.yaml", "--disable-hot-restart", "--log-level", "warn"]

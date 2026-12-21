`load-balancer.tls-policy` also reads explicit key exchange lists of
Kubernetes ingress controllers and gateways (ingress-nginx `ssl-ecdh-curve`,
Envoy Gateway `ClientTrafficPolicy` `tls.ecdhCurves`, Traefik
`curvePreferences`, Istio `meshConfig.tlsDefaults.ecdhCurves`) and fails a
list without an ML-KEM group.

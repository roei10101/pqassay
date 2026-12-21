`load-balancer.tls-policy` also reads Google Cloud SSL policies in Terraform
(`google_compute_ssl_policy`, `google_compute_region_ssl_policy`) and fails
one that sets `post_quantum_key_exchange = "DEFERRED"`, which keeps
`X25519MLKEM768` off until October 2027. Examples `lb-gcp-good` and
`lb-gcp-broken-deferred`.

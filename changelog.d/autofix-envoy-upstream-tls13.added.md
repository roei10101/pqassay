Verified fixes: Envoy upstream connections limited to TLS 1.2 (Envoy
1.40's default when a cluster's `UpstreamTlsContext` sets no
`tls_maximum_protocol_version`, or an explicit `TLSv1_0`..`TLSv1_2`)
get `tls_maximum_protocol_version: TLSv1_3`, inserted at the right place
in the YAML (example `envoy-proxy-broken-default-upstream`).

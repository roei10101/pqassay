`load-balancer.tls-policy` reads Amazon API Gateway APIs and custom domain
names (Terraform, CloudFormation and SAM, including `Globals` and the
implicit `ServerlessRestApi` and `ServerlessHttpApi`). REST API defaults
(`TLS_1_0`, or `TLS_1_2` for private APIs and domain names) have no
post-quantum key exchange; only the `SecurityPolicy_*_PQ_*` policies on
Regional or private endpoints do. HTTP and WebSocket APIs, which have only
`TLS_1_2`, are reported as classical. Examples `lb-aws-good-api-gateway`,
`lb-aws-broken-api-gateway` and `lb-aws-broken-http-api`.

`load-balancer.tls-policy` reads Amazon API Gateway REST APIs and custom
domain names (Terraform, CloudFormation and SAM, including `Globals` and the
implicit `ServerlessRestApi`). Their defaults (`TLS_1_0`, or `TLS_1_2` for
private APIs and domain names) have no post-quantum key exchange; only the
`SecurityPolicy_*_PQ_*` policies on Regional or private endpoints do.
Examples `lb-aws-good-api-gateway` and `lb-aws-broken-api-gateway`.

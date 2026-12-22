`pqassay init` adds a `load-balancers:` section when the repository holds
AWS or Google Cloud load balancer TLS settings in Terraform, CloudFormation
or Kubernetes files (the deepest directory that holds all of them), and
works for repositories with only such files and no Dockerfile.

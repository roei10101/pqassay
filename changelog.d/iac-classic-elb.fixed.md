`load-balancer.tls-policy` reads AWS Classic Load Balancer HTTPS and SSL
listeners (Terraform `aws_elb`, including `dynamic "listener"` blocks, the
`terraform-aws-modules/elb` module, and CloudFormation
`AWS::ElasticLoadBalancing::LoadBalancer`, including `Fn::If`) and reports
them as classical: Classic Load Balancers support nothing newer than TLS
1.2, so a repository with a post-quantum ALB and a Classic Load Balancer no
longer passes. Example `lb-aws-broken-classic`.

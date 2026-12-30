`load-balancer.tls-policy` reads AWS Classic Load Balancer HTTPS and SSL
listeners (Terraform `aws_elb`, CloudFormation
`AWS::ElasticLoadBalancing::LoadBalancer`) and reports them as classical:
Classic Load Balancers support nothing newer than TLS 1.2, so a repository
with a post-quantum ALB and a Classic Load Balancer no longer passes.
Example `lb-aws-broken-classic`.

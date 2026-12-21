Check `load-balancer.tls-policy` (`load-balancers:` in `pqassay.yml`): reads
AWS Application and Network Load Balancer listeners from Terraform,
CloudFormation and AWS Load Balancer Controller manifests and fails a listener
without a post-quantum (`-PQ-`) security policy, including one that sets none
and so gets `ELBSecurityPolicy-2016-08`. Examples `lb-aws-*`.

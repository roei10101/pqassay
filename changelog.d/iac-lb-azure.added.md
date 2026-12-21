`load-balancer.tls-policy` also reads Azure Front Door custom domains in ARM
templates, Bicep and Terraform (`azapi_resource`, `azurerm_cdn_frontdoor_custom_domain`)
and fails a `Custom` TLS key exchange policy (`serverTlsGroupPolicy`) that
lists no hybrid group. The default `Standard` policy passes.

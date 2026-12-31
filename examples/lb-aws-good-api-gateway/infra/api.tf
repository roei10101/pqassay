resource "aws_api_gateway_rest_api" "orders" {
  name                 = "orders"
  security_policy      = "SecurityPolicy_TLS13_1_2_PQ_2025_09"
  endpoint_access_mode = "BASIC"

  endpoint_configuration {
    types = ["REGIONAL"]
  }
}

resource "aws_api_gateway_domain_name" "orders" {
  domain_name              = "orders.example.com"
  regional_certificate_arn = var.certificate_arn
  security_policy          = "SecurityPolicy_TLS13_1_2_PQ_2025_09"
  endpoint_access_mode     = "BASIC"

  endpoint_configuration {
    types = ["REGIONAL"]
  }
}

resource "aws_api_gateway_rest_api" "internal" {
  name                 = "internal"
  security_policy      = "SecurityPolicy_TLS13_1_2_FIPS_PFS_PQ_2025_09"
  endpoint_access_mode = "STRICT"

  endpoint_configuration {
    types            = ["PRIVATE"]
    vpc_endpoint_ids = [var.vpc_endpoint_id]
  }
}

variable "certificate_arn" {
  type = string
}

variable "vpc_endpoint_id" {
  type = string
}

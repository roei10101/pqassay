resource "aws_api_gateway_rest_api" "orders" {
  name                 = "orders"
  security_policy      = "SecurityPolicy_TLS13_1_2_PQ_2025_09"
  endpoint_access_mode = "STRICT"

  endpoint_configuration {
    types = ["REGIONAL"]
  }
}

# Added later for webhooks: an HTTP API is cheaper, but has only TLS_1_2.
resource "aws_apigatewayv2_api" "webhooks" {
  name          = "webhooks"
  protocol_type = "HTTP"
}

resource "aws_apigatewayv2_domain_name" "webhooks" {
  domain_name = "hooks.example.com"

  domain_name_configuration {
    certificate_arn = var.certificate_arn
    endpoint_type   = "REGIONAL"
    security_policy = "TLS_1_2"
  }
}

variable "certificate_arn" {
  type = string
}

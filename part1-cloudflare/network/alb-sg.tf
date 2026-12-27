terraform {
  required_version = ">= 1.5.0"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
  }
}

variable "vpc_id" {
  type    = string
  default = "vpc-0abc1234def567890"
}

variable "cloudflare_ipv4_cidrs" {
  description = "Cloudflare published IPv4 ranges; refresh from https://www.cloudflare.com/ips-v4 before apply."
  type        = list(string)
  default = [
    "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22",
    "141.101.64.0/18", "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20",
    "197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
    "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22"
  ]
}

resource "aws_security_group" "alb_public" {
  name        = "alb-public-cloudflare-only"
  description = "Public app ALB accepts HTTPS only from Cloudflare edge"
  vpc_id      = var.vpc_id

  dynamic "ingress" {
    for_each = var.cloudflare_ipv4_cidrs
    content {
      description = "Cloudflare IPv4 ${ingress.value}"
      from_port   = 443
      to_port     = 443
      protocol    = "tcp"
      cidr_blocks = [ingress.value]
    }
  }

  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

# Blog origin is reached via outbound Cloudflare Tunnel; it has no inbound ports.
resource "aws_security_group" "wp_blog" {
  name        = "wp-blog-no-ingress"
  description = "WordPress origin reached through outbound Cloudflare Tunnel only"
  vpc_id      = var.vpc_id

  egress {
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
  egress {
    from_port   = 7844
    to_port     = 7844
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
  egress {
    from_port   = 7844
    to_port     = 7844
    protocol    = "udp"
    cidr_blocks = ["0.0.0.0/0"]
  }
  egress {
    from_port   = 53
    to_port     = 53
    protocol    = "udp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

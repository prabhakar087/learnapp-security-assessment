locals {
  orders_secret_name = "prod/orders-api/db"
  orders_secret_arn  = "arn:aws:secretsmanager:${var.region}:${var.account_id}:secret:${local.orders_secret_name}-*"
  github_oidc_url    = "https://token.actions.githubusercontent.com"
}

resource "aws_kms_key" "orders_secrets" {
  description             = "Encrypt orders-api production secrets"
  enable_key_rotation     = true
  deletion_window_in_days = 30
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid = "AccountAdministration"
        Effect = "Allow"
        Principal = { AWS = "arn:aws:iam::${var.account_id}:root" }
        Action = "kms:*"
        Resource = "*"
      },
      {
        Sid = "AllowSecretsManagerUseForOrdersSecret"
        Effect = "Allow"
        Principal = { Service = "secretsmanager.amazonaws.com" }
        Action = ["kms:Encrypt", "kms:Decrypt", "kms:GenerateDataKey", "kms:DescribeKey"]
        Resource = "*"
        Condition = {
          StringEquals = { "kms:ViaService" = "secretsmanager.${var.region}.amazonaws.com" }
          StringLike = { "kms:EncryptionContext:SecretARN" = "arn:aws:secretsmanager:${var.region}:${var.account_id}:secret:${local.orders_secret_name}-*" }
        }
      }
    ]
  })
}

resource "aws_secretsmanager_secret" "orders_db" {
  name                    = local.orders_secret_name
  description             = "Rotating alternating-user credentials for orders-api RDS"
  kms_key_id              = aws_kms_key.orders_secrets.arn
  recovery_window_in_days = 30
}

# Seed value is supplied out-of-band at first deployment; never put a real password in Terraform.
# Secret rotation uses a reviewed Lambda implementing Secrets Manager alternating-users strategy.
variable "rotation_lambda_arn" {
  description = "ARN of approved Secrets Manager PostgreSQL alternating-users rotation Lambda"
  type        = string
}
resource "aws_secretsmanager_secret_rotation" "orders_db" {
  secret_id           = aws_secretsmanager_secret.orders_db.id
  rotation_lambda_arn = var.rotation_lambda_arn
  rotate_immediately  = false
  rotation_rules {
    automatically_after_days = 30
  }
}

# ESO controller IRSA trust: exact cluster OIDC issuer and service account identity.
resource "aws_iam_role" "eso_orders_reader" {
  name = "eso-orders-api-secret-reader"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect = "Allow"
      Principal = { Federated = var.eks_oidc_provider_arn }
      Action = "sts:AssumeRoleWithWebIdentity"
      Condition = { StringEquals = {
        "${var.eks_oidc_issuer}:aud" = "sts.amazonaws.com"
        "${var.eks_oidc_issuer}:sub" = "system:serviceaccount:orders:orders-secrets-reader"
      } }
    }]
  })
}
resource "aws_iam_role_policy" "eso_orders_reader" {
  name = "read-only-orders-db-secret"
  role = aws_iam_role.eso_orders_reader.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      { Effect = "Allow", Action = ["secretsmanager:GetSecretValue", "secretsmanager:DescribeSecret"], Resource = aws_secretsmanager_secret.orders_db.arn }
    ]
  })
}

# GitHub Actions can push the service image only. It cannot read application secrets or sync the cluster.
resource "aws_iam_openid_connect_provider" "github" {
  url = local.github_oidc_url
  client_id_list = ["sts.amazonaws.com"]
  # AWS provider v5 accepts thumbprint_list; validate against the current GitHub OIDC certificate chain before apply.
  thumbprint_list = ["6938fd4d98bab03faadb97b34396831e3780aea1"]
}
resource "aws_iam_role" "gha_orders_deploy" {
  name = "gha-orders-api-image-publisher"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect = "Allow"
      Principal = { Federated = aws_iam_openid_connect_provider.github.arn }
      Action = "sts:AssumeRoleWithWebIdentity"
      Condition = { StringEquals = {
        "token.actions.githubusercontent.com:aud" = "sts.amazonaws.com"
        "token.actions.githubusercontent.com:sub" = "repo:${var.github_repo}:environment:production"
      } }
    }]
  })
}
resource "aws_iam_role_policy" "gha_orders_deploy" {
  name = "push-orders-api-image"
  role = aws_iam_role.gha_orders_deploy.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      { Effect = "Allow", Action = ["ecr:GetAuthorizationToken"], Resource = "*" },
      { Effect = "Allow", Action = ["ecr:BatchCheckLayerAvailability", "ecr:InitiateLayerUpload", "ecr:UploadLayerPart", "ecr:CompleteLayerUpload", "ecr:PutImage"], Resource = "arn:aws:ecr:${var.region}:${var.account_id}:repository/orders-api" }
    ]
  })
}

output "orders_secret_arn" {
  value = aws_secretsmanager_secret.orders_db.arn
}
output "eso_orders_reader_role_arn" {
  value = aws_iam_role.eso_orders_reader.arn
}
output "gha_orders_deploy_role_arn" {
  value = aws_iam_role.gha_orders_deploy.arn
}

# Grantbound Workforce — AWS Zero-Public-Internet Reference Architecture (v0.2.0)
# Private VPC + Multi-AZ Private Subnets + Private EKS + Aurora PostgreSQL Serverless v2 +
# AWS PrivateLink (Bedrock Runtime, KMS, S3 Gateway) + KMS CMK + S3 WORM + Internal ALB + IRSA

terraform {
  required_version = ">= 1.7.0"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.70"
    }
    tls = {
      source  = "hashicorp/tls"
      version = "~> 4.0"
    }
  }
}

variable "region" {
  type    = string
  default = "us-east-1"
}

variable "cluster_name" {
  type    = string
  default = "grantbound-workforce-eks"
}

variable "kubernetes_version" {
  type    = string
  default = "1.31"
}

variable "vpc_cidr" {
  type    = string
  default = "10.42.0.0/16"
}

variable "audit_object_lock_mode" {
  description = "S3 Object Lock mode: COMPLIANCE (strict immutable production WORM) or GOVERNANCE (staging)."
  type        = string
  default     = "COMPLIANCE"
  validation {
    condition     = contains(["GOVERNANCE", "COMPLIANCE"], var.audit_object_lock_mode)
    error_message = "audit_object_lock_mode must be GOVERNANCE or COMPLIANCE."
  }
}

variable "audit_retention_days" {
  type    = number
  default = 365
}

variable "db_master_username" {
  type    = string
  default = "grantbound"
}

variable "db_master_password" {
  description = "Master password for Aurora PostgreSQL Serverless v2 (supply via TF_VAR_db_master_password or Secrets Manager)."
  type        = string
  sensitive   = true
}

variable "control_plane_namespace" {
  type    = string
  default = "grantbound"
}

variable "control_plane_service_account" {
  type    = string
  default = "grantbound-control-plane"
}

variable "alb_certificate_arn" {
  description = "Optional ACM certificate ARN for HTTPS:443 on the internal ALB. If empty, internal VPC HTTP:80 is enabled."
  type        = string
  default     = ""
}

provider "aws" {
  region = var.region
}

data "aws_availability_zones" "available" {
  state = "available"
}

data "aws_caller_identity" "current" {}

# ---------------------------------------------------------------------------
# Private VPC & Multi-AZ Private Subnets (Zero Public Internet)
# ---------------------------------------------------------------------------
resource "aws_vpc" "grantbound" {
  cidr_block           = var.vpc_cidr
  enable_dns_hostnames = true
  enable_dns_support   = true
  tags                 = { Name = "grantbound-workforce-private-vpc" }
}

resource "aws_subnet" "private" {
  count                   = 2
  vpc_id                  = aws_vpc.grantbound.id
  cidr_block              = cidrsubnet(var.vpc_cidr, 4, count.index)
  availability_zone       = data.aws_availability_zones.available.names[count.index]
  map_public_ip_on_launch = false
  tags = {
    Name                                        = "grantbound-workforce-private-${count.index + 1}"
    "kubernetes.io/cluster/${var.cluster_name}" = "shared"
    "kubernetes.io/role/internal-elb"           = "1"
  }
}

resource "aws_route_table" "private" {
  vpc_id = aws_vpc.grantbound.id
  tags   = { Name = "grantbound-workforce-private-rt" }
}

resource "aws_route_table_association" "private" {
  count          = length(aws_subnet.private)
  subnet_id      = aws_subnet.private[count.index].id
  route_table_id = aws_route_table.private.id
}

# ---------------------------------------------------------------------------
# Customer-Managed KMS Key (CMEK) for EKS, Aurora, S3 WORM, and Secret Broker
# ---------------------------------------------------------------------------
resource "aws_kms_key" "cmek" {
  description             = "Grantbound Workforce CMEK for EKS, Aurora, S3 WORM, and Secret Broker"
  enable_key_rotation     = true
  deletion_window_in_days = 30
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "EnableAccountRootManagement"
        Effect    = "Allow"
        Principal = { AWS = "arn:aws:iam::${data.aws_caller_identity.current.account_id}:root" }
        Action    = "kms:*"
        Resource  = "*"
      }
    ]
  })
}

resource "aws_kms_alias" "cmek" {
  name          = "alias/grantbound-workforce-cmek"
  target_key_id = aws_kms_key.cmek.key_id
}

# ---------------------------------------------------------------------------
# S3 WORM Audit & Artifact Storage (Object Lock COMPLIANCE)
# ---------------------------------------------------------------------------
resource "aws_s3_bucket" "audit_worm" {
  bucket              = "grantbound-workforce-audit-worm-${aws_vpc.grantbound.id}"
  object_lock_enabled = true
}

resource "aws_s3_bucket_versioning" "audit_worm" {
  bucket = aws_s3_bucket.audit_worm.id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_object_lock_configuration" "audit_worm" {
  bucket = aws_s3_bucket.audit_worm.id
  rule {
    default_retention {
      mode = var.audit_object_lock_mode
      days = var.audit_retention_days
    }
  }
  depends_on = [aws_s3_bucket_versioning.audit_worm]
}

resource "aws_s3_bucket_server_side_encryption_configuration" "audit_worm" {
  bucket = aws_s3_bucket.audit_worm.id
  rule {
    apply_server_side_encryption_by_default {
      kms_master_key_id = aws_kms_key.cmek.arn
      sse_algorithm     = "aws:kms"
    }
    bucket_key_enabled = true
  }
}

resource "aws_s3_bucket_public_access_block" "audit_worm" {
  bucket                  = aws_s3_bucket.audit_worm.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

# ---------------------------------------------------------------------------
# AWS PrivateLink VPC Endpoints (Bedrock Runtime, KMS, S3 Gateway)
# ---------------------------------------------------------------------------
resource "aws_security_group" "vpc_endpoints" {
  name        = "grantbound-workforce-vpce-sg"
  description = "Allow HTTPS strictly from Grantbound private VPC CIDR to AWS PrivateLink endpoints"
  vpc_id      = aws_vpc.grantbound.id

  ingress {
    description = "HTTPS from private VPC"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = [var.vpc_cidr]
  }

  egress {
    description = "Allow responses inside VPC"
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = [var.vpc_cidr]
  }

  tags = { Name = "grantbound-workforce-vpce-sg" }
}

resource "aws_vpc_endpoint" "bedrock_runtime" {
  vpc_id              = aws_vpc.grantbound.id
  service_name        = "com.amazonaws.${var.region}.bedrock-runtime"
  vpc_endpoint_type   = "Interface"
  subnet_ids          = aws_subnet.private[*].id
  security_group_ids  = [aws_security_group.vpc_endpoints.id]
  private_dns_enabled = true
}

resource "aws_vpc_endpoint" "kms" {
  vpc_id              = aws_vpc.grantbound.id
  service_name        = "com.amazonaws.${var.region}.kms"
  vpc_endpoint_type   = "Interface"
  subnet_ids          = aws_subnet.private[*].id
  security_group_ids  = [aws_security_group.vpc_endpoints.id]
  private_dns_enabled = true
}

resource "aws_vpc_endpoint" "s3" {
  vpc_id            = aws_vpc.grantbound.id
  service_name      = "com.amazonaws.${var.region}.s3"
  vpc_endpoint_type = "Gateway"
  route_table_ids   = [aws_route_table.private.id]
}

# Required AWS PrivateLink Interface endpoints for zero-public-internet EKS node bootstrap,
# ECR image pulls, IRSA STS token exchange, and CloudWatch logging.
resource "aws_vpc_endpoint" "eks_core" {
  for_each            = toset(["ecr.api", "ecr.dkr", "eks", "ec2", "sts", "logs"])
  vpc_id              = aws_vpc.grantbound.id
  service_name        = "com.amazonaws.${var.region}.${each.value}"
  vpc_endpoint_type   = "Interface"
  subnet_ids          = aws_subnet.private[*].id
  security_group_ids  = [aws_security_group.vpc_endpoints.id]
  private_dns_enabled = true
}

# ---------------------------------------------------------------------------
# Private EKS Cluster + Managed Node Groups (Control Plane + Sandboxes)
# ---------------------------------------------------------------------------
resource "aws_iam_role" "eks_cluster" {
  name = "${var.cluster_name}-cluster-role"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "eks.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
}

resource "aws_iam_role_policy_attachment" "eks_cluster_policy" {
  role       = aws_iam_role.eks_cluster.name
  policy_arn = "arn:aws:iam::aws:policy/AmazonEKSClusterPolicy"
}

resource "aws_iam_role_policy" "eks_cluster_kms" {
  name = "${var.cluster_name}-kms-secrets"
  role = aws_iam_role.eks_cluster.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid    = "EksSecretsCmek"
      Effect = "Allow"
      Action = [
        "kms:Encrypt",
        "kms:Decrypt",
        "kms:CreateGrant",
        "kms:ListGrants",
        "kms:DescribeKey"
      ]
      Resource = aws_kms_key.cmek.arn
    }]
  })
}

resource "aws_security_group" "eks_cluster" {
  name        = "${var.cluster_name}-cluster-sg"
  description = "EKS cluster private control-plane communication"
  vpc_id      = aws_vpc.grantbound.id

  ingress {
    description = "Kubernetes API from private VPC"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = [var.vpc_cidr]
  }

  egress {
    description = "Cluster egress inside private VPC"
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = [var.vpc_cidr]
  }
}

resource "aws_eks_cluster" "grantbound" {
  name     = var.cluster_name
  version  = var.kubernetes_version
  role_arn = aws_iam_role.eks_cluster.arn

  vpc_config {
    subnet_ids              = aws_subnet.private[*].id
    security_group_ids      = [aws_security_group.eks_cluster.id]
    endpoint_private_access = true
    endpoint_public_access  = false
  }

  encryption_config {
    provider {
      key_arn = aws_kms_key.cmek.arn
    }
    resources = ["secrets"]
  }

  enabled_cluster_log_types = ["api", "audit", "authenticator", "controllerManager", "scheduler"]

  depends_on = [
    aws_iam_role_policy_attachment.eks_cluster_policy,
    aws_iam_role_policy.eks_cluster_kms,
  ]
}

resource "aws_iam_role" "eks_nodes" {
  name = "${var.cluster_name}-node-role"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "ec2.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
}

resource "aws_iam_role_policy_attachment" "eks_worker_node" {
  role       = aws_iam_role.eks_nodes.name
  policy_arn = "arn:aws:iam::aws:policy/AmazonEKSWorkerNodePolicy"
}

resource "aws_iam_role_policy_attachment" "eks_cni" {
  role       = aws_iam_role.eks_nodes.name
  policy_arn = "arn:aws:iam::aws:policy/AmazonEKS_CNI_Policy"
}

resource "aws_iam_role_policy_attachment" "eks_ecr_ro" {
  role       = aws_iam_role.eks_nodes.name
  policy_arn = "arn:aws:iam::aws:policy/AmazonEC2ContainerRegistryReadOnly"
}

resource "aws_launch_template" "eks_imdsv2" {
  name_prefix = "${var.cluster_name}-imdsv2-"

  metadata_options {
    http_endpoint               = "enabled"
    http_tokens                 = "required"
    http_put_response_hop_limit = 1
  }
}

resource "aws_eks_node_group" "control_plane" {
  cluster_name    = aws_eks_cluster.grantbound.name
  node_group_name = "control-plane"
  node_role_arn   = aws_iam_role.eks_nodes.arn
  subnet_ids      = aws_subnet.private[*].id
  instance_types  = ["m6i.xlarge"]

  launch_template {
    id      = aws_launch_template.eks_imdsv2.id
    version = aws_launch_template.eks_imdsv2.latest_version
  }

  scaling_config {
    desired_size = 2
    min_size     = 2
    max_size     = 6
  }

  labels = {
    "grantbound.workforce/plane" = "control-plane"
  }

  depends_on = [
    aws_iam_role_policy_attachment.eks_worker_node,
    aws_iam_role_policy_attachment.eks_cni,
    aws_iam_role_policy_attachment.eks_ecr_ro,
    aws_vpc_endpoint.eks_core,
  ]
}

resource "aws_eks_node_group" "sandbox" {
  cluster_name    = aws_eks_cluster.grantbound.name
  node_group_name = "bot-sandboxes"
  node_role_arn   = aws_iam_role.eks_nodes.arn
  subnet_ids      = aws_subnet.private[*].id
  instance_types  = ["c6i.metal"]

  launch_template {
    id      = aws_launch_template.eks_imdsv2.id
    version = aws_launch_template.eks_imdsv2.latest_version
  }

  scaling_config {
    desired_size = 2
    min_size     = 1
    max_size     = 10
  }

  labels = {
    "grantbound.workforce/plane" = "sandbox"
  }

  taint {
    key    = "grantbound.workforce/plane"
    value  = "sandbox"
    effect = "NO_SCHEDULE"
  }

  depends_on = [
    aws_iam_role_policy_attachment.eks_worker_node,
    aws_iam_role_policy_attachment.eks_cni,
    aws_iam_role_policy_attachment.eks_ecr_ro,
    aws_vpc_endpoint.eks_core,
  ]
}

# ---------------------------------------------------------------------------
# IRSA IAM Role for Grantbound Control Plane (Zero Static Credentials)
# ---------------------------------------------------------------------------
data "tls_certificate" "eks_oidc" {
  url = aws_eks_cluster.grantbound.identity[0].oidc[0].issuer
}

resource "aws_iam_openid_connect_provider" "eks" {
  client_id_list  = ["sts.amazonaws.com"]
  thumbprint_list = [data.tls_certificate.eks_oidc.certificates[0].sha1_fingerprint]
  url             = aws_eks_cluster.grantbound.identity[0].oidc[0].issuer
}

resource "aws_iam_role" "control_plane_irsa" {
  name = "${var.cluster_name}-control-plane-irsa"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect = "Allow"
      Principal = {
        Federated = aws_iam_openid_connect_provider.eks.arn
      }
      Action = "sts:AssumeRoleWithWebIdentity"
      Condition = {
        StringEquals = {
          "${replace(aws_eks_cluster.grantbound.identity[0].oidc[0].issuer, "https://", "")}:sub" = "system:serviceaccount:${var.control_plane_namespace}:${var.control_plane_service_account}"
          "${replace(aws_eks_cluster.grantbound.identity[0].oidc[0].issuer, "https://", "")}:aud" = "sts.amazonaws.com"
        }
      }
    }]
  })
}

resource "aws_iam_role_policy" "control_plane_irsa" {
  name = "grantbound-control-plane-least-privilege"
  role = aws_iam_role.control_plane_irsa.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "KmsEnvelopeEncryption"
        Effect = "Allow"
        Action = [
          "kms:Encrypt",
          "kms:Decrypt",
          "kms:GenerateDataKey",
          "kms:DescribeKey"
        ]
        Resource = aws_kms_key.cmek.arn
      },
      {
        Sid    = "AuditWormBucketWriteAndRead"
        Effect = "Allow"
        Action = [
          "s3:PutObject",
          "s3:GetObject",
          "s3:ListBucket",
          "s3:PutObjectRetention"
        ]
        Resource = [
          aws_s3_bucket.audit_worm.arn,
          "${aws_s3_bucket.audit_worm.arn}/*"
        ]
      },
      {
        Sid    = "SovereignBedrockInvoke"
        Effect = "Allow"
        Action = [
          "bedrock:InvokeModel",
          "bedrock:InvokeModelWithResponseStream"
        ]
        Resource = "*"
      }
    ]
  })
}

# ---------------------------------------------------------------------------
# Aurora PostgreSQL 16 Serverless v2 (Multi-Replica State & pgvector)
# ---------------------------------------------------------------------------
resource "aws_db_subnet_group" "aurora" {
  name       = "grantbound-workforce-aurora-subnets"
  subnet_ids = aws_subnet.private[*].id
  tags       = { Name = "grantbound-workforce-aurora-subnets" }
}

resource "aws_rds_cluster_parameter_group" "aurora_pg16" {
  name        = "grantbound-workforce-aurora-pg16"
  family      = "aurora-postgresql16"
  description = "Enforce TLS encryption in transit for Grantbound Workforce Aurora PostgreSQL 16"

  parameter {
    name  = "rds.force_ssl"
    value = "1"
  }
}

resource "aws_security_group" "aurora" {
  name        = "grantbound-workforce-aurora-sg"
  description = "Allow PostgreSQL strictly from Grantbound private VPC"
  vpc_id      = aws_vpc.grantbound.id

  ingress {
    description = "PostgreSQL from private VPC"
    from_port   = 5432
    to_port     = 5432
    protocol    = "tcp"
    cidr_blocks = [var.vpc_cidr]
  }

  tags = { Name = "grantbound-workforce-aurora-sg" }
}

resource "aws_rds_cluster" "aurora_postgres" {
  cluster_identifier              = "grantbound-workforce-aurora"
  engine                          = "aurora-postgresql"
  engine_mode                     = "provisioned"
  engine_version                  = "16.4"
  database_name                   = "grantbound_workforce"
  master_username                 = var.db_master_username
  master_password                 = var.db_master_password
  db_subnet_group_name            = aws_db_subnet_group.aurora.name
  db_cluster_parameter_group_name = aws_rds_cluster_parameter_group.aurora_pg16.name
  vpc_security_group_ids          = [aws_security_group.aurora.id]
  storage_encrypted               = true
  kms_key_id                      = aws_kms_key.cmek.arn
  backup_retention_period         = 14
  deletion_protection             = true
  skip_final_snapshot             = false
  final_snapshot_identifier       = "${var.cluster_name}-aurora-final-${aws_vpc.grantbound.id}"
  enabled_cloudwatch_logs_exports = ["postgresql"]

  serverlessv2_scaling_configuration {
    min_capacity = 0.5
    max_capacity = 16.0
  }
}

resource "aws_rds_cluster_instance" "aurora_writer" {
  identifier          = "grantbound-workforce-aurora-writer"
  cluster_identifier  = aws_rds_cluster.aurora_postgres.id
  instance_class      = "db.serverless"
  engine              = aws_rds_cluster.aurora_postgres.engine
  engine_version      = aws_rds_cluster.aurora_postgres.engine_version
  publicly_accessible = false
}

# ---------------------------------------------------------------------------
# Internal Application Load Balancer (Private Ingress to Control Plane)
# ---------------------------------------------------------------------------
resource "aws_security_group" "internal_alb" {
  name        = "grantbound-workforce-internal-alb-sg"
  description = "Internal ALB accepting corporate VPC traffic only"
  vpc_id      = aws_vpc.grantbound.id

  ingress {
    description = "HTTPS from corporate VPC"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = [var.vpc_cidr]
  }

  ingress {
    description = "HTTP from corporate VPC (redirects to HTTPS when alb_certificate_arn is set, or serves private VPC traffic)"
    from_port   = 80
    to_port     = 80
    protocol    = "tcp"
    cidr_blocks = [var.vpc_cidr]
  }

  egress {
    description = "Forward to Control Plane pods"
    from_port   = 4110
    to_port     = 4110
    protocol    = "tcp"
    cidr_blocks = [var.vpc_cidr]
  }

  tags = { Name = "grantbound-workforce-internal-alb-sg" }
}

resource "aws_lb" "internal" {
  name                       = "grantbound-workforce-alb"
  internal                   = true
  load_balancer_type         = "application"
  security_groups            = [aws_security_group.internal_alb.id]
  subnets                    = aws_subnet.private[*].id
  drop_invalid_header_fields = true
  tags                       = { Name = "grantbound-workforce-internal-alb" }
}

resource "aws_lb_target_group" "control_plane" {
  name        = "grantbound-cp-tg"
  port        = 4110
  protocol    = "HTTP"
  target_type = "ip"
  vpc_id      = aws_vpc.grantbound.id

  health_check {
    path                = "/readyz"
    protocol            = "HTTP"
    matcher             = "200"
    interval            = 15
    timeout             = 5
    healthy_threshold   = 2
    unhealthy_threshold = 3
  }
}

resource "aws_lb_listener" "internal_https" {
  count             = var.alb_certificate_arn != "" ? 1 : 0
  load_balancer_arn = aws_lb.internal.arn
  port              = 443
  protocol          = "HTTPS"
  ssl_policy        = "ELBSecurityPolicy-TLS13-1-2-2021-06"
  certificate_arn   = var.alb_certificate_arn

  default_action {
    type             = "forward"
    target_group_arn = aws_lb_target_group.control_plane.arn
  }
}

resource "aws_lb_listener" "internal_http" {
  load_balancer_arn = aws_lb.internal.arn
  port              = 80
  protocol          = "HTTP"

  dynamic "default_action" {
    for_each = var.alb_certificate_arn != "" ? [1] : []
    content {
      type = "redirect"
      redirect {
        port        = "443"
        protocol    = "HTTPS"
        status_code = "HTTP_301"
      }
    }
  }

  dynamic "default_action" {
    for_each = var.alb_certificate_arn == "" ? [1] : []
    content {
      type             = "forward"
      target_group_arn = aws_lb_target_group.control_plane.arn
    }
  }
}

# ---------------------------------------------------------------------------
# Outputs
# ---------------------------------------------------------------------------
output "vpc_id" {
  value = aws_vpc.grantbound.id
}

output "private_subnet_ids" {
  value = aws_subnet.private[*].id
}

output "vpc_endpoints_security_group_id" {
  value = aws_security_group.vpc_endpoints.id
}

output "eks_cluster_name" {
  value = aws_eks_cluster.grantbound.name
}

output "eks_cluster_endpoint" {
  value = aws_eks_cluster.grantbound.endpoint
}

output "control_plane_irsa_role_arn" {
  value = aws_iam_role.control_plane_irsa.arn
}

output "aurora_cluster_endpoint" {
  value = aws_rds_cluster.aurora_postgres.endpoint
}

output "internal_alb_dns_name" {
  value = aws_lb.internal.dns_name
}

output "cmek_key_arn" {
  value = aws_kms_key.cmek.arn
}

output "audit_bucket_name" {
  value = aws_s3_bucket.audit_worm.bucket
}

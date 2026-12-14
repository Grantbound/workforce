# Grantbound Workforce — AWS Zero-Public-Internet Reference Architecture
# Private VPC + AWS PrivateLink (Bedrock Runtime, KMS, S3) + KMS CMEK + Aurora PG 16

terraform {
  required_version = ">= 1.7.0"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.70"
    }
  }
}

variable "region" {
  type    = string
  default = "us-east-1"
}

variable "vpc_cidr" {
  type    = string
  default = "10.42.0.0/16"
}

provider "aws" {
  region = var.region
}

resource "aws_vpc" "grantbound" {
  cidr_block           = var.vpc_cidr
  enable_dns_hostnames = true
  enable_dns_support   = true
  tags                 = { Name = "grantbound-workforce-private-vpc" }
}

resource "aws_kms_key" "cmek" {
  description             = "Grantbound Workforce CMEK for Aurora, S3 WORM, and Secret Broker"
  enable_key_rotation     = true
  deletion_window_in_days = 30
}

resource "aws_s3_bucket" "audit_worm" {
  bucket              = "grantbound-workforce-audit-worm-${aws_vpc.grantbound.id}"
  object_lock_enabled = true
}

resource "aws_s3_bucket_object_lock_configuration" "audit_worm" {
  bucket = aws_s3_bucket.audit_worm.id
  rule {
    default_retention {
      mode = "COMPLIANCE"
      days = 365
    }
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "audit_worm" {
  bucket = aws_s3_bucket.audit_worm.id
  rule {
    apply_server_side_encryption_by_default {
      kms_master_key_id = aws_kms_key.cmek.arn
      sse_algorithm     = "aws:kms"
    }
  }
}

resource "aws_s3_bucket_public_access_block" "audit_worm" {
  bucket                  = aws_s3_bucket.audit_worm.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

# VPC Interface Endpoint for Sovereign AWS Bedrock Runtime (zero public internet)
resource "aws_vpc_endpoint" "bedrock_runtime" {
  vpc_id              = aws_vpc.grantbound.id
  service_name        = "com.amazonaws.${var.region}.bedrock-runtime"
  vpc_endpoint_type   = "Interface"
  private_dns_enabled = true
}

resource "aws_vpc_endpoint" "kms" {
  vpc_id              = aws_vpc.grantbound.id
  service_name        = "com.amazonaws.${var.region}.kms"
  vpc_endpoint_type   = "Interface"
  private_dns_enabled = true
}

output "vpc_id" {
  value = aws_vpc.grantbound.id
}

output "cmek_key_arn" {
  value = aws_kms_key.cmek.arn
}

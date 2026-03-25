# Terraform — AWS Security Infrastructure
# Provisions: GuardDuty, CloudTrail, Config, Security Hub, S3 with encryption

terraform {
  required_version = ">= 1.7"
  required_providers {
    aws = { source = "hashicorp/aws", version = "~> 5.0" }
  }
}

provider "aws" {
  region = var.aws_region
}

# GuardDuty — threat detection
resource "aws_guardduty_detector" "main" {
  enable = true
  datasources {
    s3_logs          { enable = true }
    kubernetes { audit_logs { enable = true } }
    malware_protection { scan_ec2_instance_with_findings { ebs_volumes { enable = true } } }
  }
  tags = { Name = "devsecops-guardduty" }
}

# CloudTrail — audit logging
resource "aws_cloudtrail" "main" {
  name                          = "devsecops-audit-trail"
  s3_bucket_name                = aws_s3_bucket.trail.id
  include_global_service_events = true
  is_multi_region_trail         = true
  enable_log_file_validation    = true

  event_selector {
    read_write_type           = "All"
    include_management_events = true
    data_resource {
      type   = "AWS::S3::Object"
      values = ["arn:aws:s3:::"]
    }
  }

  tags = { Name = "devsecops-trail" }
}

resource "aws_s3_bucket" "trail" {
  bucket        = "${var.project_name}-trail-${data.aws_caller_identity.current.account_id}"
  force_destroy = true
}

resource "aws_s3_bucket_server_side_encryption_configuration" "trail" {
  bucket = aws_s3_bucket.trail.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "aws:kms"
    }
  }
}

resource "aws_s3_bucket_public_access_block" "trail" {
  bucket                  = aws_s3_bucket.trail.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

# AWS Config — continuous compliance monitoring
resource "aws_config_configuration_recorder" "main" {
  name     = "devsecops-config-recorder"
  role_arn = aws_iam_role.config.arn
  recording_group {
    all_supported                 = true
    include_global_resource_types = true
  }
}

resource "aws_iam_role" "config" {
  name = "devsecops-config-role"
  assume_role_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Principal = { Service = "config.amazonaws.com" }, Action = "sts:AssumeRole" }]
  })
}

resource "aws_iam_role_policy_attachment" "config" {
  policy_arn = "arn:aws:iam::aws:policy/service-role/AWS_ConfigRole"
  role       = aws_iam_role.config.name
}

# Security Hub — centralised security findings
resource "aws_securityhub_account" "main" {}

data "aws_caller_identity" "current" {}

variable "aws_region"    { default = "eu-west-1" }
variable "project_name"  { default = "invitise-devsecops" }

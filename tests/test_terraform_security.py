"""Tests for Terraform AWS security infrastructure."""
import os
import pytest


class TestTerraformSecurity:
    def test_main_tf_exists(self, terraform_dir):
        assert os.path.exists(os.path.join(terraform_dir, "main.tf"))

    def test_variables_tf_exists(self, terraform_dir):
        assert os.path.exists(os.path.join(terraform_dir, "variables.tf"))

    def test_guardduty_configured(self, terraform_dir):
        with open(os.path.join(terraform_dir, "main.tf")) as f:
            content = f.read()
        assert "aws_guardduty_detector" in content

    def test_cloudtrail_configured(self, terraform_dir):
        with open(os.path.join(terraform_dir, "main.tf")) as f:
            content = f.read()
        assert "aws_cloudtrail" in content

    def test_cloudtrail_log_validation_enabled(self, terraform_dir):
        with open(os.path.join(terraform_dir, "main.tf")) as f:
            content = f.read()
        assert "enable_log_file_validation" in content

    def test_s3_encryption_configured(self, terraform_dir):
        with open(os.path.join(terraform_dir, "main.tf")) as f:
            content = f.read()
        assert "server_side_encryption_configuration" in content

    def test_s3_public_access_blocked(self, terraform_dir):
        with open(os.path.join(terraform_dir, "main.tf")) as f:
            content = f.read()
        assert "block_public_acls" in content
        assert "restrict_public_buckets" in content

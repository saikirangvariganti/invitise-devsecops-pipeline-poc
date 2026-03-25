"""Tests for CI/CD pipeline security gate configuration."""
import os
import yaml
import pytest


def load_ci(path):
    with open(path) as f:
        return yaml.safe_load(f)


class TestPipelineSecurityGates:
    def test_sast_stage_present(self, gitlab_ci_path):
        ci = load_ci(gitlab_ci_path)
        assert "sast" in ci["stages"]

    def test_scan_stage_present(self, gitlab_ci_path):
        ci = load_ci(gitlab_ci_path)
        assert "scan" in ci["stages"]

    def test_iac_security_stage_present(self, gitlab_ci_path):
        ci = load_ci(gitlab_ci_path)
        assert "iac-security" in ci["stages"]

    def test_sast_allow_failure_false(self, gitlab_ci_path):
        ci = load_ci(gitlab_ci_path)
        assert ci["sast"].get("allow_failure") is False

    def test_container_scan_allow_failure_false(self, gitlab_ci_path):
        ci = load_ci(gitlab_ci_path)
        assert ci["container-scan"].get("allow_failure") is False

    def test_tfsec_configured(self, gitlab_ci_path):
        ci = load_ci(gitlab_ci_path)
        assert "tfsec" in ci
        scripts = " ".join(ci["tfsec"]["script"])
        assert "tfsec" in scripts

    def test_checkov_configured(self, gitlab_ci_path):
        ci = load_ci(gitlab_ci_path)
        assert "checkov" in ci
        scripts = " ".join(ci["checkov"]["script"])
        assert "checkov" in scripts

    def test_semgrep_includes_owasp_rules(self, gitlab_ci_path):
        ci = load_ci(gitlab_ci_path)
        assert "SEMGREP_RULES" in ci.get("variables", {})
        assert "owasp" in ci["variables"]["SEMGREP_RULES"].lower()

    def test_trivy_exit_code_1_on_critical(self, gitlab_ci_path):
        ci = load_ci(gitlab_ci_path)
        scripts = " ".join(ci["container-scan"]["script"])
        assert "--exit-code 1" in scripts
        assert "CRITICAL" in scripts

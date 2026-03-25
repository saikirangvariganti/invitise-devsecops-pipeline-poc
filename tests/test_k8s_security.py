"""Tests for Kubernetes security controls."""
import os
import yaml
import pytest


def load_yaml_all(path):
    with open(path) as f:
        return list(yaml.safe_load_all(f))


class TestKubernetesSecurity:
    def test_opa_constraint_template_exists(self, k8s_dir):
        path = os.path.join(k8s_dir, "opa-constraint.yaml")
        assert os.path.exists(path)

    def test_network_policy_exists(self, k8s_dir):
        path = os.path.join(k8s_dir, "network-policy.yaml")
        assert os.path.exists(path)

    def test_falco_rules_exist(self, k8s_dir):
        path = os.path.join(k8s_dir, "falco-rules.yaml")
        assert os.path.exists(path)

    def test_default_deny_network_policy_present(self, k8s_dir):
        docs = load_yaml_all(os.path.join(k8s_dir, "network-policy.yaml"))
        names = [d.get("metadata", {}).get("name", "") for d in docs if d]
        assert "default-deny-all" in names

    def test_opa_requires_non_root(self, k8s_dir):
        with open(os.path.join(k8s_dir, "opa-constraint.yaml")) as f:
            content = f.read()
        assert "runAsNonRoot" in content

    def test_opa_disallows_privileged(self, k8s_dir):
        with open(os.path.join(k8s_dir, "opa-constraint.yaml")) as f:
            content = f.read()
        assert "privileged" in content

    def test_falco_rules_detect_shell_spawn(self, k8s_dir):
        with open(os.path.join(k8s_dir, "falco-rules.yaml")) as f:
            content = f.read()
        assert "Shell Spawned" in content or "shell" in content.lower()

    def test_falco_rules_detect_sensitive_file_read(self, k8s_dir):
        with open(os.path.join(k8s_dir, "falco-rules.yaml")) as f:
            content = f.read()
        assert "etc/passwd" in content or "sensitive" in content.lower()

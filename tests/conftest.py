"""Shared fixtures for DevSecOps pipeline tests."""
import os
import pytest


@pytest.fixture(scope="session")
def project_root():
    return os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


@pytest.fixture(scope="session")
def gitlab_ci_path(project_root):
    return os.path.join(project_root, ".gitlab-ci.yml")


@pytest.fixture(scope="session")
def terraform_dir(project_root):
    return os.path.join(project_root, "terraform")


@pytest.fixture(scope="session")
def k8s_dir(project_root):
    return os.path.join(project_root, "k8s")


@pytest.fixture(scope="session")
def dockerfile_path(project_root):
    return os.path.join(project_root, "Dockerfile")

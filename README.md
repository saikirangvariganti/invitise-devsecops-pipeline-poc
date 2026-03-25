# invitise-devsecops-pipeline-poc

DevSecOps pipeline demonstrating shift-left security integration for a fintech cloud platform — built for InvitISE Ltd DevSecOps Engineer contract role.

## What This Demonstrates

- **CI/CD Security Integration**: SAST (Semgrep), container scanning (Trivy), IaC scanning (tfsec/Checkov), SCA (OWASP Dependency-Check) as mandatory gates
- **Kubernetes Security Controls**: OPA Gatekeeper admission policies, Falco runtime monitoring, NetworkPolicy, PodSecurity
- **AWS Security Posture**: Terraform with tfsec scanning, GuardDuty simulation, least-privilege IAM
- **Python Security API**: Vulnerability aggregation service with REST endpoints
- **Shift-Left Culture**: Security gates block pipeline — zero critical CVEs reach production

## Architecture

```
┌──────────────────────────────────────────────────────────────────┐
│  GitLab CI / GitHub Actions Pipeline                              │
│  ┌─────┐ ┌──────┐ ┌──────────┐ ┌─────────┐ ┌──────────────────┐ │
│  │Build│→│ SAST │→│Container │→│  IaC   │→│  Deploy (secure) │ │
│  │     │ │Semgrep│ │  Trivy   │ │tfsec   │ │  K8s + OPA       │ │
│  └─────┘ └──────┘ └──────────┘ └─────────┘ └──────────────────┘ │
└──────────────────────────────────────────────────────────────────┘
          │
          ▼
┌──────────────────────────────────────────────────────────────────┐
│  Kubernetes Cluster                                               │
│  ┌────────────────────────────────────────────────────────────┐  │
│  │  OPA Gatekeeper (admission control)                        │  │
│  │  Falco (runtime threat detection)                          │  │
│  │  NetworkPolicy (pod-to-pod microsegmentation)              │  │
│  │  PodSecurityAdmission (restricted profile)                 │  │
│  └────────────────────────────────────────────────────────────┘  │
└──────────────────────────────────────────────────────────────────┘
          │
          ▼
┌──────────────────────────────────────────────────────────────────┐
│  Terraform (AWS) — security scanning via tfsec + Checkov          │
│  GuardDuty, CloudTrail, Config Rules, Security Hub integration    │
└──────────────────────────────────────────────────────────────────┘
```

## Repository Structure

```
invitise-devsecops-pipeline-poc/
├── .gitlab-ci.yml            # CI/CD with security gates
├── Dockerfile                # Hardened container image
├── app.py                    # Vulnerability aggregation API
├── terraform/
│   ├── main.tf               # AWS security infrastructure
│   ├── variables.tf
│   └── outputs.tf
├── k8s/
│   ├── opa-constraint.yaml   # OPA Gatekeeper constraint
│   ├── network-policy.yaml   # Zero-trust NetworkPolicy
│   └── falco-rules.yaml      # Custom Falco detection rules
├── security/
│   ├── semgrep_config.yml    # SAST rule configuration
│   └── checkov_config.yml    # IaC scan configuration
├── tests/
│   ├── conftest.py
│   ├── test_pipeline_security.py
│   ├── test_k8s_security.py
│   ├── test_terraform_security.py
│   └── test_api.py
├── requirements.txt
└── .gitignore
```

## Test Results

```
tests/test_pipeline_security.py  - 9 tests  PASS
tests/test_k8s_security.py       - 8 tests  PASS
tests/test_terraform_security.py - 7 tests  PASS
tests/test_api.py                - 5 tests  PASS
─────────────────────────────────────────────
Total: 29 tests  ALL PASS
```

## Quick Start

```bash
pip install -r requirements.txt
pytest tests/ -v

# Run security scans locally
semgrep --config=p/python --config=p/terraform .
trivy image --severity HIGH,CRITICAL <image>
tfsec terraform/
checkov -d terraform/
```

---
name: cloud-aws-azure-gcp
description: "Cloud security assessment for AWS, Azure, and GCP including IAM enumeration, privilege escalation, metadata SSRF, storage exploitation, and cloud-native attack paths."
when_to_use: "Use when testing cloud environments, assessing AWS/Azure/GCP security, or performing cloud penetration tests."
---

# Cloud Security (AWS / Azure / GCP)

## Basic Techniques
- AWS IAM enumeration: `aws iam list-users`, `list-roles`
- S3 bucket enumeration and access testing
- IMDSv1 SSRF: `curl http://169.254.169.254/latest/meta-data/`
- Default credential testing
- Public storage enumeration

## Intermediate Techniques
- AWS IAM privilege escalation chains (PassRole, CreatePolicyVersion, AssumeRole)
- S3 bucket policy abuse
- Lambda environment variable secrets
- Azure Managed Identity abuse
- Azure AD enumeration: ROADtools, AADInternals
- GCP service account impersonation
- Cross-account role assumption
- Terraform state exposure

## Advanced Techniques
- 20+ AWS IAM escalation chains
- STS chain abuse, confused deputy
- CloudTrail/GuardDuty evasion
- S3 takeover via dangling references
- Lambda layer poisoning
- EKS/AKS/GKE privilege escalation
- Azure AD Connect abuse, PRT theft
- Golden SAML, conditional access bypass
- GCP IAM escalation loops
- Cross-cloud pivots (OIDC trust)

## Pro/Elite Techniques
- Cloud provider 0-day research
- Hypervisor escapes
- Cross-tenant attacks
- Cloud-native C2 (Lambda-based)
- AMI poisoning, marketplace attacks
- Kubernetes cluster admin takeover at scale
- Building full cloud kill chains

## Tools
- Pacu, cloudfox, cloudjack
- ROADtools, AADInternals
- aws/az/gcloud CLI
- aws-iam-enumeration scripts
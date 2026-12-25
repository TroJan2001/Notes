---
title: "Cloud Compute & Metadata"
created: 2026-11-17
updated: 2026-12-25
type: technique
tags: [cloud, ssrf, imds, technique]
---

The Instance Metadata Service (IMDS) turns a common web vulnerability (SSRF) into a full cloud compromise. This is the most important cloud-specific attack pattern.

## Instance Metadata Service (IMDS)

Every cloud VM has a small internal HTTP endpoint for self-discovery — reachable only from inside the instance at a link-local address:

| Provider | Endpoint | Protection |
|----------|----------|-----------|
| AWS | `http://169.254.169.254/latest/meta-data/` | IMDSv1: none. IMDSv2: session token via PUT |
| Azure | `http://169.254.169.254/metadata/instance?api-version=...` | `Metadata: true` header required, `X-Forwarded-For` rejected |
| GCP | `http://metadata.google.internal/computeMetadata/v1/` | `Metadata-Flavor: Google` header required |

**What it serves:** Instance ID, region, startup scripts, and **temporary credentials for the VM's attached role**.

## IMDSv1 vs IMDSv2

| | IMDSv1 | IMDSv2 |
|---|--------|--------|
| Auth | None — plain GET | PUT first to get session token |
| SSRF vulnerable? | Yes | Most SSRF bugs blocked: the flow needs a PUT, a custom header and a token read back, and a request carrying `X-Forwarded-For` gets no token. An SSRF that controls method and headers still works |
| Status | Still accepted wherever `HttpTokens` is `optional` | Default for console Quick Start launches, Amazon Linux 2023 and newly released instance types; otherwise set by launch, account or AMI settings |

![Version 1: a plain GET through an SSRF returns the credentials of the role.](../Attachments/figures/imds-v1-ssrf.svg)

![Version 2: the same GET carries no token and is refused.](../Attachments/figures/imds-v2-ssrf.svg)

IMDSv1 is the easy one — no auth, no headers, GET returns credentials. IMDSv2 is not guaranteed on a given instance: the value is resolved at launch from the instance settings, then the account default for that Region, then the AMI, and falls back to token optional when none of them sets it.

IMDSv2 flow, for when you control the request:

```bash
TOKEN=$(curl -s -X PUT "http://169.254.169.254/latest/api/token" -H "X-aws-ec2-metadata-token-ttl-seconds: 21600")
curl -s -H "X-aws-ec2-metadata-token: $TOKEN" http://169.254.169.254/latest/meta-data/iam/security-credentials/
```

## The SSRF-to-Credentials Attack Chain

1. **Find an SSRF** — image importer, webhook tester, "preview link" feature, PDF generator — anything that fetches a URL server-side
2. **Discover the role name:**
   ```
   http://169.254.169.254/latest/meta-data/iam/security-credentials/
   ```
3. **Steal credentials:**
   ```
   http://169.254.169.254/latest/meta-data/iam/security-credentials/<role-name>
   ```
   Returns JSON: `AccessKeyId`, `SecretAccessKey`, `Token`, expiration
4. **You are now that role** — with every permission its policy grants, from outside

The [**Capital One breach (2019)**](https://krebsonsecurity.com/2019/08/what-we-can-learn-from-the-capital-one-hack/) was exactly this: misconfigured WAF → SSRF to IMDS → role creds → 100M+ customer records from S3.

SSRF on cloud is far more dangerous than on-prem. On-prem SSRF scans internal networks. On cloud, SSRF gives you **identity** — and identity is access to everything.

## Other Compute Forms

| Form | Identity story |
|------|---------------|
| **Disk snapshots** | Point-in-time disk copies. Sometimes shared publicly — an open hard drive |
| **Serverless** (Lambda, Azure Functions, Cloud Run functions) | Each function has its own identity. Lambda puts the execution role's keys in environment variables (`AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_SESSION_TOKEN`), so the target is file read or code execution (`/proc/self/environ`), not `169.254.169.254` |
| **Containers** (ECS/EKS, ACI/AKS, Cloud Run/GKE) | Workloads can have their own identity. ECS tasks fetch role credentials from `169.254.170.2`, a different address from the instance IMDS |

## Defence

- Require IMDSv2 (`HttpTokens=required`) on every instance and set it as the account default in each Region
- Turn IMDS off where the workload doesn't need it, and keep the PUT response hop limit at `1` unless containers need it
- Scope the instance role: stolen credentials are only as useful as the role's policy
- Watch the CloudWatch metric `MetadataNoTokenRejected` for software still calling IMDSv1

## Provider Mapping

| Concept | AWS | Azure | Google Cloud |
|---------|-----|-------|-------------|
| Instance | EC2 | Virtual Machine | Compute Engine VM |
| Serverless | Lambda | Azure Functions | Cloud Functions / Cloud Run |
| Containers | ECS, EKS, Fargate | ACI, AKS | Cloud Run, GKE |

## Related Notes

- [[Cloud IAM]] — what the stolen credentials can do
- [[Cloud Storage Security]] — what you exfiltrate with them
- [[Cloud Networking]] — how you reach the SSRF target
- [[Kubernetes Pentesting]] — metadata from inside a pod
- [[SSRF]] — the web bug that starts the chain

## References

- [AWS EC2 User Guide: instance metadata options and order of precedence](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/configuring-instance-metadata-options.html)
- [AWS Security Blog: IMDSv2 defences against open firewalls, reverse proxies and SSRF](https://aws.amazon.com/blogs/security/defense-in-depth-open-firewalls-reverse-proxies-ssrf-vulnerabilities-ec2-instance-metadata-service/)
- [AWS News Blog: IMDSv2 by default](https://aws.amazon.com/blogs/aws/amazon-ec2-instance-metadata-service-imdsv2-by-default/)
- [Microsoft Learn: Azure Instance Metadata Service](https://learn.microsoft.com/en-us/azure/virtual-machines/instance-metadata-service)

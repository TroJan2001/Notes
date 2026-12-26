---
title: "Cloud Compute & Metadata"
created: 2026-11-17
updated: 2026-12-25
type: technique
tags: [cloud, ssrf, imds, technique]
---

Cloud instances obtain configuration and temporary credentials from an internal metadata service. If an attacker can make an application on the instance send requests, through SSRF for example, the same service returns those credentials to the attacker. This note covers the metadata service, the attack chain, and the defences.

## Instance Metadata Service (IMDS)

The Instance Metadata Service is an HTTP endpoint that gives a virtual machine information about itself, such as instance ID, region and startup script. It is reachable only from the instance, at a link-local address:

| Provider | Endpoint | Protection |
|----------|----------|-----------|
| AWS | `http://169.254.169.254/latest/meta-data/` | IMDSv1: none. IMDSv2: session token via PUT |
| Azure | `http://169.254.169.254/metadata/instance?api-version=...` | `Metadata: true` header required, `X-Forwarded-For` rejected |
| GCP | `http://metadata.google.internal/computeMetadata/v1/` | `Metadata-Flavor: Google` header required |

If a role or other cloud identity is attached to the instance, the service also returns **temporary credentials for that identity**. Applications can use them without a secret stored on disk, but so can anyone who can send requests from the instance.

## IMDSv1 vs IMDSv2

| | IMDSv1 | IMDSv2 |
|---|--------|--------|
| Auth | None — plain GET | PUT first to get session token |
| SSRF vulnerable? | Yes | Most SSRF bugs blocked: the flow needs a PUT, a custom header and a token read back, and a request carrying `X-Forwarded-For` gets no token. An SSRF that controls method and headers still works |
| Status | Still accepted wherever `HttpTokens` is `optional` | Default for console Quick Start launches, Amazon Linux 2023 and newly released instance types; otherwise set by launch, account or AMI settings |

![Version 1: a plain GET through an SSRF returns the credentials of the role.](../Attachments/figures/imds-v1-ssrf.svg)

![Version 2: the same GET carries no token and is refused.](../Attachments/figures/imds-v2-ssrf.svg)

Don't assume that a new instance requires IMDSv2. AWS resolves the setting at launch in this order: launch parameters, account default for the Region, AMI. If none of them specifies a value, IMDSv1 remains allowed.

IMDSv2 flow, for when you control the request:

```bash
TOKEN=$(curl -s -X PUT "http://169.254.169.254/latest/api/token" -H "X-aws-ec2-metadata-token-ttl-seconds: 21600")
curl -s -H "X-aws-ec2-metadata-token: $TOKEN" http://169.254.169.254/latest/meta-data/iam/security-credentials/
```

## SSRF-to-Credentials Attack Chain

On an instance that accepts IMDSv1, two GET requests are enough:

1. **Find an SSRF.** Test features that make the server request a URL: image or file import by URL, HTML-to-PDF conversion, feed readers, link previews, webhooks. [[SSRF]] covers detection and filter bypasses.
2. **Request the role name:**

   ```
   http://169.254.169.254/latest/meta-data/iam/security-credentials/
   ```
3. **Request the credentials of that role:**

   ```
   http://169.254.169.254/latest/meta-data/iam/security-credentials/<role-name>
   ```

   The response is JSON with `AccessKeyId`, `SecretAccessKey`, `Token` and `Expiration`.
4. **Use the credentials from your own machine.** All three values are required, because AWS rejects temporary keys without the session token:

   ```bash
   export AWS_ACCESS_KEY_ID=... AWS_SECRET_ACCESS_KEY=... AWS_SESSION_TOKEN=...
   aws sts get-caller-identity
   ```
5. **Determine the impact.** The permissions of the role decide the severity, see [[Cloud IAM]]. The output of `get-caller-identity` is sufficient proof that the credentials work.

**Detection:** Amazon GuardDuty reports instance credentials that are used from an address outside AWS or from another AWS account, so expect an alert where it is enabled.

**Example:** in the [**Capital One breach (2019)**](https://krebsonsecurity.com/2019/08/what-we-can-learn-from-the-capital-one-hack/), a misconfigured web application firewall could be used to send requests to the metadata service. The role of the instance was allowed to list and read S3 buckets, and the data of more than 100 million people was copied. The breach required both weaknesses, the SSRF and the over-permissive role.

## Other Compute Forms

| Form | Identity and exposure |
|------|---------------|
| **Disk snapshots** | No identity of their own, but a copy of the whole disk, including any keys stored on it. A snapshot can be shared publicly by mistake |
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
- Based on: TryHackMe, [*Cloud Security Fundamentals*](https://tryhackme.com/room/cloudsecurityfundamentals)

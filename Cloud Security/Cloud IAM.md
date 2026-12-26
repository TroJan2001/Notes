---
title: "Cloud IAM"
created: 2026-11-17
updated: 2026-12-25
type: concept
tags: [cloud, iam, concept]
---

Identity and Access Management (IAM) controls which identity may perform which action on which cloud resource. Apart from resources that are public, every action in a cloud account, from reading a file to creating an administrator, is an authenticated API call. An attacker with valid credentials and broad permissions therefore doesn't need an exploit, which makes identities the main subject of a cloud assessment.

## IAM Policies

An AWS policy is a JSON document that is attached to a user, group, role or resource. (Azure and Google Cloud instead assign a predefined or custom role to an identity at a certain scope.) The main elements of a policy statement:

| Field | Purpose | Example |
|-------|---------|---------|
| **Effect** | Allow or Deny | `"Allow"` |
| **Action** | Operations covered | `"s3:GetObject"` |
| **Resource** | Which specific resources | `"arn:aws:s3:::bucket/reports/*"` |

**Well-scoped:**
```json
{ "Effect": "Allow", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::bucket/reports/*" }
```

**Over-permissive (wildcard):**
```json
{ "Effect": "Allow", "Action": "*", "Resource": "*" }
```

The second statement grants full administrative access. Check every policy for wildcards in `Action` and `Resource`. A wildcard in only **one** of them can also be a finding:

- `"s3:*"` on a single bucket includes deleting its objects and changing its policy.
- `"iam:PassRole"` on `"*"` allows an identity that can launch instances or create functions to assign them a more privileged role than its own, provided that the role trusts the service.

### How a Request Is Decided

![Order of the checks in AWS. An explicit deny ends the request, then the policies of the organization, the resource, the identity, the permissions boundary and the session have to allow it](../Attachments/figures/iam-policy-evaluation.svg)

- **No statement means no.** Access starts as denied, and only an `Allow` opens it.
- **An explicit `Deny` always wins**, wherever it stands. That is why guardrails are written as denies.
- **A resource policy can be enough by itself.** Inside one account, a bucket policy that names an IAM **user** or a role **session** isn't held back by a missing allow in the identity policy or by a permissions boundary. If it names the **role**, the boundary still counts. So look at both sides before you report that something is or isn't reachable.
- **From another account** both sides have to allow it: the policy on the resource and the policy of the caller.

## Roles

An AWS **role** is an identity with its own permissions but without a password or long-term access key. Its **trust policy** defines who may assume it: a user, an account, or a service such as EC2. The caller receives temporary credentials that expire.

Roles matter to an attacker for two reasons:

- **Privilege escalation:** a user with few permissions may be allowed to assume a more privileged role. Review trust policies in addition to the user's own permissions.
- **Instance credentials:** applications on a VM obtain the credentials of its role from the metadata service, and so can anyone who controls requests from that VM. See [[Cloud Compute & Metadata]].

## IAM Enumeration Checklist

Use these read-only calls after obtaining AWS credentials. Each call is recorded in CloudTrail:

| Question | Command |
|----------|---------|
| Which account and identity is this? | `aws sts get-caller-identity` |
| Which managed policies does the user have? | `aws iam list-attached-user-policies --user-name <user>` |
| Which inline policies? | `aws iam list-user-policies --user-name <user>` |
| Which groups is the user in? | `aws iam list-groups-for-user --user-name <user>` |
| Which policies does a group have? | `aws iam list-attached-group-policies --group-name <group>` |
| Which managed policies does a role have? | `aws iam list-attached-role-policies --role-name <role>` |
| Which inline policies does a role have? | `aws iam list-role-policies --role-name <role>` |
| Which version of a policy is active? | `aws iam get-policy --policy-arn <arn>` |
| What does that version contain? | `aws iam get-policy-version --policy-arn <arn> --version-id <version>` |
| Who may assume which role? | `aws iam list-roles --query "Roles[].[RoleName,AssumeRolePolicyDocument]"` |

`get-caller-identity` requires no permissions. The `iam` calls need read access to IAM and often fail, but the credentials can still be valid for other services such as S3 or EC2.

Evaluate the results by three criteria:

- **Excess:** wildcards or actions beyond the purpose of the identity
- **Reach:** roles that the identity can assume, in this or another account
- **Scope:** a single resource, a service or the whole account. The scope largely determines the severity in the report

## Common Key Exposure Paths

A long-term access key consists of two strings and is accepted from any network unless a policy restricts it. Typical places where copies are exposed:

| Where you are testing | Where keys are found | How to check |
|-----------------------|----------------------|--------------|
| **On a compromised host** | `~/.aws/credentials`, environment variables, shell history | Read the files, run `env` |
| **Inside the company** | Ticket systems, chats and wikis, also as screenshots | Search for `AKIA`, the prefix of a long-term AWS access key ID. A text search misses images |
| **From the internet** | Open storage with backups or `.env` files | [[Cloud Storage Security]] |
| | Published container images, in any layer | `docker history`, `docker save`, see [[Docker]] |
| | Public Git repositories, including files that were deleted later | Gitleaks or TruffleHog over the full history |

The impact of an exposed key depends on its permissions, so document both in the report: how the key was exposed and what it allows. Temporary role credentials reduce the likelihood of exposure, and least-privilege policies limit the impact.

## Provider Mapping

| Concept | AWS | Azure | Google Cloud |
|---------|-----|-------|-------------|
| Identity service | IAM | Microsoft Entra ID | Cloud IAM |
| Long-lived credential | Access Key ID + Secret | Client ID + Secret | Service account key |
| Role equivalent | IAM Role | Managed Identity | Service Account |

## Related Notes

- [[Cloud Service Models]] — shared responsibility model
- [[Cloud Compute & Metadata]] — SSRF to steal role credentials
- [[Cloud Storage Security]] — what leaked creds give access to

## References

- [AWS IAM User Guide: how enforcement logic evaluates requests](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic_policy-eval-denyallow.html)
- [AWS IAM User Guide: IAM roles](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles.html)
- [Amazon S3 User Guide: identity-based policy examples](https://docs.aws.amazon.com/AmazonS3/latest/userguide/example-policies-s3.html)
- Based on: TryHackMe, [*Cloud Security Fundamentals*](https://tryhackme.com/room/cloudsecurityfundamentals)

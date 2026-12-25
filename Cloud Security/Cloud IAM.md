---
title: "Cloud IAM"
created: 2026-11-17
updated: 2026-12-24
type: concept
tags: [cloud, iam, concept]
---

Identity is where most cloud compromises start. A leaked access key with over-permissive policies beats a memory-corruption exploit nine times out of ten.

## IAM Policies

JSON documents that specify who can do what to which resources. Three fields carry the meaning (AWS syntax; Azure and Google Cloud bind roles to identities at a scope instead):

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

First thing to check in any policy: **wildcards in Action and Resource**. `*` on both = do anything to anything.

### How a Request Is Decided

![Order of the checks in AWS. An explicit deny ends the request, then the policies of the organization, the resource, the identity, the permissions boundary and the session have to allow it](../Attachments/figures/iam-policy-evaluation.svg)

- **No statement means no.** Access starts as denied, and only an `Allow` opens it.
- **An explicit `Deny` always wins**, wherever it stands. That is why guardrails are written as denies.
- **A resource policy can be enough by itself.** Inside one account, a bucket policy that names an IAM **user** or a role **session** isn't held back by a missing allow in the identity policy or by a permissions boundary. If it names the **role**, the boundary still counts. So look at both sides before you report that something is or isn't reachable.
- **From another account** both sides have to allow it: the policy on the resource and the policy of the caller.

## Roles

In AWS, a **role** is an identity with its own permission policies and no long-term password or access key. Whoever is trusted to assume it gets **temporary credentials** scoped to that role's policies.

Why attackers care:
1. **Privilege escalation** — compromised user may be able to assume a more powerful role
2. **IMDS credentials** — VMs are assigned roles, and the metadata service hands out temporary creds for them

## The IAM Enumeration Checklist

When you land cloud credentials (leaked config, SSRF, compromised service):

1. Which identity do these credentials belong to?
2. What policies are attached (directly or through groups)?
3. Which roles can this identity assume?
4. Are any policies over-permissive (wildcards)?
5. What's the scope — single resource or whole account?

Cloud equivalent of `whoami` → `sudo -l` → `id` on Linux. On AWS, start with:

```bash
aws sts get-caller-identity
aws iam list-attached-user-policies --user-name <user>
aws iam list-attached-role-policies --role-name <role>
```

## The Pattern Behind Most Cloud Breaches

**Over-permissive policies + exposed keys.** Keys leak constantly:
- Committed to public Git repos
- Embedded in container images on public registries
- Left in config files backed up to public buckets
- Visible in screenshots posted to tickets

The keys are just strings. They become a breach when the identity behind them has wildcard permissions.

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

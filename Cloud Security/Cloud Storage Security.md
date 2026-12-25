---
title: "Cloud Storage Security"
created: 2026-11-17
updated: 2026-12-24
type: technique
tags: [cloud, storage, technique]
---

Public storage buckets are the #1 source of cloud breach headlines. Someone creates a bucket, uploads sensitive data, leaves access controls wrong.

## Object Storage Basics

Flat namespace: **buckets** (top-level containers) hold **objects** (files + metadata). Every object accessible by URL:

| Provider | URL Pattern |
|----------|-------------|
| AWS S3 | `https://<bucket>.s3.amazonaws.com/<key>` |
| Azure Blob | `https://<account>.blob.core.windows.net/<container>/<blob>` |
| GCP | `https://storage.googleapis.com/<bucket>/<object>` |

## Three Access Control Mechanisms

| Mechanism | How it fails |
|-----------|-------------|
| **Bucket policies** (IAM JSON) | `"Principal": "*"` grants access to anyone on the internet |
| **ACLs** (per-object) | "Public read" set without understanding implications |
| **Signed URLs** (time-limited) | The URL itself leaks. S3 presigned URLs last 7 days at most, and no longer than the credential that signed them |

![An anonymous request is refused if Block Public Access is on at any level. Otherwise a bucket policy for everyone or a public ACL opens the object](../Attachments/figures/s3-anonymous-request.svg)

## How Buckets End Up Public

1. **Dev defaults in prod** — public during testing, forgotten when real data goes in
2. **Block Public Access disabled** — on by default for new S3 buckets since April 2023 (ACLs are disabled by default too), then turned off "to make something work". Older buckets kept whatever they had
3. **Wildcard principals** — `"Principal": "*"` in bucket policy
   - Azure is similar: a storage account created through Resource Manager refuses anonymous blob access until someone allows it
4. **Leaked signed URLs** — a URL that is still valid gets posted in a ticket or indexed by search engines

## Attacker Enumeration Workflow

1. **Guess bucket names** — `<company>-backups`, `<company>-dev`, `<company>-prod`, `<company>-assets`
2. **Probe endpoints** — HTTP request to provider URL pattern for each candidate
3. **List contents** — plain GET to a public bucket returns object index
4. **Download** — try the objects too. Listing and reading are separate permissions in S3 (`s3:ListBucket` on the bucket, `s3:GetObject` on `bucket/*`), so a bucket can list but refuse downloads, or refuse to list but serve any key you can guess

Tools: `s3scanner`, `cloud_enum`, or simple `curl`.

```bash
curl -s "https://<bucket>.s3.amazonaws.com/?list-type=2&max-keys=10"
aws s3 ls s3://<bucket> --no-sign-request
```

## What You Find in Open Buckets

In rough order of impact:

| Artifact | Why |
|----------|-----|
| **Backups** | Database dumps, full-disk snapshots — everything in one file |
| **Source code / build artifacts** | Hardcoded secrets, internal API docs |
| **Config files** | `.env`, `credentials.json`, K8s configs, CI/CD secrets |
| **Logs** | Session tokens, internal IPs, passwords in error messages |
| **Customer data** | PII — emails, addresses, payment info |

## Related Notes

- [[Cloud IAM]] — policies controlling bucket access
- [[Cloud Compute & Metadata]] — SSRF to get creds that unlock private buckets
- [[Cloud Service Models]] — shared responsibility

## References

- [AWS What's New, April 2023: Block Public Access on and ACLs off for new buckets](https://aws.amazon.com/about-aws/whats-new/2023/04/amazon-s3-two-security-best-practices-buckets-default/)
- [Amazon S3 User Guide: blocking public access](https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-block-public-access.html)
- [Amazon S3 User Guide: presigned URLs](https://docs.aws.amazon.com/AmazonS3/latest/userguide/using-presigned-url.html)
- [Microsoft Learn: prevent anonymous read access to blobs](https://learn.microsoft.com/en-us/azure/storage/blobs/anonymous-read-access-prevent)

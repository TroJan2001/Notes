---
title: "Cloud Storage Security"
created: 2026-11-17
updated: 2026-12-25
type: technique
tags: [cloud, storage, technique]
---

Object storage services keep files in buckets that are addressed through a public API endpoint. By default, access control is the only barrier: a request from the internet reaches the endpoint without passing the customer's network, so a single misconfiguration can expose the content to everyone.

## Object Storage Basics

An **object** consists of a file and its metadata. It is stored in a **bucket** (a *container* in Azure) and identified by its **key**. The namespace is flat: a key such as `reports/2026/q3.pdf` contains slashes but no real folders. Each object has a URL:

| Provider | URL Pattern |
|----------|-------------|
| AWS S3 | `https://<bucket>.s3.amazonaws.com/<key>` |
| Azure Blob | `https://<account>.blob.core.windows.net/<container>/<blob>` |
| GCP | `https://storage.googleapis.com/<bucket>/<object>` |

## Access Control Mechanisms

| Mechanism | How it fails |
|-----------|-------------|
| **Bucket policies** (IAM JSON) | `"Principal": "*"` grants access to anyone on the internet |
| **ACLs** (per bucket or object) | A single object can be public although the bucket policy grants nothing |
| **Signed URLs** (time-limited) | The URL itself leaks. S3 presigned URLs last 7 days at most, and no longer than the credential that signed them |

![An anonymous request is refused if Block Public Access is on at any level. Otherwise a bucket policy for everyone or a public ACL opens the object](../Attachments/figures/s3-anonymous-request.svg)

## Common Causes of Public Buckets

New storage is private by default. For S3 buckets created since April 2023, Block Public Access is on and ACLs are off. An Azure storage account created through Resource Manager refuses anonymous access until someone allows it. Public access therefore usually has one of these causes:

| Setting | What went wrong | Check with read access (S3) |
|---------|-----------------|-----------------------------|
| **Bucket policy** | `"Principal": "*"` without a condition was meant as "every user of the account", but it means everyone on the internet | `aws s3api get-bucket-policy-status --bucket <bucket>` |
| **ACLs** | They are still active on a bucket from before the change, and one grants read access to `AllUsers` | `aws s3api get-bucket-acl --bucket <bucket>` |
| **Block Public Access** | Never enabled, because the new defaults didn't change existing buckets, or switched off while solving an access problem | `aws s3api get-public-access-block --bucket <bucket>` |
| **None, the bucket is public on purpose** | It was opened for a website or for test data, and confidential files were added later | Compare the content with the purpose of the bucket |
| **None, the bucket is private** | A signed URL that is still valid appears in a ticket or in a search engine | Search for `X-Amz-Signature` |

## Enumeration Workflow

1. **Collect candidate names.** Take real names from the image and script URLs of the website, then combine the company name with common purposes: `<company>-backups`, `<company>-assets`, `<company>-dev`, `<company>-prod`. S3 bucket names are normally unique across all accounts, so one request per name is enough.
2. **Check whether the bucket exists** by sending an unauthenticated request to the provider's URL pattern:

   | S3 response | Meaning |
   |-------------|---------|
   | `404 NoSuchBucket` | The name is not in use |
   | `403 AccessDenied` | The bucket exists, but anonymous listing is not allowed |
   | `200` with an XML document | Anonymous listing is allowed |
3. **Test reading separately from listing.** They are different permissions: `s3:ListBucket` on the bucket and `s3:GetObject` on `bucket/*`. A bucket can refuse the listing and still return any object whose key is known, or list all keys and refuse the download.
4. **Confirm the impact** with a small sample. Download only what is needed as proof, because every copy of customer data is an additional exposure.

```bash
curl -s "https://<bucket>.s3.amazonaws.com/?list-type=2&max-keys=10"      # list with curl
curl -sI "https://<bucket>.s3.amazonaws.com/<key>"                        # test one object without downloading it
aws s3 ls s3://<bucket> --no-sign-request                                 # list with the AWS CLI, unauthenticated
```

`s3scanner` and `cloud_enum` automate the name guessing.

## What You Find in Open Buckets

Prioritize the files that give further access:

| Content | Value |
|----------|----------------------|
| `.env`, `credentials.json`, Kubernetes and pipeline configuration | Credentials for other systems |
| Database dumps and disk images | Complete data sets, password hashes, stored keys |
| Source code and build artifacts | Hardcoded secrets, details of internal APIs |
| Logs | Session tokens, internal addresses, passwords in error messages |
| Personal data: names, addresses, payment details | No further access, but high impact and possible notification duties |

## Related Notes

- [[Cloud IAM]] — policies controlling bucket access
- [[Cloud Compute & Metadata]] — SSRF to get creds that unlock private buckets
- [[Cloud Service Models]] — shared responsibility

## References

- [AWS What's New, April 2023: Block Public Access on and ACLs off for new buckets](https://aws.amazon.com/about-aws/whats-new/2023/04/amazon-s3-two-security-best-practices-buckets-default/)
- [Amazon S3 User Guide: blocking public access](https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-block-public-access.html)
- [Amazon S3 User Guide: presigned URLs](https://docs.aws.amazon.com/AmazonS3/latest/userguide/using-presigned-url.html)
- [Microsoft Learn: prevent anonymous read access to blobs](https://learn.microsoft.com/en-us/azure/storage/blobs/anonymous-read-access-prevent)
- Based on: TryHackMe, [*Cloud Security Fundamentals*](https://tryhackme.com/room/cloudsecurityfundamentals)

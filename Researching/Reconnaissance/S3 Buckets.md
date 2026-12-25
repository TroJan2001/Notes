---
title: "S3 Buckets"
created: 2026-03-11
updated: 2026-12-24
type: technique
tags: [technique, osint, recon, cloud]
---

# S3 Buckets

Amazon S3 (Simple Storage Service) stores files in "buckets" accessible over HTTP/HTTPS. When access permissions are misconfigured, sensitive files become publicly readable — or even writable. New buckets block public access by default, so an open bucket today means someone turned that off, or it is an old one.

---

## URL Format

```
https://{name}.s3.{region}.amazonaws.com       # virtual-hosted style, current
https://s3.{region}.amazonaws.com/{name}       # path style, still supported
https://{name}.s3.amazonaws.com                # legacy global endpoint
```

A request to the wrong region gets a redirect (301 or 307) that points at the right one. When you search source code, match the regional form too, not only `s3.amazonaws.com`.

The bucket name is chosen by the owner (e.g., `example-assets.s3.amazonaws.com`) and by default is unique across all AWS customers, which is what makes guessing names work. A name with dots breaks HTTPS in the virtual-hosted form, because the wildcard certificate covers only one label: use the path style for those.

---

## Discovery Methods

| Method | How |
|--------|-----|
| **Page source** | `grep -Eo "[a-z0-9.-]*s3[a-z0-9.-]*\.amazonaws\.com[^\"' ]*" page.html` |
| **GitHub repos** | Search target's repos for S3 URLs or AWS config files |
| **DNS CNAME** | `dig target.com` — may show S3 CNAME records |
| **Certificate transparency** | Check crt.sh for S3-related subdomains |
| **Brute-force naming** | Try `{company}-backup`, `{company}-logs`, `{company}-media`, `{company}-uploads`, `{company}-staging`, `{company}-terraform` |

### Automated Tools

```bash
# S3Scanner — find and test S3 buckets (current Go version)
# The old Python 2.x version used: s3scanner scan --bucket target-company
s3scanner -bucket target-company
s3scanner -bucket-file names.txt -enumerate

# cloud_enum — multi-cloud enumeration (AWS, Azure, GCP)
cloud_enum -k target-company
```

---

## Read the Answer

![Status codes for a bucket name: 404 no such bucket, 403 exists but closed, 200 anyone can list it, 301 another region.](../../Attachments/figures/s3-bucket-status-codes.svg)

A `404` for a name that the target's own DNS still points to is a finding of its own. A deleted name in the global namespace is free again, so anyone can create a bucket with it and serve content on the target's subdomain (**subdomain takeover**).

Newer buckets can live in an **account regional namespace** instead. You recognise them by the ending: `name-<12-digit account ID>-<region>-an`. Only the owning account can ever create names there, so they can't be taken over, but each URL gives away the account ID.

---

## Permissions to Check

| Permission | What It Means | Risk |
|------------|---------------|------|
| **ListBucket** | Can list all files in the bucket | Exposes file names, structure, sensitive paths |
| **GetObject** | Can download files | Data exfiltration — credentials, backups, PII |
| **PutObject** | Can upload files | Plant malware, deface content, overwrite configs |

### Test Without Credentials

```bash
# List bucket contents (no AWS creds needed if public)
aws s3 ls s3://bucket-name --no-sign-request

# Download a file
aws s3 cp s3://bucket-name/file.txt . --no-sign-request
```

Then repeat with your own AWS account, without `--no-sign-request`. An ACL grant to the `AuthenticatedUsers` group sounds like "our staff" but covers every AWS account there is, and an anonymous test doesn't show it. Test write access only if the scope allows it, with one harmless, clearly named file that you delete afterwards.

---

## Equivalent Services

| Provider | Service | URL Pattern |
|----------|---------|-------------|
| **AWS** | S3 | `{name}.s3.amazonaws.com` |
| **Azure** | Blob Storage | `{name}.blob.core.windows.net` |
| **GCP** | Cloud Storage | `storage.googleapis.com/{name}` |

Same misconfiguration risks apply to all three.

---

## Defence

- Keep the four **Block Public Access** settings on, at account level: `BlockPublicAcls`, `IgnorePublicAcls`, `BlockPublicPolicy`, `RestrictPublicBuckets`. They override bucket policies and ACLs
- Turn on S3 data events in CloudTrail, or server access logs: without them nobody sees who listed or read objects
- Create new buckets in the account regional namespace, which AWS recommends. For older ones, remove DNS records before you delete the bucket behind them
- Serve public files through CloudFront instead of an open bucket

---

## Related Notes

- [[Google Hacking, Dorking]] — dork for exposed buckets
- [[Vulnerability Searching]] — check for known S3 misconfig patterns

## References

- [AWS: S3 URL formats (virtual hosting)](https://docs.aws.amazon.com/AmazonS3/latest/userguide/VirtualHosting.html)
- [AWS: namespaces for general purpose buckets](https://docs.aws.amazon.com/AmazonS3/latest/userguide/gpbucketnamespaces.html)
- [AWS: ACL overview, predefined groups](https://docs.aws.amazon.com/AmazonS3/latest/userguide/acl-overview.html)
- [AWS: HeadBucket, status codes](https://docs.aws.amazon.com/AmazonS3/latest/API/API_HeadBucket.html)
- [AWS: Blocking public access to S3](https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-block-public-access.html)
- [sa7mon/S3Scanner: README](https://github.com/sa7mon/S3Scanner)
- Based on: TryHackMe, [*Content Discovery*](https://tryhackme.com/room/contentdiscovery)

---
title: "AD CS Attacks (ESC1 to ESC17)"
created: 2026-12-24
updated: 2026-12-25
type: technique
tags: [technique, active-directory, windows, privilege-escalation, kerberos, certificates]
---

**Active Directory Certificate Services** (AD CS) is Microsoft's certificate authority. Its certificates can be used to **log on**: a domain controller accepts one through Kerberos **PKINIT** in place of a password. Whoever gets a certificate with someone else's name on it can log on as that person.

SpecterOps numbered the first eight ways to do that **ESC1 to ESC8** in 2021. Others added to the list, and Certipy's wiki documents **ESC1 to ESC17** today. A certificate also keeps working after its owner changes their password, so AD CS provides persistence as well as privilege escalation.

![The seventeen ESC numbers grouped by where the flaw sits: templates, CA settings, web pages, directory objects, account mapping and key storage](../../../Attachments/figures/adcs-esc-map.svg)

---

## The Parts

- **Enterprise CA** — signs certificates, and is trusted for logon through the `NTAuthCertificates` object
- **Certificate template** — an AD object that says who may enroll, what the certificate is good for (**EKU**) and where its name comes from
- **Enrollment** — over RPC, or over the older web pages at `/certsrv/`
- **Mapping** — how the DC decides which account a certificate belongs to

## Start Here: Mapping on Updated DCs

Many older write-ups stop at "put the administrator's UPN in the certificate". On an updated DC that fails, because the DC wants the account's **SID** (KB5014754).

![An updated domain controller first looks for a strong mapping, then for a SID in the certificate, and denies the logon when neither fits](../../../Attachments/figures/adcs-strong-mapping.svg)

| Date | Change |
| --- | --- |
| **May 10, 2022** | The CA adds the requester's SID (OID `1.3.6.1.4.1.311.25.2`) to certificates from *online* templates, the ones that build the subject from AD. DCs run in compatibility mode |
| **February 11, 2025** | DCs with no setting of their own move to full enforcement |
| **September 9, 2025** | Compatibility mode can no longer be selected |

In `altSecurityIdentities`, a mapping by issuer and serial number, by subject key identifier or by public key hash is **strong**. A mapping by subject, by issuer and subject, or by email address is **weak**.

This is why requests below carry `-sid`, and why ESC9 and ESC16 lost much of their value.

---

## The List

| ESC | What is wrong | What you need |
| --- | --- | --- |
| **1** | The template takes the subject from the request and allows client authentication | Enroll rights, no approval, no authorized signature |
| **2** | The template has the *Any Purpose* EKU, or none at all | Enroll rights. Used like ESC3 |
| **3** | The template hands out *Certificate Request Agent* certificates | Enroll rights, plus a second template that accepts requests on behalf of others |
| **4** | You can change a template object | Write access. Turn it into ESC1, and restore it afterwards. The CA must publish it |
| **5** | You can change other PKI objects in AD, or control the CA host | Write access to `NTAuthCertificates` or the PKI containers, for example |
| **6** | CA flag `EDITF_ATTRIBUTESUBJECTALTNAME2`: any request may add a name | On patched systems only together with ESC9 or ESC16 |
| **7** | You hold *Manage CA* or *Manage Certificates* | Make yourself an officer, then approve your own request |
| **8** | Web enrollment accepts relayed NTLM | HTTP, or HTTPS without EPA, and a coerced machine |
| **9** | The template leaves out the SID extension (`CT_FLAG_NO_SECURITY_EXTENSION`) | DC below full enforcement and write access to a UPN, or ESC6 |
| **10** | Schannel still maps by UPN (`CertificateMappingMethods` includes `0x4`) | Write access to a UPN. Gives LDAPS rather than Kerberos |
| **11** | The CA accepts unencrypted RPC requests | A coerced machine, as in ESC8 |
| **12** | The CA key sits in a YubiHSM2 that a low-privileged user on the host can use | A shell on the CA |
| **13** | An issuance policy is linked to a group (`msDS-OIDToGroupLink`) | Enroll rights. The logon then carries that group |
| **14** | You can write an account's `altSecurityIdentities`, or it already has a weak entry | Write access: map your own certificate, which works under full enforcement too. Weak entries only work below it |
| **15** | An unpatched CA copies application policies from the request (**CVE-2024-49019**) | Enroll rights on a version 1 template that takes the subject from the request. The certificate works for Schannel (LDAPS) or as an enrollment agent, not for PKINIT |
| **16** | The whole CA leaves out the SID extension | Same as ESC9, for every template |
| **17** | Like ESC1, but for **server** authentication | A client that trusts the server you now can impersonate, for example WSUS over HTTPS |

---

## Find Them

```bash
certipy find -u anna@corp.example -p 'PASS' -dc-ip 192.0.2.10 -vulnerable -enabled -stdout
```

`-vulnerable` judges templates **from the point of view of the account you use**, so run it again after each new account. Certipy doesn't check ESC5, ESC10, ESC12 or ESC14 for you. ESC10 needs a registry value from the DC, and ESC14 a look at `altSecurityIdentities`.

## ESC1: Write Your Own Name

![ESC1: a domain user requests a certificate with the administrator's name and SID, the CA signs it, and the domain controller returns a TGT](../../../Attachments/figures/adcs-esc1-request.svg)

```bash
certipy req -u anna@corp.example -p 'PASS' -dc-ip 192.0.2.10 -target ca01.corp.example \
    -ca 'CORP-CA' -template 'WebClientAuth' \
    -upn administrator@corp.example -sid 'S-1-5-21-...-500'

certipy auth -pfx administrator.pfx -dc-ip 192.0.2.10
```

`auth` returns a TGT and, through the same Kerberos exchange, the account's NT hash. Because the hash is exposed as well, the report should recommend resetting the password **and** revoking the certificate.

## ESC8 and ESC11: Relay to the CA

![ESC8: a coerced domain controller is relayed to the CA web page, which issues a certificate for the domain controller account](../../../Attachments/figures/adcs-esc8-relay.svg)

```bash
# ESC8, web enrollment
certipy relay -target 'http://ca01.corp.example' -template 'DomainController'

# ESC11, RPC
certipy relay -target 'rpc://ca01.corp.example' -ca 'CORP-CA' -template 'DomainController'
```

Then coerce the DC. See [[NTLM Relay and Coercion]] for that half.

## ESC4: Borrow a Template

```bash
certipy template -u anna@corp.example -p 'PASS' -dc-ip 192.0.2.10 \
    -template 'DocSigning' -write-default-configuration 'S-1-5-21-...-1104'   # your SID, saves the old configuration first
# ... request as in ESC1 ...
certipy template -u anna@corp.example -p 'PASS' -dc-ip 192.0.2.10 \
    -template 'DocSigning' -write-configuration DocSigning.json -no-save
```

Without a SID, Certipy gives **Authenticated Users** full control, so anyone in the domain can use the template until it is restored. On an engagement, get approval for this step beforehand and restore the template immediately.

## Outside the List: Certighost

**CVE-2026-54121** (CVSS v3.1 8.8) has no ESC number and needs no bad template. During enrollment the CA could follow a host name from the request and trust the directory data that host returned, without checking that it was a real DC. With the default `Machine` template and the default machine account quota of 10, a normal domain user could get a certificate for a **domain controller**.

- **Fix** — the July 14, 2026 updates on every CA
- **Workaround** — `certutil -setreg policy\EditFlags -EDITF_ENABLECHASECLIENTDC`, then restart the service. Test it first, because enrollments that rely on the feature stop working

A template review alone doesn't cover AD CS. Check the CA's patch level too.

---

## Detection

The CA events need **two** settings: the *Audit Certification Services* subcategory in the audit policy, and the CA's own filter (the *Auditing* tab, or `certutil -setreg CA\AuditFilter 127` and a service restart). One without the other logs nothing useful.

| Event | Meaning | Look for |
| --- | --- | --- |
| **4886** / **4887** | Request received / certificate issued | A requester that doesn't match the name in the certificate, or a DC account |
| **4899** / **4900** | Template changed / template permissions changed | Any change outside a planned one (ESC4). Needs `EDITF_AUDITCERTTEMPLATELOAD` |
| **4882**, **4890**, **4892** | CA permissions, manager settings, properties changed | ESC7 |
| **4768** on DCs | TGT request, with certificate fields filled | Accounts that don't normally use certificates |
| **39**, **41** on DCs (Kdcsvc) | No strong mapping / SID mismatch | Failed attempts with older methods |

Microsoft Defender for Identity reports most of the settings, among them ESC1 to ESC4, 6, 7, 8, 11 and 15.

## Mitigation

1. **Treat the CA as Tier 0**, like a domain controller
2. **Templates** — build the subject from AD. Where the request must supply it, demand manager approval and limit enrollment to a small group
3. **Unpublish** templates nobody uses
4. **Web enrollment** — remove it, or require EPA and HTTPS, on the Certificate Enrollment Web Service as well (KB5005413)
5. **Account mapping** — review who can write `altSecurityIdentities` (ESC14), because enforcement accepts any strong entry
6. **CA flags** — clear `EDITF_ATTRIBUTESUBJECTALTNAME2` (ESC6), set `IF_ENFORCEENCRYPTICERTREQUEST` (ESC11), and keep the SID extension out of `DisableExtensionList` (ESC16)
7. **Patch CAs and DCs** — November 2024 for ESC15, July 2026 for Certighost
8. **After a compromise** — revoke the certificates as well. If the CA key itself was stolen, forged certificates can't be revoked one by one, and the CA has to be replaced

---

## Related Notes

- [[NTLM Relay and Coercion]]
- [[Windows AD Privilege Escalation]]
- [[Kerberos Authentication Flow]]
- [[WHfB]]
- [[Organizational Units and DACLs]]
- [[AD Attack Techniques Summary]]

## References

- [Certipy wiki: Privilege escalation (ESC1 to ESC17)](https://github.com/ly4k/Certipy/wiki/06-%E2%80%90-Privilege-Escalation)
- [SpecterOps: Certified Pre-Owned](https://specterops.io/blog/2021/06/17/certified-pre-owned/)
- [SpecterOps: ADCS ESC14 abuse technique](https://specterops.io/blog/2024/02/28/adcs-esc14-abuse-technique/)
- [TrustedSec: EKUwu, the research behind ESC15](https://trustedsec.com/blog/ekuwu-not-just-another-ad-cs-esc)
- [Microsoft: KB5014754, certificate-based authentication changes](https://support.microsoft.com/en-us/topic/kb5014754-certificate-based-authentication-changes-on-windows-domain-controllers-ad2c23b0-15d8-4340-a468-4d4f3b188f16)
- [Microsoft Defender for Identity: Certificate posture assessments](https://learn.microsoft.com/en-us/defender-for-identity/security-posture-assessments/certificates)
- [Microsoft: Secure, delegate and audit a certification authority](https://learn.microsoft.com/en-us/windows-server/identity/ad-cs/secure-delegate-audit-certification-authority)
- [H0j3n and Aniq Fakhrul: Certighost, CVE-2026-54121](https://gist.github.com/H0j3n/a5ef2609b5f2944ac2390a191a534c26)

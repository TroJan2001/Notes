---
title: "WHfB"
created: 2026-03-11
updated: 2026-12-24
type: concept
tags: [concept, windows]
---

**Windows Hello** replaces the password at sign-in with a PIN or a biometric gesture that unlocks a key stored on the device. **Windows Hello for Business** (WHfB) is the enterprise version: it signs users in to Active Directory and Microsoft Entra ID, and adds policy, attestation and certificate support.

It counts as two factors: the private key held on the device, plus the PIN or gesture. The PIN never leaves the device, and the TPM limits guessing. The same key store can also serve websites as a passkey, through FIDO2 and WebAuthn.

## Enrollment

1. The user passes an MFA prompt, then sets a PIN (and a biometric if the hardware has one).
2. The device makes a key pair. The **private key** stays in the TPM.
3. The identity provider stores the **public key** for that user.
4. With on-premises Active Directory in the picture, Entra Connect Sync or AD FS copies the public key to `msDS-KeyCredentialLink` on the user object.

Only certificate deployments have a further step, where the organization's CA issues the user a certificate.

## Authentication to Active Directory

How the domain controller checks the user depends on the **trust type**:

| Trust type | What the client sends | What the DC checks |
| --- | --- | --- |
| **Cloud Kerberos trust** | A partial TGT from Entra ID, holding only the user's SID | That Entra Kerberos signed it, then swaps it for a full TGT |
| **Key trust** | A signature made with the private key, and the public key wrapped in a self-signed certificate | That the public key matches the one in `msDS-KeyCredentialLink` |
| **Certificate trust** | The same signature, and a certificate from the CA | Whether it trusts, and still accepts, the certificate, and which account it names |

All three end with a normal Kerberos TGT. See [[Kerberos Authentication Flow]].

![Key trust sign-in: the PIN unlocks the private key, the device signs, and the domain controller checks the signature against the key in Active Directory](../Attachments/figures/whfb-key-trust-signin.svg)

## Security Relevance

**Shadow Credentials** — anyone who can write `msDS-KeyCredentialLink` on a user or computer can add their own key and then authenticate as that account with PKINIT, without touching its password.

![Shadow Credentials: the attacker writes a public key on web01$ and signs in as that account with the private key](../Attachments/figures/shadow-credentials-flow.svg)

- **Needs** — write access to the attribute, the Windows Server 2016 functional level, and a DC that has a certificate for PKINIT
- **Tools** — `certipy shadow auto -account <target>` or Whisker. `ntlmrelayx.py --shadow-credentials` does it from a relayed logon, see [[NTLM Relay and Coercion]]
- **Detect** — event **5136** on the attribute, unless the writer is the Entra Connect or AD FS account (the object needs a SACL). Event **4768** with its certificate fields filled is suspicious on accounts that never use certificates
- **Prevent** — audit who can write the attribute, and remove `GenericWrite`/`GenericAll` that isn't needed

## Related Notes

- [[TPM & BitLocker]]
- [[Kerberos Authentication Flow]]
- [[Organizational Units and DACLs]]
- [[AD CS Attacks (ESC1 to ESC17)]]

## References

- [Microsoft Learn: How Windows Hello for Business works](https://learn.microsoft.com/en-us/windows/security/identity-protection/hello-for-business/how-it-works)
- [Microsoft Learn: How Windows Hello for Business authentication works](https://learn.microsoft.com/en-us/windows/security/identity-protection/hello-for-business/how-it-works-authentication)
- [SpecterOps: Shadow Credentials](https://specterops.io/blog/2021/06/17/shadow-credentials-abusing-key-trust-account-mapping-for-account-takeover/)

---
title: "Mobile Static Analysis"
created: 2026-11-16
updated: 2026-12-25
type: technique
tags: [mobile, static-analysis, technique]
---

Static analysis means pulling apart the app package and examining it **without running it**. It often gives the first findings.

## Step 1: Get the Package

- Client provides it (grey/white-box engagement)
- Pull from device (Android). The install path contains random parts on current versions, so ask for it first:

```bash
adb shell pm list packages | grep <name>
adb shell pm path com.example.app
adb pull /data/app/~~<random>/com.example.app-<random>/base.apk
```

`pm path` may print several files: a base APK plus split APKs, which is how the Play Store delivers App Bundles. Pull them all, the splits hold native libraries and resources.

- Download from app store. App Store binaries on iOS are encrypted with **FairPlay**, so the code in the IPA is unreadable until it is dumped from memory on a jailbroken device. Ask the client for a build instead when you can

## Step 2: Unpack and Decompile

**Android (APK):**
- `apktool d app.apk` — decodes resources and manifest, outputs smali bytecode
- `jadx app.apk` — decompiles DEX bytecode back to readable Java-like source
- Or just rename to `.zip` and unzip for raw contents

**iOS (IPA):**
- Rename to `.zip` and extract
- Binary is a Mach-O file inside `Payload/<AppName>.app/`. `otool -l <binary> | grep cryptid` prints `1` if it is still encrypted
- `.plist` files may be binary: convert with `plutil -convert xml1 Info.plist`

## Step 3: Read the Manifest

**Android — `AndroidManifest.xml`:**

| What to check | Why it matters | OWASP |
|---------------|---------------|-------|
| Over-requested permissions | A calculator that requests camera, contacts and microphone. Each extra permission increases the damage if the app is compromised | M8 |
| `android:exported="true"` on components | Other apps can call them directly, bypassing authentication. Apps targeting Android 12+ must state it on every component with an intent filter | M8 |
| `android:debuggable="true"` | Attacker can attach debugger, dump memory, intercept calls | M8 |
| `android:allowBackup="true"` | App data goes into backups. ADB extraction no longer works for apps targeting Android 12+ unless debuggable | M8 |
| `android:networkSecurityConfig` | Read the XML it points to: cleartext allowed, user CAs trusted, pins | M5 |

**iOS — `Info.plist`:**

| What to check | Why it matters | OWASP |
|---------------|---------------|-------|
| `NSAllowsArbitraryLoads = true` | Disables App Transport Security, allows HTTP traffic | M5, M8 |
| Unnecessary permission descriptions | Camera, mic, contacts listed without legitimate need | M8 |
| Custom URL schemes | Can be triggered by malicious links if unvalidated | M8 |

## Step 4: Hunt for Hardcoded Secrets

Search every part of the package:

- **Decompiled source code** — API keys, passwords, encryption keys in Java/Kotlin/Swift/ObjC
- **String resource files** — `strings.xml` (Android), `.plist` files (iOS)
- **Config files** — bundled JSON, XML, YAML configs
- **Asset databases** — SQLite files in the assets directory

Quick grep across unpacked directory:
```bash
grep -rniE "api_?key|password|secret|token|private_key|BEGIN (RSA |EC )?PRIVATE|AKIA[0-9A-Z]{16}" .
```

These are OWASP M1: Improper Credential Usage findings.

## Step 5: Automated Scanning with MobSF

**Mobile Security Framework (MobSF)** — open-source tool that automates static analysis:

1. Upload APK or IPA to the web interface
2. It scans permissions, manifest, code, and resources
3. Produces a detailed report with severity ratings

What MobSF checks:
- Permissions analysis
- Manifest misconfigurations
- Hardcoded secrets in code and resources
- Binary security flags
- Transport security settings
- Tracker detection

Use MobSF as a **first pass** for the obvious issues. Then review manually for business logic flaws, subtle data handling issues, and context-dependent vulnerabilities that automation misses.

## Related Notes

- [[Mobile App Architecture]] — what's inside the package
- [[Mobile Dynamic Analysis]] — runtime testing
- [[Common Mobile Vulnerabilities]] — OWASP categories

## References

- [OWASP MASTG: Mobile Application Security Testing Guide](https://mas.owasp.org/MASTG/)
- [Android 12 behaviour changes](https://developer.android.com/about/versions/12/behavior-changes-12)
- Based on: TryHackMe, [*Mobile Application Security*](https://tryhackme.com/room/mobilesecurity)

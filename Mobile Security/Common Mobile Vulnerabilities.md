---
title: "Common Mobile Vulnerabilities"
created: 2026-11-16
updated: 2026-12-25
type: concept
tags: [mobile, vulnerabilities, owasp, concept]
---

Frequent findings in mobile application tests, each with its category in the OWASP Mobile Top 10 (2024 list). [[Mobile Pentesting Methodology]] lists all ten categories.

## Insecure Data Storage (M9)

The app stores sensitive data where an attacker can read it.

**Where to check:**
- SharedPreferences (Android) / NSUserDefaults (iOS) — plaintext key-value stores
- SQLite databases without encryption
- Log files with debug output containing credentials
- SD card / shared storage readable by other apps
- Backups: cloud backup, or `adb backup` on older or debuggable apps
- HTTP response caches containing sensitive API data

On Android the usual find is a plain XML file. `MODE_PRIVATE` keeps other apps out, but doesn't encrypt anything:

```xml
<!-- /data/data/com.example.app/shared_prefs/session.xml -->
<map>
    <string name="refresh_token">eyJhbGciOiJIUzI1NiJ9...</string>
    <boolean name="is_admin" value="false" />
</map>
```

Rate the finding by who can read the file: malware with root, someone with access to a backup, or someone with the unlocked phone. Also change `is_admin` to `true` to test whether the server trusts values stored in the app.

**Fix:** Use platform secure storage (Android Keystore, iOS Keychain), encrypt local data, don't cache sensitive responses. Google has deprecated the `EncryptedSharedPreferences` library (Jetpack Security Crypto), so don't recommend it for new code: keep the key in the Keystore and encrypt with it.

## Improper Credential Usage (M1)

Hardcoded secrets in the app package — API keys, passwords, encryption keys, internal URLs embedded in source code or resource files.

Once the APK/IPA is distributed, anyone can decompile it and extract these in minutes.

**Fix:** Don't ship secrets in the app. An environment variable read at build time ends up compiled into the package, so it is no fix. Keep the key on your server and have the app call your server, or issue short-lived tokens per user after login and store them in the Keystore or Keychain.

## Security Misconfiguration (M8)

The app misuses or ignores platform security features.

**Common findings:**
- Over-requested permissions (camera, mic, contacts on an app that doesn't need them)
- `android:debuggable="true"` in production
- `android:allowBackup="true"`: app data goes into backups. Since Android 12, `adb backup` leaves it out for apps targeting that version unless they are debuggable, so check `targetSdkVersion` before reporting ADB extraction
- Exported components without permission restrictions
- `NSAllowsArbitraryLoads = true` disabling iOS HTTPS enforcement (also M5)

## Insecure Communication (M5)

Data transmitted without proper encryption.

- HTTP instead of HTTPS for sensitive requests
- ATS disabled on iOS (`NSAllowsArbitraryLoads`)
- Weak TLS versions or cipher suites
- Certificate validation disabled in code
- A network security config that trusts user-installed CAs or allows cleartext traffic

## Insecure Authentication and Authorization (M3)

Authentication and session management flaws:

- Session tokens that never expire
- Tokens stored in plaintext on device (overlaps M9)
- No re-authentication for sensitive actions (password change, money transfer)
- Biometric bypass — trusting the OS boolean instead of using hardware-backed crypto keys
- Missing server-side session validation
- Authorization decided in the app, or roles sent by the app and trusted by the server

## Exposed Components (M8)

Activities, services, or content providers marked as `exported` without access controls. Any app on the device can call them directly.

Example: an exported `AdminActivity` with no permission attribute — a malicious app launches it and bypasses login entirely.

![Normal path: the launcher opens LoginActivity, and AdminActivity comes only after the password check.](../Attachments/figures/android-login-path.svg)

![Attack: another app sends an intent straight to the exported AdminActivity, and the login never runs.](../Attachments/figures/android-exported-activity.svg)

```bash
adb shell dumpsys package com.example.bank | grep -A5 Activity
adb shell am start -n com.example.bank/.AdminActivity
adb shell content query --uri content://com.example.bank.provider/users
```

**Fix:** `android:exported="false"` unless other apps really need the component. If they do, protect it with a permission of level `signature`, which only apps signed with the same key get. Check the session inside the component too, and again on the server.

## Insecure Cryptography (M10)

Encryption is there but doesn't protect: hardcoded keys, ECB mode, MD5 or SHA-1 for passwords, predictable random numbers, home-made algorithms. Look for the key next to the code that uses it.

## Insufficient Binary Protections (M7)

The compiled app isn't hardened against reverse engineering.

| Protection | Purpose | Without it |
|-----------|---------|-----------|
| **Obfuscation** | Scrambles class/method names | Decompiled code reads like original source |
| **Tamper detection** | Verifies app integrity at startup | Attacker modifies APK, injects code, redistributes |
| **Root/jailbreak detection** | Detects modified devices | Attacker has full filesystem access, Frida hooks, sandbox bypass |

These checks run on a device the attacker controls, so they slow an attacker down and never replace server-side security. Report a missing one as a hardening gap, more serious for banking, healthcare and similar apps.

## Related Notes

- [[Mobile Static Analysis]] — finding these in code review
- [[Mobile Dynamic Analysis]] — finding these at runtime
- [[Mobile Pentesting Methodology]] — systematic approach

## References

- [OWASP Mobile Top 10 2024](https://owasp.org/projects/mobile-top-10)
- [OWASP Mobile Application Security Testing Guide (MASTG)](https://mas.owasp.org/MASTG/)
- [OWASP MASTG: exported and unprotected activities](https://mas.owasp.org/MASTG/tests/android/MASVS-PLATFORM/MASTG-TEST-0364/)
- [OWASP MASTG: Shared Preferences](https://mas.owasp.org/MASTG/knowledge/android/MASVS-STORAGE/MASTG-KNOW-0036/)
- [Android 12 behaviour changes: ADB backup restrictions](https://developer.android.com/about/versions/12/behavior-changes-12)
- Based on: TryHackMe, [*Mobile Application Security*](https://tryhackme.com/room/mobilesecurity)

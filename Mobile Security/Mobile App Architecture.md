---
title: "Mobile App Architecture"
created: 2026-11-16
updated: 2026-12-25
type: concept
tags: [mobile, architecture, concept]
---

The structure of an app package, the sandbox it runs in and the ways apps communicate define the attack surface of a mobile application.

## The Application Package

When a developer builds a mobile app, the output is a **package file** — a zip-like archive containing everything the app needs to run:

| Platform | Format | Extension |
|----------|--------|-----------|
| Android | Android Package | `.apk` (stores receive an `.aab` App Bundle and deliver split APKs) |
| iOS | iOS App Store Package | `.ipa` |

Both can be unzipped and inspected. Inside you'll find:

- **Compiled code** — the application logic (DEX bytecode on Android, Mach-O binary on iOS)
- **Manifest / config file** — declares permissions, components, and behavior to the OS
- **Resources** — images, layouts, strings, fonts
- **Assets** — local databases, certificates, embedded config files

## The Manifest

The manifest declares the app's identity, permissions and components to the operating system. Check it first on every engagement.

**Android** — `AndroidManifest.xml`:
- App name, package name, SDK versions
- Requested permissions
- Components and whether they're exported
- Flags like `debuggable` and `allowBackup`

**iOS** — `Info.plist`:
- App identifier, version
- Permission usage descriptions (camera, location, etc.)
- `NSAppTransportSecurity` settings (HTTPS enforcement)
- URL schemes the app handles

## The Sandbox

Every app runs in its own **sandbox**: it can access its own files and memory, and the operating system blocks direct access to those of other apps. The two platforms enforce it differently:

- **Android** gives each app its own Linux user ID and private directory (`/data/data/<package>`), with SELinux on top
- **iOS** runs all third-party apps as the same `mobile` user and keeps them apart with a kernel sandbox policy and a random container path per app

![Android sandbox: each app runs as its own Linux user with a private folder. Direct file access from another app is refused, intents go through system services.](../Attachments/figures/android-app-sandbox.svg)

On a test device you can see the user ID yourself. `run-as` works only for debuggable apps:

```bash
adb shell ps -A -o USER,NAME | grep com.example
adb shell run-as com.example.app ls -l shared_prefs databases
```

An app that weakens its own isolation through a misconfiguration is a finding, and a sandbox escape is a serious one.

## Application Components (Android)

Apps are built from distinct components, each serving a different purpose:

| Component | Purpose | Example |
|-----------|---------|---------|
| **Activity** | A single screen the user sees | Login screen, settings page |
| **Service** | Background task with no UI | Music playback, data sync |
| **Broadcast Receiver** | Responds to system-wide events | Battery low, SMS received |
| **Content Provider** | Shares structured data with other apps | Contacts database |

Each component can be:
- **Internal** — only accessible within the app
- **Exported** (`android:exported="true"`) — accessible to other apps on the device, unless a permission is required

A component that is exported by mistake adds attack surface: a malicious app can call it directly and bypass the login.

## Inter-App Communication

Apps can still communicate through channels that the operating system controls:

- **Intents** (Android) — messages routed through the OS. Explicit (targets a specific app) or implicit (any app that can handle it)
- **Content Providers** — controlled data-sharing interfaces queried through the OS
- **URL Schemes / Deep Links** — custom URL patterns (`myapp://action?param=value`) that trigger app functionality
- **App Extensions** (iOS) — controlled plugins for sharing, widgets, etc.

Security risk: sensitive data passed through implicit intents or custom URL schemes can be intercepted by malicious apps, because any app can claim the same scheme. **App Links** (Android) and **Universal Links** (iOS) fix that by tying an `https://` address to one app through a file on the website.

## Related Notes

- [[Mobile Pentesting Methodology]] — the four-phase approach
- [[Mobile Static Analysis]] — pulling apart the package
- [[Common Mobile Vulnerabilities]] — OWASP Mobile Top 10 categories

## References

- [OWASP MASTG: Mobile Application Security Testing Guide](https://mas.owasp.org/MASTG/)
- [Android Developers: application sandbox](https://source.android.com/docs/security/app-sandbox)
- [Apple Platform Security: security of runtime process in iOS](https://support.apple.com/guide/security/security-of-runtime-process-sec15bfe098e/web)
- Based on: TryHackMe, [*Mobile Application Security*](https://tryhackme.com/room/mobilesecurity)

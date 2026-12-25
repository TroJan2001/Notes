---
title: "Mobile Dynamic Analysis"
created: 2026-11-16
updated: 2026-12-25
type: technique
tags: [mobile, dynamic-analysis, technique]
---

Dynamic analysis means running the app and observing what it **actually does** — network traffic, data storage, log output, runtime behavior. Catches vulnerabilities invisible to static analysis.

## Traffic Interception

Same concept as Burp Suite on web apps — route the device's traffic through a proxy.

**Setup:** Configure device Wi-Fi proxy to Burp's IP/port, install Burp's CA cert on the device.

**Android catch:** apps targeting Android 7.0 (API 24) or later **don't trust user-installed CAs** by default, so HTTPS fails even without pinning. Options:

- Install the CA as a **system** certificate on a rooted device or emulator
- Repackage the app with a network security config that trusts user CAs, then re-sign it
- Hook certificate validation with Frida or Objection

On iOS, installing the profile isn't enough. Turn the CA on under Settings > General > About > Certificate Trust Settings.

Apps that ignore the system proxy (Flutter, some native code) need traffic redirected at network level, or a hook in their own TLS library.

**What to look for:**
- Data sent over HTTP instead of HTTPS (instant M5 finding)
- Sensitive data in request/response bodies (passwords, PII, tokens)
- Auth tokens transmitted insecurely
- Calls to unexpected third-party services
- API endpoints with weak or missing authentication

## SSL Pinning and Bypassing It

Some apps hardcode which certificate(s) they trust — not any CA-signed cert, only a specific one. When Burp presents its own cert, the app refuses to communicate.

Android's own way is a pin set in the network security config: a list of SHA-256 hashes of public keys that must appear in the server's chain. Apps can also pin in code, for example with OkHttp, and Flutter or native code brings its own TLS library that a hook for the Java classes doesn't reach.

![No pin: the app only asks whether the CA is trusted, so the proxy can read the traffic.](../Attachments/figures/pinning-no-pin.svg)

![With a pin: the key hash of the proxy is not among the pins, and the app closes the connection.](../Attachments/figures/pinning-with-pin.svg)

SSL pinning is a **security control**, not a vulnerability. But pentesters need to bypass it. A bypass on your own rooted device isn't a finding either: say in the report that pinning was present and had to be disabled for the test.

![With a pin and a hook: the check is replaced and always succeeds, so the traffic is readable again.](../Attachments/figures/pinning-hooked.svg)

**Objection** — runtime mobile exploration toolkit:
- Disables SSL pinning on a running app without source code access
- Can also inspect exported components and runtime data
- Built on top of Frida

```bash
objection -n com.example.app start      # older releases: -g com.example.app explore
android sslpinning disable
ios sslpinning disable
```

## Runtime Instrumentation with Frida

**Frida** is the primary framework for mobile runtime testing. Attach to a running app and:

- List all classes and methods
- **Hook** specific functions to see data passing through them
- Bypass authentication checks (e.g., force `isAuthenticated()` to return `true`)
- Bypass biometric checks, root detection, certificate pinning
- Extract data from memory
- Modify return values and arguments

`frida-server` needs root or a jailbreak. Without it, repackage the app with the **Frida gadget** and re-sign.

```bash
frida-ps -Uai                          # installed apps on the USB device
frida -U -f com.example.app -l hook.js # start the app with a script
```

Objection provides convenient pre-built Frida commands. When those aren't enough, write custom Frida scripts.

## Insecure Logging

Developers forget to strip debug logging before release. Monitor device logs while exercising the app:

```bash
adb logcat | grep -i "password\|token\|key\|secret"
```

Sensitive data in logs (usernames, tokens, API responses, passwords) is an M9: Insecure Data Storage finding. Reading the full log needs `READ_LOGS`, which ordinary apps can't get, so the realistic readers are someone with USB debugging, a preinstalled app, or a crash report.

## Biometric Bypass

Bad implementation: app asks the OS "did fingerprint check pass?" and trusts the boolean. Frida hooks that function and returns `true`.

Good implementation: biometric unlocks a **cryptographic key** in hardware (Android Keystore / iOS Secure Enclave). The key is required for the server request — can't be faked.

![Left: the app trusts a callback that a hook can call. Right: the fingerprint unlocks a Keystore key, so a faked callback leaves the login token encrypted.](../Attachments/figures/biometric-boolean-vs-key.svg)

In the decompiled code, look at the call to `BiometricPrompt.authenticate()`. With a `CryptoObject` argument the result is bound to a key. Without one, the app relies on `onAuthenticationSucceeded` alone. The key itself should be created with `setUserAuthenticationRequired(true)`.

## Related Notes

- [[Mobile Static Analysis]] — examining without running
- [[Mobile Pentesting Methodology]] — the four-phase approach
- [[Common Mobile Vulnerabilities]] — OWASP categories

## References

- [OWASP MASTG: Mobile Application Security Testing Guide](https://mas.owasp.org/MASTG/)
- [Android Developers Blog: changes to trusted certificate authorities in Android Nougat](https://android-developers.googleblog.com/2016/07/changes-to-trusted-certificate.html)
- [OWASP MASTG: certificate pinning on Android](https://mas.owasp.org/MASTG/knowledge/android/MASVS-NETWORK/MASTG-KNOW-0015/)
- [OWASP MASTG: cryptographic binding for biometric authentication](https://mas.owasp.org/MASTG/best-practices/MASTG-BEST-0036/)
- [Frida documentation: modes of operation](https://frida.re/docs/modes/)

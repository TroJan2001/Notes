---
title: "Wi-Fi Attacks"
created: 2026-11-16
updated: 2026-12-24
type: technique
tags: [wireless, wifi, technique]
---

Common attack concepts targeting Wi-Fi networks. For the practical commands (aircrack-ng toolchain), see [[Wi-Fi Hacking]].

## Deauthentication Attack

Forged "disconnect" frames that kick a client off the network. The attacker sends deauth packets pretending to be the AP, and the client's device obeys because management frames are unauthenticated unless **Protected Management Frames (PMF, 802.11w)** are on. PMF is optional in WPA2 and required in WPA3.

![The attacker sends a deauth frame with the MAC of the access point, the client disconnects and reconnects, and the four-way handshake is recorded.](../../Attachments/figures/deauth-handshake-capture.svg)

**Why it matters:** Forcing a disconnect makes the client reconnect, and during reconnection the 4-way handshake is transmitted. The attacker captures it and cracks it offline.

```bash
sudo aireplay-ng --deauth 5 -a <BSSID> -c <client MAC> wlan0mon
```

`--deauth 0` never stops and `-a` alone hits every client, which is a denial of service. Send a few frames to one client, and only with permission.

## Evil Twin Attack

A fake AP with the **same SSID** as a legitimate network. Victims' devices auto-connect to it (especially if the signal is stronger). All their traffic flows through the attacker.

![Evil twin: two access points use the name Harbour-Cafe, the client joins the stronger one, and the attacker sits between client and internet.](../../Attachments/figures/evil-twin-access-point.svg)

How far this goes depends on the network:

- **Open network** (cafe, hotel): the client joins with no further check
- **WPA2 or WPA3-Personal:** the client also expects the twin to know the passphrase, so the join fails without it. With WPA2 the failed attempt still leaks a handshake message that can be cracked offline
- **Enterprise:** a client that doesn't validate the RADIUS certificate starts to log in, and the attacker collects the login exchange, for example MS-CHAPv2 with PEAP

Unlike a rogue AP, an evil twin is **not plugged into the target network** — it operates independently. The goal is intercepting traffic or capturing credentials (e.g., presenting a fake captive portal).

## Rogue Access Point

An **unauthorized AP physically connected** to the target network. Could be set up intentionally by an attacker or accidentally by an employee plugging in a personal router. It provides a wireless entry point into the wired network, bypassing perimeter security.

## Password Attacks

Brute-forcing or dictionary attacks against captured WPA/WPA2 handshakes. The attacker:

1. Captures the 4-way handshake (usually with deauth + airodump-ng)
2. Runs a wordlist against it offline (aircrack-ng, hashcat)

![A guess and the network name go through PBKDF2 with 4096 rounds to the PMK, then with the captured nonces to the PTK and a MIC. If it equals the captured MIC, the guess is right.](../../Attachments/figures/wpa2-offline-guess.svg)

Two consequences: the network name acts as a salt, so tables only help against common names such as a router's default, and the 4,096 rounds make each guess slow. On a 4-core CPU Hashcat 6.2.6 tried 12,000 WPA guesses per second, against 1,130 million for an NTLM hash.

### PMKID (No Client Needed)

Many APs include a **PMKID** in the first EAPOL frame when anyone starts to associate. It is `HMAC-SHA1-128(PMK, "PMK Name" | MAC_AP | MAC_STA)`, so it can be guessed against offline like a handshake, with no client present and no deauth.

![The attacker starts to associate, the access point answers with message 1 and a PMKID, and the attacker tests guesses offline against it.](../../Attachments/figures/pmkid-capture.svg)

Convert either capture to Hashcat's format:

```bash
hcxpcapngtool -o hash.22000 capture.pcap
hashcat -m 22000 hash.22000 wordlist.txt
```

WPA3's SAE makes this impractical since each guess requires live interaction with the AP. In WPA3 transition mode, a client can still be pushed to WPA2 and attacked this way.

## WPS Attack

Wi-Fi Protected Setup uses an 8-digit PIN for easy connection. The PIN is verified in two halves, and the last digit is a checksum, so there are 10,000 + 1,000 = 11,000 combinations instead of 100 million. Many routers now lock WPS after a few wrong tries.

```bash
reaver -i wlan0mon -b <BSSID> -vv        # online guessing, takes hours
reaver -i wlan0mon -b <BSSID> -vv -K     # Pixie Dust: offline, only on chipsets with weak random numbers
```

## Traffic Interception

If encryption is weak (WEP) or improperly configured, an attacker can capture and read wireless traffic directly. Even with proper encryption, traffic is visible — the attacker just can't decrypt it without the key.

## Protections

- Use WPA3, or WPA2 with a long random passphrase and PMF set to required
- Use WPA2/WPA3-Enterprise with certificate validation for companies: an evil twin can harvest credentials from clients that accept any RADIUS certificate
- Disable WEP and WPA (legacy protocols)
- Disable WPS if not needed
- Change default admin credentials on APs
- Segment guest networks from internal resources
- Keep AP firmware updated
- Monitor for rogue APs

## Related Notes

- [[Wi-Fi Security Protocols]] — WEP through WPA3 encryption
- [[Wi-Fi Fundamentals]] — how Wi-Fi networks work
- [[Wi-Fi Hacking]] — practical aircrack-ng commands

## References

- [hashcat forum: new attack on WPA/WPA2 using PMKID](https://hashcat.net/forum/thread-7717.html)
- [Vanhoef and Piessens: Key Reinstallation Attacks, with a description of the 4-way handshake](https://papers.mathyvanhoef.com/ccs2017.pdf)
- [CERT/CC VU#723755: WPS PIN brute force vulnerability](https://kb.cert.org/vuls/id/723755)
- [Vanhoef and Ronen: Dragonblood](https://papers.mathyvanhoef.com/dragonblood.pdf)
- [Aircrack-ng: source and manual pages](https://github.com/aircrack-ng/aircrack-ng)

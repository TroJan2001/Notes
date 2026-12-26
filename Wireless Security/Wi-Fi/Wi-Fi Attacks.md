---
title: "Wi-Fi Attacks"
created: 2026-11-16
updated: 2026-12-25
type: technique
tags: [wireless, wifi, technique]
---

Common attack concepts targeting Wi-Fi networks. For the practical commands (aircrack-ng toolchain), see [[Wi-Fi Hacking]].

## Deauthentication Attack

The attacker sends forged deauthentication frames with the MAC address of the AP, and the client disconnects. The client accepts them because management frames are unauthenticated unless **Protected Management Frames (PMF, 802.11w)** are enabled. PMF is optional in WPA2 and required in WPA3.

![The attacker sends a deauth frame with the MAC of the access point, the client disconnects and reconnects, and the four-way handshake is recorded.](../../Attachments/figures/deauth-handshake-capture.svg)

**Why it matters:** Forcing a disconnect makes the client reconnect, and during reconnection the 4-way handshake is transmitted. The attacker captures it and cracks it offline.

```bash
sudo aireplay-ng --deauth 5 -a <BSSID> -c <client MAC> wlan0mon
```

`--deauth 0` never stops and `-a` alone hits every client, which is a denial of service. Send a few frames to one client, and only with permission.

## Evil Twin Attack

An evil twin is an AP that uses the SSID of a legitimate network. Clients recognize a network by its SSID, which anyone can broadcast, so a device may connect automatically to the AP with the stronger signal. Its traffic then passes through the attacker.

![Evil twin: two access points use the name Harbour-Cafe, the client joins the stronger one, and the attacker sits between client and internet.](../../Attachments/figures/evil-twin-access-point.svg)

The result depends on the type of network:

- **Open network** (cafe, hotel): the client joins with no further check
- **WPA2 or WPA3-Personal:** the client also expects the twin to know the passphrase, so the join fails without it. With WPA2 the failed attempt still leaks a handshake message that can be cracked offline
- **Enterprise:** a client that doesn't validate the RADIUS certificate starts to log in, and the attacker collects the login exchange, for example MS-CHAPv2 with PEAP

An evil twin needs no connection to the target network. The attacker can provide a separate internet link to keep the victims online, then intercept their traffic or collect passwords with a fake captive portal.

## Rogue Access Point

A rogue AP is an access point connected to an organization's wired network without authorization. Unlike an evil twin, it gives access to the real network.

Many rogue APs are not attacks: staff connect a home router because the reception is poor. The effect is the same as with a device that an intruder hid in a meeting room. The LAN behind the firewall can be reached by radio, and only the settings of that one device protect it.

**Detection:** compare the BSSIDs received on site with the list of approved APs, and check the switch ports for unknown MAC addresses. 802.1X on the wired ports makes it harder to connect such a device.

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

Anyone in range can record the frames of any Wi-Fi network. The encryption determines what can be read from the recording:

| Network | What an attacker can read |
|---------|---------------------------|
| Open | Everything that isn't encrypted by the application, for example with TLS |
| WEP | The same, once the key is recovered |
| WPA2-Personal | A client's traffic, if the attacker knows the passphrase and recorded that client's handshake |
| WPA3-Personal | No content from the recording, even with the passphrase (forward secrecy) |

The MAC addresses, the network name and the amount of traffic stay visible in every case.

## Protections

| Attack | Protection |
|--------|------------|
| Offline password guessing | WPA3, or WPA2 with a long random passphrase. No WEP or WPA on any SSID |
| Deauthentication | PMF set to required |
| WPS PIN guessing | WPS disabled |
| Evil twin against Enterprise | RADIUS certificate validation on every client |
| Evil twin of an open network | A VPN, and applications that use TLS. Remove open networks from the saved list |
| Traffic interception | WPA3, or WPA2-Enterprise, which has no shared passphrase |
| Rogue AP | Regular scans for unknown APs, by hand or with a wireless intrusion detection system |
| Compromise of the AP itself | Current firmware and an admin password that isn't the default |
| Access to internal systems from the guest Wi-Fi | A separate segment for guests with no route to internal systems |

## Related Notes

- [[Wi-Fi Security Protocols]] — WEP through WPA3 encryption
- [[Wi-Fi Fundamentals]] — how Wi-Fi networks work
- [[Wi-Fi Hacking]] — practical aircrack-ng commands

## References

- Based on: TryHackMe, [*Wireless Security*](https://tryhackme.com/room/wirelesssecurity)
- [hashcat forum: new attack on WPA/WPA2 using PMKID](https://hashcat.net/forum/thread-7717.html)
- [Vanhoef and Piessens: Key Reinstallation Attacks, with a description of the 4-way handshake](https://papers.mathyvanhoef.com/ccs2017.pdf)
- [CERT/CC VU#723755: WPS PIN brute force vulnerability](https://kb.cert.org/vuls/id/723755)
- [Vanhoef and Ronen: Dragonblood](https://papers.mathyvanhoef.com/dragonblood.pdf)
- [Aircrack-ng: source and manual pages](https://github.com/aircrack-ng/aircrack-ng)

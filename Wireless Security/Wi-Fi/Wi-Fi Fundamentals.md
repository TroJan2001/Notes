---
title: "Wi-Fi Fundamentals"
created: 2026-11-16
updated: 2026-12-25
type: concept
tags: [wireless, wifi, concept]
---

Wi-Fi is the common name for wireless LANs based on the IEEE 802.11 standards. This note covers the components of a network, its identifiers and bands, the way a client joins, and the factors that affect the signal.

## Key Components

A network has at least one **access point (AP)** and its **clients**. The AP announces the network in short beacon frames and passes traffic between the radio side and the cabled LAN. A home router combines AP, switch and router in one device.

A client needs a wireless network card (NIC). The card and its driver decide which bands and channels it can use, and whether it supports the monitor mode that the attack tools need.

## Network Identifiers

| | Identifies | Format | Relevance for testing |
|---|---|---|---|
| **SSID** (Service Set Identifier) | The network. Many APs can share one | Text, e.g. `Office_WiFi` | Anyone can broadcast the same name, which is the basis of the evil twin in [[Wi-Fi Attacks]] |
| **BSSID** (Basic Service Set Identifier) | One network on one radio of one AP | A MAC address, e.g. `00:1A:2B:3C:4D:5E` | `airodump-ng` and `aireplay-ng` pick their target by it |

## Frequency Bands

| | 2.4 GHz | 5 GHz | 6 GHz |
|---|---------|-------|-------|
| **Range** | Longest | Shorter | Shortest |
| **Wall penetration** | Good | Poor | Poor |
| **Channel width** | 20/40 MHz | Up to 160 MHz | Up to 320 MHz |
| **Congestion** | High: few channels, and many other devices use the band | Lower, with many more channels | Only Wi-Fi 6E and later devices |
| **Security** | Any | Any | WPA3 or Enhanced Open required, no WPA2 |

All three can be used without a license, within power limits. 2.4 GHz and the top of the 5 GHz range (5.725 to 5.875 GHz) are **ISM bands** (Industrial, Scientific, Medical), which is why so many other devices share 2.4 GHz. The rest of 5 GHz and all of 6 GHz are separate allocations. When you survey a site, check that your adapter covers 5 and 6 GHz, or you will miss networks.

## Association Process

A client joins a protected network in four steps. Except in WPA3-Personal, the credentials are checked only in the last one.

| Step | Messages | Result |
|------|-------------------|-----------------|
| 1. Scanning | Beacons, or a probe request and its response | The client knows the available networks and their security settings |
| 2. Authentication | Authentication frames | In WPA2, no credentials are checked: with Open System Authentication the AP accepts every client. In **WPA3-Personal** the password is proven here, because SAE takes the place of Open System |
| 3. Association | Association request and response | The client is registered with this AP, and both agree on speeds and features |
| 4. Security handshake | Four EAPOL messages | **WPA2-Personal:** both sides prove that they know the pre-shared key. **WPA3-Personal:** the session keys are derived from the SAE result. **WPA2-Enterprise:** a login against a RADIUS server, with a password or a certificate, comes first |

The AP forwards normal traffic only after step 4. Until then a WPA2 client is associated but not authenticated.

An attacker can use this sequence. Where management frames aren't protected, a forged deauthentication frame disconnects the client. When it reconnects, step 4 runs again and can be recorded.

## Factors That Degrade Wi-Fi

Wi-Fi performance drops when the signal arrives too weak or when the channel is busy:

| Factor | Effect | Remedy |
|--------|--------|--------|
| Networks on the same channel | They share the airtime, even when your own signal is strong | A less used channel, or 5 or 6 GHz |
| Networks on overlapping channels | Their transmissions act as noise | Channels 1, 6 and 11 on 2.4 GHz, 20 MHz wide |
| Other devices on 2.4 GHz, such as Bluetooth and microwave ovens | Interference and retransmissions | 5 or 6 GHz |
| Distance | The signal weakens, and more so at higher frequencies | An additional AP |
| Obstacles | Metal, concrete and water absorb or reflect the signal | A different position for the AP |

**Signal leakage** is the opposite problem and a security concern. A signal that reaches the street, a parking lot or a neighboring office can be attacked from there. Measure the coverage from outside the building, and reduce the transmit power or move the AP if necessary.

## Wi-Fi Generations

| Standard | Name | Frequency | Max Speed | Key Feature |
|----------|------|-----------|-----------|-------------|
| 802.11a | — | 5 GHz | 54 Mbps | First 5 GHz standard |
| 802.11b | — | 2.4 GHz | 11 Mbps | First widely adopted |
| 802.11g | — | 2.4 GHz | 54 Mbps | Backward compatible with b |
| 802.11n | Wi-Fi 4 | 2.4/5 GHz | 600 Mbps | MIMO (multiple antennas) |
| 802.11ac | Wi-Fi 5 | 5 GHz | 6.9 Gbps | Wider channels, MU-MIMO |
| 802.11ax | Wi-Fi 6 / 6E | 2.4/5 GHz, 6E adds 6 GHz | 9.6 Gbps | OFDMA, better in dense environments |
| 802.11be | Wi-Fi 7 | 2.4/5/6 GHz | 46 Gbps | 320 MHz channels, 4K QAM, Multi-Link Operation |

Speeds are theoretical maximums with every antenna and the widest channel. Real devices reach a fraction of them.

## Related Notes

- [[Wi-Fi Security Protocols]] — WEP through WPA3 evolution
- [[Wi-Fi Attacks]] — evil twin, deauth, rogue AP
- [[Wi-Fi Hacking]] — practical aircrack-ng toolchain

## References

- Based on: TryHackMe, [*Wireless Security*](https://tryhackme.com/room/wirelesssecurity)
- [Wi-Fi Alliance introduces Wi-Fi CERTIFIED 7](https://wi-fi.org/news-events/newsroom/wi-fi-alliance-introduces-wi-fi-certified-7)
- [MathWorks: overview of Wi-Fi 7 and comparison with Wi-Fi 6](https://www.mathworks.com/help/wlan/ug/overview-of-wifi-7-or-ieee-802-11-be.html)
- [Cisco: security requirements for 6 GHz and Wi-Fi 7](https://www.cisco.com/c/en/us/support/docs/wireless/catalyst-9800-series-wireless-controllers/223061-migrate-to-wi-fi-7-and-6ghz.html)
- [Wi-Fi Alliance: security](https://www.wi-fi.org/discover-wi-fi/security)

---
title: "Wi-Fi Fundamentals"
created: 2026-11-16
updated: 2026-12-24
type: concept
tags: [wireless, wifi, concept]
---

Wi-Fi lets devices communicate using radio signals instead of cables, following the IEEE 802.11 standards.

## Key Components

**Access Point (AP):** The device broadcasting the Wi-Fi signal — the bridge between wireless devices and the wired network. A home router is an AP.

**Clients:** Devices connecting to the AP — phones, laptops, tablets, printers. Each has a wireless NIC (Network Interface Card) that handles sending and receiving radio signals.

## Network Identifiers

**SSID (Service Set Identifier):** The human-readable network name you see in your Wi-Fi settings. E.g., `Office_WiFi`.

**BSSID (Basic Service Set Identifier):** The MAC address of the AP's wireless interface. Unique to the hardware. Tools like `airodump-ng` use this to identify specific access points. E.g., `00:1A:2B:3C:4D:5E`.

## Frequency Bands

| | 2.4 GHz | 5 GHz | 6 GHz |
|---|---------|-------|-------|
| **Range** | Longest | Shorter | Shortest |
| **Wall penetration** | Good | Poor | Poor |
| **Channel width** | 20/40 MHz | Up to 160 MHz | Up to 320 MHz |
| **Congestion** | Crowded (shared with microwaves, Bluetooth, baby monitors) | Less congested | Only Wi-Fi 6E and later devices |
| **Security** | Any | Any | WPA3 or Enhanced Open required, no WPA2 |

All three can be used without a license, within power limits. 2.4 GHz and the top of the 5 GHz range (5.725 to 5.875 GHz) are **ISM bands** (Industrial, Scientific, Medical), which is why so many other devices share 2.4 GHz. The rest of 5 GHz and all of 6 GHz are separate allocations. When you survey a site, check that your adapter covers 5 and 6 GHz, or you will miss networks.

## Association Process

When a device joins a Wi-Fi network, it goes through a multi-step handshake:

1. **Scanning** — device listens for nearby networks broadcasting SSIDs
2. **Authentication** — device sends auth request to AP. In most cases the AP just says "sure" (Open System Authentication) — no credential check yet
3. **Association** — device formally registers with the AP, gets assigned resources
4. **Security handshake** — the real credential check:
   - **WPA2-Personal:** 4-way handshake proves the device knows the pre-shared key
   - **WPA3-Personal:** the password is proven earlier, in step 2 (SAE replaces Open System there), then the 4-way handshake sets the session keys
   - **WPA2-Enterprise:** device gets sent to a RADIUS server for username/password or certificate auth
5. **Data flows** — only after all steps succeed

Authentication and association are separate steps. The device gets "let in the door" first, then proves who it is. Some attacks target this separation (deauthentication forces reconnection to capture the handshake).

## Factors That Degrade Wi-Fi

- **Physical barriers** — walls, floors, concrete, metal, even water (fish tanks)
- **Distance** — signal weakens with range
- **Interference** — other devices on the same frequency (microwaves, Bluetooth, neighboring Wi-Fi)
- **Channel congestion** — multiple networks on overlapping channels competing for airtime
- **Signal leakage** — signal extends beyond intended boundaries (streets, parking lots, adjacent offices)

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

- [Wi-Fi Alliance introduces Wi-Fi CERTIFIED 7](https://wi-fi.org/news-events/newsroom/wi-fi-alliance-introduces-wi-fi-certified-7)
- [MathWorks: overview of Wi-Fi 7 and comparison with Wi-Fi 6](https://www.mathworks.com/help/wlan/ug/overview-of-wifi-7-or-ieee-802-11-be.html)
- [Cisco: security requirements for 6 GHz and Wi-Fi 7](https://www.cisco.com/c/en/us/support/docs/wireless/catalyst-9800-series-wireless-controllers/223061-migrate-to-wi-fi-7-and-6ghz.html)
- [Wi-Fi Alliance: security](https://www.wi-fi.org/discover-wi-fi/security)

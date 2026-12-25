---
title: "IoT Wireless Protocols"
created: 2026-11-16
updated: 2026-12-24
type: concept
tags: [wireless, iot, concept]
---

Wireless protocols used in smart devices and IoT systems beyond Wi-Fi and Bluetooth.

## Zigbee

Low-power, short-range **mesh protocol** for smart home devices (lights, sensors, smart plugs). Mains-powered devices (routers) relay data for their neighbors and extend the network's range. Battery-powered end devices only talk to their parent.

**Security risk:** When a new device joins without a pre-configured key, the coordinator may transmit the network encryption key protected only by a well-known default link key (`ZigBeeAlliance09`). Certified Zigbee 3.0 devices come with an install code, a random value that reaches the installer outside the radio network, but older stacks and devices still pair with the default key. Record that one moment and you can decrypt all network layer traffic. A single compromised device in the mesh can relay malicious commands to every other device.

![Zigbee join: the trust center sends the network key encrypted with a link key. With the public default key a sniffer reads it, with an install code it can not.](../Attachments/figures/zigbee-network-key-join.svg)

**Mitigation:** Use install codes for device pairing — derives a unique link key per device. Keep the join window closed when you aren't adding devices.

## Z-Wave

Similar to Zigbee — home automation (thermostats, locks, blinds). Runs below 1 GHz (908 MHz in the US, 868 MHz in Europe), so it reaches further through walls and doesn't share 2.4 GHz with Wi-Fi.

Has two security frameworks:
- **S0** (old) — sends the network key encrypted with a fixed key of **all zeroes**. Anyone in range during pairing gets it.
- **S2** (new) — proper Diffie-Hellman key exchange. But devices supporting both can be forced into a **downgrade from S2 to S0** by an attacker present at pairing, because the node information that lists supported security is sent unencrypted and unauthenticated (**Z-Shave**, 2018).

**Mitigation:** Use S2-only devices, enter the device code when asked, and treat the controller's S0 warning as a failed pairing.

## LoRa (Long Range)

**LoRa** is the radio modulation. **LoRaWAN** is the network protocol on top, and the part that has the security. Designed for **long-distance, low-power** IoT: environmental monitoring, agricultural sensors, smart streetlights. Sends small amounts of data over several kilometers.

**Security risk:** Devices activated by personalization (ABP) use static session keys. If the frame counter resets, for example after a reboot, and the server accepts that, an attacker can replay captured traffic. Devices in remote locations are physically accessible to tampering.

**Mitigation:** Use over-the-air activation (OTAA) which generates fresh session keys per join. Keep frame counter checks on and give every device its own root key.

## Cellular (LTE-M, NB-IoT)

IoT devices using the mobile phone network. Smart meters, vehicle trackers, remote sensors. Better security than the others (SIM-based auth, LTE encryption), but devices are often remote, hard to patch, and run minimal software stacks.

**Mitigation:** Change default credentials, place behind VPN/private APN, apply firmware updates.

## Infrared

Uses light signals for line-of-sight communication. TV remotes, AC remotes, projectors. **Zero authentication, zero encryption.** Anyone can capture and replay the signal. Commands follow publicly documented protocols (NEC, RC5) — an attacker can construct valid commands from the spec without capturing anything.

**Mitigation:** Deactivate unused IR receivers on network-connected devices.

## General IoT Principle

Always **segment IoT devices onto dedicated network segments** — isolate them from systems handling sensitive data. A compromised smart bulb shouldn't be a path to the domain controller.

## Related Notes

- [[Wi-Fi Fundamentals]] — the most common IoT transport
- [[Bluetooth Fundamentals]] — another common IoT protocol
- [[RFID & NFC]] — tag-based identification

## References

- [Silicon Labs: Zigbee standard security](https://docs.silabs.com/zigbee/8.2.2/zigbee-security/03-standard-security)
- [Black Hills Information Security: understanding Zigbee](https://www.blackhillsinfosec.com/understanding-zigbee-and-wireless-mesh-networking/)
- [Pen Test Partners: Z-Shave, exploiting Z-Wave downgrade attacks](https://pentestpartners.com/security-blog/z-shave-exploiting-z-wave-downgrade-attacks)
- [The Things Network: LoRaWAN security](https://www.thethingsnetwork.org/docs/lorawan/security/)

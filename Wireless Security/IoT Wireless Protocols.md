---
title: "IoT Wireless Protocols"
created: 2026-11-16
updated: 2026-12-25
type: concept
tags: [wireless, iot, concept]
---

Many IoT devices use wireless protocols other than Wi-Fi and Bluetooth. The security of most of them depends on how a device receives its key and on what an attacker in range can record or change at that moment.

| Protocol | Radio | Topology | Key management |
| --- | --- | --- | --- |
| **Zigbee** | Mostly 2.4 GHz | Mesh | One network key, sent to each device when it joins |
| **Z-Wave** | Below 1 GHz | Mesh | Network key, sent at pairing under S0 or S2 |
| **LoRaWAN** | Below 1 GHz | Devices send to gateways, which forward to a network server | Root key per device (OTAA) or fixed session keys (ABP) |
| **LTE-M, NB-IoT** | Licensed mobile bands | Mobile network | Keys in the SIM |
| **Infrared** | Light, line of sight | One remote control to one receiver | None |

## Zigbee

Zigbee connects lights, plugs, sensors and other smart home devices in a low-power **mesh**. Mains-powered devices act as routers and forward messages, which extends the range of the network. Battery-powered end devices sleep most of the time and communicate only with their parent.

**Security risk:** all devices share one network key, and a new device has to receive it when it joins. The key is sent encrypted, but if the device has no key of its own yet, the encryption uses a default link key that is public (`ZigBeeAlliance09`). An attacker who records the join obtains the network key and can decrypt all network layer traffic. With that key, or with one compromised device, the attacker can also send commands to the other devices.

Certified Zigbee 3.0 devices come with an **install code**: a random value, printed on the device, that the installer enters into the hub. Older stacks and devices still join with the default key.

![Zigbee join: the trust center sends the network key encrypted with a link key. With the public default key a sniffer reads it, with an install code it can not.](../Attachments/figures/zigbee-network-key-join.svg)

**Mitigation:** Join devices with their install code, from which a unique link key is derived for each device. Permit joining only while a device is being added.

## Z-Wave

Z-Wave covers the same home automation tasks as Zigbee, such as locks, thermostats and blinds. It runs below 1 GHz (908 MHz in the US, 868 MHz in Europe), so its signal passes through walls better and doesn't interfere with Wi-Fi.

The version of the security framework decides how the network key reaches a new device:

| | Key transfer | Attack |
|---|---|---|
| **S0** (old) | Encrypted with a fixed key of **all zeroes** | An attacker who records the pairing obtains the network key |
| **S2** (new) | Diffie-Hellman key exchange | **Z-Shave** (2018): the message that lists what a device supports is neither encrypted nor authenticated. An attacker present at pairing changes it, and both sides fall back to S0 |

**Mitigation:** Use S2-only devices, enter the device code when asked, and treat the controller's S0 warning as a failed pairing.

## LoRa (Long Range)

**LoRa** is the radio modulation. **LoRaWAN** is the network protocol on top, and the part that has the security. It carries small amounts of data over several kilometers at low power, for uses such as soil sensors, water level gauges and parking sensors.

**Security risk:** a device can be activated in two ways. With activation by personalization (ABP) the session keys are written into it once and never change. Its frame counter often goes back to zero after a restart. If the server is set to accept that, frames recorded earlier become valid again and can be replayed. The devices are also often installed outdoors without supervision, so an attacker with physical access can extract the keys.

**Mitigation:** Prefer over-the-air activation (OTAA), where every join creates new session keys. Keep frame counter checks on and give every device its own root key, so that one compromised sensor doesn't expose the others.

## Cellular (LTE-M, NB-IoT)

LTE-M and NB-IoT connect devices such as vehicle trackers and electricity meters through the mobile network. The SIM authenticates the device and the operator's network encrypts the radio link, so the radio link is better protected than with the protocols above.

**Security risk:** the main risk is the device itself. It may stay in service for years, is rarely updated, and has few functions to log or block an attack. If it has a public IP address and a default password, it can be attacked from the whole internet.

**Mitigation:** Put the devices in a private APN or behind a VPN, change the default credentials before they are installed, and plan how firmware updates reach them.

## Infrared

Remote controls for TVs, projectors and air conditioners send light pulses, which need a line of sight. The protocols have **no authentication and no encryption**, so a receiver accepts any valid pulse sequence. Replaying a recorded command is sufficient to operate a device. Formats such as NEC and RC5 are published, so a microcontroller with an infrared LED can also send every command of a known device code.

**Mitigation:** If a device can also be controlled over the network, disable or cover its unused IR receiver.

## Network Segmentation

Assume that an IoT device can be compromised, and limit in advance what it can reach. IoT devices and their hubs belong in a **separate network segment**, with only the connections they need and none to systems that hold sensitive data. A compromised light bulb then gives no path to a domain controller.

## Related Notes

- [[Wi-Fi Fundamentals]] — the most common IoT transport
- [[Bluetooth Fundamentals]] — another common IoT protocol
- [[RFID & NFC]] — tag-based identification

## References

- Based on: TryHackMe, [*Wireless Security*](https://tryhackme.com/room/wirelesssecurity)
- [Silicon Labs: Zigbee standard security](https://docs.silabs.com/zigbee/8.2.2/zigbee-security/03-standard-security)
- [Black Hills Information Security: understanding Zigbee](https://www.blackhillsinfosec.com/understanding-zigbee-and-wireless-mesh-networking/)
- [Pen Test Partners: Z-Shave, exploiting Z-Wave downgrade attacks](https://pentestpartners.com/security-blog/z-shave-exploiting-z-wave-downgrade-attacks)
- [The Things Network: LoRaWAN security](https://www.thethingsnetwork.org/docs/lorawan/security/)

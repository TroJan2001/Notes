---
title: "SIEM & Splunk"
created: 2026-11-17
updated: 2026-12-24
type: tool
tags: [blueteam, siem, splunk, tool]
---

A SIEM is the centralized platform where SOC analysts search, correlate, and investigate security events.

## What a SIEM Does

| Function | What it does |
|----------|-------------|
| **Aggregation** | Collects logs from endpoints, servers, firewalls, IDS, apps, cloud |
| **Normalization** | Converts diverse log formats into a common schema |
| **Indexing** | Stores events for fast search across millions/billions of records |
| **Correlation** | Rules that detect patterns across multiple sources and time windows |
| **Alerting** | Notifies analysts when a correlation rule fires |

![From event to alert: the host writes an event, a forwarder sends it, parsing splits it and sets time and fields, the index stores it, a scheduled search counts matches, and a threshold raises the alert](../Attachments/figures/siem-event-to-alert.svg)

Each stage can lose the event, so check them in order when an expected alert doesn't come:

| Stage | Typical failure | How to notice |
| --- | --- | --- |
| **Source** | The audit policy never wrote the event | It is missing in Event Viewer too |
| **Transport** | Agent stopped, firewall in between | No events at all from that host |
| **Parsing** | Wrong sourcetype or time zone | The event is there, with the wrong time or without fields |
| **Search** | Wrong index, short time range, field renamed | The raw event is found, the rule isn't |
| **Alert** | Threshold too high, rule disabled, alert suppressed | The search returns rows by hand, but nothing was raised |

Late arrival is the quiet one. A rule that runs every five minutes over the last five minutes never sees an event that arrives after ten. Let the search look back further than it runs, or search by index time.

A SIEM without tuned rules, trained analysts, and response procedures is just an expensive log archive.

## Splunk Data Model

| Field | What it is | Example |
|-------|-----------|---------|
| **index** | Logical container for data (like a database) | `index=botsv1` |
| **source** | File path or input that generated the event | `WinEventLog:Security` |
| **sourcetype** | Classification of data format — controls parsing | `WinEventLog:Security`, `suricata` |
| **host** | Hostname/IP of the generating device | `web-server-01` |
| **_time** | Timestamp | — |
| **_raw** | Original event text before parsing | — |

**Windows logs are not always under the same sourcetype.** The examples here use BOTSv1, which was built with version 4.8.3 of the Splunk Add-on for Microsoft Windows and has `sourcetype=WinEventLog:Security`. Splunk's current detections match on the **source** instead, and expect XML logs too. If a search returns nothing, try:

```spl
(source="WinEventLog:Security" OR source="XmlWinEventLog:Security")
```

## The Time Picker Trap

The Search & Reporting app starts with **Last 24 hours**, unless an administrator chose something else. Search older data with it and you get zero results and no warning, so set the time window first. For an old dataset, put it in the search itself: `index=botsv1 earliest=0`.

## Core SPL (Search Processing Language)

SPL works as a **pipeline** — start with a search, pipe (`|`) results through commands. Text between triple backticks is an SPL comment:

````spl
```What data types exist?```
index=botsv1 | stats count by sourcetype

```View raw events (first 10)```
index=botsv1 sourcetype=WinEventLog:Security | head 10

```Event volume over time (hourly)```
index=botsv1 sourcetype=WinEventLog:Security | timechart span=1h count

```Top attacker by IPS alerts (excluding internal)```
index=botsv1 sourcetype=suricata NOT src_ip=192.168.* NOT src_ip=10.*
| stats count by src_ip | sort -count | head 1

```Web directory brute-force detection```
index=botsv1 sourcetype=iis sc_status=404
| stats count by c_ip | where count > 100 | sort -count

```Top POST target from specific IP```
index=botsv1 sourcetype=iis c_ip=<IP> cs_method=POST
| stats count by cs_uri_stem | sort -count | head 1
````

## Detection Pattern

All detection queries follow the same logic: **aggregate by source → count → look for outliers**. This is threshold-based detection. The Event ID and sourcetype change, but the analytical approach transfers everywhere.

## Normal vs Suspicious

| Pattern | Normal | Suspicious |
|---------|--------|-----------|
| Security event volume | Steady baseline, slight increase during business hours | Sharp spikes in narrow window, especially off-hours |
| Failed logons | Scattered, single-digit/hour | Hundreds from one IP targeting one account in minutes |
| HTTP 404s | Occasional, spread over hours | Thousands from one IP with sequential URI patterns |
| New service installs | Rare, during maintenance windows | Multiple outside change windows, randomized names |

## Related Notes

- [[SOC Operations]] — the people who use the SIEM
- [[Windows Event IDs & Attack Patterns]] — what to search for
- [[Threat Intelligence Frameworks]] — mapping findings to ATT&CK
- [[EDR]] — endpoint telemetry, and how it differs from a SIEM

## References
- [Splunk: BOTSv1 dataset and sourcetypes](https://github.com/splunk/botsv1)
- [Splunk security_content: wineventlog_security macro](https://github.com/splunk/security_content/blob/develop/macros/wineventlog_security.yml)
- [Splunk: How data moves through Splunk deployments](https://help.splunk.com/en/splunk-enterprise/administer/distributed-deployment-manual/9.4/overview-of-splunk-enterprise-distributed-deployments/how-data-moves-through-splunk-deployments-the-data-pipeline)
- [Splunk: Add comments to searches](https://help.splunk.com/en/splunk-enterprise/search/search-manual/10.0/using-the-search-app/add-comments-to-searches)
- [Splunk: Select time ranges to apply to your search](https://help.splunk.com/en/splunk-enterprise/search/search-manual/10.9/specify-time-ranges/select-time-ranges-to-apply-to-your-search)

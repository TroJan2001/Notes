---
title: "SIEM & Splunk"
created: 2026-11-17
updated: 2026-12-25
type: tool
tags: [blueteam, siem, splunk, tool]
---

A SIEM (Security Information and Event Management) system collects the logs of many systems in one place, where they can be searched, compared and used for alerts. One attack usually leaves traces in several logs: a failed logon on the domain controller, a connection on the firewall, a new process on the workstation. Each entry alone can look normal, and the SIEM makes the connection visible.

## What a SIEM Does

| Function | Purpose | Result |
|----------|---------|--------|
| **Aggregation** | Receive events from agents, syslog and APIs | One copy of all logs, separate from the systems that wrote them |
| **Normalization** | Extract time, user and address into the same field names for every source | One query works for Windows and firewall logs alike |
| **Indexing** | Store events in a searchable form | Searches over months of data finish quickly |
| **Correlation** | Compare events from different sources within a time window | Patterns that no single log shows |
| **Alerting** | Run rules on a schedule and create an alert on a match | An entry in the analyst's queue |

![From event to alert: the host writes an event, a forwarder sends it, parsing splits it and sets time and fields, the index stores it, a scheduled search counts matches, and a threshold raises the alert](../Attachments/figures/siem-event-to-alert.svg)

An event can be lost at each stage. If an expected alert is missing, check the stages in order:

| Stage | Typical failure | How to notice |
| --- | --- | --- |
| **Source** | The audit policy never wrote the event | It is missing in Event Viewer too |
| **Transport** | Agent stopped, firewall in between | No events at all from that host |
| **Parsing** | Wrong sourcetype or time zone | The event is there, with the wrong time or without fields |
| **Search** | Wrong index, short time range, field renamed | The raw event is found, the rule isn't |
| **Alert** | Threshold too high, rule disabled, alert suppressed | The search returns rows by hand, but nothing was raised |

Late events are easy to overlook, because nothing reports an error. A rule that runs every five minutes over the last five minutes never sees an event that arrives ten minutes late. Use a time window that is longer than the schedule interval, or search by index time.

A SIEM is only useful with connected log sources, rules tuned to the environment, analysts who handle the alerts, and defined response procedures.

## Splunk Data Model

| Field | What it is | Example |
|-------|-----------|---------|
| **index** | The data store that holds the event. Access rights and retention are set per index, and specifying it makes a search faster | `index=botsv1` |
| **source** | The file, stream or input from which the event was read | `WinEventLog:Security` |
| **sourcetype** | The data format. It determines how Splunk splits the text into events and which fields it extracts | `WinEventLog:Security`, `suricata` |
| **host** | The device on which the event originated | `web-server-01` |
| **_time** | Timestamp of the event | |
| **_raw** | The original event text. Check it when a field value looks wrong | |

**Windows logs are not always under the same sourcetype.** The examples here use BOTSv1, which was built with version 4.8.3 of the Splunk Add-on for Microsoft Windows and has `sourcetype=WinEventLog:Security`. Splunk's current detections match on the **source** instead, and expect XML logs too. If a search returns nothing, try:

```spl
(source="WinEventLog:Security" OR source="XmlWinEventLog:Security")
```

## Default Time Range

The Search & Reporting app starts with **Last 24 hours**, unless an administrator chose something else. Search older data with it and you get zero results and no warning, so set the time window first. For an old dataset, put it in the search itself: `index=botsv1 earliest=0`.

## Core SPL (Search Processing Language)

SPL works as a **pipeline**: a search selects events, and each `|` passes the result to the next command. The queries are written for the public BOTSv1 dataset:

Available sourcetypes, with event count and earliest event:

```spl
index=botsv1 | stats count min(_time) AS first BY sourcetype | convert ctime(first)
```

Sample of raw events, to check the available fields:

```spl
index=botsv1 sourcetype=WinEventLog:Security | head 5
```

Event volume per hour:

```spl
index=botsv1 sourcetype=WinEventLog:Security | timechart span=1h count
```

External sources of IPS alerts, by number of alerts and distinct signatures:

```spl
index=botsv1 sourcetype=suricata event_type=alert NOT src_ip=10.0.0.0/8 NOT src_ip=172.16.0.0/12 NOT src_ip=192.168.0.0/16
| stats count dc(alert.signature) AS signatures BY src_ip | sort -count
```

Web directory enumeration: clients with many 404 responses:

```spl
index=botsv1 sourcetype=iis
| stats count(eval(sc_status=404)) AS missing count AS total BY c_ip | where missing > 100 | sort -missing
```

Most frequent POST targets of one client:

```spl
index=botsv1 sourcetype=iis c_ip=<IP> cs_method=POST
| top limit=5 cs_uri_stem
```

## Threshold-Based Detection

The last three queries follow the same pattern, which applies to most log sources:

1. **Filter** the relevant events by index, sourcetype and event type
2. **Aggregate** them by an entity, such as source address, account or host
3. **Compare** the count with a threshold, and return the entities above it

Derive the threshold from a baseline of your own environment, measured over several normal weeks.

### Normal vs Suspicious

| Metric | Normal | Suspicious |
|--------|--------|------------|
| Security events per hour | Follows working hours | Sharp peak outside working hours, or a sudden drop to zero |
| Failed logons per source | A few, from mistyped passwords | Hundreds within minutes, or one per account across many accounts |
| HTTP 404 responses per client | Occasional, from broken links | Thousands, with paths in the order of a wordlist |
| New services per host | Around updates and software rollouts | Outside a change window, with a random name |

**Limitation:** activity below the threshold is missed, for example one password attempt per hour. Add rules for events that should **never** occur, such as an interactive logon of a service account. [[Windows Event IDs & Attack Patterns]] lists the relevant events.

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
- Based on: TryHackMe, [*The Blue Team Perspective*](https://tryhackme.com/room/theblueteamperspective)
- [Splunk: Select time ranges to apply to your search](https://help.splunk.com/en/splunk-enterprise/search/search-manual/10.9/specify-time-ranges/select-time-ranges-to-apply-to-your-search)

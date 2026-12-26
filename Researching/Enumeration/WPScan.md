---
title: "WPScan"
created: 2026-03-11
updated: 2026-12-25
type: tool
tags: [enumeration, linux, recon, tool]
---

WPScan is a security scanner for WordPress sites. It covers:

- **Components:** the versions of the core, plugins and themes, compared with the WPScan vulnerability database. Most WordPress vulnerabilities are in plugins and themes, not in the core
- **Exposed files:** copies of `wp-config.php`, database exports, debug logs, `readme.html`, open directory listings
- **Risky features:** XML-RPC and open user registration
- **Accounts:** username enumeration, followed by a password attack against the accounts found

## Useful Commands

```bash
wpscan --update                                             # update the local database
wpscan --url http://TARGET --enumerate vp,vt,u              # vulnerable plugins, themes, users
wpscan --url http://TARGET --enumerate ap --plugins-detection aggressive
wpscan --url http://TARGET --stealthy                       # passive, random User-Agent
```

### The API Token

**Without an API token WPScan shows no vulnerability data.** It still reports versions, but not which of them are vulnerable. A free account gives 25 API requests per day, and a scan uses one for WordPress plus one for each plugin and theme found.

```bash
wpscan --url http://TARGET --enumerate vp --api-token TOKEN
export WPSCAN_API_TOKEN=TOKEN      # keeps it out of each command
```

## Enumeration Options

Passed to `--enumerate` (`-e`), separated by commas:

| Option | Enumerates |
| --- | --- |
| `vp` / `p` / `ap` | Vulnerable / popular / all plugins |
| `vt` / `t` / `at` | Vulnerable / popular / all themes |
| `u` | Usernames, by user ID (default 1 to 10, e.g. `u1-50`) |
| `cb` | `wp-config.php` backups |
| `dbe` | Database exports |
| `bf` | Backup folders |
| `tt` | TimThumb files |
| `m` | Media IDs |

`--enumerate` alone runs `vp,vt,tt,cb,dbe,bf,u,m`.

## Detection Modes

Set for everything with `--detection-mode`, or only for plugins with `--plugins-detection`:

| Mode | Behaviour |
| --- | --- |
| `passive` | Reads only what normal pages reveal. Quiet, but misses plugins that leave no trace there |
| `aggressive` | Requests known locations directly. Finds more, with many more requests |
| `mixed` | Both. The default |

## Password Attack

```bash
wpscan --url http://TARGET --passwords WORDLIST --usernames USERNAME
```

- Without `--usernames` WPScan enumerates users first and attacks those
- It picks `wp-login` or XML-RPC by itself. Force one with `--password-attack wp-login`
- `xmlrpc-multicall` tries hundreds of passwords per request, but works only on WordPress before 4.4

## Related Notes

- [[Nikto]]
- [[Hydra]]
- [[Wappalyzer]] — tells you whether a site runs WordPress

## References

- [wpscanteam/wpscan: README](https://github.com/wpscanteam/wpscan)
- Based on: TryHackMe, [*Web Enumeration*](https://tryhackme.com/room/webenumerationv2)

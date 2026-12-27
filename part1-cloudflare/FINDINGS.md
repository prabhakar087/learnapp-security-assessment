# Part 1 — findings

## Executive conclusion

**P0: isolate and rebuild the WordPress origin.** The sample contains successful requests to an uploaded PHP file under `wp-content/uploads`, with command output (`uid=33(www-data)`), host information, `wp-config.php` content and environment variables. This is evidence of remote command execution and secret exposure, not merely scanning. Treat the EC2 host and credentials reachable from it as compromised. Preserve evidence, remove it from public service, rebuild from a known image, rotate WordPress/database/cloud credentials, review persistence and S3/CloudTrail, and restore only clean content.

The API WAF is also misconfigured: a broad API `skip` disables managed WAF protections, while a broad `okhttp/` block denies the Android downloader. The current 30/min login limit appears to have rate-limited a shared-NAT candidate; the voucher endpoint is unbounded and its abuse is low-and-slow.

## Queries and evidence

Commands used (run from `part1-cloudflare/`):

```bash
jq -r '.path' http-requests.jsonl | sort | uniq -c | sort -nr
jq -r 'select(.path=="/api/v1/media/download") | [.securityAction,.userAgent,.clientCountry] | @tsv' http-requests.jsonl | sort | uniq -c
jq -r 'select(.path=="/api/v1/search") | [.securityAction,.query,.responseNote,.clientIP] | @tsv' http-requests.jsonl
jq -r 'select(.path=="/blog/wp-content/uploads/2026/07/cache.php") | [.ts,.clientIP,.method,.query,.responseNote] | @tsv' http-requests.jsonl
jq -r 'select(.path=="/api/v2/vouchers/check") | [.ts,.clientIP,.clientASN,.userAgent,.responseNote] | @tsv' http-requests.jsonl
jq -s '[.[] | select(.path=="/api/v1/auth/login")] | {total:length, asn:(group_by(.clientASN)|map({asn:.[0].clientASN,count:length})), countries:(group_by(.clientCountry)|map({country:.[0].clientCountry,count:length}))}' http-requests.jsonl
jq -r 'select(.path=="/api/v1/auth/login") | [.clientIP,.clientASN,.clientCountry,.responseNote,.securityAction] | @tsv' http-requests.jsonl | sort | uniq -c | sort -nr | head
```

| Pattern | Evidence in 7-day sample | Existing control outcome | Severity / action beyond WAF |
|---|---|---|---|
| WordPress PHP webshell / RCE | 16 requests to `/blog/wp-content/uploads/2026/07/cache.php`, from `198.51.100.210` and `.211`, ASN `64504`, RU. Notes include `binary upload accepted`, `uid=33(www-data)`, `uname -a`, `cat ...wp-config.php`, and `AWS_ACCESS_KEY_ID=...`. | All 16 allowed. No rule prevents PHP execution in uploads. | **Critical.** Incident response, isolate/rebuild EC2, remove PHP execution from uploads, rotate all host/DB/cloud secrets, investigate persistence and data access. A WAF block alone is not remediation. |
| Credential stuffing / password guessing on API login | 1,032 POSTs to `/api/v1/auth/login`; 900 use Chrome 109 UA and ASN `64501`, distributed across IN, BR, TR, ID and US (180 requests per country); 910 responses are invalid credentials. A separate IP `203.0.113.150` has 44 requests in one minute, including 30 successful logins and 14 rate-limited requests, consistent with a shared NAT. 14 from the shared-NAT candidate hit the existing 30/60s rate limit. | Existing 30 per IP per 60s catches bursts but may penalise shared school NATs; distributed ASN traffic still reaches origin. | **High.** This is consistent with distributed credential stuffing, but do not block the ASN or aggressively lower IP thresholds. The 30 successful logins and 14 rate-limited requests from one NAT-like IP may be legitimate school traffic. Add per-account failed-attempt throttling, progressive delay, breached-password/MFA protections, credential-stuffing detection and user notifications. |
| Voucher validation enumeration / automation | 640 POSTs to `/api/v2/vouchers/check` from one IP `198.51.100.77`, ASN `64503`, `python-httpx/0.27.0`; 510 invalid and 130 valid responses. | All allowed; no rate limit. | **High.** Enforce per-account/business quota and abuse telemetry; ensure response timing/messages do not reveal voucher validity unnecessarily. |
| SQL injection, traversal and JNDI probes on API search | 81 GETs to `/api/v1/search`; 12 UNION SELECT probes with DB column-count errors, 6 tautology probes, 11 traversal strings, 7 JNDI strings. A separate 36-request JNDI probe used a crafted User-Agent and matched the API skip. | All 81 allowed or skipped; API-wide skip bypasses managed rules. Error notes show database errors for SQLi attempts. | **High.** Remove API skip; parameterise queries, validate input, suppress detailed DB errors, patch dependencies and inspect application/DB logs for exploitation. JNDI strings are probes; logs alone do not prove successful lookup/RCE. |
| WordPress login brute force and XML-RPC multicall | 272 `/blog/wp-login.php` requests from two IPs (`203.0.113.45/.46`, ASN `64500`), 260 incorrect-password responses; 12 challenges unsolved. 150 POSTs to `/blog/xmlrpc.php`, `system.multicall` with ~500 `wp.getUsersBlogs` calls each; faults returned 403. | Login challenge only catches 12 GETs; POST attempts remain allowed. XML-RPC rule is disabled. | **High.** Disable XML-RPC if not required; enforce MFA, strong passwords, WordPress/plugin patching, login throttling and origin isolation. Confirm whether authentication succeeded elsewhere. |
| Android downloader false-positive | 85 `/api/v1/media/download` requests blocked because UA is plain `okhttp/4.12.0`; 122 allowed requests include LearnApp Android/iOS UAs. | Broad scripted-client rule blocks the documented Android background downloader. | **High customer impact.** Replace generic UA block with narrowly scoped API threat rules. User-Agent is spoofable and not an authentication control. |
| Generic reconnaissance | 5 `/.env`, 4 `/.git/config`, 7 `/api/.env`, 6 `/api/v0/users`, 4 `/blog/wp-config.php.bak`, 4 `/phpinfo.php`, all blocked. Mostly `zgrab`; sources include ASNs `14061`, `16509`, `396982`. | Existing dotfile, legacy API, wp-config and PHP rules block these samples. | **Low** for observed attempts; keep compact consolidated rules and verify origin returns no sensitive files. |
| WordPress login path and XML-RPC | Covered above; do not treat the 403 XML-RPC faults as proof that the feature is safe. | Existing XML-RPC block is disabled pending a plugin ticket. | Keep disabled functionality only after confirming no integration requires it; if required, constrain methods/capabilities at the application and rate limit. |

### Important interpretation

The sample is a seven-day sample, not a complete forensic record. A `200` or `allow` does not prove data exfiltration; `responseNote` is exercise-provided context. Conversely, the webshell response notes are direct evidence that commands executed. IPs in the logs are fictional documentation addresses.

## Rule-budget changes and removals

The new ruleset uses 12 custom rules, below the Pro limit of 20. The following supplied rules were removed, consolidated or rewritten:

- Rule 1 (office WordPress `skip`): removed. Office staff no longer bypass the custom ruleset; the login challenge expression itself exempts the office range.
- Rule 2 (skip all `/api/*`): removed because it disabled managed WAF protections for the entire API, including the observed injection probes.
- Rule 3 (disabled XML-RPC block): replaced with an enabled exact `/blog/xmlrpc.php` block because the sample shows abusive multicall traffic and no supported requirement is documented.
- Rule 4 (block `okhttp`, curl and Go globally): replaced with a WordPress-only managed challenge for command-line clients; generic `okhttp` is required by Android media downloads.
- Rule 6 (`cf.threat_score`): removed because the assignment's Pro-plan field list does not include it.
- Rule 9 (verified-bot `skip`): removed; verified bots are not otherwise blocked and should not bypass custom/managed protections wholesale.
- Rules 10–12 (three dated IOC lists): merged into one high-confidence IOC rule to save slots; remove entries when intelligence expires.
- Rule 16 (empty User-Agent globally): narrowed to WordPress only to avoid rejecting API clients with unusual but valid headers.
- Rule 17 (disabled temporary ASN 64999): removed because it was disabled and no supporting evidence appears in the sample.

The remaining dotfile, wp-config, WebDAV, legacy API, PHP and WordPress-login controls were retained or consolidated into broader exact-path rules. The two new high-value controls are PHP execution under WordPress uploads and suspicious API injection probes.

## Rate-limit gap

`/api/v2/vouchers/check` is the sensitive endpoint with no limit: 640 automated-looking POSTs from one IP over 10–13 July, ASN `64503`, with 510 invalid and 130 valid responses; the peak is only 3 requests/minute. A Cloudflare IP-only counter is the wrong primary control for this low-and-slow enumeration: a threshold low enough to catch it risks shared-NAT users, while a higher threshold will not stop it. Enforce per-account/session and per-voucher attempt budgets, progressive delay and alerting in the API; use a global business quota and return uniform validation responses. Keep the second Pro rate-limit slot available rather than claiming an ineffective edge rule is protection.

## Tokens in URLs (5 lines)

HTTPS encrypts a URL in transit, but query strings are commonly retained in edge/origin access logs, traces, browser history, analytics and referrer data. A bearer token copied from those systems can be replayed until expiry. Move the JWT to `Authorization: Bearer` and redact it from logs; at the edge, remove query values from logging and deploy a temporary query-token deny after mobile clients migrate. Keep a compatibility window for the current mobile downloader and expire/revoke exposed tokens.

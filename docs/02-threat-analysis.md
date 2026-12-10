# 2. Threat & Detection Analysis of the Sample Logs

Manual analysis done *before* writing rules. It is the specification for the
detection logic; `tests/integration/test_sample_logs.py` is its executable form
(every row below is asserted — both what must fire and what must not).

## 2.1 Summary table

| # | Finding | Evidence | Severity | Confidence | Correlation |
|---|---------|----------|----------|------------|-------------|
| 1 | **Account compromise via brute force (SSH)** | auth.log L1–L4: 4× `Failed password for admin from 10.0.0.50` in 4 s; L5 `Accepted password for admin` 1 s later | **Critical** | High | Same IP, *same seconds* as #2 → one actor, two channels |
| 2 | **Account compromise via brute force (web)** | web L3–L6: 4× `POST /login 401`; L7 `POST /login 200` (3842 B – a real page, not an error) | **Critical** | High | Mirrors #1 second-for-second (10:00:03–07) |
| 3 | Password login to privileged shared account | auth L5: `Accepted password for admin` | Medium | Medium | Part of incident #1/#2; policy issue regardless of attack |
| 4 | **SSH username enumeration / spraying** | auth L6–L8: `invalid user` test, root, ubuntu from 203.0.113.5 within 2 s | Medium | High | Same IP as #5/#6, same seconds (10:00:09–11) |
| 5 | Admin-area forced browsing | web L9–L11: `/admin`, `/admin/`, `/admin/config` → 403 | Medium | Medium | 203.0.113.5 — web + SSH simultaneously ⇒ multi-vector |
| 6 | **Directory traversal** | web L12: `/admin/../../../etc/passwd` → 400 | High (attempt) | High | Escalation of #5 by same IP 1 s later; 400 suggests blocked |
| 7 | **SQL injection** | web L14: `' UNION SELECT * FROM users--`; L16: `1; DROP TABLE users--` from 10.0.0.88 — both **200** | High | High (intent) / Low (success) | Standalone; 200 + identical 54 B body → probably generic response, *verify DB logs* |
| 8 | (False-positive trap) `O'Brien` search | web L15, 192.168.1.14 | — | — | Must **not** fire; a single quote is not SQLi |
| 9 | **Reconnaissance / vulnerability scan** | web L18–L24: 172.16.0.20 hits `/`, `/admin`, `/phpmyadmin`, `/wp-admin`, `/administrator`, `/.env`, `/config.php` in ~1 s | Medium | High | Tool-driven (7 req/s, wordlist paths); no auth activity from this IP |
| 10 | Sensitive file probe | web L23–L24: `/.env`, `/config.php` → 404 | Medium | High | Part of #9 |
| 11 | **Rate-limit violation / automated API abuse** | web L28–L32: 5× `POST /api/users` in 2 s from 10.0.0.99; 4× **200**, then **429** | Medium | High | Standalone actor; 4 requests *succeeded* before throttling — possibly 4 accounts created |
| 12 | **Privilege abuse: credential store read** | auth L9: `sudo: johndoe … COMMAND=/bin/cat /etc/shadow` | High | Medium | **No login for johndoe in the log window** → session predates log or came via another path; cannot link by IP (sudo has none) |
| 13 | (Benign trap) deploy automation | auth L10–L11: publickey login from 192.168.1.100, `sudo systemctl restart nginx` | — | — | Must **not** fire; key-based, internal, expected command |
| 14 | Anomalous `Connection closed … [preauth]` on the *accepted* port | auth L12: 10.0.0.50 port 52345 `[preauth]` at 10:00:25 — port 52345 authenticated at 10:00:07 | Info | Low | Inconsistent with L5 (a session can't be preauth after accept). Log tampering, PID reuse, or synthetic data — flagged for analyst, not automated |
| 15 | Data-quality: malformed entry | web L26: `[MALFORMED ENTRY - system restart` | Info | High | A web-server restart at ~10:00:21, mid-attack window — worth noting in the timeline |

**Credential stuffing:** *not* present. Stuffing = many *different* usernames with leaked
passwords, typically low attempts per account across many IPs. The sample shows the opposite
patterns: #1/#2 is one account guessed repeatedly (brute force); #4 is a few usernames from
one IP (enumeration/spraying). The rule set separates these on purpose (count vs. distinct-count).

## 2.2 Correlated attack chains

```
10.0.0.50   10:00:03 ── SSH brute force admin ──┐
            10:00:03 ── Web brute force /login ─┤ same seconds, same IP
            10:00:07 ── SSH Accepted (admin) ───┤  ⇒ CRITICAL: account takeover,
            10:00:07 ── Web /login 200 ─────────┘     both channels compromised
            10:00:25 ── odd [preauth] close on accepted port (manual follow-up)

203.0.113.5 10:00:09 ── /admin 403 + SSH invalid user 'test'   ┐ simultaneous web & SSH
            10:00:10 ── /admin/ 403 + SSH 'root'               │ ⇒ HIGH: multi-vector
            10:00:11 ── /admin/config 403 + SSH 'ubuntu'       │   recon → exploitation
            10:00:12 ── /admin/../../../etc/passwd 400         ┘   attempt (blocked)

172.16.0.20 10:00:18–19  wordlist scan (admin panels, .env, config.php)  ⇒ MEDIUM recon
10.0.0.99   10:00:23–24  POST /api/users ×5, 4 accepted, then 429         ⇒ MEDIUM abuse
10.0.0.88   10:00:14–16  UNION SELECT, DROP TABLE (200)                   ⇒ HIGH (verify)
johndoe     10:00:15     sudo cat /etc/shadow (no visible login)           ⇒ HIGH (verify)
```

### Reasoning notes

- **Why #1/#2 is one incident, not two:** identical source, identical timestamps, identical
  cadence. Either one tool attacks both services, or the web login is backed by the same
  credential store (PAM/LDAP). Either way the *account* `admin` is compromised on both — the
  response (disable account, rotate, kill sessions) is the same, so one incident is the
  correct unit of work for a responder.
- **Severity vs. confidence are separate axes.** SQLi (#7) is high *severity* (impact if it
  worked) but we have low confidence it *succeeded*: 54 B is the same size as a 401 error body.
  The tool reports `status: 200` in the finding so the analyst can make that call.
- **What the tool deliberately does not do automatically:** #14 (port reuse anomaly) and the
  "sudo without login" part of #12 need context the logs don't have; automating them on a
  25-second sample would be overfitting. They are documented here as analyst follow-ups and
  as candidate rules in the roadmap.
- **Internal IPs.** 10.0.0.0/8 and 172.16.0.0/12 are private: attackers are already inside or
  coming through a proxy/NAT. That *raises* concern (lateral movement / compromised host) and
  means IP-based blocking alone is not a sufficient response.

## 2.3 Mapping to rules

| Finding | Rule(s) | Primitive |
|---------|---------|-----------|
| #1 | AUTH-001, AUTH-003 | threshold, sequence |
| #2 | WEB-001, WEB-002 | threshold, sequence |
| #3 | AUTH-004 | signature (match-only) |
| #4 | AUTH-002 (+AUTH-001) | threshold (distinct `user`) |
| #5 | WEB-006 | threshold (distinct `path`) |
| #6 | WEB-004 | signature (decoded target) |
| #7 | WEB-003 | signature (6 SQLi patterns; no bare-quote rule) |
| #9/#10 | WEB-006, WEB-005 | threshold, signature |
| #11 | WEB-007, WEB-008 | signature, threshold (`[src_ip, path]`) |
| #12 | PRIV-001 | signature on `command` |
| #15 | data-quality section | parser |

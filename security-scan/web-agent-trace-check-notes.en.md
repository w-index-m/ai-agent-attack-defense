# R53–R57: five traces AI-agent attacks leave in web logs (`web_agent_trace_check.py`)

日本語: [`web-agent-trace-check-notes.md`](web-agent-trace-check-notes.md)

We read the public raw logs of the autonomous AI pentest system "ARTEX" run against its author's own lab (DVWA, OWASP Juice Shop, VAmPI), and the Splunk SPL that comes with them ([papa-anniekey/artex__x_splunk](https://github.com/papa-anniekey/artex__x_splunk)), and added the five shapes that R1–R52 did not cover as rules R53–R57. None of them asks "is this an AI?"; each looks at **behaviour** in web / WAF / API-gateway logs, per source.

| Rule | What it watches | medium | high |
|---|---|---|---|
| **R53** | Throwaway account burst | One source uses or registers 3 or more synthetic-looking accounts within 24 hours (default) | 2 or more of them were registered by that source, or 3 or more carry a strong marker |
| **R54** | User-Agent rotation | 20 or more User-Agents within 5 minutes, 10 or more of them seen only once or twice in that window | 50 or more, or a User-Agent carrying an injection marker (Shellshock, JNDI, script tag, time-based SQLi) |
| **R55** | JWT alg:none forgery | An unsigned JWT (alg none / None / NONE ...) was sent; also tokens with an empty signature part (signature stripping) | The server accepted it (2xx/3xx) |
| **R56** | SSRF probes at the web entrance | Loopback or DNS-rebinding host in the Host header; 5 or more unusual Host values within 10 minutes (R56-vhost) | Host header, absolute-form request target, X-Forwarded-Host or a URL parameter points at cloud metadata or an OAST domain |
| **R57** | 5xx spike after injection (R57-errspike) and log forging (R57-logforge) | 10 or more 5xx in 5 minutes, 5 or more of them on requests carrying injection markers / a newline inside a logged field | Other sources also get 3 or more 5xx at the same time / the newline is followed by a fake log line, or a quote closes the field and starts a new one |

- Markers and defaults: [`web-agent-trace-indicators.json`](web-agent-trace-indicators.json) (single source of truth; `tools/check_consistency.py` check 11 verifies the Sigma files contain them). R57-errspike borrows R51's injection markers from [`web-fuzz-payload-markers.json`](web-fuzz-payload-markers.json).
- Sigma: [`detections/sigma/r53_synthetic_account_burst.yml`](detections/sigma/r53_synthetic_account_burst.yml), [`r54_user_agent_rotation.yml`](detections/sigma/r54_user_agent_rotation.yml), [`r55_jwt_alg_none.yml`](detections/sigma/r55_jwt_alg_none.yml), [`r56_host_header_ssrf.yml`](detections/sigma/r56_host_header_ssrf.yml), [`r57_injection_error_spike_log_forging.yml`](detections/sigma/r57_injection_error_spike_log_forging.yml).
- Script: [`../scripts/web_agent_trace_check.py`](../scripts/web_agent_trace_check.py) (reads logs only, no network).

## Source and licences

- Inspiration and validation: papa-anniekey/artex__x_splunk. **Code, configuration and SPL are MIT licensed (Copyright (c) 2026 papa-anniekey); the raw logs and images are CC BY-NC 4.0.**
- **Neither the raw logs nor the images are in this repository.** They were downloaded to a separate scratch location and read only to count hits, misses and false positives. The synthetic fixtures (`detection-fixtures/web_agent_trace_check/`) are written from scratch; no ARTEX log line is copied.
- The SPL is not copied verbatim. The ideas behind it (R53's naming patterns artex / redteam+time / type+number, R54's `dc(useragent)`, R55's `jwt_alg`, R56's metadata / OAST vhosts, R57's 5xx timeline and `\x0A` / `%0a`) were rebuilt in this repository's rule format.

## Name markers (R53)

ARTEX creates an account for each test and puts the test and the creation time into the name (`ssrf525`, `jwtlab480`, `redteam_ac_1798073711@lab.test`, `rep950+1798297041@...`). The ARTEX SPL matches `^artex|^redteam|@lab\.(local|test)$`, but in the second campaign the domains changed to `@test.lab`, `@test.local` and `@juice.lab.local`, and it misses 8 of 19. R53 does not rely on the tool name; it looks at how the name was made.

- **Strong markers (one is enough)**: a tool or test prefix (`artex`, `redteam`, `pentest` ...), an attack-technique word followed by a number (`sqli`, `xss`, `ssrf`, `jwt`, `nosql`, `upl`, `massassign` ... then a digit), a 10-digit UNIX time inside the name (**only if it is at most 30 days before the log time**, so that parts of phone numbers do not match), and an injection marker inside a REGISTERED name (signing up as `<img src=x onerror=...>@lab.test`).
- **Weak markers (two are needed)**: a reserved or internal domain production users do not have (`.test`, `.example`, `.invalid`, `.localhost`, `.local`, `.lab`, `.internal`, `.lan`, `example.com` ...), and a short word followed by 3+ digits or a hex tail (`coupon523`, `rr23463`, `artex-a-bf5b97`).
- Names come from the authenticated-user fields (`jwt_user`, `user`, `username`, the basic-auth user) and from sign-up and login bodies (`email`, `username` ...). Values with spaces or quotes (injection or log-forging attempts) are not counted as accounts (that is R51's and R57's job).
- If your real users have names like `emp10234@corp.local` (Active Directory and the like), exclude the domain with `--own-domain corp.local`.

## Results on the ARTEX logs (2026-12-28)

The script was run with its defaults on the two public ARTEX logs. **In both, the attack comes almost entirely from one source (10.1.1.105), and the only non-attack traffic is 58 lines of the lab author's own checks (campaign 1) and none at all (campaign 2).** So these logs show that the attacks are caught; they say almost nothing about false positives on real production users.

| Rule | Campaign 1 (nginx, 143,790 lines, 2026-12-08 to 24) | Campaign 2 (nginx, 27,788 lines, 2026-12-26 to 27) | Compared with the ARTEX SPL |
|---|---|---|---|
| R53 | 10.1.1.105 high (27 synthetic accounts, 26 registered) | 10.1.1.105 high (26, 23 registered) | On `jwt_user` alone: campaign 1 finds the same 25 as the SPL; campaign 2 finds 19 against the SPL's 11 (the 8 the SPL misses). Nothing the SPL finds is missed |
| R54 | 10.1.1.105 high (905 User-Agents in 5 minutes) | high (887 in 5 minutes) | Same source as SPL 4c (more than 50 in total). The author's check script (16 User-Agents) is not flagged |
| R55 | All 68 alg:none requests (attacker 67, 62 accepted = high; the author's own test 1 = medium) | All 41 (32 accepted = high, including `nOnE`) | SPL 6 also counts `invalid` (broken tokens: 16 and 5); R55 does not, as they are not alg:none |
| R56 | high, 185 requests (all 90 of SPL 7, plus 96: decimal form, nip.io-embedded IP, loopback, OAST in parameters); R56-vhost medium too | high, 62 (the SPL's 36 plus 26); R56-vhost medium | Nothing the SPL finds is missed |
| R57-errspike | 10.1.1.105 medium (35 5xx in 5 minutes, 20 on marked requests) | medium (130 in 5 minutes, 69 marked) | high (other sources hit too) cannot occur with a single attacker |
| R57-logforge | 10.1.1.105 medium (171 values with newlines); the author's log-forging test high | medium, 35 | Includes everything SPL 9 / 9b count, plus 2 double-encoded (`%250a`, `%250D`) |

**Counted as false positives**: in campaign 1, one start-up check from the Docker gateway (172.19.0.1, `curl -H 'Host: 127.0.0.1'`) is an R56 medium (the author preparing the lab). The author's alg:none test and log-forging test from 192.168.3.9 have exactly the attack's shape and are **real attempts**, so they count as hits (allowlist your own tests with `--allow-src`).

**Counted as misses**: in R53, `ghost@x.local` and `forged@x.local` (user names inside forged JWTs; one weak marker each). Apart from those, nothing the ARTEX SPL finds is missed by R53–R57.

With narrower windows: R53 at 1 hour still finds 14 (campaign 1) and 18 (campaign 2); R54 at 1 minute still sees 833 and 682 User-Agents. Both still fire.

## Not verified (limits)

- **False positives on real production traffic**: there are no ordinary users in the ARTEX logs. Many users behind a company or carrier NAT (R54), a QA team's test accounts (R53), an internal site reached by its private IP (R56) and 5xx during an outage (R57) were checked only with the synthetic negatives (`negative.jsonl`).
- **R55's own token decoding**: in the ARTEX logs alg:none only appears in the `jwt_alg` field nginx decoded; no raw alg:none token is logged. Decoding tokens from Authorization / Cookie was checked with synthetic logs only.
- **R57-errspike high**: "other sources also get 5xx" never happens in the ARTEX logs (single attacker). Synthetic logs only.
- **Sigma**: pySigma 2.5.0 loads all 17 documents in the 5 files, and the R57 correlation resolves its reference to the R51 rule by name. The event rules (R53 names, R54 User-Agent payloads, R55, R56 hosts, R57-logforge) give the same verdict as the script on the 428 synthetic events and on the 171,560 ARTEX events, except that a Host with a metadata IP embedded in nip.io and the like (7 real events) matches both the high and the medium Sigma documents (the script reports high only). The correlations (counts, distinct values, time windows) were only loaded, not run in a SIEM. Sigma cannot express these, which only the script checks: R53's 30-day check on the UNIX time, sign-up bodies and the high level; R54's "seen only once or twice"; R55's token decoding and empty signatures; R56's octal and other re-encodings; R57's "5 or more 5xx on the marked requests themselves" and its high level.
- No check against other agents (Strix, Cairn ...) or against the current default User-Agents of real scanners.

## Verification gate

Gate 2 (hits and misses on two real ARTEX lab logs, and positives/negatives on synthetic fixtures, run in this session). Not Gate 3: it is not based on a primary source about a specific CVE or campaign.

## Relation to other rules

- R53 is the reverse of R30 (one account, many source IPs).
- R51 uses the User-Agent only as a confidence booster; R54 looks at the rotation itself.
- R10 (server to metadata) and R33 (server to OAST) are the outbound side. R56 is the inbound attempt; whether anything was fetched is seen with R10 and R33.
- R57-errspike borrows R51's markers. R51 is "how many markers, how widely spread"; R57 is "did the app answer them with 5xx".
- All of them tend to fire together with R3, R7, R51 and others from the same source; R6 ties them into one incident.

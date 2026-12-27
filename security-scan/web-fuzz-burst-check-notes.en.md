# R51: Web vulnerability scanner fuzzing burst (`web_fuzz_burst_check.py`)

日本語: [web-fuzz-burst-check-notes.md](web-fuzz-burst-check-notes.md)

These are **detection-only** notes. They do not explain how to use a scanner or how to build a payload that works.
Use this only on logs of sites you own or are authorized to test.

## What it looks for

Web vulnerability scanners such as Wapiti, sqlmap, Nikto and Nuclei (and AI pentest agents that drive them) send
injection test values from one source to many parameters and endpoints in a short time. In the target's web/WAF log:

- One request at a time, they look like a user who typed `'` or `../` into a search box.
- Taken together, they show **20 or more in a minute**, across **5 or more path+parameter targets**, with **several kinds of marker**. People don't do that.

R51 looks at that cluster. A single request never fires it.

| Default | Meaning | Option |
|---|---|---|
| 60 s | Sliding window | `--window-seconds` (300 also catches scanners slowed down with a delay) |
| 20 | Requests with a marker in the window | `--min-requests` (lower it on quiet sites) |
| 5 | Distinct "path + parameter name" targets (spread) | `--min-targets` |
| 3 | Kinds of marker (one parameter tested deeply) | `--min-subsignatures` |

The condition is "count >= 20 and (targets >= 5 or kinds >= 3)". The "or" keeps the sqlmap shape, which tests
**one parameter** with boolean, time-based and UNION tests in turn.

## Markers (sub-signatures)

The list lives in one place, [`web-fuzz-payload-markers.json`](web-fuzz-payload-markers.json); the script and the Sigma rule follow it
(`tools/check_consistency.py` reports any drift). Each **parameter value is URL-decoded up to twice** before matching, case-insensitively
(decoding the whole query first would mix an encoded `%26` inside a value with the `&` separator).

| ID | Marker of | Example (shape only) |
|---|---|---|
| `sqli_union` | SQLi, UNION-based | `UNION ALL SELECT` |
| `sqli_boolean` | SQLi, boolean-based | `' OR 'a'='a`, `1 AND 1=1` |
| `sqli_time` | SQLi, time-based | `SLEEP(`, `BENCHMARK(`, `pg_sleep(`, `WAITFOR DELAY '` |
| `xss` | XSS | `<script`, `onerror=`, `alert(` |
| `traversal` | Path traversal | two or more `../`, `/etc/passwd`, `win.ini` (also matched on the path) |
| `cmdi` | OS command injection | `;whoami`, `` `id` ``, `$(id)` |

Left out on purpose, to keep false positives down:

- A separator followed by bare `id` (`|id`, `;id`): it cannot be told apart from ordinary lists such as `fields=name|id`.
  Only `` `id` `` and `$(id)` count (scanners usually send other markers too, so the burst is still seen).
- A single `../` (ordinary links like `/account/../home` exist).
- `javascript:` on its own (people search for "javascript: tutorial"). Only `javascript:alert` and the like count.

SSTI, XXE, SSRF, LDAP and NoSQL injection markers are not in the list yet (add them to the same file when needed).

## Scanner default User-Agents only boost confidence

Default User-Agents such as `sqlmap/`, `Nikto`, `Wapiti`, `Nuclei` and `feroxbuster` (lower-case substring, same JSON file)
**only raise the result from medium to high when the same source bursts in the same window**.

- Anyone can change the UA, and some scanners or versions send a browser-like value by default, so a missing UA proves nothing.
- A source with the UA but no burst is shown as `[R51-ua-only] info` and is not a hit (exit code 0). Read it together with R3 (admin-path 401/403/404), R7 and the rest.
- Never allowlist by UA: it is trivial to copy.

## Excluding authorized scanners

Exclude your own vulnerability scanners, monitoring and commissioned pentests with an **IP/CIDR allowlist** (as in R3).

```bash
python3 scripts/web_fuzz_burst_check.py --log-path access.log --allow-src 192.0.2.10 --allow-src 10.20.0.0/16
```

In Sigma, replace the placeholder (`192.0.2.250/32`, a documentation address) under `filter_authorized_scanner` / `src_ip|cidr`.

## How it relates to other rules

- **R3**: many 401/403/404 on admin paths, whatever the value. R51 looks at **what is in the values**, whatever the status code.
  Scanners like Nikto fire both; R6 ties them into one incident.
- **R13, R19, R29, R45–R50 and others**: the shape of one specific known exploit (CVE), **one request** at a time. R51 is generic fuzzing, tied to no CVE, and **never fires on one request**.
- **R7**: the scanner being **launched** (process on the attacker's host). R51 is seen on the **target's** web log.

## Possible false positives

- Your own or a contractor's authorized scans (allowlist them).
- Search boxes of security training sites or tech blogs, which get SQL examples as normal input. The count and spread conditions drop most of it; you may need higher thresholds.
- A WAF or proxy that replays blocked requests from one internal address (use the original client address).
- Automated QA repeating one test string in one field (as in the negative fixture: with no spread and only one kind of marker, it is not counted).

Status codes are not used to decide. A 200 does not mean a test succeeded, and many 5xx mean the application is throwing errors at the markers (they are shown).

## Sigma versus the script

[`detections/sigma/r51_web_scanner_fuzzing_burst.yml`](detections/sigma/r51_web_scanner_fuzzing_burst.yml) has four documents.

1. `r51_web_fuzz_payload_request` (informational): only **labels** a request that carries a marker, with one `selection_<ID>` per marker.
2. `r51_web_fuzz_burst` (medium): `event_count` correlation, 20 or more per source per minute.
3. `r51_scanner_default_user_agent` (informational): scanner default UA. **Never alerts on its own.**
4. `temporal` correlation (high): 2 and 3 from the same source within 2 minutes.

The Sigma correlation only counts; it lacks the script's spread condition (5 targets or 3 kinds). If your SIEM allows it,
tag each event with its selection name and an extracted parameter name (Splunk rex, an Elastic ingest pipeline) and add
`value_count(path+parameter) >= 5` or `value_count(selection) >= 3` in the same window.
On the fixtures, the count-only Sigma correlation flags the negative case "25 copies of the same XSS string in one field"; the script drops it.

The Sigma regular expressions expect **URL-decoded values** (Logstash urldecode, Splunk `urldecode()` and the like). Against raw
percent-encoded values, forms such as `%3Cscript` are missed. `request_body` needs a WAF or reverse proxy that records POST bodies.

## Verification gates

| Gate | Result |
|---|---|
| Gate 0 (does it react mechanically) | All four Sigma documents load in pySigma 2.5.0, including the chained correlation (a `temporal` that refers to a correlation). |
| Gate 1 (vulnerable/fixed pair) | Not applicable (a log detection rule, not a web-app flaw). |
| Gate 2 (positive/negative on synthetic data) | On three synthetic logs (positive JSON Lines 102 lines and combined 34 lines, negative 245 lines) the script finds the four positive sources (1 medium, 3 high) and nothing in the negative (allowlisted in-house scanner, 120 ordinary searches that resemble markers, UA only, a slow scan spread over 30 minutes, the same string repeated in one field). Wired into `run_detection_regression.py`. The regular expressions and UA list of each `selection_<ID>`, as parsed by pySigma, were also applied to all 381 events and **agreed with the script on every request** (that comparison script is not in the repository). |
| Gate 3 (primary sources) | Not applicable (a generic heuristic, not based on a specific campaign or CVE). |

Limits (claiming Gate 2 does not mean hiding them):

- No check against logs of a real scanner run on a real site. The markers come from general knowledge of the shapes scanners try,
  not from comparison with each scanner's current payload lists.
- The scanner default UA strings were not checked against each tool's current default in this sandbox. They only boost, so a miss leaves the medium result unchanged.
- Payloads in headers (User-Agent, Referer, Cookie) are not inspected.
- JSON/XML bodies are matched as a whole, not split into parameters (the target is one "path(body)").

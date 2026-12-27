# Known exploits against Movable Type (R49, R50)

日本語: [`movabletype-attack-check-notes.md`](movabletype-attack-check-notes.md)

The checker is the same [`scripts/cms_attack_check.py`](../scripts/cms_attack_check.py) as for WordPress and the others (R42–R50).
The list is [`cms-known-exploit-endpoints.json`](cms-known-exploit-endpoints.json) (entries whose `rule` is R49 or R50).
WordPress, Drupal, Joomla and Magento (R42–R48) are in [`cms-attack-check-notes.en.md`](cms-attack-check-notes.en.md).

## Why

Movable Type (Six Apart) is a Perl CMS that many Japanese sites run on their own servers. R42–R48 only covered CMSs
common abroad, so this adds Movable Type's known exploits. Numbering starts at R49 because the unmerged PR #370 uses R42–R48.

| Rule | Where it is attacked | CVE | Exploitation | CISA KEV |
|---|---|---|---|---|
| **R49** | XML-RPC API (`mt-xmlrpc.cgi`) | CVE-2021-20837 (main), CVE-2022-38078 | Seen from 2021-11 (JVN, Japan NPA, SANS ISC) | not listed |
| **R50** | Install wizard (`mt-wizard.cgi`) | CVE-2026-125615 | Seen by the vendor (when the fix shipped, 2026-12-01) | added 2026-12-23 |

Both are **unauthenticated OS command execution**. No attack steps or payloads are written here (fixture bodies say `REDACTED`).

## The idea

```
 attacker / scanner
   │
   ├─(1) look:   ask for mt-xmlrpc.cgi under /mt/, /cgi-bin/mt/, /blog/mt/ … one after another ──▶ R49-scan (mostly 404; a 200 is where MT is)
   │
   ├─(2) attack: POST …/mt-xmlrpc.cgi
   │              ├ body holds the internal function name mt.handler_to_coderef (only if the WAF records bodies) ──▶ R49 high
   │              └ body not visible (access log only) ─────────────────────────────────────────────▶ R49 medium
   │
   └─(3) new hole: …/mt-wizard.cgi (a file a running site does not use)
                  ├ POST ──────────────────────────────────────────────────────────────────────────▶ R50 high
                  └ GET etc. (a probe; a 200 means the file is still there) ──────────────────────▶ R50 medium
```

## The rules

### R49 XML-RPC API (CVE-2021-20837, CVE-2022-38078)

- **CVE-2021-20837** (JVN#41119755, CVSS 9.8): OS command injection in the XML-RPC API. Affects Movable Type 7 r.5004 / 6.8.4 /
  Premium 1.48 and earlier (and EOL versions from 4.0); fixed in 7 r.5005 / 6.8.5 / Premium 1.49 (the range was widened on
  2021-12-16 after the first fix was found incomplete). JVN reports exploitation; Japan's National Police Agency saw attacks
  placing suspicious files in public directories from 2021-11-18 (the same alert covers PowerCMS's XML-RPC flaw CVE-2021-20850).
- The requests SANS ISC saw asked for `mt-xmlrpc.cgi` under five directories (`/mt/`, `/cgi_bin/mt/`, `/cgi/mt/`, `/jp/mt/`,
  `/blog/mt/`), put **`mt.handler_to_coderef`** in the XML-RPC methodName and passed a command in a base64 value that wrote a PHP backdoor.
- `mt.handler_to_coderef` is an **internal Movable Type function name**, used inside `MT::Component`, `MT::Callback` and others in the
  public source (checked with GitHub code search). It is not one of the published methods blog editors send
  (`metaWeblog.*`, `blogger.*`, `mt.getCategoryList` and so on).
- **CVE-2022-38078** (JVN#57728859): a crafted POST to the same API runs a Perl script. 7 r.5202 / 6.8.6 / Premium 1.52 and earlier,
  fixed in 7 r.5301 / 6.8.7 / Premium 1.53. JVN reports no exploitation. No request marker is published, so it is covered only by the entry point (the POST).

| Shape | What is matched | Level |
|---|---|---|
| Body marker | `…/mt-xmlrpc.cgi` with `mt.handler_to_coderef` in the body (`request_body`) | high |
| Entry point | a POST to `…/mt-xmlrpc.cgi` (no body) | medium |
| Probing (R49-scan) | one source asking for `mt-xmlrpc.cgi` under **3 or more directories within 10 minutes** (default) | medium |

False positives: blog editors and services that publish over XML-RPC (exclude with `--allow-src`). If nothing uses it, JVN's
workaround of deleting `mt-xmlrpc.cgi` or removing its execute bit works best (`RestrictedPSGIApp xmlrpc` under PSGI).

### R50 install wizard (CVE-2026-125615)

- Vendor notice (2026-12-01): a crafted request to the install wizard `mt-wizard.cgi` runs arbitrary commands, and **attacks have
  already been seen**. CISA added it to KEV on 2026-12-23 as an unauthenticated remote OS command execution.
- Affected: 9.3.1 / 9.0.11 / 8.8.7 and earlier, Premium 9.3.1 / 9.0.11 / 2.19 and earlier, every EOL version from 3.3.
  Fixed: 9.3.2 / 9.0.12 / 8.8.8, Premium 9.3.2 / 9.0.12 / 2.20.
- The workaround is to **delete** `mt-wizard.cgi` (a 12-03 update says removing the execute bit may not be enough on some servers).
- The vendor tells administrators to look for suspicious requests to `mt-wizard.cgi` in the access log but **publishes no request
  marker**. So R50 looks at any request to the file on a running site. The wizard is only used at first install (upgrades go through
  `mt-upgrade.cgi`), so normally nothing asks for it.

| Shape | Level | Reading the response |
|---|---|---|
| POST to `…/mt-wizard.cgi` | high | 200 means it got through; investigate |
| any other request (GET etc.) | medium | 200 means the file is still there (delete it or update); 404 means it is gone |

False positives: a fresh install in progress, from the installer's address (exclude with `--allow-src`).

## Left out

- **Data API CVE-2026-144980 (KEV 2026-12-23) and CVE-2026-139968**: the vendor has seen attacks and says to check `mt-data-api.cgi`
  for suspicious requests, but has not published which endpoints or what requests. The Data API is called in normal use, so the URL alone
  cannot be counted. To be added once a marker is published.
- **CVE-2026-154040 (SQL) and CVE-2026-150519 (text injected into the password-reset mail)**: no exploitation reported and no request marker.
- **PowerCMS CVE-2021-20850**: in the same NPA alert as R49, but the endpoint and marker were not checked against a primary source.
  If PowerCMS uses `mt-xmlrpc.cgi`, R49 already shows it (unverified).

## Verification

| Item | Result |
|---|---|
| Primary sources | R49: JVN#41119755, JVN#57728859, the NPA alert (2021-12-17), SANS ISC's observation. R50: vendor notice (2026-12-01), the CISA KEV catalog (cisagov/kev-data, version 2026.12.23, downloaded and checked). The same version confirms CVE-2021-20837 and CVE-2022-38078 are not in KEV |
| Synthetic logs | `security-scan/detection-fixtures/cms_attack_check/positive_movabletype.jsonl` (body marker, POST without body, five-directory probe, wizard POST/GET/404), `positive_movabletype_combined.log` (combined format), and 13 lines added to `negative.jsonl` (admin `mt.cgi`, search, comments, Data API, `mt-upgrade.cgi`, an article URL containing the file name, a single GET, a two-directory probe, a probe spread outside the 10-minute window). `scripts/run_detection_regression.py` classifies both as expected |
| Sigma | pySigma 2.5.0 loads every r49/r50 document without errors and converts to Lucene. The loaded conditions, applied to the 80 fixture events, match the script's levels and the correlation (R49-scan sources) with 0 mismatches |
| Consistency | `tools/check_consistency.py` confirms every string and CVE in the list JSON is in r49/r50 |
| Gate | R49 body shape and R50: **Gate 3** (primary sources + synthetic logs). R49 POST without body and the probe: **Gate 2** (the entry point is in primary sources, but it cannot be told apart from normal use) |

**Not checked**: reproduction on a real Movable Type (no vulnerable version was set up and attacked), a real WAF's body format,
sites that rename the script with `XMLRPCScript` under PSGI.

## Limits

- **Without the body, R49's high does not fire.** Apache/Nginx access logs do not record POST bodies; you need a WAF that does
  (ModSecurity audit log etc.) or a reverse proxy. Map its field to `request_body`.
- R49's medium (POST) cannot be told apart from normal XML-RPC use. If XML-RPC is not used, delete the file before tuning alerts.
- R50 only sees requests for the file, so a site that deleted it only shows 404 probes (which is fine).
- Renamed `mt-xmlrpc.cgi` / `mt-wizard.cgi` are not seen.

## Usage

```bash
# access log (combined, detected automatically)
python3 scripts/cms_attack_check.py --log-path /var/log/httpd/access_log

# WAF JSON Lines, excluding a blog editor that posts over XML-RPC
python3 scripts/cms_attack_check.py --log-path waf.jsonl --allow-src 192.0.2.10

# change the probe threshold (default: 3 directories in 10 minutes)
python3 scripts/cms_attack_check.py --log-path access.log --mt-scan-prefixes 2 --mt-scan-window 1800
```

## Sources

- JVN#41119755 (CVE-2021-20837): https://jvn.jp/en/jp/JVN41119755/
- JVN#57728859 (CVE-2022-38078): https://jvn.jp/en/jp/JVN57728859/
- Japan NPA alert on attacks against the XML-RPC API of Movable Type and PowerCMS (2021-12-17): https://www.npa.go.jp/bureau/cyber/koho/detect/20211217.html
- SANS ISC, "Scans for Movable Type Vulnerability (CVE-2021-20837)": https://isc.sans.edu/diary/Scans+for+Movable+Type+Vulnerability+%28CVE-2021-20837%29/28454
- NVD CVE-2021-20837: https://nvd.nist.gov/vuln/detail/CVE-2021-20837
- Six Apart (CVE-2026-125615, 2026-12-01): https://www.sixapart.jp/movabletype/news/2026/12/01-1100.html
- Six Apart (Data API and others, 2026-12-22): https://www.sixapart.jp/movabletype/news/2026/12/22-1100.html
- CISA KEV catalog (cisagov/kev-data, 2026.12.23): https://github.com/cisagov/kev-data

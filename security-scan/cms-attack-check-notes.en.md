# cms_attack_check: common attacks and known exploits on WordPress, Drupal, Joomla and Magento (R42–R48)

日本語: [`cms-attack-check-notes.md`](cms-attack-check-notes.md)

Movable Type (R49, R50) is checked by the same script; its notes are in [`movabletype-attack-check-notes.en.md`](movabletype-attack-check-notes.en.md).

## Why

Until now the WordPress coverage in this repository was R13 (the wp2shell chain on core's REST batch API) and R3 (many 401/403/404 on `/wp-login.php` and `/wp-admin/`). Several everyday attacks showed up in neither:

| Gap | Why the existing rules miss it | New rule |
|---|---|---|
| Password guessing through `xmlrpc.php` | xmlrpc.php answers a failed login with **200**; R3 only counts 401/403/404. With `system.multicall` one request carries hundreds of guesses, so the request count stays low | **R42** |
| Pingback abuse (reflected DDoS) | The traffic comes from many unrelated WordPress sites; no rule looked at the User-Agent | **R43** |
| User-name enumeration (`/?author=N`, REST `/wp/v2/users`) | Answers are 301/200 and the paths are not admin paths | **R44** |
| Known flaws in popular plugins | R13/R18/R19 are single cases; plugins were missing | **R45** |
| Known RCEs in Drupal, Joomla and Magento (Drupalgeddon and others) | No per-CMS rule existed (R15 is PHP itself, R13 is WordPress core) | **R46** (Drupal), **R47** (Joomla), **R48** (Magento) |

Numbering starts at R42 because R37–R41 were added the same day. Drupal, Joomla and Magento were split into their own rules (R46–R48) after a follow-up request. Everything here is either a generic heuristic or the request shape of a published CVE. **No attack steps or payloads** are included (payload parts in the synthetic logs are replaced with `REDACTED` and the like).

## The idea

```
 attacker / AI pentest agent
   │
   ├─(1) recon:       /?author=1,2,3…  /wp-json/wp/v2/users ──────────────▶ R44 user enumeration
   │                         ↓ login names
   ├─(2) guessing:    POST /xmlrpc.php (guesses packed in system.multicall) ▶ R42 (200, so not in R3)
   │
   ├─(3) known flaws: WP plugins ▶ R45 / Drupal ▶ R46 / Joomla ▶ R47 / Magento ▶ R48
   │                  (one JSON list for all four; WordPress core's batch API is R13)
   │
   └─(4) reflector:   POST /xmlrpc.php  pingback.ping (source = victim URL)
                          │
          your WordPress ── "verifying pingback from <caller>" ──▶ victim site
           R43 reflector side (egress log)                        R43 victim side (access log)
```

## The rules

### R42 xmlrpc.php brute force

- **Shape 1 (visible in access logs)**: more than **10 `POST /xmlrpc.php` in 5 minutes** from one source (defaults). Medium. In Sigma: a per-event rule plus a correlation rule (`event_count` by `src_ip`).
- **Shape 2 (only when the WAF records the body)**: one POST whose body uses `system.multicall` and contains authenticated methods (`wp.getUsersBlogs` and similar). High on a single event, because the technique exists to keep the request count low.
- False positives: legitimate XML-RPC clients such as Jetpack or remote publishing tools (`--allow-src`). If nothing uses XML-RPC, blocking `/xmlrpc.php` at the web server is the best fix (it also removes R43's reflector role).

### R43 pingback abuse

Since WordPress 3.9 a pingback verification request carries this User-Agent (WordPress core [changeset 27878](https://core.trac.wordpress.org/changeset/27878), `class-wp-xmlrpc-server.php`):

```
WordPress/<version>; <site url>; verifying pingback from <IP that called pingback.ping>
```

- **Victim side (`R43-victim`)**: one URL gets such requests from **10 or more different sources within 1 minute** (defaults) → high (reflected L7 DDoS). One or a few are a normal pingback (another blog linked your post) and stay `low`. Filter on the User-Agent rather than blocking the WordPress sites, which are only reflectors.
- **Reflector side (`R43-reflector`)**: your own WordPress sends **more than 20** such outbound requests in 5 minutes (forward-proxy / egress log; in JSON Lines `"direction": "outbound"`) → high.
- With a WAF that records the body, an incoming `pingback.ping` is shown as `low` (legitimate pingbacks look the same).

### R44 user enumeration

- **`/?author=N`**: **3 or more different numbers within 5 minutes** from one source → medium. WordPress redirects to `/author/<user slug>/`, which hints at the login name. A single request can be an old link.
- **REST `/wp-json/wp/v2/users`** (and `?rest_route=/wp/v2/users`): **5 or more requests in 5 minutes**, or **3 or more different `/users/<id>`** → medium. By default WordPress lists users with published posts without authentication ([REST API reference](https://developer.wordpress.org/rest-api/reference/users/)). Requests from the block editor (logged in) always include `_locale=user` and are not counted. A single fetch is `low`.
- The "3 or more different IDs" part cannot be expressed in the Sigma correlation without a field holding the ID; only the script checks it.

### R45–R48 known exploits, per CMS

The list lives in one place, [`cms-known-exploit-endpoints.json`](cms-known-exploit-endpoints.json); each entry carries a `rule` (R45 to R48) and the script reads it. `tools/check_consistency.py` checks in CI that every string and CVE of an entry also appears in the matching Sigma file (`r45_wordpress_plugin_known_exploit.yml`, `r46_drupal_known_exploit.yml`, `r47_joomla_known_exploit.yml`, `r48_magento_known_exploit.yml`). Matching looks at the request target (path and query), the body and the User-Agent, before and after URL decoding, case-insensitively. **Markers in the body are only visible when a WAF or reverse proxy records the body** ("Where" column).

| Rule | Target | CVE | CISA KEV | Where | What is matched | Level | Gate |
|---|---|---|---|---|---|---|---|
| R45 | WordPress File Manager plugin | CVE-2020-25213 | 2021-11-03 | URL | direct request to `…/wp-file-manager/lib/php/connector.minimal.php` (absent in the fixed version) | high | 3 |
| R45 | WordPress Duplicator plugin | CVE-2020-11738 | 2021-11-03 | URL | `action=duplicator_download` with `../` in `file=`; normal downloads are not counted | high | 3 |
| R45 | WordPress Bricks Builder theme | CVE-2024-25600 | **not listed** | URL | POST to the `render_element` REST route; editors use it too | medium | 2 |
| R46 | Drupal core (Drupalgeddon2) | CVE-2018-7600 | 2021-11-03 (known ransomware use) | URL, body | Form API keys starting with `#` (`%23post_render` etc.), `element_parents=account/mail/#value`; normal AJAX `element_parents=` is not counted | high | 3 |
| R46 | Drupal core (Drupalgeddon3) | CVE-2018-7602 | 2022-04-13 (same) | URL | double-encoded `#` keys in `destination=` (`%2523post_render` etc.); needs a login that may delete nodes | high | 2 |
| R46 | Drupal core (REST/HAL, Drupal 8) | CVE-2019-6340 | 2022-03-25 | body | `?_format=hal_json` with Guzzle's `FnStream` or a link to the shortcut type in the body; the URL alone is normal REST | high | 3 |
| R46 | Drupal core (installer) | CVE-2026-132165 / CVE-2026-136716 | 2026-11-24 / 11-27 | URL | `/core/install.php` on an existing site; GET is a probe (medium), POST a takeover attempt (high) | medium/high | 2 |
| R47 | Joomla core (web services API) | CVE-2023-23752 | 2024-01-08 | URL | `/api/index.php/v1/config/application` or `/v1/users` with `public=true`; on a 200, treat the DB password as leaked | high | 3 |
| R47 | Joomla core (session) | CVE-2015-8562 | **not listed** (exploited before the patch) | User-Agent / X-Forwarded-For | the PHP class name `JDatabaseDriverMysqli`, `}__test` | high | 3 |
| R48 | Magento / Adobe Commerce (CosmicSting) | CVE-2024-34102 | 2024-07-17 | body | `totalsReader`, `collectorList`, `sourceData` in the body of the shipping estimate (`/guest-carts/…/estimate-shipping-methods`); a normal body only holds an address | high | 3 |
| R48 | Magento / Adobe Commerce (after CosmicSting) | CVE-2024-34102 | (same) | URL | PUT/POST to `/V1/cmsBlock` (CMS blocks rewritten with a token forged from the stolen crypt key, to inject a skimmer); admins and integrations do this too | medium | 2 |

- The script adds a note: 2xx means the request reached the code (investigate); 403/404 means a probe or already blocked. Sansec notes that a CosmicSting request answered with 404 can still have read env.php, so investigate R48 high regardless of the status.
- WordPress core's wp2shell (REST batch API) stays in R13 and PHP's own PHP2Shell in R15.
- The Drupalgeddon2 marker appears once the double encoding is decoded once, so the script checks the Drupalgeddon3 entry first and does not count the same request twice.

## Left out

| Candidate | Reason |
|---|---|
| WordPress core CVE-2026-87902 (RFI via page-template resolution, KEV 2026-09-25) | KEV text and an advisory ID exist, but no request shape that an access log can tell apart was available from primary sources. A guessed pattern would mean false positives or misses |
| WordPress core CVE-2026-119977 (TOCTOU on staging paths during upgrades, KEV 2026-11-03) | "Predictable, web-accessible staging paths", but no concrete path from primary sources. R8/R39 (PHP files written to the web root, and their content) fit better |
| Drupal core CVE-2026-154269 (JSON:API missing authorization, KEV 2026-12-17), CVE-2026-9082 (SQLi, KEV 2026-05-22) | No marker that separates them from normal requests in primary sources |
| Magento CVE-2025-54236 (SessionReaper, KEV 2025-10-24) | Exploited at scale, but the sources that could be read (Sansec, Akamai) gave no request path. Not built on a guessed path; the web shell it drops is R8/R39 |
| Magento CVE-2022-24086 (template injection, KEV 2022-02-15), CVE-2026-75650/71362/48356 (KEV in 2026) | Where and how the marker appears in the body could not be confirmed from primary sources |
| Magento 1 Shoplift (CVE-2015-1397) | Not in KEV, Magento 1 reached end of life in 2020, and admin paths differ per store: many false positives for little gain |
| Joomla extensions (SP Page Builder, JCE, Balbooa Forms and others in KEV in 2026) | Each extension needs its own shape; not widened without solid sources, as asked. R47 covers Joomla core only |
| Social Warfare (CVE-2019-9978, KEV) | An old XSS-to-RCE case, not where exploitation is today. Adding it later is one entry in the JSON list |

## Verification

- **Gate 2 (synthetic logs)** in `security-scan/detection-fixtures/cms_attack_check/`:
  - `positive.jsonl` (66 lines): R42 shapes 1 and 2, R43 victim and reflector sides, both R44 forms and all eleven R45–R48 list entries appear at the expected level.
  - `negative.jsonl` (57 lines): three legitimate XML-RPC client posts, two legitimate pingback verifications (`low` only), 25 WordPress update checks going out, six block-editor `/wp/v2/users` calls (`_locale=user`), one `/?author=1`, normal Drupal AJAX, a `destination=` after a delete and a `hal_json` read, a Duplicator download without traversal, a GET to Bricks, a Joomla API call with a token, a normal Magento shipping estimate (address only) and a CMS block search (GET): nothing at the default level (medium and above).
  - `positive_combined.log`: R42, R44, R45 and R46 also work on Apache/Nginx combined logs (time zones, User-Agent).
  - `positive_body.jsonl`: the Drupalgeddon2 marker in the body only (WAF body logging).
  - `scripts/run_detection_regression.py` gained one exit-code case and three output cases (28 scripts and 15 output checks pass).
- **Sigma vs. script**: pySigma 2.5.0 loaded all seven files (13 event rules, 5 correlation rules). Applying the event-rule conditions to the same synthetic events and counting the correlations (`event_count`/`value_count`, `group-by`, timespan) the same way gave the same result as the script. The only difference is R44's "3 or more different `/users/<id>`", which only the script checks (see above). The small cross-check script is not committed (pySigma is outside the standard library).
- **Gate 3 (primary sources)**:
  - R43's User-Agent: WordPress core changeset 27878.
  - R45's KEV dates: the CISA KEV catalog (`cisagov/kev-data`, catalogVersion 2026.12.23). cisa.gov itself cannot be opened from this sandbox, so the same catalog that CISA publishes on GitHub was read.
  - Endpoint shapes: CVE-2019-6340 from the Exploit-DB 46459 PoC (`?_format=hal_json`, `_links` to the shortcut type, `GuzzleHttp\\Psr7\\FnStream`); CVE-2015-8562 from Sucuri, who found it (they advise searching the User-Agent for `JDatabaseDriverMysqli`), and Cloudflare; CosmicSting from Splunk (the nested `totalsReader`, `collectorList`, `sourceData` keys) and Sansec (CMS block rewriting); Duplicator from Tenable's analysis and the Exploit-DB Metasploit module (`action=duplicator_download`, traversal in `file=`); File Manager from SonicWall (`lib/php/connector.minimal.php`); Joomla from SANS ISC's observations (`/api/index.php/v1/config/application?public=true`); Drupalgeddon2 from Unit 42 (`#post_render`, `#lazy_builder` and so on). NVD pages could not be read from this sandbox.
  - Drupalgeddon3 (CVE-2018-7602): F5 describes '#'-prefixed array keys in destination, but the exact double-encoded form could not be read in the PoC text, so Gate 2. CMS block rewriting after CosmicSting overlaps with normal operation, so Gate 2 and medium.
  - Bricks (CVE-2024-25600) is not in KEV; the exploitation warning is Singapore CSA's and the endpoint comes from secondary sources such as Splunk's detection, so Gate 2. The Drupal installer (CVE-2026-132165/136716) rests on the KEV descriptions only; the drupal.org advisories could not be read, so Gate 2.
  - R42's amplification technique: Cloudflare's write-up (2015-10-16). How it looks in logs (200 on failure) is described from XML-RPC's behaviour, not confirmed on a real log.
- **Limits**: not confirmed against real WordPress / Drupal / Joomla / Magento logs. Body markers (CVE-2019-6340, CosmicSting, the Drupalgeddon2 body variant) are invisible without a WAF that records bodies. Thresholds are defaults and need tuning to the site's normal traffic.

## Usage

```bash
# Apache/Nginx combined log (format detected automatically)
python3 scripts/cms_attack_check.py --log-path /var/log/nginx/access.log

# WAF JSON Lines, excluding a legitimate XML-RPC client, high only
python3 scripts/cms_attack_check.py --log-path waf.jsonl --allow-src 192.0.2.10 --min-level high

# Everything, including informational items that also happen in normal use
python3 scripts/cms_attack_check.py --log-path access.log --min-level low
```

Exit codes: 0 = nothing found, 1 = findings at or above `--min-level`, 2 = could not read. The script only reads the log; it makes no network connections.

## Sources

See the Japanese notes for the full list; the main ones are WordPress core changeset 27878, Sucuri and Cloudflare (CVE-2015-8562), Exploit-DB 46459 (CVE-2019-6340), F5 (CVE-2018-7602), Splunk and Sansec (CosmicSting), the CISA KEV catalog on GitHub (`cisagov/kev-data`), Cloudflare (2015-10-16), the WordPress REST API reference, SonicWall, Tenable, Exploit-DB 49288, Unit 42, SANS ISC, Singapore CSA and Splunk Research.

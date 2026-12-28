# scripts/ — what each script does (English)

日本語版: [`README.ja.md`](README.ja.md)

This folder holds 37 **small tools for checking your own environment**.
All of them are check-only: there are no attack or exploitation steps in here. **Use them only on systems you own or have written permission to test.**

- Everything runs on the Python standard library alone (Python 3.8+). The exceptions: `multi_proto_lite.py` reads certificate expiry only if `cryptography` is installed, and `patch_suggest.py` calls an LLM endpoint you run yourself.
- Many scripts write SARIF with `--out`. That SARIF loads straight into [`vuln_triage.html`](../vuln_triage.html) at the repo root.
- The detection rules R1–R35 are defined (as Sigma) in [`security-scan/detections/sigma/`](../security-scan/detections/sigma/). For the long explanation of each script, see the notes linked under "More detail".
- This page was written by reading each script's code (its header docstring, arguments and exit paths) and running `--help` on every script. It does not re-test whether each detection is correct. Anything marked "unverified" is marked that way by the script itself or its notes.

## Overview

"Network" column: **none** = only reads files / **local host** = only runs commands on this host / **public API** = queries a public database / **active** = connects to the targets you give it

| Group | Script | In one line | Rules | Network |
|---|---|---|---|---|
| A. Log detection | `proxy_egress_check.py` | Finds outbound traffic to LLM APIs, messaging APIs, cloud metadata and more in a proxy log | R1 R4 R9 R10 R31 R33 | none |
| | `web_recon_burst_check.py` | Finds admin-path brute-force enumeration and known exploit URLs in a web access log | R3 R18 R19 | none |
| | `dns_water_torture_check.py` | Finds floods of random-subdomain queries in a DNS query log | R12 | none |
| | `container_privilege_check.py` | Finds containers started privileged, with NET_RAW, or on the host network | R2 | none |
| | `file_event_check.py` | Finds persistence, web-shell placement, SSH key creation and similar in file-write events | R5 R8 R20 R28 R34 | none |
| | `process_tool_check.py` | Finds chains of attack tools and web servers spawning shells in process events | R6 R7 R8 | none |
| | `jndi_rce_check.py` | Finds Java processes opening outbound LDAP/RMI connections | R29 | none |
| | `auth_proxy_rotation_check.py` | Finds one account authenticating from many IPs in a short window | R30 | none |
| | `github_workflow_leak_check.py` | Finds a private-repo read followed by a public write in the same workflow run | R27 | none |
| | `memory_poisoning_check.py` | Links a write to an agent memory file with a later, separate session's outbound call | R32 | none |
| | `port_scan_burst_check.py` | Finds one source IP hitting many destination ports (port scan) | R35 | none |
| | `webserver_egress_check.py` | Finds PHP-hosting processes (php-fpm, Apache, ...) connecting out to external hosts on unusual ports | R37 | none |
| | `shell_socket_check.py` | Finds interactive shells tied to a network socket, directly or through relayed pipes | R38 | none (`--live` only reads this host's /proc) |
| | `webroot_php_content_check.py` | Finds .php files in a web root that combine an outbound socket, process execution and a shell path | R39 | none |
| | `privesc_enum_burst_check.py` | Finds one session running many kinds of privilege-escalation checks in a few minutes (linpeas-style) | R40 | none |
| | `gtfobins_shell_escape_check.py` | Finds a normal tool (find, vim, less, awk, gdb, ...) opening an empty shell, and rates it higher when it ran through sudo or with SUID/capabilities (GTFOBins-style) | R41 | none |
| | `cms_attack_check.py` | Finds WordPress xmlrpc.php brute force, pingback abuse and user enumeration, plus requests shaped like known exploits of WordPress plugins, Drupal, Joomla, Magento and Movable Type, in web access logs (also WAF/proxy logs) | R42–R50 | none |
| | `web_fuzz_burst_check.py` | Finds one source spraying injection test values (SQLi, XSS, path traversal, command injection) across many parameters within a minute, the way web vulnerability scanners do | R51 | none |
| | `meterpreter_c2_check.py` | Finds a server pulling a small-then-large two-step download from one external address, a large inbound connection that stays open, or regular callbacks to it (Meterpreter-style C2 and staging), in firewall/flow logs (Zeek conn.log too) | R52 | none |
| | `web_agent_trace_check.py` | Finds five traces that AI pentest agents (ARTEX-style) leave in web, WAF or API-gateway logs: one source using many synthetic throwaway accounts, rotating many User-Agents, unsigned JWTs (alg:none), metadata/OAST hosts in the Host header (SSRF probes), and server-error spikes after injection or forged log lines | R53–R57 | none |
| | `cloud_audit_check.py` | Looks for takeover and log-wiping signs in cloud/GitHub audit logs (**draft, unverified**) | — (own IDs) | none |
| B. Version / CVE checks | `bind_version_check.py` | Is BIND 9 in range of the four CVEs fixed on 2026-10-21? | R22 | local host (active only with `--query`) |
| | `f5_bigip_apm_check.py` | Is BIG-IP APM affected by CVE-2026-94127, and are there signs of compromise? (runs in the device's bash) | R23 | local host |
| | `java_cacerts_emudhra_check.py` | Does the Java trust store hold the eMudhra-related root CAs? | R14 | local host |
| | `linux_kernel_cve202698432_check.py` | Shows the kernel's status for CVE-2026-98432 (TCP SYN use-after-free) | R26 | local host |
| | `linux_kernel_infinitycore_check.py` | Could the kernel be affected by the six "Infinity Core" privilege escalations? | R21 | local host |
| | `node_version_check.py` | Is Node.js in range of CVE-2026-111497 (Brotli)? | R25 | local host |
| | `php_version_check.py` | Is PHP in range of "PHP2Shell"? | R15 | local host |
| | `python_brotli_check.py` | Are the Python `brotli` / `brotlicffi` packages in range of CVE-2026-111497? | R24 | local host |
| | `os_patch_check_linux.py` | Lists pending security updates on RHEL-family hosts | — | local host |
| | `os_patch_check_windows.py` | Lists installed (and pending) updates on Windows | — | local host |
| C. Dependencies / advisories | `dep_cve_check.py` | Checks dependency versions against OSV.dev | — | public API |
| | `ghsa_lookup.py` | Prints GitHub Security Advisory (GHSA) data as-is, with no summarizing | — | public API |
| | `crosscheck_osv_ghsa.py` | Checks whether OSV's and GHSA's "fixed version" agree | — | public API |
| D. Local config / code review | `ai_tool_config_secret_check.py` | Are there plain-text secrets in AI dev tools' config files? | — | none |
| | `llm_instruction_in_code_check.py` | Finds "instructions to an LLM" hidden in code and documents | — | none |
| | `cloud_posture_check.py` | Flags CSPM misconfigs (public storage, IAM wildcard, security groups open to 0.0.0.0/0) in an exported cloud inventory (JSONL) | — (own IDs) | none |
| | `network_device_config_check.py` | Flags misconfigs (telnet, default SNMP community, no vty ACL, weak enable) in an exported device running-config | — (own IDs) | none |
| E. Active-scan helpers | `zgrab2_guard.py` | Narrows the targets fed to zgrab2 to the allowed ranges | — | none (DNS lookups only) |
| | `http_lite_banner.py` | Grabs HTTP/HTTPS status and response headers (a lightweight zgrab2 stand-in) | — | active |
| | `multi_proto_lite.py` | Banner grab / connection check for 21 protocols such as SSH, SMTP, Redis and TLS | — | active |
| F. Agent controls | `agent_tool_guard.py` | Checks an AI agent's tool call before it runs, then allows or denies it | (R10, on the prevention side) | none (DNS lookups only) |
| | `audit_log.py` | Verifies a tamper-evident audit log (hash chain) | — | none |
| G. CI / helpers | `summarize.py` | Aggregates CI scan results into Markdown / Elastic / Datadog output | — | none |
| | `run_detection_regression.py` | Regression test: runs the A and B scripts on synthetic logs to confirm they still work | — | none |
| | `run_checks.py` | Runs the host-side version/patch/config checks (groups B and D) in one pass, writes each SARIF plus a summary | — | none by default (`--include-network` adds the OSV check) |
| | `aggregate_host_checks.py` | Merges many hosts' `run_checks.py --json` outputs into a host×check matrix and a high rollup | — | none |
| | `scanlog_to_replay.py` | Converts a web access log (from auto_vuln_scanner/PoC runs) into attack-replay.html event JSONL | — | none |
| | `ids_signature_check.py` | Matches proxy/connection logs against IDS-style signatures and states the impact on the target | R3 R8 R10 R18 R29 R33 | none |
| | `threat_intel_lookup.py` | Looks up detected IPs in AbuseIPDB (public reputation DB), transcribing fields as-is | — | public API |
| | `patch_suggest.py` | Drafts fix diffs from scan results; a person approves each one before it's applied | — | sends to your own LLM |
| | `local_scan_server.py` | Local-only server that lets `vuln_triage.html` / `fleet-dashboard.html` run the tools | — | listens on 127.0.0.1 |
| | `local_scan_selfcheck.py` | Checks whether that server can run on this machine | — | 127.0.0.1 only |

## Exit codes

Each group uses the same meaning for its exit codes.

| Group | 0 | 1 | 2 |
|---|---|---|---|
| A. Log detection | nothing found | something found | error, such as an unreadable log |
| B. Version / CVE checks | check finished (**0 whatever it finds**, by design, so CI isn't blocked; read the result on screen or in the SARIF) | — | could not run (command missing, wrong OS, `--query` refused, …). `node` / `php` / `python_brotli` / `f5` always return 0 |
| C and D | nothing found / everything matches | something found / something doesn't match | could not check (`dep_cve_check` and the two D scripts) |
| E. Active-scan helpers | ran | — | refused (no `--i-own-these`, target outside the allowed ranges, or unparseable) |

F and G are described per script.

## A. Log detection (reads log files only)

All of these read **JSON Lines** (one event per line) as the base format and accept several aliases for each key name. None of them touch the network or change the log. They exist so the same conditions as the Sigma rules can be applied in places with no SIEM. All 12 are covered by the `run_detection_regression.py` regression test, and all except `cloud_audit_check.py` can also be run from the "log check" in `local_scan_server.py`.

### `proxy_egress_check.py`
- **What it does**: Looks in a forward-proxy access log for traffic from servers to LLM APIs (R1), messaging APIs used as a C2-like channel (R4), non-allowlisted domains from agent-style User-Agents (R9), cloud metadata credential paths (R10), crypto-exchange APIs (R31), and webhook/OAST catch services (R33).
- **Input**: Squid native format or JSON Lines (`--format auto|squid|jsonl`). R9 needs the User-Agent, so it can't be judged from Squid-format logs.
- **Example**: `python3 scripts/proxy_egress_check.py --log-path access.log --server-cidr 10.0.10.0/24 --exclude-cidr 10.0.50.0/24`
- **More detail**: [proxy-egress-check-notes.md](../security-scan/proxy-egress-check-notes.md)

### `web_recon_burst_check.py`
- **What it does**: Flags more than 30 401/403/404 responses per minute from one IP against admin-like paths (`/admin`, `/wp-admin/`, `/phpmyadmin/`, …) (R3). Requests for PHPUnit's `eval-stdin.php` (R18, CVE-2017-9841) and ThinkPHP's `invokefunction` (R19, CVE-2018-20062) are flagged on the first hit.
- **Input**: Apache/Nginx combined format or JSON Lines.
- **Example**: `python3 scripts/web_recon_burst_check.py --log-path access.log --window-seconds 60 --threshold 30`
- **More detail**: [web-recon-burst-check-notes.md](../security-scan/web-recon-burst-check-notes.md)

### `dns_water_torture_check.py`
- **What it does**: Per registered domain and time window (default 60 s), counts distinct subdomains and the NXDOMAIN ratio, and flags it when both pass their thresholds (defaults 200 and 80%) (R12, DNS water torture). The registered domain is a simple "last two labels" approximation.
- **Input**: DNS query log (JSON Lines).
- **Example**: `python3 scripts/dns_water_torture_check.py --log-path dns.jsonl --allowlist-suffix cdn.example.com`
- **More detail**: [dns-water-torture-check-notes.md](../security-scan/dns-water-torture-check-notes.md)

### `container_privilege_check.py`
- **What it does**: Flags containers started with NET_RAW/NET_ADMIN, `privileged`, or host networking (R2). It doesn't touch Docker or any container.
- **Input**: Container start events (JSON Lines, e.g. `docker events --format '{{json .}}'`).
- **Example**: `python3 scripts/container_privilege_check.py --log-path container_events.jsonl`
- **More detail**: [container-privilege-check-notes.md](../security-scan/container-privilege-check-notes.md)

### `file_event_check.py`
- **What it does**: Covers five patterns in one script: cron/systemd persistence (R5); executable content written under a web root (R8, shown as "R8-DB" when the writer is a database server); one process scattering .md files across directories (R20); an editor extension creating SSH keys (R28); and AI/IDE config files written by something other than an editor (R34). The R20 and R28 rules themselves say they are exploratory conditions based on inference.
- **Input**: File-write events (JSON Lines, e.g. from auditd).
- **Example**: `python3 scripts/file_event_check.py --log-path file_events.jsonl`
- **More detail**: [file-event-check-notes.md](../security-scan/file-event-check-notes.md)

### `process_tool_check.py`
- **What it does**: Checks three things: another attack tool run under the same parent within 5 minutes after `nmap` (R6); one parent running 5+ different security tools within 5 minutes (R7); and a web server spawning a shell (R8, spawn side).
- **Input**: Process start events (JSON Lines).
- **Example**: `python3 scripts/process_tool_check.py --log-path process_events.jsonl`
- **More detail**: [process-tool-check-notes.md](../security-scan/process-tool-check-notes.md)

### `jndi_rce_check.py`
- **What it does**: Flags Java/Tomcat processes opening outbound connections to LDAP (389/636) or RMI (1099) (R29, Log4Shell-style). It is an exploratory condition based on press reports.
- **Input**: Network connection events (JSON Lines).
- **Example**: `python3 scripts/jndi_rce_check.py --log-path connections.jsonl --allowlist-suffix ldap.internal.example`
- **More detail**: [jndi-rce-check-notes.md](../security-scan/jndi-rce-check-notes.md)

### `auth_proxy_rotation_check.py`
- **What it does**: Flags an account/session that authenticates from more distinct IPs than the threshold (default 10) within the window (default 600 s) (R30, a sign of proxy-rotation infrastructure). It is an exploratory condition based on press reports.
- **Input**: Authentication events (JSON Lines).
- **Example**: `python3 scripts/auth_proxy_rotation_check.py --log-path auth.jsonl --threshold 5 --window-seconds 300`
- **More detail**: [auth-proxy-rotation-check-notes.md](../security-scan/auth-proxy-rotation-check-notes.md)

### `github_workflow_leak_check.py`
- **What it does**: Flags a workflow run (`run_id`) that both reads a private repository and writes somewhere public (an issue/PR comment, Pages, …) (R27, "GitLost"-style). It never calls the GitHub API.
- **Input**: GitHub event log (JSON Lines).
- **Example**: `python3 scripts/github_workflow_leak_check.py --log-path github_events.jsonl`
- **More detail**: [github-workflow-leak-check-notes.md](../security-scan/github-workflow-leak-check-notes.md)

### `memory_poisoning_check.py`
- **What it does**: Flags when a non-editor process writes an agent memory/config file (`CLAUDE.md`, `AGENTS.md`, `.claude/`, …) and a **later, separate session** on the same host then makes its first outbound call (within 600 s by default) to a non-allowlisted host (R32, a delayed, second-order injection).
- **Input**: Mixed JSON Lines with `memory_write` / `session_start` / `egress` events.
- **Example**: `python3 scripts/memory_poisoning_check.py --log-path mixed.jsonl --allowlist-suffix api.openai.com`
- **More detail**: [memory-poisoning-check-notes.md](../security-scan/memory-poisoning-check-notes.md)

### `port_scan_burst_check.py`
- **What it does**: Flags a source IP that connects to more distinct destination ports than the threshold (default 50) within the window (default 60 s) (R35).
- **Input**: Firewall/connection events (JSON Lines).
- **Example**: `python3 scripts/port_scan_burst_check.py --log-path fw.jsonl --threshold 50`
- **More detail**: [port-scan-burst-check-notes.md](../security-scan/port-scan-burst-check-notes.md)

### `webserver_egress_check.py`
- **What it does**: Flags php-fpm, php, php-cgi, Apache (httpd/apache2) or lighttpd processes connecting to a non-private address on a port outside the usual application ports (53/80/443/25/465/587/3306/5432/6379/11211) (R37). `--all-ports` includes 443 and the rest.
- **Input**: Network connection events (JSON Lines).
- **Example**: `python3 scripts/webserver_egress_check.py --log-path connections.jsonl --allowlist-suffix api.payment.example`
- **More detail**: [php-reverse-shell-detection-notes.md](../security-scan/php-reverse-shell-detection-notes.md) (Japanese)

### `shell_socket_check.py`
- **What it does**: Flags a shell whose stdin/stdout is an external TCP socket (direct), and an interactive (`-i`) shell whose stdin/stdout is a pipe whose other end is held by a process with an external TCP socket (relayed; PHP reverse shells work this way) (R38).
- **Input**: Process/fd/socket snapshots (JSON Lines), or this host's /proc with `--live`.
- **Example**: `python3 scripts/shell_socket_check.py --live`
- **More detail**: [php-reverse-shell-detection-notes.md](../security-scan/php-reverse-shell-detection-notes.md) (Japanese)

### `webroot_php_content_check.py`
- **What it does**: Flags .php-type files under a web root whose content has all three of an outbound-socket function, a process-execution function and a shell path (R39). Files with only two are listed for reference only.
- **Input**: File events carrying a content sample (JSON Lines), or a web root directory with `--root`.
- **Example**: `python3 scripts/webroot_php_content_check.py --root /var/www/html`
- **More detail**: [php-reverse-shell-detection-notes.md](../security-scan/php-reverse-shell-detection-notes.md) (Japanese)
### `privesc_enum_burst_check.py`
- **What it does**: Flags a login session (or process group) that runs commands from at least 4 (default) of 10 different local privilege-escalation enumeration categories within 5 minutes (default): SUID/SGID search, writable-path search, `sudo -l`, `getcap`, reads of `/etc/shadow`, cron listing, credential-file hunting, environment dumps, cloud metadata, container-escape checks (R40, host-side analogue of R3).
- **Input**: Process execution (execve) events (JSON Lines), e.g. from auditd or Sysmon for Linux.
- **Example**: `python3 scripts/privesc_enum_burst_check.py --log-path exec.jsonl --min-categories 4 --window-seconds 300 --allow-parent lynis`
- **More detail**: [privesc-enum-burst-check-notes.md](../security-scan/privesc-enum-burst-check-notes.md)

### `gtfobins_shell_escape_check.py`
- **What it does**: Flags a legitimate binary that GTFOBins lists with a Shell or Reverse shell function (find, vim, less, awk, gdb, nmap, tar, ...) starting a bare interactive shell (`/bin/sh`, `bash -p`, `sh -c /bin/sh`), not a shell that was handed a command. Medium on its own; high when the binary ran through sudo, or has SUID/SGID or a dangerous capability, or the shell has effective UID 0 with a non-root real UID (R41, the step after R40's enumeration).
- **Input**: Process execution (execve) events (JSON Lines), e.g. from auditd or Sysmon for Linux. Ancestors come from `ancestors` / `grandparent_image`, or are rebuilt from `pid` / `parent_process_id` in the same log.
- **Example**: `python3 scripts/gtfobins_shell_escape_check.py --log-path exec.jsonl --min-level high --allow-user opsadmin`
- **More detail**: [gtfobins-shell-escape-check-notes.md](../security-scan/gtfobins-shell-escape-check-notes.md)

### `cms_attack_check.py`
- **What it does**: Reports common attacks on WordPress and related CMSs. R42 = password guessing through `xmlrpc.php` (many POSTs; with a body, the `system.multicall` amplification), R43 = pingback abuse (victim side: verification requests from many WordPress sites; reflector side: your server sending many), R44 = user enumeration (`/?author=N`, `/wp-json/wp/v2/users`), R45–R48 = known exploits per CMS (list in `security-scan/cms-known-exploit-endpoints.json`: R45 WordPress plugins = File Manager, Duplicator, Bricks; R46 Drupal = Drupalgeddon2/3, CVE-2019-6340, the installer; R47 Joomla = CVE-2023-23752, CVE-2015-8562; R48 Magento = CosmicSting and the CMS block rewriting after it; R49 Movable Type XML-RPC API = CVE-2021-20837, CVE-2022-38078; R50 Movable Type install wizard = CVE-2026-125615). R49-scan is one source looking for `mt-xmlrpc.cgi` under 3 or more directories within 10 minutes (default). Markers that only appear in the body or User-Agent are visible only when the WAF records them. Things that also happen in normal use (one or a few pingbacks, a single `/wp/v2/users`) are `low` and not counted at the default `--min-level medium`.
- **Input**: Apache/Nginx combined logs (with User-Agent and query string), or JSON Lines (`src_ip`, `method`, `path`, `query`, `status`, `user_agent`, `ts`; optionally `request_body`, `x_forwarded_for`, `direction: outbound`, `dest_host`).
- **Example**: `python3 scripts/cms_attack_check.py --log-path access.log --allow-src 192.0.2.10 --min-level medium`
- **More detail**: [cms-attack-check-notes.en.md](../security-scan/cms-attack-check-notes.en.md); Movable Type (R49, R50): [movabletype-attack-check-notes.en.md](../security-scan/movabletype-attack-check-notes.en.md)

### `web_fuzz_burst_check.py`
- **What it does**: Flags a source that, within 60 seconds (default), sends 20 or more requests whose parameter values carry payload markers, spread over 5 or more distinct path+parameter targets, or covering 3 or more marker types (R51). Markers are SQLi UNION-based, boolean-based and time-based (counted separately), XSS, path traversal and OS command injection, kept in `security-scan/web-fuzz-payload-markers.json`. Values are URL-decoded (up to twice) per parameter first. A scanner's default User-Agent (sqlmap/, Nikto, ...) only raises the result to high; on its own it is shown as `[R51-ua-only] info` and is not a hit. Allowlist your own scanners with `--allow-src`.
- **Input**: Apache/Nginx combined logs, or JSON Lines (`src_ip`, `method`, `path`, `query`, `status`, `user_agent`, `ts`, and `request_body` if your WAF records POST bodies).
- **Example**: `python3 scripts/web_fuzz_burst_check.py --log-path access.log --allow-src 192.0.2.10`
- **More detail**: [web-fuzz-burst-check-notes.en.md](../security-scan/web-fuzz-burst-check-notes.en.md)

### `meterpreter_c2_check.py`
- **What it does**: Reports, for traffic from a server zone to one external address, two-step staging (a small first flow, then within 300 seconds a flow receiving 200 KiB or more and at least 3x what was sent), a stage on one long connection (the same size received, open 300 seconds or more), a beacon (8 or more small flows over 10 minutes or more with a coefficient of variation of the gaps of 0.25 or less), a smaller script-sized stage for PHP/Python (24 KiB or more on a connection that stays open, or together with polling), or polling whose gaps grow by a fixed step (HTTP(S) transports; needs sub-second timestamps) (R52). One of them is medium; staging plus a beacon is high. Staging alone is not reported on 80/443 (updates look the same). The Metasploit default listener port 4444 and a stager-style download command (process lines) that contains the same destination only raise the result to high; on their own they are shown as `[R52-booster-only] info` and are not hits. Defaults are in `security-scan/meterpreter-c2-indicators.json`. Allowlist monitoring agents, update servers and the like by destination with `--allow-dest` and `--allow-dest-host`.
- **Input**: JSON Lines (`ts`, `src_ip`, `dst_ip`, `dst_port`, `dst_host`, `bytes_in`, `bytes_out`, `duration`, `src_network_zone`; Zeek JSON field names also work; process lines use `command_line` and `host_ip`), or a Zeek conn.log (tab-separated).
- **Example**: `python3 scripts/meterpreter_c2_check.py --log-path conn.log --allow-dest-host monitoring.example`
- **More detail**: [meterpreter-c2-check-notes.en.md](../security-scan/meterpreter-c2-check-notes.en.md)


### `web_agent_trace_check.py`
- **What it does**: Reports, per source, five traces that AI pentest agents (ARTEX-style) leave in web logs. R53: 3 or more synthetic-looking accounts (artex..., redteam+timestamp, ssrf525, coupon523@test.lab) within 24 hours. R54: 20 or more User-Agents within 5 minutes, 10 or more of them seen only once or twice. R55: unsigned JWTs (alg:none; high when the server accepted them). R56: metadata or OAST hosts in the Host header or a URL parameter (high), loopback hosts (medium), and 5 or more unusual Host values within 10 minutes (R56-vhost, virtual-host enumeration). R57: a spike of 5xx answers to requests carrying injection markers (R57-errspike) and newlines injected to forge log lines (R57-logforge). Defaults and markers are in `security-scan/web-agent-trace-indicators.json` (R57-errspike borrows R51's `web-fuzz-payload-markers.json`). Pick rules with `--rules R53,R55`. Exclude your own tests with `--allow-src`, your own host names with `--own-host`, and an internal domain your real users have with `--own-domain`.
- **Input**: Apache/Nginx combined logs (also reads trailing `vhost="..."`, `auth="..."`, `jwt_user="..."`, `jwt_alg="..."`, `req_body="..."` fields), or JSON Lines (`src_ip`, `ts`, `method`, `host`, `path`, `query`, `status`, `user_agent`, `referer`, `jwt_user`/`user`, `jwt_alg`, `authorization`, `cookie`, `request_body`).
- **Example**: `python3 scripts/web_agent_trace_check.py --log-path access.log --allow-src 192.0.2.10 --own-host www.example.com`
- **More detail**: [web-agent-trace-check-notes.en.md](../security-scan/web-agent-trace-check-notes.en.md)
### `cloud_audit_check.py` (**draft, unverified**)
- **What it does**: Looks for new access keys or key pairs, resources made public (allUsers), owner/editor grants, AI APIs being enabled, quota increase requests, deleted workflow runs, and bursts of actions or repeated dry-runs from one identity. Results use the script's own IDs such as `CLOUD-AWS-1`; there are no R numbers yet.
- **Input**: AWS CloudTrail, Google Cloud audit logs, GitHub audit logs (JSON array, JSON Lines or `{"Records": [...]}`, detected automatically).
- **Example**: `python3 scripts/cloud_audit_check.py --log-path cloudtrail.json --allow-principal terraform --burst-events 40`
- **Caveat**: The event and field names come from public documentation and **have not been checked against real logs** (synthetic logs only).
- **More detail**: [cloud-audit-check-notes.md](../security-scan/cloud-audit-check-notes.md)

## B. Version / CVE checks (run on your own host)

These run a command on this host (`named -v`, `php -v`, …), read the version and compare it with the affected range. They never apply updates or change settings. Most of them also take an optional `--log-path` / `--journalctl-unit` (the kernel ones take `--dmesg` / `--journalctl-kernel`) to look for related traces such as crashes in the logs. Treat that as **a lead, not proof**. `--out` writes SARIF; without it you get a summary on screen.

### `bind_version_check.py`
- **What it does**: Checks the `named -v` version against the four CVEs ISC fixed in BIND 9 on 2026-10-21 (the most severe is CVE-2026-94300) (R22). It can also look for assertion failures in the logs.
- **Network**: None by default. Only with `--query HOST --i-own-these` does it send one CHAOS TXT query (`version.bind`) to that resolver, and only inside the same allowed ranges as netcheck (internal private IPs by default).
- **Example**: `python3 scripts/bind_version_check.py --journalctl-unit named --out bind.sarif`
- **More detail**: [bind-version-check-notes.md](../security-scan/bind-version-check-notes.md)

### `f5_bigip_apm_check.py`
- **What it does**: **Meant to run in the bash shell of the BIG-IP itself.** For CVE-2026-94127 (pre-auth RCE in APM's OAuth UserInfo handler) it automates the checks JPCERT and F5 published: compare the `tmsh show sys version` version, count log ID `01990004` in `/var/log/apm` and look for repeats from one source, check for TMM core files in `/var/core/`, and print the SHA256 of `tmm.finish` (R23).
- **Example**: `python3 f5_bigip_apm_check.py --out f5.sarif` (off the device, pass values and paths with `--version`, `--apm-log`, …)
- **Caveat**: The exact APM log line format hasn't been confirmed on a real device; IP extraction just picks up IPv4-looking strings in the line.
- **More detail**: [f5-bigip-apm-check-notes.md](../security-scan/f5-bigip-apm-check-notes.md)

### `java_cacerts_emudhra_check.py`
- **What it does**: Uses `keytool -list -v` to see whether Java's `cacerts` holds root CAs that chain to the compromised eMudhra intermediates (Owner containing "emSign" or "AAA Certificate Services"), and prints `java -version` (R14, CVE-2026-91403).
- **Caveat**: Having those roots is not proof of being vulnerable (Oracle's fix distrusts the specific intermediates instead). Make the final call from Oracle's advisory and your exact Java version.
- **Example**: `python3 scripts/java_cacerts_emudhra_check.py --out java_cacerts.sarif`
- **More detail**: [java-cacerts-emudhra-check-notes.md](../security-scan/java-cacerts-emudhra-check-notes.md)

### `linux_kernel_cve202698432_check.py`
- **What it does**: Prints `uname -r`, `/etc/os-release` and `sysctl net.ipv4.tcp_migrate_req`, and can look for crash traces in kernel logs (R26). No fixed version existed as of 2026-10-28, so **it does not judge "vulnerable/safe" from the version**.
- **Example**: `python3 scripts/linux_kernel_cve202698432_check.py --journalctl-kernel --out kernel98432.sarif`
- **More detail**: [linux-kernel-cve-2026-98432-check-notes.md](../security-scan/linux-kernel-cve-2026-98432-check-notes.md)

### `linux_kernel_infinitycore_check.py`
- **What it does**: Checks whether the running kernel could be affected by "Infinity Core" (six local privilege escalations published 2026-10-16) (R21). It only gives a firm version verdict for CloudLinux CL9, where the fixed build is known from a primary source; otherwise it prints the version and distro and points you to the official advisory. The script itself calls its log search "the weakest, reference-only heuristic".
- **Example**: `python3 scripts/linux_kernel_infinitycore_check.py --dmesg --out infinitycore.sarif`
- **More detail**: [linux-kernel-infinitycore-check-notes.md](../security-scan/linux-kernel-infinitycore-check-notes.md)

### `node_version_check.py`
- **What it does**: Compares `node --version` with the fixed version for each major line (22.23.4 / 24.22.1 / 26.12.1) (R25, CVE-2026-111497). Lines 20 and older have no official fix.
- **Example**: `python3 scripts/node_version_check.py --node-path /usr/local/bin/node --out node.sarif`
- **More detail**: [node-version-check-notes.md](../security-scan/node-version-check-notes.md)

### `php_version_check.py`
- **What it does**: Compares `php -v` with the "PHP2Shell" (CVE-2026-109618 / 109619) fixed versions (8.2.35 / 8.3.36 / 8.4.27 / 8.5.12), and can look for php-fpm worker-crash lines (R15). Crashes from other causes look the same.
- **Example**: `python3 scripts/php_version_check.py --journalctl-unit php-fpm --out php.sarif`
- **More detail**: [php-version-check-notes.md](../security-scan/php-version-check-notes.md)

### `python_brotli_check.py`
- **What it does**: Reads the installed `Brotli` / `brotlicffi` versions via `importlib.metadata` and compares them with the fixed versions (1.2.1 / 1.2.1.0) (R24). It exists because libraries like `requests` load these packages automatically, so apps can be affected without importing them directly, and pip-audit and similar tools may not catch it.
- **Example**: `python3 scripts/python_brotli_check.py --python /path/to/venv/bin/python --out brotli.sarif`
- **More detail**: [python-brotli-check-notes.md](../security-scan/python-brotli-check-notes.md)

### `os_patch_check_linux.py`
- **What it does**: On RHEL / Rocky / AlmaLinux, runs `dnf updateinfo list security --available` and writes the pending security updates (RHSA) as SARIF.
- **Example**: `python3 scripts/os_patch_check_linux.py --out os_patch.sarif` (default output `os_patch_linux.sarif`)
- **Caveat**: It can't run in this repo's development environment (Ubuntu), so it is **unverified**.
- **More detail**: [os-patch-check-notes.md](../security-scan/os-patch-check-notes.md)

### `os_patch_check_windows.py`
- **What it does**: On Windows, reads `Get-HotFix` (installed updates); with `--windows-pending` it also asks the Windows Update API for pending updates.
- **Example**: `python scripts\os_patch_check_windows.py --windows-pending --out os_patch_windows.sarif`
- **Caveat**: The main README lists real-machine verification as still in progress.
- **More detail**: [os-patch-check-notes.md](../security-scan/os-patch-check-notes.md)

## C. Dependencies / advisories (queries public APIs)

### `dep_cve_check.py`
- **What it does**: Checks the exact versions in your dependency files against the public OSV.dev vulnerability database and writes SARIF. Supports `requirements.txt` (`==`-pinned lines only), npm `package-lock.json`, NuGet `packages.lock.json` / `.csproj`, `poetry.lock`, `uv.lock`, `go.sum` and Maven `pom.xml`. Every option can be repeated.
- **Network**: Sends only package names and versions to `api.osv.dev`.
- **Exit codes**: 0 = no known vulnerabilities, all checked / 1 = known vulnerabilities found / 2 = could not check (never reported as "no vulnerabilities").
- **Example**: `python3 scripts/dep_cve_check.py --requirements requirements.txt --npm-lock package-lock.json --out dep_cve.sarif`
- **Caveat**: It only matches known vulnerabilities. It also runs in CI (`security-scan.yml`). Real network calls were confirmed on the repo owner's Windows PC.
- **More detail**: [dep-cve-check-notes.md](../security-scan/dep-cve-check-notes.md)

### `ghsa_lookup.py`
- **What it does**: Given a GHSA ID or CVE number, fetches affected versions, fixed versions, CWE and severity from GitHub's public Advisories API and writes them to Markdown **as-is, with no summarizing** (an LLM summary once mixed up two CVEs here). `--cve-from-sarif` looks up every CVE in a `dep_cve_check.py` SARIF.
- **Network**: `api.github.com`. Uses `GITHUB_TOKEN` / `GH_TOKEN` if set, and never prints the token.
- **Exit codes**: 0 = all fetched / 1 = some could not be fetched.
- **Example**: `python3 scripts/ghsa_lookup.py --cve CVE-2026-26030 --out ghsa_report.md`
- **More detail**: [ghsa-lookup-notes.md](../security-scan/ghsa-lookup-notes.md)

### `crosscheck_osv_ghsa.py`
- **What it does**: Reads a `dep_cve_check.py` SARIF and checks, one by one, whether OSV's fixed version agrees with GHSA's `first_patched_version`. Mismatches are listed as "needs a manual look" (a mismatch isn't necessarily an error). It reuses `ghsa_lookup.py` for fetching.
- **Network**: `api.github.com`.
- **Exit codes**: 0 = everything matches / 1 = something doesn't match or couldn't be compared.
- **Example**: `python3 scripts/crosscheck_osv_ghsa.py dep.sarif --out crosscheck.md`
- **More detail**: [dep-cve-check-notes.md](../security-scan/dep-cve-check-notes.md)

## D. Local config / code review (read-only)

### `ai_tool_config_secret_check.py`
- **What it does**: Checks config files of AI coding assistants and IDE extensions (Cline, Continue, …) for plain-text API keys, tokens and private keys. **It never prints a single character of a found value**, on screen or in SARIF; it shows only location, line, kind, length and file permissions. Environment-variable references such as `${ANTHROPIC_API_KEY}` and placeholder values are not flagged. On POSIX it also warns when other users can read the file.
- **Exit codes**: 0 = nothing found / 1 = found / 2 = error such as a missing path.
- **Example**: `python3 scripts/ai_tool_config_secret_check.py --path ~/.config/myagent --out secrets.sarif`
- **Caveat**: The list of known locations can differ by tool version and OS, so check the "locations checked" output. Not yet tried on a real user's machine (synthetic files only).
- **More detail**: [ai-tool-config-secret-check-notes.md](../security-scan/ai-tool-config-secret-check-notes.md)

### `llm_instruction_in_code_check.py`
- **What it does**: Uses regular expressions and comment structure to find "instructions to an LLM" planted in code, config and documents: instruction overrides, long LLM-style instruction comments, "don't report this" notes aimed at AI reviewers, invisible characters (tag characters, bidi controls, zero-width), and `CLAUDE.md` / `AGENTS.md` files inside dependencies. The main target is third-party code (dependencies, vendored repos).
- **Exit codes**: 0 = nothing found / 1 = found / 2 = read error.
- **Example**: `python3 scripts/llm_instruction_in_code_check.py --path node_modules --min-severity medium --out llm_instr.sarif`
- **Caveat**: Reworded or other-language instructions slip through. Security write-ups trigger it through their examples; exclude them with `--exclude-glob 'docs/*'`.
- **More detail**: [llm-instruction-in-code-check-notes.md](../security-scan/llm-instruction-in-code-check-notes.md)

## E. Active-scan helpers (need `--i-own-these` on every run)

All three use the same allowed-range check as `netcheck/netcheck.py` (defaults 127.0.0.0/8, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16; add more under `allowed_ranges` in `netcheck/config.json`). If even one target is out of range or can't be parsed, the whole run is refused with exit code 2. Targets come from stdin or `--file`.

### `zgrab2_guard.py`
- **What it does**: A gatekeeper in front of [zgrab2](https://github.com/zmap/zgrab2), which has no way to limit its own targets. It outputs only the allowed targets, in zgrab2's input format. The script itself connects to nothing except DNS for name lookups.
- **Example**: `printf '192.168.1.10\n' | python3 scripts/zgrab2_guard.py --i-own-these | zgrab2 http --port 80 > zgrab2.jsonl`
- **More detail**: [zgrab2-notes.md](../security-scan/zgrab2-notes.md)

### `http_lite_banner.py`
- **What it does**: For places without zgrab2: sends a GET to port 80 (HTTP) and 443 (HTTPS, no certificate validation) on each target and records the status and response headers. The output matches zgrab2's http module, so it loads straight into `vuln_triage.html`.
- **Example**: `printf '192.168.1.10\n' | python3 scripts/http_lite_banner.py --i-own-these > httplite.jsonl`
- **More detail**: [zgrab2-notes.md](../security-scan/zgrab2-notes.md)

### `multi_proto_lite.py`
- **What it does**: Banner grabs or connection checks for 21 non-HTTP protocols (SSH, FTP, Telnet, SMTP, Redis, Memcached, MySQL, PostgreSQL, TLS, MongoDB, MSSQL, Oracle, SMB, RDP, SNMP, MQTT, AMQP, IPP, SOCKS5, PPTP, Modbus). It sends only minimal read-only requests, never authenticates or writes. For industrial control it only does a Modbus read (function code 0x03, one register).
- **Example**: `printf '192.168.1.10\n' | python3 scripts/multi_proto_lite.py --module ssh --i-own-these > ssh.jsonl`
- **Caveat**: MSSQL, Oracle and PPTP were only self-tested against hand-made mock responses, not real servers.
- **More detail**: [zgrab2-notes.md](../security-scan/zgrab2-notes.md)

## F. Agent controls

### `agent_tool_guard.py`
- **What it does**: Checks an AI agent's tool call mechanically, outside the LLM, **before it runs** (prevention layer). It denies tools not on the allowlist, arguments that don't match the tool's definition, paths outside the workspace, secret-looking files, non-http(s) URLs, metadata services (the detection side is R10), loopback and private addresses, commands passed through a shell, and package installs from anywhere but the normal registry. Writes and command execution always need a person's approval. Decisions can be recorded in the `audit_log.py` audit log.
- **Network**: DNS lookups for URL checks only.
- **Exit codes**: `check` returns 0 = allowed / 1 = denied / 2 = input isn't valid JSON. `--demo` returns 0.
- **Example**: `python3 scripts/agent_tool_guard.py --demo` (walks through attack scenarios), `python3 scripts/agent_tool_guard.py check '{"name":"read_file","arguments":"{\"path\":\"README.md\"}"}'`
- **Caveat**: URL checks use the DNS answer at check time; to stop DNS rebinding, the real connection has to be pinned to the checked address.

### `audit_log.py`
- **What it does**: Verifies a "hash chain" JSON Lines log, where each line includes the previous line's hash, so edits, deletions and insertions in the middle are detected. `head` prints the latest sequence number and hash; if you keep those somewhere else, `--expect-seq` / `--expect-hash` later also catches lines cut off the end.
- **Exit codes**: `verify` returns 0 = chain intact / 1 = problems found / 2 = bad arguments.
- **Example**: `python3 scripts/audit_log.py verify results/local-scan/audit.jsonl --expect-seq 12 --expect-hash <hash>`
- **Caveat**: It is tamper-evident, not tamper-proof: anyone who can write the file can rebuild the whole chain.

## G. CI / helpers

### `summarize.py`
- **What it does**: Aggregates the Semgrep, Trivy, gitleaks, ZAP and dependency (SARIF) JSON produced by CI (`.github/workflows/security-scan.yml`). Output: Markdown for the job summary (default), Elastic/ECS NDJSON, or Datadog Logs JSON.
- **Exit codes**: 1 if anything hits the `--fail-on` level (none / critical / high / medium / low / secret), otherwise 0.
- **Example**: `python3 scripts/summarize.py results --fail-on high`, `python3 scripts/summarize.py results --format elastic --out scan.ndjson`

### `run_detection_regression.py`
- **What it does**: Uses the synthetic logs in `security-scan/detection-fixtures/<script>/` (positive / negative). For the 12 A scripts it checks exit codes (1 for positive, 0 for negative); for 8 B scripts (including `f5_bigip_apm_check.py`) it checks the SARIF contents. It runs in CI. The active tools in E and G, the OS patch checks and `patch_suggest.py` are out of scope.
- **Exit codes**: 0 = everything as expected / 1 = something is broken.
- **Example**: `python3 scripts/run_detection_regression.py --out regression.json`

### `run_checks.py`
- **What it does**: Runs the host-side, check-only scripts (the B-group version/patch checks and the D-group config audits) in a single pass. Each check's SARIF is written to `results/`, plus a summary (`host_checks_summary.md`, and JSON with `--json-summary`). Checks that don't apply to this host (no `dnf`, not Windows, no `php`, …) are reported as `skip` and the runner moves on; one failing check never stops the whole run.
- **Safety**: by default it does not run network checks (`dep_cve_check.py`'s OSV lookup) — add them with `--include-network`. It never invokes ownership-gated network modes such as `bind`'s `--query`; it uses only the local `named -v` read. The A-group log-analysis scripts need log input and are out of scope here (use `run_detection_regression.py` or each script directly).
- **Machine-readable output**: `--json` prints the structured result (`{"checks": [...], "summary": {...}}`) to stdout and routes the human progress to stderr, so a script or agent gets parseable results in one run; `--json-summary FILE` writes the same object to a file.
- **Exit codes**: 1 if any high finding (SARIF `level: error`) is present, else 0.
- **Example**: `python3 scripts/run_checks.py`, `python3 scripts/run_checks.py --list`, `python3 scripts/run_checks.py --only php,node`, `python3 scripts/run_checks.py --json`, `python3 scripts/run_checks.py --include-network`
- **More (including company-server operation)**: [run-checks-notes.md](../security-scan/run-checks-notes.md)

### `aggregate_host_checks.py`
- **What it does**: Merges the `run_checks.py --json` outputs collected from many hosts into one view: a per-host summary, a check×host matrix (`H<n>` high / `M<n>` medium / `ok` / `skip` / `-`), and a "high rollup" showing which hosts have a high finding for each check. Accepts files, directories, or globs. The host name comes from each file's name. Malformed or wrong-shape inputs are listed in a section rather than aborting the run.
- **Exit codes**: 1 if any host has a high finding, else 0.
- **Example**: `python3 scripts/aggregate_host_checks.py collected/`, `python3 scripts/aggregate_host_checks.py 'collected/*.json' --out fleet.md --json-out fleet.json`

### `patch_suggest.py`
- **What it does**: Drafts fix diffs from a folder of scan results. For Semgrep/SARIF findings it asks your own LLM (OpenAI-compatible, default `http://localhost:11434/v1`) for a minimal diff; for Trivy vulnerabilities it just rewrites the version string, with no LLM. gitleaks and netcheck/zgrab2 findings are out of scope. **Nothing is applied automatically**: `--apply` asks y/N for each diff. LLM-made diffs are checked by fixed rules (scope, line count, invisible characters, newly added network calls or code execution, …) and dropped if they fail.
- **Network**: Only the endpoint given by `--llm-url`. Secrets are never sent.
- **Exit codes**: 0 = OK / 1 = no diffs to apply / 2 = results folder missing.
- **Example**: `python3 scripts/patch_suggest.py results --repo . --out patches`, then after review `python3 scripts/patch_suggest.py results --apply`
- **Caveat**: Partly verified (reading a real Semgrep finding works; diff generation needs an LLM and wasn't confirmed in this sandbox).
- **More detail**: [patch-suggest-notes.md](../security-scan/patch-suggest-notes.md)

### `local_scan_server.py`
- **What it does**: A helper server so `vuln_triage.html` can run, against this repo itself, Semgrep, Trivy, gitleaks, the dependency check, the B checks, the regression tests, the A log checks, netcheck, zgrab2, the HTTP/multi-protocol banner grabs, Strix and Cairn. **It listens on 127.0.0.1 only**, and requests can't change the target path. Active tools such as zgrab2 won't run without the consent flag. Every call is written to an `audit_log.py`-style audit log.
- **Example**: `python3 scripts/local_scan_server.py --port 8766`
- **Caveat**: For local development only. Never expose it beyond localhost.
- **More detail**: [local-scan-server-notes.md](../security-scan/local-scan-server-notes.md)

### `local_scan_selfcheck.py`
- **What it does**: Checks in one go whether the server above can work on this machine (mainly Windows 11 + Docker Desktop + PowerShell): Python, docker, uv, git, whether the needed ports are free (on Windows it tells "in use" apart from "blocked"), and whether the running server answers. `--full` also runs Semgrep/Trivy/gitleaks (takes a few minutes). Results are also saved to `results/local-scan/selfcheck.txt`.
- **Network**: 127.0.0.1 (this machine) only.
- **Exit codes**: 0 = all good / 1 = something failed.
- **Example**: `python scripts\local_scan_selfcheck.py --full`
- **More detail**: [local-scan-server-notes.md](../security-scan/local-scan-server-notes.md)

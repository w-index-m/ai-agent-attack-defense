# Detection rules R1–R57

日本語: [`detection-rules-overview.ja.md`](detection-rules-overview.ja.md)

All 57 detection rules in this repository, grouped by **which attack stage they watch and which log they read**. The figure, the slide deck and this page are all built from the same data (`docs/detection-rules/rules.json`).
Formal definitions (full names, sources) are in [`shared/taxonomy.json`](../shared/taxonomy.json); the rule files (Sigma / Falco / Datadog / Elastic) and their verification details are in [`security-scan/detections/README.md`](../security-scan/detections/README.md).

![Detection rules R1–R57 at a glance](figures/detection-rules-overview.en.png)

## How to read it

- **The attack as it unfolds**: recon → exploiting known flaws → foothold & privilege → infrastructure & outbound.
- **Protected apart from the flow**: the AI agents themselves (instructions, memory, config) and core services such as DNS and certificates.
- **R6** is not a standalone rule: it ties the others into one incident when they overlap on the same source and time window.
- **Confidence**: "Primary source checked" means the technique was confirmed against the original report or official advisory (Gate 3). "Synthetic logs" means this repository showed the check tells positives from negatives on logs it generated (Gate 2). For most rules there is no check against real production logs yet. See [`security-scan/verification-gates.md`](../security-scan/verification-gates.md) (Japanese).
- **Unconfirmed**: an exploratory rule modelled on a reported technique; false-positive and miss rates are not measured yet.
- **Script**: lets you check logs or versions without a SIEM ([`scripts/README.md`](../scripts/README.md)). Blank means the rule exists only as Sigma etc.

## Recon

Looking around before the attack.

| Rule | What it watches | Log | Confidence | Script |
|---|---|---|---|---|
| **R3** | Admin-path brute force | Web access log | Primary source checked | `web_recon_burst_check.py` |
| **R35** | Port scan burst | Firewall / connection log | Synthetic logs | `port_scan_burst_check.py` |
| **R44** | WP user enumeration | Web access log | Synthetic logs | `cms_attack_check.py` |
| **R51** | Web scanner fuzzing burst | Web access log | Synthetic logs | `web_fuzz_burst_check.py` |
| **R53** | Throwaway account burst | Web access log | Synthetic logs | `web_agent_trace_check.py` |
| **R54** | User-Agent rotation | Web access log | Synthetic logs | `web_agent_trace_check.py` |

## Exploiting known flaws

Ways in through published CVEs.

| Rule | What it watches | Log | Confidence | Script |
|---|---|---|---|---|
| **R13** | WordPress wp2shell | Web access log | Primary source checked | `auto_vuln_scanner.py` (sqli-lab) |
| **R15** | PHP2Shell | Crash logs / version | Primary source checked (version check only) | `php_version_check.py` |
| **R16** | Apache mod_http2 bug | Crash logs / version | Primary source checked (version check only) |  |
| **R17** | NGINX Rift | Crash logs / version | Primary source checked (version check only) |  |
| **R18** | PHPUnit eval-stdin | Web access log | Primary source checked | `web_recon_burst_check.py` |
| **R19** | ThinkPHP RCE | Web access log | Primary source checked | `web_recon_burst_check.py` |
| **R23** | F5 BIG-IP APM OAuth | Device log / version | Primary source checked | `f5_bigip_apm_check.py` |
| **R24** | Node2Shell crash | Crash logs / version | Primary source checked, unconfirmed | `python_brotli_check.py` |
| **R25** | Unpatched Node.js | Crash logs / version | Primary source checked, unconfirmed | `node_version_check.py` |
| **R26** | Kernel TCP SYN UAF | Kernel log / version | Primary source checked, unconfirmed | `linux_kernel_cve202698432_check.py` |
| **R29** | JNDI / LDAP RCE | Network connections | Primary source checked | `jndi_rce_check.py` |
| **R36** | NemesIIS (IIS shell) | Windows process events | Synthetic logs | `nemesiis_iis_check.py` |
| **R42** | WP xmlrpc.php brute force | Web access log | Synthetic logs | `cms_attack_check.py` |
| **R45** | WP plugin known exploits | Web access log | Primary source checked | `cms_attack_check.py` |
| **R46** | Drupal known RCEs | Web access log | Primary source checked | `cms_attack_check.py` |
| **R47** | Joomla known exploits | Web access log | Primary source checked | `cms_attack_check.py` |
| **R48** | Magento CosmicSting | Web access log | Primary source checked | `cms_attack_check.py` |
| **R49** | Movable Type XML-RPC | Web access log | Primary source checked | `cms_attack_check.py` |
| **R50** | Movable Type wizard | Web access log | Primary source checked | `cms_attack_check.py` |
| **R55** | JWT alg:none forgery | Web access log | Synthetic logs | `web_agent_trace_check.py` |
| **R56** | Host-header SSRF probes | Web access log | Synthetic logs | `web_agent_trace_check.py` |
| **R57** | 5xx spike & log forging | Web access log | Synthetic logs | `web_agent_trace_check.py` |

## Foothold & privilege

Staying in and spreading after entry.

| Rule | What it watches | Log | Confidence | Script |
|---|---|---|---|---|
| **R2** | Privileged container start | Container runtime log | Primary source checked | `container_privilege_check.py` |
| **R5** | New cron / systemd job | File-write events | Primary source checked | `file_event_check.py` |
| **R7** | One parent, many attack tools | Process events | Primary source checked | `process_tool_check.py` |
| **R8** | Web shell placed or run | Process events | Synthetic logs | `file_event_check.py` / `process_tool_check.py` |
| **R21** | Kernel privilege escalation | Kernel log / version | Primary source checked, unconfirmed | `linux_kernel_infinitycore_check.py` |
| **R28** | IDE extension adds SSH key | File-write events | Primary source checked, unconfirmed | `file_event_check.py` |
| **R38** | Shell on a socket | Process events | Synthetic logs | `shell_socket_check.py` |
| **R39** | Suspicious .php content | File-write events | Synthetic logs | `webroot_php_content_check.py` |
| **R40** | Privesc enumeration burst | Process events | Synthetic logs | `privesc_enum_burst_check.py` |
| **R41** | GTFOBins-style shell escape | Process events | Synthetic logs | `gtfobins_shell_escape_check.py` |

## Infrastructure & outbound

Calls to AI, commands, data going out.

| Rule | What it watches | Log | Confidence | Script |
|---|---|---|---|---|
| **R1** | Server → LLM API | Proxy / network log | Primary source checked | `proxy_egress_check.py` |
| **R4** | Server → chat API (C2) | Proxy / network log | Primary source checked | `proxy_egress_check.py` |
| **R30** | One account, many IPs | Authentication log | Primary source checked, unconfirmed | `auth_proxy_rotation_check.py` |
| **R31** | Server → crypto exchange | Proxy / network log | Primary source checked | `proxy_egress_check.py` |
| **R33** | Server → webhook / OAST | Proxy / network log | Synthetic logs | `proxy_egress_check.py` |
| **R37** | Web/PHP callback out | Network connections | Synthetic logs | `webserver_egress_check.py` |
| **R43** | WP pingback reflection | Web access log | Primary source checked | `cms_attack_check.py` |
| **R52** | Meterpreter-style C2 | Firewall / connection log | Synthetic logs | `meterpreter_c2_check.py` |

## Attacks on AI agents

Hijacking an agent's instructions, memory, config.

| Rule | What it watches | Log | Confidence | Script |
|---|---|---|---|---|
| **R9** | Egress steered by injected content | Proxy / network log | Primary source checked | `proxy_egress_check.py` |
| **R10** | Cloud metadata credential access | Proxy / network log | Primary source checked | `proxy_egress_check.py` |
| **R11** | Tool calls nobody asked for | App tool-call log | No generic signature |  |
| **R20** | Agents passing notes as Markdown | File-write events | Primary source checked, unconfirmed | `file_event_check.py` |
| **R27** | GitLost: private read → public write | CI workflow events | Primary source checked, unconfirmed | `github_workflow_leak_check.py` |
| **R32** | Memory file poisoned → later egress | File-write events | Synthetic logs | `memory_poisoning_check.py` |
| **R34** | AI / IDE config rewritten | File-write events | Synthetic logs | `file_event_check.py` |

## Core services (DNS, certificates)

Breaking trust in DNS and TLS.

| Rule | What it watches | Log | Confidence | Script |
|---|---|---|---|---|
| **R12** | DNS water torture | DNS query log | Synthetic logs | `dns_water_torture_check.py` |
| **R14** | Compromised CA (eMudhra) | TLS / trust store | Primary source checked | `java_cacerts_emudhra_check.py` |
| **R22** | BIND 9 GSS-TSIG | Device log / version | Primary source checked | `bind_version_check.py` |

## Correlation

Ties the other rules into one incident.

| Rule | What it watches | Log | Confidence | Script |
|---|---|---|---|---|
| **R6** | Correlates several rules firing together | SIEM (across logs) | Primary source checked | `process_tool_check.py` |

## Regenerating

```bash
pip install cairosvg
python3 docs/detection-rules/build_rules_overview.py
```

When you add a rule, add it to both `shared/taxonomy.json` and `docs/detection-rules/rules.json`, then regenerate (the script stops and tells you if only one has it). The slide deck is built with `node docs/slides/build_detection_rules_overview_deck.js`.

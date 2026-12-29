# Preparing a company for attacks in the AI era

Seven things to watch and R35 port scan detection, with mappings to IPA, OWASP and CISSP

This is the Markdown edition of the talk [`ai-era-attack-defense_EN.pptx`](ai-era-attack-defense_EN.pptx) (22 slides).
Japanese edition: [`ai-era-attack-defense.md`](ai-era-attack-defense.md). The material comes from this repository's
research notes (`security-scan/defense-playbook.en.md` and others). No attack procedures are covered.

---

## 1. Three takeaways

```mermaid
flowchart LR
  A["Same techniques<br/>new speed and scale"] --> B["Reduce, patch, notice"] --> C["People verify<br/>AI verdicts"]
```

1. **Same techniques, new speed and scale** — AI agents run reconnaissance and exploitation faster and wider than people. Assume a newly disclosed flaw will be targeted, whoever you are.
2. **Reduce, patch, notice** — Shrink what is reachable from outside, patch edge devices first, and make reconnaissance such as port scans visible.
3. **People verify AI verdicts** — Your own AI tools are attack surface. Never decide on an AI assessment's "no issue" alone.

## 2. What changed: familiar techniques at machine speed

| Figure | What it means | Source |
|---|---|---|
| < 10 hours | An AI-assisted intrusion of a scale that usually takes about two weeks | Unit 42, 2026-09 |
| Seconds | How quickly autonomous attack frameworks move to the next stage (seconds to tens of seconds) | GTIG/Mandiant, 2026-10-30 |
| Fresh flaws | LLMs automate patch diffing, so known flaws are weaponized quickly | GTIG, 2026-11-17 (summary) |

Speed costs stealth: these tools leave many traces, so there is room to notice. They still reach their goals.
Figures are as stated in each report and transcribed by the repository; they were not independently verified.

## 3. Attackers start with what is visible from outside

- **Cheap to probe, no login needed** — open ports, version banners, admin pages and exposed files are visible to anyone (JPCERT/CC)
- **Hit new flaws before they are patched** — the version visible from outside is the first thing they want (GTIG, November)
- **Untargeted and wide** — not just online shops: library catalogs and university booking sites too (Macnica)
- **No line between probing and attacking** — recon shifts to checking admin pages and backups, then to SQL injection attempts (Scutum)

Inference: "we're not worth targeting" is no reason to put defenses off.

## 4. What attackers look at first, and where to defend

| What is seen | Where to defend | How to defend and notice |
|---|---|---|
| Open ports (DB, admin) | Perimeter firewall | DB reachable only from app servers; admin ports never exposed. R35 notices scans |
| Server version banners | Server config, operations | Remove version strings. Hiding does not fix the flaw; patching does |
| Admin-looking URLs | Perimeter (VPN, IP limits), auth | Behind VPN or IP limits, plus MFA. R3 notices enumeration |
| .env, .git, backups | Where files sit on the server | Keep them out of the web root. If exposed, reissue the credentials |
| Public app APIs | App authorization, rate limits | Authorize every request server-side. Checked by hand |

Four layers: perimeter / server and app config / monitoring / operations (patching).

## 5. At first, defenders see only their own logs

| View | Situation | Examples | Rules |
|---|---|---|---|
| Inbound traces | Recon and web attacks from outside | Bursts of requests, spikes in 404 and 403, outside access to admin pages | R3, R35 |
| Activity on a foothold | After intrusion, on your servers | Traffic to LLM APIs (R1), privileged containers (R2), rapid tool launches (R7) | R1, R2, R4, R5, R7 |
| Your own agents | Agents used in-house | Approval and scope, execution logs, permissions and sub-agents | G1 to G6 |

LLM traffic from the attacker's infrastructure is invisible to you. So the first place to look is the logs of what is reachable from outside (R3, R35).

### Detection rules at a glance (R1–R7)

These are the detection rules that appear in this deck. The R numbers are the rule numbers in this repository.

| Rule | What it notices | Log to watch | Stage |
|---|---|---|---|
| R1 | Server hosts contacting an external LLM API | Proxy logs | After a foothold |
| R2 | A privileged, raw-socket or host-network container starting | Host audit log (auditd) | After a foothold |
| R3 | Probing admin-style paths (one source, over 30 responses of 401/403/404 in a minute) | Web and WAF access logs | Incoming |
| R4 | Server hosts contacting a messaging API (Telegram, Discord, Slack, Signal): possible remote control | Proxy logs | After a foothold |
| R5 | A new cron or systemd persistence entry | File change logs | After a foothold |
| R7 | One parent process launching attack tools in quick succession (5 or more kinds in 5 minutes) | Process start logs | After a foothold |

There is no R6. R32 (writes to an agent's persistent memory) is covered in section 6, and R35 (port scans) in section 7. The repository has rules up to R57; only the ones that appear in this deck are listed here. Tune the thresholds to your own logs. The rules themselves are in [`security-scan/detections/sigma/`](../../security-scan/detections/sigma/).

## 6. Seven things a company should watch

| # | Item | Group |
|---|---|---|
| 1 | Inventory what is reachable from outside and close what you don't need | Reduce |
| 2 | Patch fast, edge devices first | Reduce |
| 3 | Isolate admin panels and require MFA | Reduce |
| 4 | Keep secrets out of public locations | Reduce |
| 5 | Make reconnaissance visible and keep logs | Notice |
| 6 | Review your own AI use | Your AI |
| 7 | Don't take your own AI assessment at face value | Your AI |

The order is partly an inference. Set it to fit your own exposure and business.

### 1, 2 Shrink the outside surface and patch the edge first

- List open ports, admin panels, VPN appliances and public APIs. Check with netcheck, the repo's own read-only exposure checker.
- Patch order: (1) internet-facing devices (VPN, FW, admin) → (2) flaws exploitable without authentication → (3) flaws with public exploit code. Internal-only devices come after.
- Per-device interim measures when you can't patch yet (source limits, disabling the feature, blocking rules). Set your own target days and measure.

### 3, 4 Keep admin panels and secrets out of reach

- Put admin panels behind VPN or IP restrictions and require MFA.
- Pitfall: if one-time passwords are stored in plaintext in the DB, MFA can be bypassed.
- Keep .env files, configs and backups out of the web root. Scan repositories, history included, with gitleaks. Don't just delete a found key: revoke and reissue it.

### 5 Notice recon and set a time to containment

| Signal | What | Default condition |
|---|---|---|
| R35 | Port scan | One source hits over 50 distinct ports in 60 s |
| R3 | Admin path enumeration | Over 30 401/403/404s from one source in 1 min |
| R7 | Rapid offensive-tool launches | One parent starts 5+ kinds of tools in 5 min |

Detection alone doesn't stop them. Pre-approve small, easily reversed automatic actions (such as revoking sessions); have high-impact actions wait for a person. Set a detection-to-first-action target and measure it in drills.

### 6, 7 Your own AI is attack surface, and only one input

- Check for plaintext API keys in AI dev-tool config files.
- Poisoning of an agent's persistent memory such as CLAUDE.md (R32).
- Give agents approval, scope and logging (G1 to G6).
- A small model (3B) dismissed real vulnerabilities as "false positives" 2 times out of 5 (the repo's AI-SAST test). Never accept "no vulnerability" alone; people make the final call and keep the reasons.

## 7. R35: noticing the port scan itself

```mermaid
flowchart LR
  S["Scanning source IP<br/>(nmap, masscan, etc.)"] -->|":22 :80 :443 :3306 :8080 ..."| F["Firewall<br/>← count these logs"] --> V["Public server"]
```

Alert when one source IP connects to more than 50 distinct destination ports within 60 seconds. Repeated hits on the same port count once.
The numbers are defaults; tune them to your normal traffic.

| Mechanism | What it watches | Which logs |
|---|---|---|
| netcheck | Checking your own assets yourself | — (you check from outside) |
| R7 | The launch of scanning tools | Process logs on a compromised host |
| R3 | Enumeration of admin paths on the web | Web and WAF access logs |
| **R35** | **The port connections themselves** | **Firewall and connection logs** |

- Sources prone to false positives: legitimate scanners and monitoring tools, NAT gateways and load balancers, internal IT discovery tools. Use allowlists or tune thresholds, and start with alerts only.
- What was verified: on synthetic logs, 1 scan detected and 0 false positives. Not yet confirmed on real firewall or NetFlow logs.

## 8. IPA's 10 Major Threats 2026 and this deck's seven items

The most familiar yardstick for Japanese companies. Here is the 2026 list for organizations, with this deck's seven items beside it.

| Rank | Threat (organizations) | Items |
|---|---|---|
| 1 | Damage from ransomware attacks | 1, 2, 5 |
| 2 | Attacks on the supply chain and contractors | 2 |
| 3 | **Cyber risks around the use of AI (new)** | **6, 7** |
| 4 | Attacks exploiting system vulnerabilities | 1, 2 |
| 5 | Targeted attacks aimed at confidential information | 4, 5 |
| 6 | Cyberattacks driven by geopolitical risk (incl. information warfare) | — |
| 7 | Information leaks through insider misconduct, etc. | — |
| 8 | Attacks on remote-work environments and systems | 2, 3 |
| 9 | DDoS attacks | — |
| 10 | Business email compromise | — |

"—" means the threat is not covered in this deck. The ranking and threat names come from IPA (English names are our translation);
the item mapping is this deck's own judgment. IPA notes that the ranking is not a priority order for countermeasures; decide based on your own position and environment.

For #3, "Cyber risks around the use of AI", IPA's explainer names unapproved AI use at work (shadow AI), using generated output without checking it (hallucination),
and vulnerabilities in AI itself, among others. These match items 6 and 7.

**IPA Information Security Guidelines for SMEs, v4.0**

- "Take backups!" joined the five basic rules, which are now six → first-week step 6 (test recovery)
- The "5-minute self-check" added "block unneeded traffic from outside into the internal network" and "run websites safely" → items 1 and 2

Based on IPA "Information Security 10 Major Threats 2026" (incl. the organizations explainer) <https://www.ipa.go.jp/security/10threats/10threats2026.html>
and IPA "Information Security Guidelines for SMEs" <https://www.ipa.go.jp/security/guide/sme/about.html> (summarized and translated by us).

### #2 Supply chain: Japan's SCS evaluation scheme (★3, ★4)

A buyer shows a supplier the level (stars) it needs, encourages the measures and checks how they are done. Suppliers no longer answer a
different checklist for every customer, and the scheme is expected to help small and medium businesses most. If customers ask you for security measures, ★3 is the floor.

| | ★3 | ★4 |
|---|---|---|
| Attacks assumed | Common attacks on widely known flaws | Attacks whose supply stoppage would hit partners hard |
| Positioning | The minimum for every company | The standard to aim for |
| Requirements | 26 | 43 |
| Valid for | 1 year | 3 years |
| How assessed | Self-assessment checked by an expert | Third-party (on-site audit, vulnerability testing) |

- The seven categories (governance, supplier management, risk identification, protection, detection, incident response, incident recovery) map to the six NIST CSF functions (govern, identify, protect, detect, respond, recover).
- Applications for ★3 and ★4 are planned to open in March 2027. ★5 is under consideration. Higher levels include lower ones, but ★3 is not a prerequisite for ★4.
- The SCS security experts who check ★3 and assess ★4 must hold a credential such as CISSP.

Based on IPA "Supply chain security evaluation scheme (SCS evaluation scheme)" <https://www.ipa.go.jp/security/scs/details.html> (summarized and translated by us).

## 9. Through the OWASP lens: the Web and AI Top 10s

**What is OWASP:** a nonprofit, worldwide community working to improve software security, especially web and app security
(Open Worldwide Application Security Project, formerly Open Web Application Security Project). Its work is free for anyone, and its
"Top 10" lists of common weaknesses are widely used.

A shared vocabulary with development and testing vendors. IDs and names are OWASP's official categories; which item each one matches is this deck's own mapping.

**OWASP Top 10:2025 (web apps)**

| ID | Name | Where in this deck |
|---|---|---|
| A01 | Broken Access Control | Public API authorization, admin pages (item 3) |
| A02 | Security Misconfiguration | Version banners, exposed .env, plaintext keys (items 4, 6) |
| A03 | Software Supply Chain Failures | Outdated components = slow patching (item 2) |
| A04 | Cryptographic Failures | One-time passwords stored in plaintext (item 3) |
| A05 | Injection | SQL injection attempts (section 3) |
| A07 | Authentication Failures | MFA gets bypassed (item 3) |
| A09 | Security Logging & Alerting Failures | Missing recon → R35, R3 (item 5) |

**OWASP Top 10 for LLM Applications 2025 (AI)**

| ID | Name | Where in this deck |
|---|---|---|
| LLM06 | Excessive Agency | Permissions given to agents, G1–G6 (item 6) |
| LLM04 | Data and Model Poisoning | Writes to persistent memory, R32 (item 6) |
| LLM09 | Misinformation | Trusting an AI "all clear" as is (item 7) |
| LLM01 | Prompt Injection | For reference: check first if you expose your own AI |

Some IDs differ from the 2021 edition (e.g. Injection moved from A03 to A05; outdated components, A06 in 2021, grew into A03).
Plaintext API keys in config files are a misconfiguration rather than an AI-specific issue, so they are treated under A02.

### Similar but different: prompt injection and OS command injection

Both belong to the injection family, where input meant as data ends up treated as a command. They differ in what they target and how you defend.

| | OS command injection (A05, CWE-78) | Prompt injection (LLM01) |
|---|---|---|
| What happens | Input gets mixed into a server OS command and runs on the server | Input, or text the AI reads (web pages, documents), gets mixed into its instructions, and the AI does what the attacker says |
| Can it be prevented | The target is a machine (the shell), so keeping input separate from commands reliably prevents it | Instructions and text share the same language, so there is no clean way to separate them and it is hard to stop fully |
| How it gets in | Usually through an input field | It can succeed without anyone typing it, hidden in content the AI fetches |

Calling it "the AI version of OS command injection" helps intuition, but this deck treats A05 and LLM01 as separate items.

Sources: OWASP <https://owasp.org>, OWASP Top 10 <https://owasp.org/www-project-top-ten/>, OWASP Top 10:2025 <https://owasp.org/Top10/2025/>, OWASP Top 10 for LLM Applications 2025 <https://genai.owasp.org/resource/owasp-top-10-for-llm-applications-2025/>

## 10. For reference: the eight CISSP domains (for security teams)

A reference view for security teams and CISOs: the seven items and R35 placed on the eight CISSP (ISC2 certification) domains. One measure can span several domains.

| Domain | In a few words | Items |
|---|---|---|
| 1 Security and Risk Management | Decide what to protect and what to fix first | 2, 7 |
| 2 Asset Security | Know what you have and where it is | 1, 4 |
| 3 Security Architecture and Engineering | Build it to be defensible (isolation, how AI fits in) | 3, 6 |
| 4 Communication and Network Security | Narrow the paths in from outside, keep logs | 1, 3, R35 |
| 5 Identity and Access Management | Who can do what (MFA, least privilege) | 3, 6 |
| 6 Security Assessment and Testing | Check, and have people verify results | 1, 7, R35 |
| 7 Security Operations | Patching, monitoring, response | 2, 5, R35 |
| 8 Software Development Security | No secrets or holes left in code and config | 4, 6 |

Domain names follow the ISC2 exam outline effective 2024-04-15. The mapping is this deck's own, not an official one.
Source: ISC2 CISSP Certification Exam Outline <https://www.isc2.org/Certifications/cissp/Certification-Exam-Outline>

## 11. What to do in the first week

| # | Step | What |
|---|---|---|
| 1 | Check exposure | Run netcheck on your assets. Are admin consoles reachable? |
| 2 | Inventory secrets | Run gitleaks on full history; revoke and reissue any key found |
| 3 | Restrict egress | Block server traffic to LLM APIs and messaging by default |
| 4 | Tighten IAM | Find allow-everything grants and narrow them |
| 5 | Add detection | Start with R1, R4 and R2, alerts only |
| 6 | Test recovery | Actually restore from immutable backups |

**Where SMEs actually stand (IPA's 2024 survey of 4,191 Japanese SMEs)**

- **48.0%** — share of companies hit by unauthorized access where an unpatched vulnerability was the way in; the most common method → step 2, patch fast
- **5.8 days** — average time to recover. Average damage was 730,000 yen, and about 70% saw effects on business partners → step 6, test recovery

Based on IPA "2024 survey of information security measures at SMEs" report (May 2025) and
IPA press release on the preliminary results (2025-02-14) <https://www.ipa.go.jp/pressrelease/2024/press20250214.html> (summarized and translated by us).

**Next step: make it visible with SECURITY ACTION**

After checking yourself with the basic rules and the "5-minute self-check", you can self-declare your efforts through IPA's SECURITY ACTION.
It is a scheme in which small and medium businesses declare on their own that they are working on information security, with two levels: one star and two stars.
Declaring lets you use the logo, and some subsidies and loan programs use it, for example as extra points in a Saitama Prefecture subsidy review (see IPA's page for each level's conditions).

Based on IPA "SECURITY ACTION" <https://www.ipa.go.jp/security/security-action/> (summarized and translated by us).

## 12. Summary

1. **Same techniques, new speed and scale** — assume new flaws get targeted, whoever you are.
2. **Reduce, patch fast, notice** — close the outside surface, patch the edge first, catch recon with R35 and R3.
3. **Protect your own AI too** — review configs, memory and permissions; people verify AI verdicts.

**Limits of this deck**

- The order of the seven items is partly inferred
- Report figures are transcribed, not independently verified
- R35 is tested on synthetic logs only, not real ones
- The IPA, OWASP and CISSP mappings are this deck's own (not official tables)
- No attack procedures are covered

## References

| Source | Where used | URL |
|---|---|---|
| IPA "Information Security 10 Major Threats 2026" (incl. the organizations explainer) | Section 8 (ranking, #3 contents) | <https://www.ipa.go.jp/security/10threats/10threats2026.html> |
| IPA "Information Security Guidelines for SMEs", v4.0 | Section 8 (basic rules, self-check) | <https://www.ipa.go.jp/security/guide/sme/about.html> |
| IPA "Supply chain security evaluation scheme (SCS evaluation scheme)" | Section 8 (★3, ★4) | <https://www.ipa.go.jp/security/scs/details.html> |
| IPA "2024 survey of information security measures at SMEs" report (May 2025) | Section 11 (48.0%, 5.8 days, etc.) | See IPA's official site |
| IPA press release on the 2024 SME survey, preliminary results (2025-02-14) | Section 11 (same) | <https://www.ipa.go.jp/pressrelease/2024/press20250214.html> |
| IPA "SECURITY ACTION" (SME self-declaration scheme) | Section 11 (next step) | <https://www.ipa.go.jp/security/security-action/> |
| OWASP (the organization) and OWASP Top 10:2025 | Section 9 | <https://owasp.org>, <https://owasp.org/www-project-top-ten/>, <https://owasp.org/Top10/2025/> |
| OWASP Top 10 for LLM Applications 2025 | Section 9 | <https://genai.owasp.org/resource/owasp-top-10-for-llm-applications-2025/> |
| ISC2 "CISSP Certification Exam Outline" (effective 2024-04-15) | Section 10 (eight domains) | <https://www.isc2.org/Certifications/cissp/Certification-Exam-Outline> |
| Reports by Unit 42, GTIG/Mandiant, JPCERT/CC, Macnica, Scutum, NISC | Sections 2–6 (named in the text) | URLs in the repo's research notes (`security-scan/`) |
| ai-agent-attack-defense repository (defense playbook, detection rule R35, etc.) | Throughout | <https://github.com/w-index-m/ai-agent-attack-defense> |

IPA material is summarized and translated by us, not quoted verbatim. Which item each source maps to is this deck's own judgment.

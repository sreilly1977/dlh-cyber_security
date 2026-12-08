# DLH Cyber Security Academy Repository

<div align="center">

![Security+ Badge](https://img.shields.io/badge/CompTIA-Security%2B-yellow)
![Academy Badge](https://img.shields.io/badge/Luxembourg-CS_Academy-blue)

</div>

A comprehensive cybersecurity study repository structured around five learning tracks — foundational coursework, applied blue team operations, threat detection, incident response/digital forensics, and GRC — supplemented by a practical SOC notes collection, and a reference library. Content aligns with the CompTIA Security+ (SY0-701) certification exam domains and NIST/CIS security frameworks.

## Repository Structure

| Directory | Description |
|-----------|-------------|
| [`blue_team/`](https://github.com/sreilly1977/dlh-cyber_security/tree/main/blue_team) | Applied defensive operations through a scenario-driven case study (MedDefense) |
| [`common_core/`](https://github.com/sreilly1977/dlh-cyber_security/tree/main/common_core) | Foundational coursework covering all five Security+ domains |
| [`grc/`](https://github.com/sreilly1977/dlh-cyber_security/tree/main/grc) | Applied governance, risk and compliance through a scenario-driven case study (MedDefense) |
| [`ir_dfir_playbook/`](https://github.com/sreilly1977/dlh-cyber_security/tree/main/ir_dfir_playbook/) | Incident response and digital forensics through a scenario-driven case study (MedDefense) |
| [`notes/`](https://github.com/sreilly1977/dlh-cyber_security/tree/main/notes) | Practical SOC references — Splunk/Wazuh queries, open-source security stack architecture, and project presentations |
| [`reference_libraries/`](https://github.com/sreilly1977/dlh-cyber_security/tree/main/reference_libraries/) | Official publications from CIS, CISA, CompTIA, Crypt101, Gartner, HIPAA, KnowB4, Micorsoft, NIST CSF & Special Publications, NSA, and SANS |
| [`threat_detection/`](https://github.com/sreilly1977/dlh-cyber_security/tree/main/threat_detection/) | Threat detection and analysis through a scenario-driven case study (MedDefense) |

---

## `common_core/`

Foundational coursework organized into sub-modules aligned with CompTIA Security+ (SY0-701) domains. Each sub-module builds theoretical knowledge with practical application examples.

| Directory | Description | Security+ Domain |
|-----------|-------------|------------------|
| [`cybersecurity_basics/`](https://github.com/sreilly1977/dlh-cyber_security/tree/main/common_core/cybersecurity_basics) | Foundational concepts, terminology, and core principles | Domain 1.0 |
| [`network_security/`](https://github.com/sreilly1977/dlh-cyber_security/tree/main/common_core/network_security) | Network protocols, segmentation, firewalls, and monitoring | Domains 1.0, 2.0 |
| [`linux_security/`](https://github.com/sreilly1977/dlh-cyber_security/tree/main/common_core/linux_security) | Linux system hardening, permissions, and secure administration | Domains 3.0, 4.0 |
| [`scripting_cyber/`](https://github.com/sreilly1977/dlh-cyber_security/tree/main/common_core/scripting_cyber) | Python automation scripts for security tasks and analysis | Domain 4.0 |
| [`security_policy_analysis/`](https://github.com/sreilly1977/dlh-cyber_security/tree/main/common_core/security_policy_analysis) | Policy frameworks, compliance requirements, and governance | Domain 5.0 |
| [`threat-modeling-fundamentals/`](https://github.com/sreilly1977/dlh-cyber_security/tree/main/common_core/threat-modeling-fundamentals) | Methodologies for identifying and assessing threats | Domain 1.0 |
| [`understanding_vulnerabilities/`](https://github.com/sreilly1977/dlh-cyber_security/tree/main/common_core/understanding_vulnerabilities) | CVE tracking, vulnerability scanning, and mitigation strategies | Domain 1.0 |
| [`web_application_security/`](https://github.com/sreilly1977/dlh-cyber_security/tree/main/common_core/web_application_security) | Web app vulnerabilities, OWASP Top 10, and secure coding practices | Domain 2.0 |

See the [`common_core/README.md`](https://github.com/sreilly1977/dlh-cyber_security/blob/main/common_core/README.md) for the full curriculum map.

---

## `blue_team/`

Applied defensive operations through a scenario-driven case study centered on MedDefense, a fictional healthcare organization.

### Part 1 — Foundations (Modules 1–6)

| Directory | Focus | Exercises |
|-----------|-------|-----------|
| [`1x00_first_watch/`](https://github.com/sreilly1977/dlh-cyber_security/tree/main/blue_team/1x00_first_watch) | SOC fundamentals, incident classification, asset discovery, control gap analysis, security posture assessment | 18 |
| [`1x01_know_your_enemy/`](https://github.com/sreilly1977/dlh-cyber_security/tree/main/blue_team/1x01_know_your_enemy) | Threat intelligence, ransomware (RaaS) analysis, insider threats, social engineering, supply chain risks, MITRE ATT&CK mapping | 19 |
| [`1x02_the_weak_links/`](https://github.com/sreilly1977/dlh-cyber_security/tree/main/blue_team/1x02_the_weak_links) | Vulnerability management, CVE/CVSS/CWE analysis, exploit hunting, Lynis auditing, OSINT, remediation prioritization | 24 |
| [`1x03_defense_blueprint/`](https://github.com/sreilly1977/dlh-cyber_security/tree/main/blue_team/1x03_defense_blueprint) | NIST CSF and CIS Controls mapping, governance, risk quantification (ALE), cost-benefit analysis, budget allocation, executive briefings | 20 |
| [`1x04_crypto_foundation/`](https://github.com/sreilly1977/dlh-cyber_security/tree/main/blue_team/1x04_crypto_foundation) | Cryptographic principles, PKI, encryption standards, cryptographic protocol analysis, cipher implementation | 24 |
| [`1x05_board_briefing/`](https://github.com/sreilly1977/dlh-cyber_security/tree/main/blue_team/1x05_board_briefing) | Executive communication, risk reporting, security governance presentations, stakeholder management | 10 |

### Part 2 — Applied Hardening (Modules 7–12)

| Directory | Focus | Exercises |
|-----------|-------|-----------|
| [`2x00_locking_the_gates/`](https://github.com/sreilly1977/dlh-cyber_security/tree/main/blue_team/2x00_locking_the_gates) | Network perimeter defenses, firewall rule management, access control lists, segmentation strategies | 18 |
| [`2x01_windows_fortress/`](https://github.com/sreilly1977/dlh-cyber_security/tree/main/blue_team/2x01_windows_fortress) | Windows security hardening, Group Policy Objects, Active Directory security, privilege management | 17 |
| [`2x02_eyes_on_endpoint/`](https://github.com/sreilly1977/dlh-cyber_security/tree/main/blue_team/2x02_eyes_on_endpoint) | Endpoint detection and response, EDR configuration, Sysmon deployment, host-based monitoring | 16 |
| [`2x03_patch_equation/`](https://github.com/sreilly1977/dlh-cyber_security/tree/main/blue_team/2x03_patch_equation) | Vulnerability management lifecycle, patch prioritization, deployment strategies, compliance scanning | 16 |
| [`2x04_perimeter_defense/`](https://github.com/sreilly1977/dlh-cyber_security/tree/main/blue_team/2x04_perimeter_defense) | Network defense control plane, nftables rule enforcement, protocol auditing, Suricata IDS analysis, PCAP investigation, DNS filtering | 16 |
| [`2x05_defensible_endpoint/`](https://github.com/sreilly1977/dlh-cyber_security/tree/main/blue_team/2x05_defensible_endpoint) | Integrated endpoint hardening capstone, baseline snapshots, Linux/Windows hardening, telemetry deployment, compliance reporting, handoff packaging | 12 |

### Part 3 — Detection & Response Operations (Modules 13-18)

| Directory | Focus | Exercises |
|-----------|-------|-----------|
| [`3x00_evidence_pipeline/`](https://github.com/sreilly1977/dlh-cyber_security/tree/main/blue_team/3x00_evidence_pipeline) | Evidence pipeline construction, multi-format log parsing, data normalization, schema validation, event enrichment, timeline indexing | 16 |
| [`3x01_reading_the_noise/`](https://github.com/sreilly1977/dlh-cyber_security/tree/main/blue_team/3x01_reading_the_noise) | Behavioral baseline construction from enriched event data: format analysis, field indexing, query toolkit, event taxonomy, authentication/process/network/file baselines, temporal activity profiling, anomaly detection across auth/process/network sources, cross-source correlation, anomaly ranking, and self-contained baseline package assembly | 17 |
| [`3x02_the_alert_factory/`](https://github.com/sreilly1977/dlh-cyber_security/tree/main/blue_team/3x02_the_alert_factory) | Detection engineering with Sigma rules: detection matrix mapping, rule authoring across signature/correlation types, Sigma rule execution, correlation primitives, false-positive baseline measurement, rule tuning, attack coverage mapping, rule quality scoring and prioritization, alert generation, and detection catalog assembly | 17 |
| [`3x03_triage_shift/`](https://github.com/sreilly1977/dlh-cyber_security/tree/main/blue_team/3x03_triage_shift) | SOC triage operations: alert queue assessment, triaging true positives, false positives, benign, and ambiguous auth/process/network alerts with IOC context joins, cross-alert correlation, priority conflict resolution, FP tuning, incident assembly, shift metrics, and bounded shift handoff report writing | 15 |
| [`3x04_cross_platform_detection/`](https://github.com/sreilly1977/dlh-cyber_security/tree/main/blue_team/3x04_cross_platform_detection) | Multi-platform and multi-interface detection evaluation: CLI vs Wazuh dashboard/export comparison, Sigma-to-native XML rule translation, cross-tool query language analysis (jq, Sigma, KQL, Lucene), workflow and tradeoff comparison, tool evaluation packaging, field name translation tables, and vendor brief assembly for stakeholder review | 16 |
| [`3x05_the_24_hour_watch/`](https://github.com/sreilly1977/dlh-cyber_security/tree/main/blue_team/3x05_the_24_hour_watch) | SOC Tier 1 capstone simulation: 24-hour watch operations for MedDefense Health Systems detecting HC-RED7 cluster, including enriched event pipeline ingestion, behavioral baseline construction, Sigma-based detection engineering, multi-alert triage and correlation, deep-dive incident investigation (Incidents A, B, C), containment strategy, IOC packaging, detection tuning recommendations, and formal shift handoff documentation | 15 |

See the [`blue_team/README.md`](https://github.com/sreilly1977/dlh-cyber_security/blob/main/blue_team/README.md) for the full curriculum map.

---

## `threat_detection/`

Applied threat detection operations through a scenario-driven case study centered on MedDefense, a fictional healthcare organization.

### Part 4 — Cybersecurity threat detection and analysis (Modules 19-24)
| Directory | Focus | Exercises |
|-----------|-------|-----------|
| [`4x00_phishing_dissection/`](https://github.com/sreilly1977/dlh-cyber_security/tree/main/threat_detection/4x00_phishing_dissection) | Phishing email forensics: header authentication (SPF/DKIM/DMARC), attachment metadata extraction, URL defanging, sandbox analysis, and IOC mapping to MITRE ATT&CK TTPs | 15 |
| [`4x01_wire_shark_territory/`](https://github.com/sreilly1977/dlh-cyber_security/tree/main/threat_detection/4x01_wire_shark_territory) | Network traffic analysis: packet capture filtering, protocol decoding, C2 traffic identification, data exfiltration patterns, and timeline reconstruction | 12 |
| [`4x02_intelligence_driven_defense/`](https://github.com/sreilly1977/dlh-cyber_security/tree/main/threat_detection/4x02_intelligence_driven_defense) | Threat intelligence integration: IOCs, TLP handling, feed aggregation, and mapping intelligence to defensive controls | 15 |
| [`4x03_malware_awareness/`](https://github.com/sreilly1977/dlh-cyber_security/tree/main/threat_detection/4x03_malware_awareness) | Malware fundamentals: static/dynamic analysis, PE headers, packers, sandbox execution, and behavioral indicators | 15 |
| [`4x04_threat_hunting/`](https://github.com/sreilly1977/dlh-cyber_security/tree/main/threat_detection/4x04_threat_hunting) | Proactive hunting: hypothesis-driven searches, log correlation, anomaly detection, and artifact triage | 15 |
| [`4x05_attack_reconstruction/`](https://github.com/sreilly1977/dlh-cyber_security/tree/main/threat_detection/4x05_attack_reconstruction) | Post-incident reconstruction: kill chain mapping, attacker TTP synthesis, and forensic timeline assembly | 16 |

See the [`threat_detection/README.md`](https://github.com/sreilly1977/dlh-cyber_security/blob/main/threat_detection/README.md) for the full curriculum map.

---

## `ir_dfir_playbook/`

Applied incident response and digital forensics through a scenario-driven case study centered on MedDefense, a fictional healthcare organization.

### Part 5 - Cybersecurity incident response and digital forensics (modules 25-30)
| Directory | Focus | Exercises |
|-----------|-------|-----------|
| [`5x00_incident_response/`](https://github.com/sreilly1977/dlh-cyber_security/blob/main/ir_dfir_playbook/5x00_incident_response) | IR capability build: severity matrix with escalation rules, IR team structure and authority ceilings, reusable playbook template, populated playbooks (credential exposure, clinical degradation, insider access), and executive, legal, regulator, and patient communication templates aligned to 45 CFR 164.404 | 10 |
| [`5x01_Contain_Control/`](https://github.com/sreilly1977/dlh-cyber_security/blob/main/ir_dfir_playbook/5x01_Contain_Control) | Live incident execution: authoritative incident timeline, order-of-volatility evidence preservation, containment trade-off analysis and execution, eradication checklist with verification, proof-based recovery validation, and a stand-alone incident handoff package | 7 |
| [`5x02_evidence_trail/`](https://github.com/sreilly1977/dlh-cyber_security/tree/main/ir_dfir_playbook/5x02_evidence_trail) | Forensic investigation of the contained WST-WS-031 incident: chain-of-custody records, memory and filesystem analysis, persistence mechanism analysis, artifact hash verification, a correlated multi-source timeline built from proxy, AD authentication, and SIEM logs, and a forensic report that withstands external scrutiny | 7 |
| [`5x03_post_incident_review/`](https://github.com/sreilly1977/dlh-cyber_security/tree/main/ir_dfir_playbook/5x03_post_incident_review) | Closing the loop after the incident: control effectiveness assessment, gap analysis, Sigma detection rules written and validated against incident versus clean Sysmon telemetry, threat intel brief and IOC enrichment snapshot, playbook, risk register, and hardening updates, and an implementation package with owners and deadlines | 10 |
| [`5x04_tabletop/`](https://github.com/sreilly1977/dlh-cyber_security/tree/main/ir_dfir_playbook/5x04_tabletop) | Tabletop exercise (TTX) stress-testing the organization, not just the technical response: board readiness, legal and regulatory assessment under pressure, vendor communication, and business continuity decisions | 8 |
| [`5x05_breach_response/`](https://github.com/sreilly1977/dlh-cyber_security/tree/main/ir_dfir_playbook/5x05_breach_response) | Capstone live incident: an unscaffolded end-to-end response from first alert to board brief, applying the IR program, containment discipline, forensic rigor, and HIPAA breach assessment built across all prior modules | 13 |

See the [`ir_dfir_playbook/README.md`](https://github.com/sreilly1977/dlh-cyber_security/blob/main/ir_dfir_playbook/README.md) for the full curriculum map.

---

## `grc/`

Applied governance, risk, and compliance through a scenario-driven case study centered on MedDefense, a fictional healthcare organization.

### Part 6 - Cybersecurity governance, risk, and compliance (31 - 35)

| Directory | Focus | Exercises |
|-----------|-------|-----------|
| [`6x00_compliance_engine/`](https://github.com/sreilly1977/dlh-cyber_security/tree/main/grc/6x00_compliance_engine) | Compliance engine: an evidence-referenced gap assessment against NIST CSF 2.0 and the HIPAA Security Rule, three enforceable policies written from scratch (Acceptable Use, Data Classification, Vendor Management), a CloudVault Medical vendor risk assessment, an OCR desk audit evidence package, and a board-facing CISO compliance brief | 8 |
| [`6x01_bc_dr/`](https://github.com/sreilly1977/dlh-cyber_security/tree/main/grc/6x01_bc_dr) | Business continuity and disaster recovery: a signed Business Impact Analysis across ten MedDefense systems with patient-safety-driven RTO, RPO and MTD values, a dependency-aware backup architecture, command-level recovery runbooks for the Laboratory Information System and Active Directory, clinical downtime procedures, a timed LIS recovery test against a 30-minute RTO, a formal gap analysis, and a DR master plan satisfying HIPAA 164.308(a)(7) | 8 |
| [`6x02_iam_scale/`](https://github.com/sreilly1977/dlh-cyber_security/tree/main/grc/6x02_iam_scale) | Identity and access management: SAML SSO federation with Keycloak, least-privilege corrections to three AWS IAM policies, Vault-issued dynamic credentials replacing static service account passwords, a Python IAM audit script processing a 20-account inventory into severity-scored JSON findings, a professional audit report, a CIS AWS Foundations Benchmark assessment, and an identity program brief for the board | 8 |
| [`6x03_soc_playbook/`](https://github.com/sreilly1977/dlh-cyber_security/tree/main/grc/6x03_soc_playbook) | SOC automation: a modular IOC enrichment engine, a SQLite-backed case manager, executable phishing triage and credential exposure playbooks with human-authorization checkpoints for destructive actions, a five-scenario integration test suite, an automation strategy gated by measured false-positive rates, and a one-page SOC lead brief | 8 |
| [`6x04_security_awareness/`](https://github.com/sreilly1977/dlh-cyber_security/tree/main/grc/6x04_security_awareness) | Security awareness and human risk: an adversary-perspective social engineering threat profile, a 90-day four-wave phishing simulation campaign plan bounded by HR privacy rules, four deployable phishing templates, non-shaming post-click microtraining, four role-based one-page security guides, vishing scenario scripts, and an insider threat framework that protects the organization without creating a surveillance culture | 8 |

See the [`grc/README.md`](https://github.com/sreilly1977/dlh-cyber_security/blob/main/grc/README.md) for the full curriculum map.

---

## `reference_libraries/`

### Reference Libraries

| Directory | Description |
|-----------|-------------|
| [`Amazon/`](https://github.com/sreilly1977/dlh-cyber_security/tree/main/reference_libraries/Amazon) | AWS documentation |
| [`CIS/`](https://github.com/sreilly1977/dlh-cyber_security/tree/main/reference_libraries/CIS) | CIS Benchmarks and Critical Security Controls for system hardening |
| [`CISA/`](https://github.com/sreilly1977/dlh-cyber_security/tree/main/reference_libraries/CISA) | CISA advisories, playbooks, and guidance |
| [`CompTIA/`](https://github.com/sreilly1977/dlh-cyber_security/tree/main/reference_libraries/CompTIA) | CompTIA course and exam reference material |
| [`Crypt101/`](https://github.com/sreilly1977/dlh-cyber_security/tree/main/reference_libraries/Crypt101) | Foundational cryptography concepts, algorithms, and implementation guides |
| [`ENISA/`](https://github.com/sreilly1977/dlh-cyber_security/tree/main/reference_libraries/ENISA) | ENISA guidance |
| [`Gartner/`](https://github.com/sreilly1977/dlh-cyber_security/tree/main/reference_libraries/Gartner) | Gartner security research and market analysis |
| [`HIPAA/`](https://github.com/sreilly1977/dlh-cyber_security/tree/main/reference_libraries/HIPAA) | HIPAA and healthcare regulatory compliance |
| [`HSEEP/`](https://github.com/sreilly1977/dlh-cyber_security/tree/main/reference_libraries/HSEEP) | Exercise and evaluation doctrine |
| [`Knowbe4/`](https://github.com/sreilly1977/dlh-cyber_security/tree/main/reference_libraries/Knowbe4) | Security awareness training resources and social engineering red flags |
| [`Microsoft/`](https://github.com/sreilly1977/dlh-cyber_security/tree/main/reference_libraries/Microsoft) | Microsoft security methodologies |
| [`NIST_CSF/`](https://github.com/sreilly1977/dlh-cyber_security/tree/main/reference_libraries/NIST_CSF) | NIST Cybersecurity Framework |
| [`NIST_Special_Publications/`](https://github.com/sreilly1977/dlh-cyber_security/tree/main/reference_libraries/NIST_Special_Publications) | NIST Special Publications (SP 800 series) and whitepapers |
| [`NSA/`](https://github.com/sreilly1977/dlh-cyber_security/tree/main/reference_libraries/NSA) | NSA cybersecurity guidance and advisories |
| [`OASIS/`](https://github.com/sreilly1977/dlh-cyber_security/tree/main/reference_libraries/OASIS) | OASIS standards technical documentation |
| [`SANS/`](https://github.com/sreilly1977/dlh-cyber_security/tree/main/reference_libraries/SANS) | SANS Institute reading room materials and security research papers |
| [`Threat_Hunting_Dot_Net/`](https://github.com/sreilly1977/dlh-cyber_security/tree/main/reference_libraries/Threat_Hunting_Dot_Net) | Threat hunting methodology and guidance |

See the [`reference_libraries/README.md`](https://github.com/sreilly1977/dlh-cyber_security/tree/main/reference_libraries/README.md) for full list of publications.

---

## `notes/`

Practical security operations references for SOC analysts and incident response teams. Includes detection query templates, architecture documentation, and presentation materials.

### Key Documents

| File | Description |
|------|-------------|
| [`Open-Source_Security_Stack.md`](https://github.com/sreilly1977/dlh-cyber_security/blob/main/notes/Open-Source_Security_Stack.md) | Architecture blueprint for home lab security infrastructure |
| [`Top_25_SPL_Queries.md`](https://github.com/sreilly1977/dlh-cyber_security/blob/main/notes/Top_25_SPL_Queries.md) | Commonly used Splunk SPL queries for threat detection |
| [`Top_25_Wazuh_Queries.md`](https://github.com/sreilly1977/dlh-cyber_security/blob/main/notes/Top_25_Wazuh_Queries.md) | Wazuh rule queries and detection patterns |
| [`Home_Lab_Threat_Model_and_Control_Mapping.md`](https://github.com/sreilly1977/dlh-cyber_security/blob/main/notes/Home_Lab_Threat_Model_and_Control_Mapping.md) | Threat model, control mapping, remediation findings, and documented risk acceptances for the home lab environment |
| [`Flowchart.md`](https://github.com/sreilly1977/dlh-cyber_security/blob/main/notes/Flowchart.md) | Incident response workflow diagrams |
| [`Security+ Security Architecture Domain Presentation.odp`](https://github.com/sreilly1977/dlh-cyber_security/blob/main/notes/Security+%20Security%20Architecture%20Domain%20Presentation.odp) | Slide deck for Security+ Domain 3 coverage |
| [`Security Infra Project For CS Academy.odp`](https://github.com/sreilly1977/dlh-cyber_security/blob/main/notes/Security%20Infra%20Project%20For%20CS%20Academy.odp) | Complete infrastructure project presentation |

See the [`notes/README.md`](https://github.com/sreilly1977/dlh-cyber_security/blob/main/notes/README.md) for full documentation including the open-source security stack architecture and detection query categories.

---

## Certification Alignment

This repository supports preparation for:

| Certification | Domain Coverage |
| --- | --- |
| [`CompTIA Security+ (SY0-701)`](https://www.comptia.org/certifications/security) | All 5 domains |
| [`CompTIA CySA+ (CS0-003)`](https://www.comptia.org/certifications/cybersecurity-analyst) | Threat detection, analysis, response |
| [`NIST Cybersecurity Framework 2.0`](https://www.nist.gov/cyberframework) | Identify, Protect, Detect, Respond, Recover |
| [`CIS Controls v8`](https://www.cisecurity.org/controls) | Prioritized security best practices |
| [`HIPAA Security Rule`](https://www.hhs.gov/hipaa/for-professionals/security/index.html) | Healthcare compliance fundamentals |
| [`MITRE ATT&CK Framework`](https://attack.mitre.org/) | Adversary TTPs mapping |

---

## Usage

Work through the tracks based on your learning goals:

### Learning Paths

| Path | Start Here | Best For |
|------|------------|----------|
| Foundation First | [`common_core/`](https://github.com/sreilly1977/dlh-cyber_security/tree/main/common_core) | Security+ exam prep, new learners |
| Applied Defense | [`blue_team/`](https://github.com/sreilly1977/dlh-cyber_security/tree/main/blue_team) | SOC skills, hands-on practice |
| Threat Detection | [`threat_detection/`](https://github.com/sreilly1977/dlh-cyber_security/tree/main/threat_detection/) | SOC skills, hands-on practice |
| Incident Response & Digital Forensics | [`ir_dfir_playbook/`](https://github.com/sreilly1977/dlh-cyber_security/tree/main/ir_dfir_playbook/) | SOC skills, hands-on practice |
| Governance, Risk, & Compliance | [`grc/`](https://github.com/sreilly1977/dlh-cyber_security/tree/main/grc/) | GRC skills, hands-on practice |
| Reference Libraries | [`reference_libraries/`](https://github.com/sreilly1977/dlh-cyber_security/tree/main/reference_libraries/) | Working professionals, standards, frameworks and security benchmarks | 
| Quick References | [`notes/`](https://github.com/sreilly1977/dlh-cyber_security/tree/main/notes) | Working professionals, query lookups |

### Recommended Workflow

1. **New learners:** Begin with [`common_core/cybersecurity_basics/`](https://github.com/sreilly1977/dlh-cyber_security/tree/main/common_core/cybersecurity_basics), then proceed sequentially through each domain module
2. **Security+ candidates:** Review [`common_core/`](https://github.com/sreilly1977/dlh-cyber_security/tree/main/common_core) aligned with SY0-701 exam objectives, supplement with [`notes/`](https://github.com/sreilly1977/dlh-cyber_security/tree/main/notes) for practical context
3. **Blue team aspirants:** Follow [`blue_team/`](https://github.com/sreilly1977/dlh-cyber_security/tree/main/blue_team) modules in order, document findings cumulatively
4. **Threat detectives and hunters:** Follow [`threat_detection/`](https://github.com/sreilly1977/dlh-cyber_security/tree/main/threat_detection) modules in order, document findings cumulatively
5. **For incident response and foresic excercises:** Follow [`ir_dfir_playbook/`](https://github.com/sreilly1977/dlh-cyber_security/tree/main/ir_dfir_playbook/) modules in order, document findings cumulatively
6. **For governance, risk and compliance:** Follow [`grc/`](https://github.com/sreilly1977/dlh-cyber_security/tree/main/grc/) modules in order, document findings cumulatively
7. **Working analysts:** Use [`notes/`](https://github.com/sreilly1977/dlh-cyber_security/tree/main/notes) query collections during incident response activities

---

### Cheat Sheets

Available in the [`notes/`](https://github.com/sreilly1977/dlh-cyber_security/tree/main/notes) directory:
- Splunk SPL quick reference
- Wazuh rule patterns
- Common port/protocol reference
- OWASP Top 10 summary

### Online Training Resources

- [`TryHackMe`](https://tryhackme.com) — Guided learning rooms
- [`HackTheBox`](https://www.hackthebox.com) — Hands-on labs
- [`OverTheWire`](https://overthewire.org) — Command line and security challenges
- [`CyberStudyHub`](https://nishtman-k.github.io/cyber-study-hub/) — A friendly, hands-on collection of cheatsheets for cybersecurity students.

### [`Open Source Infrastructure`](https://github.com/sreilly1977/dlh-cyber_security/blob/main/notes/Open-Source_Security_Stack.md)

Setup guides and configuration files available in the repository for:
- Wazuh SIEM deployment
- Splunk Free instance
- Security Onion network monitoring
- Home lab architecture recommendations

### Detection, Logging, Baselines and Auditing Frameworks
- [`Linux AuditD - Linux audit daemon rules`](https://github.com/neo23x0/auditd)
- [`Swift-on-Security Windows Sysmon Event ID filtering`](https://github.com/SwiftOnSecurity/sysmon-config)
- [`Groundcover - Log retention policies`](https://www.groundcover.com/learn/logging/log-retention-policies)
- [`CIS - Compliance-aligned baselines`](https://learn.cisecurity.org/benchmarks)
- [`Linux AIDE - Advanced Intrusion Detection Environment`](https://aide.github.io/)
- [`rkhunter - Linux Rootkit Hunter`](https://rkhunter.sourceforge.net/)

> **Note:** Remember to enable browser ad blockers for windows clients, and configure local DNS exclusions, for optimal log collection:
> C:\ wevtutil sl Microsoft-Windows-DNS-Client/Operational /enabled:true

### Threat Intelligence Sources and Toolkits

- [`MISP - Luxembourg open-source threat intelligence`](https://www.misp-project.org/)
- [`VirusTotal - URL, file and hash scanning`](https://www.virustotal.com/)
- [`AbuseIPDB - IP reputation lookup`](https://www.abuseipdb.com/)
- [`HybridAnalysis - online file and URL sandbox`](https://hybrid-analysis.com/) 
- [`MXToolbox - online email analysis`](https://mxtoolbox.com)
- [`CyberChef - online toolbox`](https://gchq.github.io/CyberChef/)
- [`CyberRange Luxembourg - Virtual live attack simulation`](https://www.cyber-range.lu/)
- [`Open Threat Exchange  - Open-source threat intelligence`](https://otx.alienvault.com)
- [`CIRCL - Luxembourg's cybersecurity response centre`](https://www.circl.lu/)
- [`CERT - Cyber Emergency Response Community Luxembourg`](https://cert.lu/)
- [`NC3 - Luxembourg Observatory of Threat Insights Exploited CVEs Phishing Activity`](https://observatory.nc3.lu/)
- [`Infocrise - Official Lux government Crisis & Cyber Information`](https://infocrise.public.lu/en.html)
- [`CertEU - Official CERT for the EU`](https://cert.europa.eu/)

---

## License

See [`LICENSE`](https://github.com/sreilly1977/dlh-cyber_security/blob/main/LICENSE) for details.

---

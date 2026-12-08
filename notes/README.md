# DLH Cyber Security Notes

A practical collection of security monitoring queries, detection rules, and open-source security stack documentation for SOC operations and incident response.

## Directory Structure

| File | Purpose | Platform |
|------|---------|----------|
| [`Open-Source_Security_Stack.md`](https://github.com/sreilly1977/dlh-cyber_security/blob/main/notes/Open-Source_Security_Stack.md) | Reference architecture for a complete open-source security platform | Infrastructure |
| [`Top_25_SPL_Queries.md`](https://github.com/sreilly1977/dlh-cyber_security/blob/main/notes/Top_25_SPL_Queries.md) | Essential Splunk search queries for threat detection | Splunk SIEM |
| [`Top_25_Wazuh_Queries.md`](https://github.com/sreilly1977/dlh-cyber_security/blob/main/notes/Top_25_Wazuh_Queries.md) | Core detection rules for security monitoring | Wazuh SIEM |
| [`Home_Lab_Threat_Model_and_Control_Mapping.md`](https://github.com/sreilly1977/dlh-cyber_security/blob/main/notes/Home_Lab_Threat_Model_and_Control_Mapping.md) | Threat model, control mapping, remediation findings, and documented risk acceptances for the home lab environment | Risk Assessment |
| [`Flowchart.md`](https://github.com/sreilly1977/dlh-cyber_security/blob/main/notes/Flowchart.md) | Mermaid architecture diagram of the Proxmox-hosted security stack: segmented VLANs, security tooling, and data flows | Architecture |
| [`CompTIA Security+ Security Architecture Domain Presentation.odp`](https://github.com/sreilly1977/dlh-cyber_security/blob/main/notes/CompTIA%20Security+%20Security%20Architecture%20Domain%20Presentation.odp) | Study presentation covering the Security Architecture domain of the CompTIA Security+ exam | CompTIA Security+ |
| [`Network Infrastructure Security - Physical Isolation vs Logical Segmentation.odp`](https://github.com/sreilly1977/dlh-cyber_security/blob/main/notes/Network%20Infrastructure%20Security%20-%20Physical%20Isolation%20vs%20Logical%20Segmentation.odp) | Presentation comparing physical isolation and logical segmentation approaches to network security | Network Design |
| [`Security_Infra_Project_For_CS_Academy.odp`](https://github.com/sreilly1977/dlh-cyber_security/blob/main/notes/Security_Infra_Project_For_CS_Academy.odp) | Project presentation for the CS Academy security infrastructure build | Infrastructure |

## Open-Source Security Stack Architecture

The referenced architecture documents a production-ready integration of:

| Layer | Tool | Role |
|-------|------|------|
| Perimeter Defense | OPNsense | Firewall, routing, IDS/IPS, VPN |
| Detection & Monitoring | Security Onion 3.x | SIEM, NIDS, host visibility, packet capture, cases |
| Orchestration & Automation | Shuffle | SOAR, workflow automation, cross-tool integration |
| Governance & Compliance | Eramba | GRC, policy management, compliance mapping |

Key benefits: Full detection-prevention-response-compliance coverage with zero vendor lock-in and minimal licensing costs.

## Detection Query Categories

Both SPL and Wazuh query sets cover:

- **Authentication & Access Control** – Brute force, unusual logins, privilege escalation
- **Endpoint & Process Monitoring** – Suspicious execution, credential dumping, malware indicators
- **Network & Threat Detection** – C2 beaconing, data exfiltration, non-standard ports
- **Persistence Techniques** – Cron modifications, SSH key changes, group additions
- **Anti-Forensics** – Log clearing, shell history deletion

## Use Cases

- SOC analyst hunting playbook
- Blue team detection engineering reference
- Security architecture planning
- Training material for security analysts
- Compliance auditing support (CIS, PCI-DSS, HIPAA)

---

*Built for practical security operations. Always test and tailor detections to your environment.*

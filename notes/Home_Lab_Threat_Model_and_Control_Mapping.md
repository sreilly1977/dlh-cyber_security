# Home Lab Threat Model and Control Mapping

**Author:** Stephen Reilly

**Date:** December 2026 (rev. 2.1)

**Scope:** Personal home laboratory — Linux workstation, TrueNAS SCALE 25.10.8 NAS, managed switch, perimeter router

**Classification:** Personal portfolio artifact

**Revision note:** Rev. 2 incorporates findings from a post-publication review, including one architectural flaw discovered and remediated (§5.4). Rev. 2.1 corrects a misstatement of the DOCKER-USER rejection mechanism and an over-committed causal claim in §5.4, and adds final post-simplification validation evidence.

*Addressing note: IP addresses and storage identifiers are partially masked for publication; network structure and host positions are preserved.*

---

## 1. Purpose

This document records the security architecture of the home lab environment, maps implemented controls to the identified threat model, and formally documents controls that were evaluated and deliberately declined, with rationale. The aim is to demonstrate proportionate, threat-model-driven control selection rather than checklist-based accumulation of security mechanisms.

---

## 2. Environment Overview

### 2.1 Network Topology

| Zone | Media | Reachability |
|---|---|---|
| Trusted SAN VLAN (10.x.x.0/27) | Wired copper only | Workstation ↔ TrueNAS appliance; NFS-bound; no wireless presence |
| Internet-facing VLAN (192.x.x.0/24) | Wireless and wired | Internet-connected endpoints; no routed path to SAN VLAN |

### 2.2 Segmentation Model

- Both VLANs traverse a common managed switch; separation is enforced at the switch configuration layer.
- No inter-VLAN routing is provided by the switch or router, and the NAS — the only dual-homed device — has forwarding disabled from its internet-facing interface by a self-healing control (§5.4).
- The internet connection and the SAN segment are logically distinct networks with no routability between them.
- The LAN is single-occupant: no guest devices, no IoT, no unmanaged wireless endpoints on the trusted segment.

### 2.3 Systems

- **Workstation:** Arch Linux (CachyOS), wired connection to the SAN VLAN. `net.ipv4.ip_forward = 0` (verified).
- **NAS:** TrueNAS SCALE 25.10.8, dual-homed: `br1` on the SAN VLAN (10.x.x.3/27, NFS service bound here), `br2` on the internet-facing VLAN (192.x.x.3/24). Container applications run under Docker via SCALE's app backend.
- **Switch:** Managed switch carrying both VLANs; acts as the enforcement point for logical segmentation.
- **Router:** Perimeter device accepting no unsolicited inbound connections.

---

## 3. Threat Model

Threats explicitly considered, and the disposition applied:

| # | Threat | Assessment | Disposition |
|---|---|---|---|
| T1 | Remote exploitation from the internet | Not applicable — no unsolicited inbound accepted at perimeter; NFS not routed to internet VLAN | Mitigated |
| T2 | Inter-VLAN attack from internet-facing VLAN hosts | Blocked — no inter-VLAN routing at switch/router; NAS forwarding from br2 disabled and empirically verified (§5.4) | Mitigated |
| T3 | Opportunistic NFS mount by unauthorized LAN host | Limited — exports restricted by source IP/host; constrained single-occupant environment | Mitigated |
| T4 | Passive interception of NFS traffic | Requires physical access to premise cabling or successful compromise of the VLAN enforcement layer (see RA-1) | Risk-accepted |
| T5 | Compromise of the NAS management plane (Web UI, SSH) | Mitigated — both services require multi-factor authentication | Mitigated |
| T6 | Insider or cohabitant misuse | Not applicable — single-occupant household | Not applicable |
| T7 | Switch-level segmentation bypass (VLAN hopping, DTP exploitation, native VLAN abuse) | Mitigated — access ports explicitly configured; trunk hardening, native-VLAN handling, and related protections individually verified against the switch configuration | Mitigated |
| T8 | AUTH_SYS UID spoofing against NFS exports | Possible only for an actor already on the SAN VLAN; acceptance aligned with RA-1 | Risk-accepted |
| T9 | Bridging attack via dual-homed host: compromised internet-VLAN host routes through the NAS to reach the SAN | Identified during review — NAS shipped with `ip_forward = 1` and Docker filter chains that do not drop forwarded traffic. Remediated via self-healing control (§5.4) | Remediated |

---

## 4. Implemented Controls

| Layer | Control | Implementation Detail | Verification |
|---|---|---|---|
| Perimeter | No unsolicited inbound | Router drops all externally initiated connections | Configured |
| Segmentation | VLAN separation | Internet-facing and SAN traffic separated at the managed switch | Verified |
| Segmentation | No inter-VLAN routing | No Layer 3 path at switch/router; forwarding from the NAS's internet leg suppressed by self-healing control (§5.4) | Verified (route test) |
| Segmentation | Switch port hardening | Access-mode ports; trunk and native-VLAN hardening enabled; each item individually confirmed against the switch configuration | Verified |
| Forwarding | `net.ipv4.conf.br2.forwarding = 0`, enforced by self-healing cron | Cron job (`*/5`, root) reads the flag and re-applies `sysctl -w net.ipv4.conf.br2.forwarding=0` on drift, logging the event; see §5.4 for why a static setting is insufficient | Verified (live drift events healed and logged across two boots) |
| Service binding | NFS bound to SAN interface (br1, 10.x.x.3) | NFS service (NFSv4 only) listens solely on the SAN IP; 2049/TCP is the entire service surface; no listener on br2 | Verified |
| Data access | Export source restriction | One share restricted to the workstation IP only; the second restricted to the SAN segment; a limited share additionally serves container applications via the NAS's local stack | Configured |
| Management plane | MFA on Web UI | TrueNAS Web UI requires multi-factor authentication | Configured |
| Management plane | MFA on SSH | SSH access to the NAS requires multi-factor authentication | Configured |
| Host isolation | Workstation forwarding disabled | `net.ipv4.ip_forward = 0` on the workstation (single-homed; confirms it cannot act as a router) | Verified |

---

## 5. Findings, Evaluation, and Remediation

### 5.1 WireGuard Tunnel Between Workstation and NAS (NFS in Transit)

**Evaluation.** A point-to-point WireGuard tunnel was designed (workstation-initiated, NAS listening, post-init script on SCALE for persistence, exports re-scoped to the tunnel subnet).

**Decision: Declined.**

**Rationale.** The threat addressed by encrypting NFS traffic is interception by an unauthorized party on the same network segment. In this environment:

1. The SAN segment is wired-only, with no wireless presence and no internet VLAN routability.
2. There is no inter-VLAN routing at the switch/router, and the NAS's forwarding path from the internet VLAN is suppressed and verified (§5.4).
3. Interception therefore requires physical access to premise cabling or prior compromise of the VLAN enforcement layer, both of which fall outside the defined threat model.
4. The proposed tunnel introduces operational complexity: a boot-order dependency between tunnel and mount, a post-init persistence mechanism vulnerable to update cycles, and a new failure mode for storage availability.

Cost/benefit does not close: complexity is purchased against a threat that requires trespass.

### 5.2 Kerberized NFS (`sec=krb5p`)

**Evaluation.** Kerberized NFS was considered as the "correct" in-transit confidentiality and integrity control for NFS, addressing the AUTH_SYS trust model (T8).

**Decision: Declined.**

**Rationale.**

1. The attackable population for AUTH_SYS UID spoofing is restricted to actors already present on the SAN VLAN (see T4/T8 acceptance).
2. Operational cost is significant for a home deployment: KDC provisioning and maintenance, keytab management, clock-skew sensitivity, and client-side complexity.
3. The benefit scales with multi-host, multi-administrator estates where UID trust is a live liability; a single-admin, single-workstation deployment derives negligible marginal security.
4. Control selection is proportional to the residual risk accepted under 5.1; both address the same residual threat.

### 5.3 NAS Host Firewall (nftables)

**Evaluation.** A host-level firewall was considered as an additional defense-in-depth layer; the original sketch assumed the NFSv3-era surface of port 2049 plus dynamic RPC ports.

**Decision: Declined, in favor of service binding.**

**Rationale.**

1. The NFS service is bound exclusively to the SAN IP (br1), which achieves the practical outcome — no listener on internet-facing interfaces — through a supported, update-resilient mechanism.
2. Because the environment serves **NFSv4 only** (clients connect via 4.2), the legacy NFSv3 RPC surface the sketch assumed (mountd, statd, lockd and their dynamic ports) is not present; 2049/TCP is the entire service surface, eliminating the classic objection that firewalling RPC services is brittle.
3. TrueNAS SCALE provides no native firewall UI; implementation would require a post-init script, introducing update fragility (see 5.1).
4. Defense-in-depth value is negligible given the perimeter and segmentation layers already in place.

### 5.4 Dual-Homed NAS Forwarding Path (Found in Review; Remediated)

**Finding.** During post-publication review, the NAS was identified as the environment's only dual-homed device, with interfaces in both the internet VLAN (br2) and the SAN VLAN (br1). Verification showed:

- `net.ipv4.ip_forward = 1` globally — required by SCALE's Docker-based app backend for container bridge networking, and re-enabled by dockerd at daemon start whenever it is set.
- `FORWARD` chain policy `ACCEPT`, with `DOCKER-USER` empty and `DOCKER-FORWARD` containing no rule dropping forwarded traffic between physical interfaces.
- Effect: any host on the internet VLAN could add a static route (`ip route add 10.x.x.0/27 via 192.x.x.3`) and route directly into the SAN segment through the NAS, silently invalidating the "no inter-VLAN routing" basis of every segmentation claim in this document.

**Remediation — approaches tried and rejected:**

1. *Global `ip_forward = 0`:* incompatible with Docker container networking; dockerd re-enables forwarding at daemon start.
2. *Per-interface sysctl via SCALE's supported Sysctl subsystem* (`net.ipv4.conf.br2.forwarding = 0`): did not survive reboot — the flag reverted to `1` despite the persisted configuration. The precise mechanism was not traced; the failure is consistent with either dockerd's start-time write to the global flag propagating through the kernel's per-interface defaults, or the tunable being applied before the br2 bridge interface exists during early boot. Either way, the supported persistence mechanism was empirically defeated.
3. *Post-init script applying the same sysctl:* also defeated at boot — per TrueNAS's documented boot ordering, post-init scripts run before the services layer starts Docker, so the daemon's start-time write lands after the script's and stomps the flag. Retired rather than retained as a non-contributing mechanism.
4. *`DOCKER-USER` firewall rule (`iifname br2 oifname br1 drop`):* technically effective, and such user rules do survive daemon restarts — but netfilter rules do not survive reboots, and SCALE rebuilds the ruleset at boot, so the rule would require post-init re-application at every boot. That is the same update-fragile mechanism rejected above, with more moving parts than the adopted fix. Not deployed.

**Adopted control: self-healing cron.** A root cron job runs every five minutes and reconciles the flag: it reads `/proc/sys/net/ipv4/conf/br2/forwarding`; if the value is not `0`, it logs the drift (including the value observed) and re-applies `sysctl -w net.ipv4.conf.br2.forwarding=0`, logging an ERROR line if the re-apply fails. Log: `/mnt/<pool>/logs/br2-forwarding.log`, on a pool dataset so the audit trail survives reboots. The healthy path writes nothing, so any log line is an event.

**Why this design:**

- *Static persistence is structurally unreliable here* — two supported persistence mechanisms were empirically defeated by the boot sequence (see above) — so the control accepts the boot race and reconciles shortly after, rather than pretending to win it.
- *Fail-open is answered with detection*: the drift log records every boot-time stomp, and an ERROR path records any heal failure, so the control cannot fail silently.
- *Containers are unaffected:* reconciliation writes only the br2-specific flag; container traffic arrives on Docker bridge interfaces and is governed by the global flag, which remains `1` as Docker requires.

**Evidence.**

1. Pre-remediation: kernel routing table confirmed routes to both VLANs in a single table; `net.ipv4.conf.br2.forwarding = 1`; forwarded-path traversal viable.
2. Per-interface sysctl applied: through-path test from an internet-VLAN host (static route via the NAS) showed 100% packet loss (36/36 probes) to SAN addresses; FORWARD chain counters remained at zero, consistent with packets dropped at br2 ingress before reaching the filter chain.
3. Reboot test: per-interface sysctl did not survive (flag reverted to `1`) — mechanism retired.
4. Self-healing cron validated: after a subsequent boot-time stomp, the scheduled run detected `drift to 1`, re-applied the flag, and recorded a single audit line — observed live, with the flag reading `0` thereafter.
5. Regression: NFS mounts on the workstation unaffected (br1 path); all container applications functional, including access to the NFS share served via the NAS's local stack (terminates on the host, does not transit br2).
6. Final architecture validation: after the non-contributing mechanisms (Sysctl subsystem entry, post-init script) were removed and the cron left as the sole control, a further reboot produced the predicted steady state exactly — a single drift line within the five-minute window, flag healed, and no further events between boots. One drift line per boot is now an empirically confirmed pattern, not a prediction.

**Residual risk.** Between boot (or a Docker daemon restart) and the next cron run, the bridge is live — a window of at most approximately five minutes. Exploitation within this window additionally requires a compromised internet-VLAN host and knowledge of the route-through-NAS technique. Accepted.

**Monitoring note.** The log is the control's single point of truth. Steady-state pattern is one drift line per boot — now confirmed across two boots. No line after a reboot means dockerd stopped stomping (benign) or the cron failed (investigate); two or more lines *within one boot cycle* mean something else is toggling the flag (investigate). Absence of lines at all other times is the expected healthy state.

---

## 6. Documented Risk Acceptances

| ID | Statement | Residual Risk | Basis |
|---|---|---|---|
| RA-1 | NFS traffic in transit is unencrypted (plaintext NFS over the SAN VLAN). | Interception of NFS payloads requires physical access to premise cabling, or prior compromise of the VLAN enforcement layer, or an active foothold on the SAN VLAN itself. | Wired-only, single-occupant segment; no wireless; no inter-VLAN routing at switch/router; NAS forwarding from internet interface suppressed and verified; perimeter accepts no inbound. Accepted. |
| RA-2 | NFS exports use AUTH_SYS rather than Kerberos. | An actor with active network adjacency to the NFS listener on the SAN VLAN could forge UIDs. | Precondition (SAN VLAN foothold) substantially overlaps with RA-1's residual; considered jointly and accepted. Both acceptances are conditional on the environment retaining its current properties (single occupant, wired-only SAN segment, no inter-VLAN routing, no perimeter inbound, br2 forwarding suppression enforced). Any material change to topology or occupancy triggers reassessment. |

---

## 7. Summary Judgment

The environment achieves its security posture through five reinforcing layers — perimeter restriction, enforced segmentation (switch configuration, absent inter-VLAN routing, and a self-healing suppression control on the sole dual-homed device), service binding, source-restricted exports, and MFA-protected management — while declining three candidate controls whose cost/benefit failed against the actual threat model.

The rev. 2 finding (§5.4) is the document's central lesson, in two parts. First, the initial assessment treated segmentation as a property of the network fabric and missed that the only dual-homed host re-created the forbidden path in software. Second, remediating it exposed that *static* persistence of the fix is structurally unreliable on this platform: two supported persistence mechanisms — the Sysctl subsystem and the post-init hook — were each defeated by the boot sequence, and a firewall-hook alternative was rejected as requiring the same update-fragile re-application at every boot. The adopted control accepts that reality: a five-minute self-healing reconciliation loop with a persistent audit log, validated by observed drift-and-heal events across multiple boots — including one with every fallback mechanism removed — bounding the exposure window and converting fail-open into fail-visible.

Each declination and acceptance is documented with rationale and can be reopened if environmental assumptions change. This reflects deliberate, threat-model-driven control selection rather than default accumulation of security tooling.

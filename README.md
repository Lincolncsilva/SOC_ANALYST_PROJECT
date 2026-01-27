# SOC Lab — Authentication Monitoring (Linux Server SSH + Windows Server Logon)

## Overview
This project documents a **hands-on SOC lab** focused on **authentication and account management monitoring**:
- Linux (Ubuntu): SSH authentication events (fail/success) and **local account creation** (`useradd/adduser`) captured via `journalctl`
- Windows Server: logon events (**4624/4625**) and **account/group changes** (e.g., **4720** user created, **4732** added to local group), plus OpenSSH telemetry (if enabled)
- Basic triage, hunting queries, baseline detection logic (threshold + correlation), and response playbooks
- MITRE ATT&CK mapping to support portfolio evidence and interview discussion

> All activity is performed in a **controlled lab**. No real-world targeting.

---

## Lab Topology
- **Host (Fedora)**: VMware Workstation NAT gateway (`vmnet8`)
  - IP: `192.168.215.1`
- **Ubuntu VM** (target / Linux server)
  - IP: `192.168.215.128`
  - Service: `sshd`
- **Windows Server VM** (target / Windows server)
  - IP: `192.168.215.129`
  - Services: `OpenSSH` (optional), `Security` event logs

Network mode: **VMware NAT**

---

## Objectives
- [x] Collect authentication and account-management logs from Linux and Windows
- [x] Identify brute force patterns, fail→success sequences, and post-login account creation activity
- [x] Produce repeatable hunting queries (Linux `journalctl` + Windows Event Logs)
- [x] Define baseline detection logic (threshold + correlation: failures → success → user/group changes)
- [x] Create incident response playbooks for authentication anomalies and suspicious account creation


---

## Data Sources

### Linux (Ubuntu)
- Source: `journald` (systemd journal)
- SSH auth log source: `journalctl -u ssh`
- Account management signals (user creation / privilege changes):
  - `journalctl --since "<time>" | grep -iE "useradd|adduser|usermod|passwd|sudo"`

### Windows Server
- Primary source: **Windows Security Event Log**
  - **4624** = successful logon
  - **4625** = failed logon
  - **4720** = user account created
  - **4726** = user account deleted
  - **4732** = member added to a local security-enabled group (e.g., Administrators)
  - **4728** = member added to a domain security-enabled global group (domain/AD only)

---

## MITRE ATT&CK Mapping

| Scenario | Technique | Notes |
|---|---|---|
| Multiple SSH failures from same source (Linux or Windows OpenSSH) | **T1110 — Brute Force** | Threshold alerting (by `source.ip` + time window) |
| Successful login after failure burst (Linux `Accepted*` / Windows 4624) | **T1078 — Valid Accounts** | Validate context: known user, known source, expected time/location |
| Local account creation after login (Linux `useradd/adduser` / Windows 4720) | **T1136.001 — Create Account: Local Account** | High-signal if preceded by new/rare login or admin session |
| Privilege escalation via admin group membership change (Windows 4732 / Linux `usermod -aG sudo`) | **T1548.003 — Abuse Elevation Control Mechanism: Sudo and Sudo Caching** | Linux: sudo usage + group change; Windows: local group membership changes |
| New account added to privileged group shortly after creation | **T1098 — Account Manipulation** | Correlate: 4720 → 4732 (or AD 4728) within short window |


---

## Quick Evidence Collection

### Linux — SSH auth (last 30 min)
```bash
sudo journalctl -u ssh --since "30 minutes ago" --no-pager \
| grep -E "Failed password|Invalid user|Accepted (password|publickey)" \
| tail -n 80

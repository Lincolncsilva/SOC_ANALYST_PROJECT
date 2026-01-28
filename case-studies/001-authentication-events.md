# Case Study 001 — Auth + Account Management Monitoring (Linux + Windows)

## 1. Classification
- Threat type: Authentication anomaly + account management activity
- Severity: Medium → High (escalates with account creation / admin group changes)
- MITRE ATT&CK:
  - T1110 (Brute Force) — if repeated failures
  - T1078 (Valid Accounts) — success after failures
  - T1136.001 (Create Account: Local Account)
  - T1098 (Account Manipulation)
  - T1548.003 (Sudo) — Linux privilege usage

---

## 2. Environment
- Lab: VMware NAT (vmnet8)
- Source observed: 192.168.215.1 (NAT gateway / host side traffic)
- Evidence files:
  - Linux SSH: `evidence/logs/linux_ssh_auth.txt`
  - Linux account changes: `evidence/logs/linux_account_changes.txt`
  - Windows auth: `evidence/logs/windows_auth_4624_4625.txt`
  - Windows account mgmt: `evidence/logs/windows_account_mgmt_4720_4732.txt`

---

## 3. Timeline (UTC/local as collected)
### Linux (Ubuntu)
- 2026-01-27 15:24:56Z — SSH authentication failures observed (Failed password)
- 2026-01-27 15:25:17Z — Successful SSH login (Accepted password) for user `lincoln-vm`
- 2026-01-27 15:27:52Z — Local user created: `soc_test` (adduser flow)

### Windows Server
- 2026-01-28 14:08:29 (local) — Successful logon (4624) observed
- 2026-01-28 14:10:53 (local) — User deleted (4726): `soc_test_win`
- 2026-01-28 14:10:53 (local) — User created (4720): `soc_test_win`
- 2026-01-28 14:14:36 (local) — Added to local Administrators group (4732)

---

## 4. Key Evidence (excerpts)
### Linux — fail → success
See: `evidence/logs/linux_ssh_auth.txt`
- `Failed password ... from 192.168.215.1`
- `Accepted password for lincoln-vm from 192.168.215.1`

### Linux — user creation
See: `evidence/logs/linux_account_changes.txt`
- `Adding new user 'soc_test' ...`
- `Creating home directory '/home/soc_test' ...`

### Windows — user creation + privilege
See: `evidence/logs/windows_account_mgmt_4720_4732.txt`
- 4720: `Account Name: soc_test_win`
- 4732: Group Name: `Administrators`

---

## 5. Validation (TP vs FP)
- Source IP is internal (vmnet8 NAT), consistent with lab simulation.
- Activity is consistent with “post-login administrative action”.
- Risk: In real environments, `4720 + 4732` shortly after `4624` is high-confidence suspicious behavior.

---

## 6. Response (Lab Playbook Summary)
- Containment:
  - Disable created account (`soc_test` / `soc_test_win`) if unauthorized
  - Block source IP temporarily (host firewall / Windows Firewall)
- Eradication:
  - Remove newly created accounts and rollback group membership changes
  - Reset affected credentials
- Recovery:
  - Validate legitimate admin accounts
  - Confirm no persistence mechanisms were added
- Hardening:
  - Linux: disable password SSH auth, enforce key auth, add fail2ban/rate limit
  - Windows: ensure audit policy, monitor 4720/4732, restrict local admin changes

---

## 7. Lessons Learned
- Correlation is key: failures → success → account changes.
- Separate evidence files improved triage and portfolio clarity.
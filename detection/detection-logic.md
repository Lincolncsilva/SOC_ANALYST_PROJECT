# Detection Logic — Auth + Account Management

## D1 — Linux SSH Brute Force (T1110)
- Data: journald / sshd
- Condition: >= 10 failures from same source IP within 5 minutes
- Escalation: success (Accepted) from same source IP within 30 minutes after burst
- FP reduction:
  - allowlist known admin IPs (bastion/VPN)
  - exclude internal scanner IPs (if any)

## D2 — Linux Post-login Account Creation (T1136.001 / T1548.003)
- Data: journald (adduser/useradd/usermod/sudo) + sshd Accepted events
- Condition: account creation/modification occurs within 10 minutes after Accepted login on same host
- Escalation: user added to sudo/wheel

## D3 — Windows User Created + Privileged Group Add (T1136.001 / T1098)
- Data: Security log
- Trigger: EventID 4720 (user created)
- Escalation (Critical): 4732 (added to Administrators) within 10 minutes of 4720
- Correlate: 4624 admin logon within ±15 minutes
- FP reduction:
  - restrict to servers (not endpoints)
  - exclude known provisioning windows/accounts

# Hunts — Linux (Ubuntu) — SSH Auth + Account Changes

## Data Source
- journald (systemd)
- Unit: ssh/sshd
- Keywords: Failed password, Invalid user, Accepted
- Account mgmt: adduser/useradd/usermod/passwd/sudo

---

## H1 — SSH failures/success (last 60 min)
**Goal:** Identify authentication failures and successful logons.

**Command:**

```bash
sudo journalctl -u ssh --since "60 minutes ago" --no-pager \
| grep -E "Failed password|Invalid user|Accepted (password|publickey)" \
| tail -n 120


## H2 — Top source IPs generating failures (last 60 min)

**Goal:** Rank source IPs by number of failures.

**Command:**

```bash
sudo journalctl -u ssh --since "60 minutes ago" --no-pager \
| grep -E "Failed password|Invalid user" \
| awk '{for(i=1;i<=NF;i++) if($i=="from") print $(i+1)}' \
| sort | uniq -c | sort -nr | head


## H3 — Post-login account changes (last 60 min)

Goal: Detect user creation, password changes, group changes, and sudo usage.

**Command:**

```bash
sudo journalctl --since "60 minutes ago" --no-pager \
| grep -iE "useradd|adduser|usermod|groupadd|passwd|chpasswd|sudo" \
| tail -n 200


## H4 — Correlate: Accepted SSH → account change (10 min window)

Goal: Validate post-auth activity is suspicious by time correlation.

**Command:**

```bash
**Command (accepted):**
sudo journalctl -u ssh --since "6 hours ago" --no-pager \
| grep -E "Accepted (password|publickey)" | tail -n 50

**Command (Account changes):**
sudo journalctl --since "6 hours ago" --no-pager \
| grep -iE "useradd|adduser|usermod|passwd|sudo" | tail -n 100

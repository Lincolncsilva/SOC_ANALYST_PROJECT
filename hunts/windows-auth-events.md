# Hunt — Windows Server (Security Log + OpenSSH)

## Goal
Hunt and extract evidence for:
- Authentication events (4624 success / 4625 failure)
- Account management (4720 create / 4726 delete)
- Local group membership change (4732 add to local group)
- Optional: OpenSSH/Operational

## Data Source
- Windows Security Event Log
- Optional: OpenSSH/Operational

## Event IDs
- 4624: Successful logon
- 4625: Failed logon
- 4720: A user account was created
- 4726: A user account was deleted
- 4732: A member was added to a security-enabled local group (e.g., Administrators)

---

## H1 — Auth failures (4625)

```powershell
Get-WinEvent -FilterHashtable @{LogName="Security"; Id=4625} -MaxEvents 50 |
  Sort-Object TimeCreated |
  Select TimeCreated, Id, Message

## H2 - Auth successes(4624)

```powershell
Get-WinEvent -FilterHashtable @{LogName="Security"; Id=4624} -MaxEvents 50 |
  Sort-Object TimeCreated |
  Select TimeCreated, Id, Message

## H3 - User created/deleted(4720/4726)

```powershell
Get-WinEvent -FilterHashtable @{LogName="Security"; Id=4720,4726} -MaxEvents 50 |
  Sort-Object TimeCreated |
  Select TimeCreated, Id, Message

## H4 - Added to Administrators(4732)

```powershell
Get-WinEvent -FilterHashtable @{LogName="Security"; Id=4732} -MaxEvents 50 |
  Sort-Object TimeCreated |
  Select TimeCreated, Id, Message

## H5 - OpenSSH telemetry(if enabled)

```powershell
Get-WinEvent -LogName "OpenSSH/Operational" -MaxEvents 100 |
  Sort-Object TimeCreated |
  Select TimeCreated, Id, Message




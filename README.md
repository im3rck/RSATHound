# RSATHound

Active Directory enumeration via ADWS (port 9389) using native Windows RSAT cmdlets. Output is compatible with [BofHound](https://github.com/coffeegist/bofhound) for ingestion into BloodHound CE.

Based on [ShadowHound](https://github.com/Friends-Security/ShadowHound) by Yehuda Smirnov ([@yudasm_](https://twitter.com/yudasm_)).

---

## Why ADWS

Active Directory Web Services runs on all domain controllers by default on TCP/9389. Queries over ADWS arrive at the DC as localhost LDAP — the source IP in event logs is 127.0.0.1, not the querying host. This makes ADWS collection significantly harder to attribute than standard LDAP enumeration, and it avoids the `LDAPSearch` event in Windows `DeviceEvents` telemetry entirely.

Because RSATHound uses native PowerShell RSAT cmdlets (`Get-ADObject`, `Get-ADRootDSE`), the traffic is indistinguishable from routine domain administration via the Active Directory PowerShell module or the AD Administrative Center.

---

## Requirements

- Windows host with the `ActiveDirectory` PowerShell module installed (RSAT)
- Domain connectivity to the target DC on TCP/9389
- Domain user credentials (standard user is sufficient for most collection)

The tool does not require compilation, binary execution, or elevated privileges for read operations.

---

## Installation

```powershell
# Dot-source the script to load the functions into your session
. .\RSATHound.ps1

# Verify
RSATHound -Help
```

---

## Quick Start

```powershell
# Kerberoastable accounts
RSATHound -Server 10.10.10.1 -OutputFilePath C:\output\kerberoast.log -Preset Kerberoast

# Who has dangerous rights over high-value objects
RSATHound -Server 10.10.10.1 -OutputFilePath C:\output\acl.log -ScanACLs Privileged

# What can a specific account do across all high-value objects
RSATHound -Server 10.10.10.1 -OutputFilePath C:\output\acl.log -ScanACLs Privileged -ScanACLsIdentity jdoe

# Full domain collection with SplitSearch (large environments)
RSATHound -Server 10.10.10.1 -OutputFilePath C:\output\full.log -SplitSearch
```

---

## Parameters

| Parameter | Description |
|-----------|-------------|
| `-Server` | DC to query (IP or hostname) |
| `-OutputFilePath` | **Required.** Output file path. Use `.log` extension for BofHound compatibility. |
| `-LdapFilter` | Custom LDAP filter. Default: `(ObjectGuid=*)` |
| `-SearchBase` | Base DN. Auto-discovered from RootDSE if omitted. |
| `-PageSize` | ADWS page size. Default: 1000. Reduce to 50–100 over unstable tunnels. |
| `-QueryTimeoutSeconds` | Inactivity timeout per query in seconds. Default: 300. |
| `-Credential` | PSCredential for alternate credentials. |
| `-Preset` | Built-in targeted query. See [Presets](#presets). |
| `-Letter` | Restrict query to objects whose name starts with this character. Cannot combine with `-SplitSearch`. Quote special chars: `-Letter '('` |
| `-ScanACLs` | Scan for dangerous ACEs on the specified object class. See [ACL Scanning](#acl-scanning). |
| `-ScanACLsTarget` | Scan ACLs on one specific object (sAMAccountName or DN). |
| `-ScanACLsIdentity` | Filter ACL output to entries matching this identity. |
| `-SplitSearch` | Split enumeration by top-level container. Use on large domains. |
| `-SkipRanges` | Skip alphabetic range queries, go straight to per-letter. |
| `-MaxParallel` | Max parallel runspaces for SplitSearch. Default: 4. Reduce over slow tunnels. |
| `-ParsedContainers` | File of already-processed DNs to skip (requires `-SplitSearch`). |
| `-Recurse` | Recursively retry failed containers (requires `-SplitSearch`). |
| `-Certificates` | Enumerate PKI/ADCS objects under Configuration NC. |
| `-Help` | Print full help with examples. |

---

## Presets

Presets auto-resolve the LDAP filter and search base from RootDSE. No manual filter construction needed. Most presets run as a single direct query with no alphabetic splitting.

| Preset | What it collects |
|--------|-----------------|
| `ADCS` | PKI objects: CAs, templates, OIDs (Configuration NC) |
| `AdminCount` | Users with `adminCount=1` |
| `ASREPRoast` | Users with pre-authentication disabled |
| `BadSuccessor` | dMSA objects (requires WS2025 DC) |
| `BadSuccessorKDS` | KDS Root Key objects |
| `Computers` | All computer objects |
| `ConstrainedDelegation` | Accounts with `msDS-AllowedToDelegateTo` set |
| `DisabledAccounts` | Disabled user accounts |
| `DnsAdmins` | Recursive members of DnsAdmins |
| `DomainAdmins` | Recursive members of Domain Admins |
| `EnterpriseAdmins` | Recursive members of Enterprise Admins |
| `Exchange` | Exchange server objects in Configuration NC |
| `FineGrainedPSO` | Fine-grained password policy objects |
| `gMSA` | Group Managed Service Accounts |
| `GPOs` | Group Policy Container objects |
| `Kerberoast` | Enabled users with SPNs set (excludes krbtgt) |
| `LAPS` | Computers with LAPS data (legacy or Windows LAPS) |
| `LAPSv2` | Computers with Windows LAPS (`msLAPS-EncryptedPassword`) |
| `MachineAccountQuota` | Domain object (`ms-DS-MachineAccountQuota`) |
| `MSSQL` | User accounts with `MSSQLSvc` SPNs |
| `NeverLogon` | Enabled accounts with no recorded logon |
| `PasswordIssues` | Enabled users: pwd never expires, not required, or reversible |
| `PreWindows2000` | Pre-Windows 2000 Compatible Access group membership |
| `ProtectedUsers` | Recursive members of Protected Users |
| `RBCD` | Objects with `msDS-AllowedToActOnBehalfOfOtherIdentity` set |
| `SCCM` | SCCM site and management point objects |
| `SchemaAdmins` | Recursive members of Schema Admins |
| `ServiceAccounts` | All user accounts with SPNs set (superset of Kerberoast) |
| `ShadowCredentials` | Objects with `msDS-KeyCredentialLink` set |
| `SIDHistory` | Objects with `sIDHistory` set |
| `Sites` | AD site objects |
| `StaleComputers` | Enabled computers with no logon in 90+ days, or never logged on |
| `Subnets` | AD subnet objects |
| `Trusts` | Domain trust objects |
| `UnconstrainedDelegation` | Computers with unconstrained delegation (excludes DCs) |

> **DCSync:** DCSync rights cannot be enumerated via LDAP filter. Use `-ScanACLs Domain` and filter the resulting CSV for the replication right GUIDs (`1131f6aa-...`, `1131f6ad-...`).

### Using presets on slow domains

On large or slow domains where preset queries time out, pass `-SkipRanges` alongside the preset:

```powershell
RSATHound -Server 10.10.10.1 -OutputFilePath C:\output\admincount.log `
  -Preset AdminCount -SkipRanges -QueryTimeoutSeconds 3600 -PageSize 50
```

---

## ACL Scanning

RSATHound can scan AD object ACLs for dangerous permissions without requiring PowerView or additional tooling. It uses `Get-Acl` against the `AD:` PSDrive, which routes over ADWS.

Rights flagged: `GenericAll`, `GenericWrite`, `WriteDACL`, `WriteOwner`, `WriteProperty`, `AllExtendedRights`, `Self`

Inherited ACEs are excluded. Default noise exclusions: SYSTEM, Administrators, Domain Admins, Enterprise Admins, Creator Owner, Key Admins, Account Operators, Backup Operators.

Output is written to `<OutputFilePath>.acls.csv`.

### Scan modes

**`-ScanACLs Privileged`** (recommended)

Scans the domain object, all `adminCount=1` groups, all GPOs, and top-level OUs. This covers every meaningful ACL abuse path in a typical environment while keeping the object count manageable on large domains.

```powershell
RSATHound -Server 10.10.10.1 -OutputFilePath C:\output\acl.log -ScanACLs Privileged
```

**`-ScanACLs <class>`**

Scan a specific object class: `Domain`, `Groups`, `OUs`, `GPOs`, `Users`, `Computers`, `All`.

**`-ScanACLsTarget <sAMAccountName|DN>`**

Single-object ACL check. Accepts a sAMAccountName or full DN. Fast — one `Get-Acl` call, no enumeration.

```powershell
RSATHound -Server 10.10.10.1 -OutputFilePath C:\output\acl.log -ScanACLsTarget "Domain Admins"
RSATHound -Server 10.10.10.1 -OutputFilePath C:\output\acl.log -ScanACLsTarget "CN=Domain Admins,CN=Users,DC=corp,DC=local"
```

**`-ScanACLsIdentity <string>`**

Filter ACL output to entries where the identity matches the provided string. Use with `-ScanACLs Privileged` to answer "what can this account do?".

```powershell
RSATHound -Server 10.10.10.1 -OutputFilePath C:\output\acl.log -ScanACLs Privileged -ScanACLsIdentity jdoe
```

---

## Large Domain Collection

On domains with hundreds of thousands of objects, a single `(ObjectGuid=*)` query will time out. RSATHound handles this with two strategies:

**Flat mode with alphabetic splitting** (default for unconstrained collection)

Queries are split into alphabetic ranges (a–f, g–m, n–s, t–z, 0–9, symbols). If a range times out, it falls back automatically to per-letter queries. Segment files are written to a `_segments/` subdirectory. On completion, segments are assembled into the main output file with DN-based deduplication.

```powershell
# Default: tries ranges first, falls back to per-letter on timeout
RSATHound -Server 10.10.10.1 -OutputFilePath C:\output\full.log

# Skip range attempts, go straight to per-letter
RSATHound -Server 10.10.10.1 -OutputFilePath C:\output\full.log -SkipRanges -PageSize 50
```

**SplitSearch mode**

Discovers top-level containers and enumerates each in parallel (default 4 concurrent runspaces). Each container uses the same range/letter fallback as flat mode.

```powershell
RSATHound -Server 10.10.10.1 -OutputFilePath C:\output\full.log -SplitSearch

# Reduce parallelism over slow tunnels
RSATHound -Server 10.10.10.1 -OutputFilePath C:\output\full.log -SplitSearch -MaxParallel 2
```

**Letter-scoped collection**

Restrict a query to objects starting with a specific character. Useful for targeted collection or manual resume of a specific letter:

```powershell
RSATHound -Server 10.10.10.1 -OutputFilePath C:\output\users_c.log `
  -LdapFilter "(objectClass=user)" -Letter c
```

### Tunnel stability

When collecting over an unstable tunnel (SOCKS proxy, SSH forward, etc.), reduce page size significantly:

```powershell
-PageSize 50 -QueryTimeoutSeconds 3600
```

---

## Resume

If a collection is interrupted, re-run with the same `-OutputFilePath`. RSATHound reads the checkpoint file (`<OutputFilePath>.checkpoint`) and skips completed ranges and letters.

```powershell
# Resume — picks up from last checkpoint automatically
RSATHound -Server 10.10.10.1 -OutputFilePath C:\output\full.log -PageSize 50
```

To force a fresh run, delete `<OutputFilePath>.checkpoint`.

---

## BofHound Integration

Use `ConvertTo-BofHound` to prepare output files for BofHound ingestion. It stages files with `.log` extension and normalised line endings into a `bofhound_staging/` subdirectory, then prints the ready-to-run BofHound command.

```powershell
ConvertTo-BofHound -InputPath C:\output\domain1
```

Output:
```
[+] Staged: kerberoast.log -> kerberoast.log
[+] Staged (CRLF fixed): admincount.log -> admincount.log
[*] Staged 3 file(s) to: C:\output\domain1\bofhound_staging

[*] Run BofHound:
    bofhound -i "C:\output\domain1\bofhound_staging" -o <output_dir>
```

Transfer the `bofhound_staging/` directory to your Linux machine and run BofHound there. Import the resulting JSON into BloodHound CE.

---

## Examples

```powershell
# Targeted presets
RSATHound -Server 10.10.10.1 -OutputFilePath C:\output\kerberoast.log -Preset Kerberoast
RSATHound -Server 10.10.10.1 -OutputFilePath C:\output\adcs.log -Preset ADCS
RSATHound -Server 10.10.10.1 -OutputFilePath C:\output\trusts.log -Preset Trusts
RSATHound -Server 10.10.10.1 -OutputFilePath C:\output\badsuccessor.log -Preset BadSuccessor

# ACL scanning
RSATHound -Server 10.10.10.1 -OutputFilePath C:\output\acl.log -ScanACLs Privileged
RSATHound -Server 10.10.10.1 -OutputFilePath C:\output\acl.log -ScanACLs Privileged -ScanACLsIdentity jdoe
RSATHound -Server 10.10.10.1 -OutputFilePath C:\output\acl.log -ScanACLsTarget "Domain Admins"

# Alternate credentials
$cred = Get-Credential
RSATHound -Server 10.10.10.1 -OutputFilePath C:\output\kerberoast.log -Preset Kerberoast -Credential $cred

# Slow domain / tunnel-stable collection
RSATHound -Server 10.10.10.1 -OutputFilePath C:\output\admincount.log `
  -Preset AdminCount -SkipRanges -QueryTimeoutSeconds 3600 -PageSize 50

# Custom LDAP filter
RSATHound -Server 10.10.10.1 -OutputFilePath C:\output\msol.log `
  -LdapFilter "(sAMAccountName=MSOL_*)" -SkipRanges

# Full collection with SplitSearch
RSATHound -Server 10.10.10.1 -OutputFilePath C:\output\full.log -SplitSearch -PageSize 100

# Letter-scoped collection
RSATHound -Server 10.10.10.1 -OutputFilePath C:\output\users_c.log `
  -LdapFilter "(objectClass=user)" -Letter c

# Prepare for BofHound
ConvertTo-BofHound -InputPath C:\output\domain1
```

---

## Detection

RSATHound queries are logged by the DC with source IP `127.0.0.1` and the authenticating user shown as the querying account. The process on the DC side is `Microsoft.ActiveDirectory.WebServices.exe`.

Detection opportunities:

- Unusual volume of ADWS queries from a non-administrative user
- `Microsoft.ActiveDirectory.WebServices.exe` processing large query volumes in a short window
- Network connections from unexpected hosts to DC TCP/9389
- Elastic detection rule: [Potential Enumeration via Active Directory Web Service](https://www.elastic.co/guide/en/security/current/potential-enumeration-via-active-directory-web-service.html)

Defenders should baseline normal ADWS usage (RSAT-using admins, scheduled tasks) before building detection rules, as false positive rate is high in environments with active AD management tooling.

---

## Credits

- [Yehuda Smirnov](https://github.com/yudasm_) — ShadowHound tool and RSAT collection approach
- [FalconForce](https://github.com/FalconForceTeam/SOAPHound) — SOAPHound and original ADWS offensive research
- [coffeegist](https://github.com/coffeegist/bofhound) — BofHound

# RSATHound

Active Directory enumeration via ADWS (port 9389) using native Windows RSAT cmdlets. Output is compatible with [BofHound](https://github.com/coffeegist/bofhound) for ingestion into BloodHound CE.

Built on top of [ShadowHound](https://github.com/Friends-Security/ShadowHound) by [Yehuda Smirnov](https://github.com/yudasm).

---

## Why ADWS over LDAP

Standard AD enumeration tools (SharpHound, ADExplorer, pyLdapSearch) query LDAP directly on port 389/636. This shows up in multiple telemetry sources: MDE's `DeviceEvents` table logs `LdapSearch` actions from the querying host, Defender for Identity can flag known-malicious LDAP filters, and the source IP of the querying machine is recorded in Directory Service event logs on the DC.

ADWS sidesteps all of this. The protocol wraps LDAP queries inside SOAP messages, transmitted over TCP/9389 using Microsoft's .NET `NetTCPBinding` channel (NMF framing, NNS authentication, NBFSE binary XML encoding). The ADWS process on the DC (`Microsoft.ActiveDirectory.WebServices.exe`) unpacks the SOAP envelope and issues the LDAP query locally. The practical consequences:

- **LDAP query logs on the DC show source IP `127.0.0.1`**, not the querying host. The ADWS service is making a loopback LDAP call. Many SIEM rules and MDI detections key on source IP — localhost is typically excluded or ignored.
- **MDE's `LdapSearch` telemetry does not fire.** The `DeviceEvents` `LdapSearch` action type hooks the Win32 LDAP client (`wldap32.dll`) on the querying endpoint. ADWS traffic goes through the .NET WCF stack, not `wldap32`, so there is nothing to instrument.
- **The traffic is encrypted by default.** `NetTCPBinding` enforces `EncryptAndSign` protection, so the SOAP payloads (and the embedded LDAP queries) are not visible to network inspection without TLS interception.
- **The traffic blends in.** RSAT cmdlets, the AD Administrative Center, and various Microsoft management tools all use ADWS. A `Get-ADObject` call from RSATHound is protocol-identical to one from an admin's PowerShell session.

The querying account is still visible in Kerberos authentication logs (4768/4769) and logon events (4624) on the DC — ADWS does not hide *who* is authenticating, only the nature of the queries and the source host at the LDAP layer.

FalconForce's [SOAPHound research](https://falconforce.nl/soaphound-tool-to-collect-active-directory-data-via-adws/) first documented this technique publicly. ShadowHound by Yehuda Smirnov adapted the approach to use native PowerShell RSAT cmdlets, avoiding the need to introduce a .NET binary. RSATHound extends ShadowHound with checkpointing, parallel collection, preset queries, ACL scanning, and a live WPF status window.

---

## Requirements

- Windows host with the `ActiveDirectory` PowerShell module (RSAT feature)
- Network connectivity to the target DC on TCP/9389
- Domain user credentials (standard user is sufficient for most collection)

No compilation, no binary drops, no elevated privileges for read operations.

---

## Installation

```powershell
. .\RSATHound.ps1
RSATHound -Help
```

---

## Quick Start

```powershell
# Kerberoastable accounts
RSATHound -Server 10.10.10.1 -OutputFilePath C:\output\kerberoast.log -Preset Kerberoast

# Dangerous ACLs on high-value objects
RSATHound -Server 10.10.10.1 -OutputFilePath C:\output\acl.log -ScanACLs Privileged

# What can jdoe do?
RSATHound -Server 10.10.10.1 -OutputFilePath C:\output\acl.log -ScanACLs Privileged -ScanACLsIdentity jdoe

# Full domain collection (large environments)
RSATHound -Server 10.10.10.1 -OutputFilePath C:\output\full.log -SplitSearch
```

---

## Parameters

| Parameter | Description |
|-----------|-------------|
| `-Server` | DC to query (IP or hostname) |
| `-OutputFilePath` | **Required.** Output file path |
| `-LdapFilter` | Custom LDAP filter. Default: `(ObjectGuid=*)` |
| `-SearchBase` | Base DN. Auto-discovered from RootDSE if omitted |
| `-PageSize` | ADWS page size. Default: 1000. Use 50–100 over tunnels |
| `-QueryTimeoutSeconds` | Inactivity timeout per query. Default: 300 |
| `-Credential` | PSCredential for alternate credentials |
| `-Preset` | Built-in targeted query (see [Presets](#presets)) |
| `-Letter` | Restrict to objects starting with this character. Cannot combine with `-SplitSearch` |
| `-ScanACLs` | Scan for dangerous ACEs on a given object class (see [ACL Scanning](#acl-scanning)) |
| `-ScanACLsTarget` | Scan ACLs on one specific object (sAMAccountName or DN) |
| `-ScanACLsIdentity` | Filter ACL output to entries matching this identity |
| `-SplitSearch` | Split by top-level container for parallel enumeration |
| `-SkipRanges` | Skip alphabetic range queries, go straight to per-letter |
| `-MaxParallel` | Max parallel runspaces for SplitSearch. Default: 4 |
| `-ParsedContainers` | File of already-processed DNs to skip (requires `-SplitSearch`) |
| `-Recurse` | Recursively retry failed containers (requires `-SplitSearch`) |
| `-Certificates` | Enumerate PKI/ADCS objects under Configuration NC |
| `-Help` | Full help with examples |

---

## Presets

Presets auto-resolve the LDAP filter and search base from RootDSE. Most run as a single direct query — no alphabetic splitting.

| Preset | What it finds |
|--------|---------------|
| `ADCS` | CAs, certificate templates, OIDs (Configuration NC) |
| `AdminCount` | Users with `adminCount=1` |
| `ASREPRoast` | Users with pre-auth disabled |
| `BadSuccessor` | dMSA objects (WS2025 DCs) |
| `BadSuccessorKDS` | KDS Root Key objects |
| `Computers` | All computer objects |
| `ConstrainedDelegation` | Accounts with `msDS-AllowedToDelegateTo` set (excludes DCs) |
| `DisabledAccounts` | Disabled user accounts |
| `DnsAdmins` | Recursive members of DnsAdmins |
| `DomainAdmins` | Recursive members of Domain Admins |
| `EnterpriseAdmins` | Recursive members of Enterprise Admins |
| `Exchange` | Exchange server objects (Configuration NC) |
| `FineGrainedPSO` | Fine-grained password policy objects |
| `gMSA` | Group Managed Service Accounts |
| `GPOs` | Group Policy Container objects |
| `Kerberoast` | Enabled users with SPNs (excludes krbtgt and disabled) |
| `LAPS` | Computers with LAPS passwords set (legacy `ms-Mcs-AdmPwd` or Windows LAPS) |
| `LAPSv2` | Computers with Windows LAPS (`msLAPS-EncryptedPassword`) specifically |
| `MachineAccountQuota` | Domain object (`ms-DS-MachineAccountQuota` attribute) |
| `MSSQL` | User accounts with `MSSQLSvc` SPNs |
| `NeverLogon` | Enabled users that have never logged on |
| `PasswordIssues` | Enabled users: password never expires, not required, or stored reversibly |
| `PreWindows2000` | Pre-Windows 2000 Compatible Access group (membership = broad anonymous read) |
| `ProtectedUsers` | Recursive members of Protected Users |
| `RBCD` | Objects with `msDS-AllowedToActOnBehalfOfOtherIdentity` set |
| `SCCM` | SCCM site and management point objects |
| `SchemaAdmins` | Recursive members of Schema Admins |
| `ServiceAccounts` | All user accounts with SPNs (superset of Kerberoast — includes disabled) |
| `ShadowCredentials` | Objects with `msDS-KeyCredentialLink` set |
| `SIDHistory` | Objects with `sIDHistory` set |
| `Sites` | AD site objects |
| `StaleComputers` | Enabled computers with no logon in 90+ days, or that have never logged on |
| `Subnets` | AD subnet objects |
| `Trusts` | Domain trust objects |
| `UnconstrainedDelegation` | Computers with unconstrained delegation (excludes DCs) |

**A note on LAPS presets:** The `LAPS` and `LAPSv2` filters match on LAPS password attributes. These attributes are only visible to accounts with explicit read delegation (typically members of a LAPS password readers group). Standard domain users will get 0 results even if every machine has LAPS deployed. If the preset returns nothing, it's a permissions issue, not a data issue.

**DCSync:** DCSync rights are ACL-based — there is no LDAP attribute that marks an account as having replication permissions. Use `-ScanACLs Domain` and filter the resulting CSV for the replication right GUIDs: `1131f6aa-9c07-11d1-f79f-00c04fc2dcd2` (DS-Replication-Get-Changes) and `1131f6ad-9c07-11d1-f79f-00c04fc2dcd2` (DS-Replication-Get-Changes-All).

**Group membership presets** (`DomainAdmins`, `EnterpriseAdmins`, `SchemaAdmins`, `ProtectedUsers`, `DnsAdmins`) use recursive `memberOf` (LDAP_MATCHING_RULE_IN_CHAIN) and assume the group lives at its default location `CN=<GroupName>,CN=Users,<domain>`. If the group has been moved (uncommon but possible in hardened environments), the preset will return 0 results. Pass the correct DN via a custom `-LdapFilter` instead.

---

## ACL Scanning

RSATHound scans AD object DACLs for dangerous permissions using `Get-Acl` against the `AD:` PSDrive, which routes over ADWS.

**Rights flagged:** `GenericAll`, `GenericWrite`, `WriteDACL`, `WriteOwner`, `WriteProperty`, `AllExtendedRights`, `Self`

Inherited ACEs are excluded by default. Built-in noise filtering skips SYSTEM, BUILTIN\Administrators, Domain Admins, Enterprise Admins, Creator Owner, Key Admins, Enterprise Key Admins, Account Operators, and Backup Operators.

Output: `<OutputFilePath>.acls.csv`

### Scan modes

**`-ScanACLs Privileged`** — recommended starting point. Scans the domain object, `adminCount=1` groups, all GPOs, and top-level OUs. Covers the meaningful abuse paths while keeping object count manageable.

```powershell
RSATHound -Server 10.10.10.1 -OutputFilePath C:\output\acl.log -ScanACLs Privileged
```

**`-ScanACLs <class>`** — scan a specific class: `Domain`, `Groups`, `OUs`, `GPOs`, `Users`, `Computers`, `All`.

**`-ScanACLsTarget <sAMAccountName|DN>`** — single-object check. One `Get-Acl` call, no enumeration.

```powershell
RSATHound -Server 10.10.10.1 -OutputFilePath C:\output\acl.log -ScanACLsTarget "Domain Admins"
```

**`-ScanACLsIdentity <string>`** — filter output to ACEs matching a specific identity. Combine with `-ScanACLs Privileged` to answer "what can this account do across high-value objects?"

```powershell
RSATHound -Server 10.10.10.1 -OutputFilePath C:\output\acl.log -ScanACLs Privileged -ScanACLsIdentity jdoe
```

---

## Large Domain Collection

A single `(ObjectGuid=*)` query will time out on domains with hundreds of thousands of objects. RSATHound handles this automatically.

### Flat mode (default)

Queries split into alphabetic ranges (a–f, g–m, n–s, t–z, 0–9, symbols, other). If a range times out, it falls back to per-letter queries automatically. Segment files go into a `_segments/` subdirectory. On completion, segments are assembled into the final output with DN-based deduplication.

```powershell
RSATHound -Server 10.10.10.1 -OutputFilePath C:\output\full.log
```

### SplitSearch mode

Discovers top-level containers and enumerates each in parallel. Each container uses the same range/letter fallback internally.

```powershell
RSATHound -Server 10.10.10.1 -OutputFilePath C:\output\full.log -SplitSearch
RSATHound -Server 10.10.10.1 -OutputFilePath C:\output\full.log -SplitSearch -MaxParallel 2
```

### Letter-scoped collection

Restrict to objects starting with a specific character:

```powershell
RSATHound -Server 10.10.10.1 -OutputFilePath C:\output\users_c.log -LdapFilter "(objectClass=user)" -Letter c
```

### Tunnel stability

Over SOCKS proxies or SSH tunnels, reduce page size and increase timeout:

```powershell
-PageSize 50 -QueryTimeoutSeconds 3600
```

---

## Resume

Re-run with the same `-OutputFilePath`. RSATHound reads `<OutputFilePath>.checkpoint` and skips completed ranges/letters/containers.

```powershell
RSATHound -Server 10.10.10.1 -OutputFilePath C:\output\full.log -PageSize 50
```

Delete the `.checkpoint` file to force a fresh run.

---

## BofHound Integration

`ConvertTo-BofHound` stages output files with `.log` extension and Unix line endings into a `bofhound_staging/` subdirectory.

```powershell
ConvertTo-BofHound -InputPath C:\output\domain1
```

```
[+] Staged: kerberoast.log -> kerberoast.log
[+] Staged (CRLF fixed): admincount.log -> admincount.log
[*] Staged 3 file(s) to: C:\output\domain1\bofhound_staging

[*] Run BofHound:
    bofhound -i "C:\output\domain1\bofhound_staging" -o <output_dir>
```

Transfer `bofhound_staging/` to your Linux box, run BofHound, import the JSON into BloodHound CE.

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
RSATHound -Server 10.10.10.1 -OutputFilePath C:\output\acl.log -ScanACLsTarget "Domain Admins"
RSATHound -Server 10.10.10.1 -OutputFilePath C:\output\acl.log -ScanACLs Privileged -ScanACLsIdentity jdoe

# Alternate credentials
$cred = Get-Credential
RSATHound -Server 10.10.10.1 -OutputFilePath C:\output\kerberoast.log -Preset Kerberoast -Credential $cred

# Slow domain / tunnel collection
RSATHound -Server 10.10.10.1 -OutputFilePath C:\output\admincount.log `
  -Preset AdminCount -SkipRanges -QueryTimeoutSeconds 3600 -PageSize 50

# Custom LDAP filter
RSATHound -Server 10.10.10.1 -OutputFilePath C:\output\msol.log `
  -LdapFilter "(sAMAccountName=MSOL_*)" -SkipRanges

# Full collection
RSATHound -Server 10.10.10.1 -OutputFilePath C:\output\full.log -SplitSearch -PageSize 100

# Prepare for BofHound
ConvertTo-BofHound -InputPath C:\output\domain1
```

---

## Detection

ADWS collection is not invisible. It is harder to attribute at the LDAP layer, but there are several detection surfaces.

**What defenders can see:**

- Kerberos authentication logs (4768/4769) and logon events (4624) on the DC still show the querying account and the source host IP. ADWS hides the query source from LDAP logs, not from authentication logs.
- Network connections to DC TCP/9389 from hosts that don't normally use RSAT or AD management tools.
- `Microsoft.ActiveDirectory.WebServices.exe` processing an unusual volume of queries in a short window — observable via process-level monitoring on the DC.
- Elastic's [Potential Enumeration via Active Directory Web Service](https://www.elastic.co/guide/en/security/current/potential-enumeration-via-active-directory-web-service.html) rule monitors for processes loading AD modules and connecting to port 9389.
- Increasing the Directory Service diagnostics `Field Engineering` registry key (`HKLM\SYSTEM\CurrentControlSet\Services\NTDS\Diagnostics`) from 0 to 5 enables verbose LDAP query logging on the DC, which will capture ADWS-proxied queries (though with 127.0.0.1 as source).

**What defenders cannot easily see:**

- LDAP query content on the wire — `NetTCPBinding` encrypts the SOAP payloads by default.
- `LdapSearch` events in MDE `DeviceEvents` — ADWS bypasses the `wldap32.dll` hook that generates this telemetry.
- Source host attribution in standard LDAP event logs — queries arrive from 127.0.0.1.

Defenders should baseline normal ADWS usage in their environment (RSAT admins, scheduled tasks, SCCM) before writing detection rules. False positive rates are high in environments with active AD management tooling.

---

## Credits

- [Yehuda Smirnov](https://github.com/yudasm) — [ShadowHound](https://github.com/Friends-Security/ShadowHound) and the RSAT-based ADWS collection approach
- [FalconForce](https://falconforce.nl/soaphound-tool-to-collect-active-directory-data-via-adws/) — SOAPHound and the original public research on ADWS for offensive AD enumeration
- [coffeegist](https://github.com/coffeegist/bofhound) — BofHound

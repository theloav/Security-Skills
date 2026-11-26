---
name: active-directory
description: "Active Directory and Windows penetration testing including AD enumeration, Kerberos attacks, privilege escalation, lateral movement, persistence, and domain compromise."
when_to_use: "Use when testing Windows/AD environments, performing domain penetration tests, or assessing Windows infrastructure security."
---

# Active Directory & Windows

## Basic Techniques
- AD enumeration: PowerView, BloodHound
- Kerberoasting: `Get-ADUser -Filter {servicePrincipalName -ne null}`
- AS-REP roasting
- Password spraying
- SMB/share enumeration
- Unquoted service path exploitation

## Intermediate Techniques
- ACL abuse: GenericAll, WriteDACL, ForceChangePassword
- DCSync: mimikatz `lsadump::dcsync`
- Golden/Silver ticket attacks
- Pass-the-hash, pass-the-ticket
- NTLM relay to LDAP/SMB
- ADCS enumeration: Certify, Certipy
- RBCD, S4U2Self/Proxy abuse
- Printerbug/PetitPotam

## Advanced Techniques
- ADCS ESC1-ESC8 attacks
- ESC8 relay to CA
- Shadow credentials (msDS-KeyCredentialLink)
- Diamond/Sapphire tickets
- SID-history injection across trusts
- Trust key forgery
- PKINIT abuse
- Delegation abuse at depth
- Custom persistence mechanisms
- EDR evasion in Windows

## Pro/Elite Techniques
- AD 0-day research
- Kerberos protocol attacks (PAC confusion, undetectable ticket forgery)
- Custom ADCS abuse
- Tier-0 attack paths
- ADFS/Entra Connect attacks
- Custom C2 through AD (SMB pipes)
- Custom AD exploitation tooling

## Tools
- BloodHound, PowerView, Powermad
- mimikatz, impacket
- Certify, Certipy
- Rubeus, Secretssdump
- CrackMapExec, NetExec
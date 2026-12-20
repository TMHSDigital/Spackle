# Active Directory review

Active Directory is where an attacker gets from one compromised computer to the whole network. `spackle ad review` reviews a domain from files exported from it, finds the settings and paths an attacker would use, and writes a PowerShell script that fixes them, for an administrator to review and run.

```shell
spackle ad review ./bloodhound-export/ --out ad-review.md --script ad-fix.ps1
spackle ad review corp.ldf --format json
```

**Spackle never connects to a domain controller.** It reads exported files only. The package that does the review has no network code at all, and a test fails if it imports any network package or an LDAP client.

## Collecting the data

Use either export, or both together.

**BloodHound CE collector output (recommended).** Run SharpHound (for BloodHound CE) as any domain user, for example `SharpHound.exe -c All,GPOLocalGroup --zipfilename export.zip`, and unzip the result. Spackle reads the `users`, `groups`, `computers` and `domains` JSON files. This export holds object permissions (ACLs), local administrators and logon sessions, which the attack paths need. Endpoint protection often blocks SharpHound: tell the client's IT in advance and agree on where it runs.

**LDIF from `ldifde`, which ships with Windows Server.** On a domain controller, or any machine with the AD DS tools, as any domain user:

```shell
ldifde -f corp.ldf -d "DC=corp,DC=example,DC=test" -r "(|(objectClass=user)(objectClass=group)(objectClass=computer)(objectClass=domainDNS))" -l "objectClass,objectSid,primaryGroupID,sAMAccountName,cn,member,userAccountControl,servicePrincipalName,adminCount,pwdLastSet,lastLogonTimestamp,whenCreated,msDS-AllowedToDelegateTo,operatingSystem,ms-Mcs-AdmPwdExpirationTime,msLAPS-PasswordExpirationTime,msDS-Behavior-Version"
```

LDIF has account settings and group membership but no permissions or sessions. With it alone, attack paths follow group membership only, and the report says so. `objectSid` lets the review find the privileged groups by SID, so a renamed or localized Domain Admins group (such as Domänen-Admins) is still recognized, and `primaryGroupID` adds the membership Active Directory leaves out of the group's `member` list (an account whose primary group is Domain Admins). Without `objectSid`, the groups are found by their English names.

Both exports need only the read access every domain user has. Neither includes passwords or password hashes.

## What it checks

| Check | Finding |
| :--- | :--- |
| Privileged membership | Enabled accounts that are effective members (through nested groups, and through the primary group) of Domain Admins, Enterprise Admins, Schema Admins, Administrators, and the Account, Backup, Server and Print Operators |
| Nested privileged groups | A privileged group that contains other groups |
| Password never expires | Enabled accounts with `DONT_EXPIRE_PASSWORD` |
| Password not required | `PASSWD_NOTREQD` |
| Reversible encryption | Passwords stored with reversible encryption |
| Kerberoastable | Enabled user accounts with a service principal name |
| AS-REP roastable | Accounts that do not require Kerberos pre-authentication |
| Unconstrained delegation | On any account or computer other than a domain controller |
| Constrained delegation with protocol transition | `TRUSTED_TO_AUTH_FOR_DELEGATION` |
| Stale accounts | Enabled accounts with no logon for 90 days, and enabled accounts that never logged on whose password was set, or which were created, more than 90 days ago. The finding names the never-used ones. Needs `lastLogonTimestamp` in the export |
| krbtgt password age | Last set more than 180 days ago |
| LAPS coverage | Enabled workstations and member servers without a LAPS password, when the export has LAPS data |
| Functional level | A domain functional level below 2016 |
| DCSync rights | Principals other than domain controllers and the administrator groups that hold both Replicating Directory Changes rights (`GetChanges` and `GetChangesAll`, or `GenericAll` or `AllExtendedRights`) on the domain object, so they can replicate every password hash. Needs BloodHound collector output |
| Attack paths | The shortest path from each enabled account that is not already privileged to Domain Admins: to the nearest Domain Admins group when the export covers several domains. A group is Domain Admins by its SID (RID 512), or by its name in an export without SIDs |

A finding that includes a privileged account is raised one severity level. A Kerberoastable Domain Admin, for example, is critical.

**Attack paths** follow these hops, each named in the report:
- `MemberOf`: group membership.
- Permissions on an object: `GenericAll`, `GenericWrite`, `WriteDacl`, `WriteOwner`, `Owns`, `AddMember`, `ForceChangePassword`, `AllExtendedRights`, `AddSelf`, `WriteSPN`, `AddKeyCredentialLink`, `ReadLAPSPassword`, `ReadGMSAPassword`, `AddAllowedToAct`, `WriteAccountRestrictions`.
- `AllowedToAct`: resource-based constrained delegation to a computer. `HasSIDHistory`: an account that carries another principal's SID in its SID history.
- `AdminTo`: local administrator rights on a computer, from the computer's Administrators group (`LocalGroups` in SharpHound CE output, `LocalAdmins` in older collectors).
- `HasSession`: a logon session that leaves a user's credentials on a computer, so control of the computer gives that user (`Sessions`, `PrivilegedSessions` and `RegistrySessions`).

The finding counts and names every account with a path; the report lists the 25 shortest paths. When local administrator rights or sessions were not collected, the report lists them as not assessed.

**Scores.** Each category (privileged access, accounts, Kerberos, delegation, hygiene) starts at 100 and loses 40 for a critical finding, 25 for a high, 10 for a medium and 5 for a low.

**Not assessed**, and listed so in every report: SMB and LDAP signing policy, GPO permissions, and AD Certificate Services templates and CAs (the ESC classes). The exports above do not carry them.

## The remediation script

`--script` writes a PowerShell script with one command per account and finding: `Set-ADUser`, `Set-ADAccountControl`, `Disable-ADAccount`, and comments for what needs a person (the krbtgt reset procedure, LAPS deployment, permissions in attack paths, and DCSync rights).
- **Every command carries `-WhatIf`.** It changes nothing until an administrator reviews it and removes `-WhatIf` from the changes they mean to make. Spackle never runs it.
- **Account names are treated as untrusted.** They come from the directory, so they are quoted and have their control characters removed. A crafted name cannot end a line or a quoted string.

## Data handling

- The exports hold account names, group membership and computer names: personal data, and a map of the network. Keep them where the engagement agreement says, and delete them when the engagement ends.
- Spackle reads them in memory and writes only the report and script you ask for. It stores no run, and calls no model.
- Account names appear in the report and the script, because the fix needs them.

## Password audit

Weak, shared and breached passwords are behind most domain takeovers, and the review above can see the password policy but not the passwords. `spackle ad passwords` audits actual password quality from a hash export:

```shell
spackle ad passwords hashes.txt --authorized-by "Pat Example, IT Director" --authorization-date 2027-02-20 \
  --domain corp.example.test --breached pwned-passwords-ntlm-ordered-by-hash.txt --word Acme --word Springfield \
  --ad ./bloodhound-export/ --out password-audit.md
```

**Get written authorization first.** NT hashes can be used to log on as their accounts (pass-the-hash), so a hash export is as sensitive as the passwords themselves. The client's written authorization should name the password audit.

**Consent record.** Every run needs `--authorized-by`, `--authorization-date` and `--domain`, or it is refused. The record is kept in `<state_dir>/password-audits/<time>/consent.json`, with the counts per check and no hash or account name.

**Input.** A hash export made with an established tool, on a machine the client controls:
- impacket `secretsdump.py` output (`domain\user:rid:lmhash:nthash:::`, with or without `-user-status` and `-pwd-last-set`); password-history entries (`<user>_history<N>`) are recognized by that suffix only;
- DSInternals `Get-ADDBAccount -All -DatabasePath ntds.dit -BootKey ... | Format-Custom -View PWDump` (the same format), or `-View HashcatNT` (`user:nthash`).

The file may be UTF-8 or UTF-16 (Windows PowerShell 5.1 writes `>` and `Out-File` as UTF-16); both are read. The same holds for `ldifde -u` exports given to `ad review` and for the Microsoft 365 exports of `m365 hunt`.

Spackle does not read `ntds.dit` or decrypt anything, so the `spackle` binary carries no credential-dumping code. Computer accounts and password history entries are left out, and so are disabled accounts when the export marks them (`-user-status`).

**What it finds:**

| Check | How |
| :--- | :--- |
| Empty password | The NT hash of the empty password |
| Password equal to the account name | The account name as written, in lower case, capitalized and in upper case, alone or followed by `1`, `123` or `!` |
| Common or organization-specific password | A built-in list of common passwords; the words you give with `--word` (the organization's name, town, products) and seasons, each with common suffixes and the years around this one; and your own list with `--wordlist`, one word per line, in UTF-8 or UTF-16 like the hash export |
| Breached password | The Have I Been Pwned NTLM list you download yourself (the version ordered by hash), given with `--breached`. It is searched in place by binary search: never loaded whole, never sent anywhere. A list that is not sorted by hash (the version ordered by prevalence) is refused, since a search in it would miss hashes. Without it the check is reported as not assessed |
| Shared password | Accounts with the same hash, grouped. With `--ad` (the export `spackle ad review` reads), privileged accounts are called out, and groups holding them come first |
| LM hash stored | A non-empty LM hash, which is cracked in minutes |

**Output** is counts and account names per check, with the fix for each. It never holds a hash or a password.
- Hashes are compared in memory and are never written, logged or sent to a model. No model is called at all.
- Tests scan the report, standard output and the state directory for any 32-digit hex value.
- Delete the hash export when the audit is done. Spackle does not delete files it did not make.

# CPG scorecard

Boards, insurers, auditors and clerks ask about security in the terms of a framework. `spackle scorecard` scores a stored run, and your answers to a short questionnaire about what no scan can see, against CISA's Cross-Sector Cybersecurity Performance Goals 2.0 (CPGs). Every finding class is also mapped to the CIS Controls v8.1 and to NIST CSF 2.0.

```shell
spackle scorecard --questionnaire > answers.toml   # fill it in
spackle scan .
spackle scorecard latest --answers answers.toml --format html --out scorecard.html
```

`--format` is `markdown` (the default), `html` (one self-contained page) or `json`. The run id may be a unique prefix or `latest`, the default.

## How a goal is scored

Each of the 34 CPG 2.0 goals gets one status.

| Status | When |
| :--- | :--- |
| met | The questionnaire answers `yes` for it, and the run has no open finding against it |
| partly met | The questionnaire answers `partly`, or it answers `yes` and the run has an open finding against it |
| not met | The questionnaire answers `no`, or nobody answered and the run has an open finding against it |
| not assessed | Nobody answered, and the run has no open finding against it |

**A goal is never met on the scan alone.** A scan sees part of what a goal asks for. Finding nothing in one repository says nothing about patching the mail server or about encryption elsewhere in the organization. A goal that only the scan speaks to is therefore not assessed until someone answers for it, and the scorecard says the scan found nothing against it in what it covers.

- An open finding is one with status `open` or `patch-available`. Fixed, accepted and dismissed findings do not count against a goal.
- When several questions inform one goal, the weakest answer counts: `no`, then `partly`, then `yes`.

**The gaps** are the goals that are not met or partly met, ordered by CISA's own ratings in the CPG 2.0 Report: impact (High first), then cost (Low first), then ease of implementation (Simple first). The cheapest gaps with the highest impact come first.

## The questionnaire

`spackle scorecard --questionnaire` prints the file to fill in, with every question commented out. Answer `yes`, `partly` or `no`, and say what supports the answer in `evidence`, which the scorecard shows. Leave a question out when you cannot answer it: it is then not assessed. An unknown question id, an answer that is not one of the three, a question answered twice or an unknown key is refused, with exit code 2.

```toml
[[answer]]
id = "mfa"
answer = "yes"
evidence = "Conditional access policy requires MFA for all users; screenshot in the audit folder"

[[answer]]
id = "backups"
answer = "partly"
evidence = "Nightly backups, but no restore was tested this year"
```

| Id | Question | CPG 2.0 | CIS Controls v8.1 | NIST CSF 2.0 |
| :--- | :--- | :--- | :--- | :--- |
| `asset-inventory` | Is there an up-to-date list of the organization's computers, servers, network devices and the software they run? | 2.A | 1, 2 | ID.AM-01, ID.AM-02 |
| `patching` | Are security updates applied to operating systems and software on a regular schedule, with a record of what is still missing? | 2.B | 7 | ID.RA-01, PR.PS-02 |
| `vulnerability-disclosure` | Is there a published way, such as a security.txt file or an email address, for people outside to report a security problem? | 2.D | 7 | ID.RA-08 |
| `default-passwords` | Are default passwords changed on every device and program before it is used? | 3.A | 4, 5 | PR.AA-01 |
| `departing-staff` | Are the accounts of staff who leave disabled on their last day? | 3.D | 5, 6 | PR.AA-01 |
| `mfa` | Is multi-factor authentication required for email, remote access and administrator accounts? | 3.F | 6 | PR.AA-03 |
| `least-privilege` | Do administrators use separate accounts for administration, and do accounts have only the access their work needs? | 3.G, 3.H | 5, 6 | PR.AA-05 |
| `training` | Do all staff get cybersecurity awareness training at least once a year? | 3.J | 14 | PR.AT-01 |
| `backups` | Are important systems and data backed up, with a copy kept apart from the network, and was a restore tested in the last year? | 3.O | 11 | PR.DS-11 |
| `logs` | Are security logs from important systems collected in one place, where they are kept and cannot be changed? | 3.Q | 8 | PR.PS-04 |
| `incident-response-plan` | Is there a written incident response plan, reviewed in the last year, that says who decides and whom to call? | 1.C | 17 | ID.IM-04 |
| `service-providers` | Are the vendors and service providers with access to the organization's systems listed, with their access limited and reviewed? | 1.E | 15 | GV.SC-07 |

## Finding classes and frameworks

Every finding class Spackle reports is mapped to each of the three frameworks. A test fails when a class has no mapping, and when a mapping names an id that is not in the tables below. CPG 2.0 has no goal for secure software development, so a flaw in an application's own code counts against 2.B, Mitigate Known Vulnerabilities: once a scan reports it, it is a known vulnerability, and 2.B's recommended action names misconfigured software too. CIS is mapped at the level of the 18 Controls, not single Safeguards.

| Finding class | CPG 2.0 | CIS Controls v8.1 | NIST CSF 2.0 |
| :--- | :--- | :--- | :--- |
| `auth-bypass` | 2.B | 6, 16 | PR.AA-03, PR.PS-06 |
| `broken-access-control` | 2.B, 3.H | 6, 16 | PR.AA-05, PR.PS-06 |
| `ci-injection` | 2.B, 3.N | 16 | PR.PS-06 |
| `ci-permissions` | 3.H | 6, 16 | PR.AA-05 |
| `code-injection` | 2.B | 16 | ID.RA-01, PR.PS-06 |
| `command-injection` | 2.B | 16 | ID.RA-01, PR.PS-06 |
| `container-hardening` | 2.B | 4 | PR.PS-01 |
| `container-privilege` | 3.H | 4 | PR.AA-05, PR.PS-01 |
| `cors-misconfiguration` | 2.B, 3.S | 16 | PR.PS-01 |
| `debug-enabled` | 2.B, 3.S | 4, 16 | PR.PS-01 |
| `denial-of-service` | 2.B | 16 | ID.RA-01, PR.PS-06, PR.IR-04 |
| `directory-listing` | 3.S | 4 | PR.PS-01 |
| `email-authentication` | 3.L | 9 | PR.AA-03 |
| `exposed-admin-interface` | 3.S, 3.F | 4, 6 | PR.AA-03, PR.IR-01 |
| `exposed-file` | 2.B, 3.S | 3, 4 | PR.DS-01, PR.PS-01 |
| `hardcoded-secret` | 3.A, 3.C | 3, 5, 16 | PR.AA-01, PR.PS-06 |
| `information-disclosure` | 2.B | 16 | ID.RA-01, PR.PS-06 |
| `insecure-cookie` | 2.B | 16 | PR.DS-02, PR.PS-06 |
| `insecure-random` | 3.K | 16 | PR.PS-06 |
| `insecure-transport` | 3.K, 3.S | 3, 4 | PR.DS-02 |
| `jwt-verification` | 2.B | 6, 16 | PR.AA-03, PR.PS-06 |
| `mass-assignment` | 2.B | 16 | ID.RA-01, PR.PS-06 |
| `missing-security-header` | 3.S | 4, 16 | PR.PS-01 |
| `network-exposure` | 3.S, 3.I | 4, 12 | PR.IR-01 |
| `open-redirect` | 2.B | 16 | ID.RA-01, PR.PS-06 |
| `path-traversal` | 2.B | 16 | ID.RA-01, PR.PS-06 |
| `prototype-pollution` | 2.B | 16 | ID.RA-01, PR.PS-06 |
| `public-storage` | 3.H | 3 | PR.AA-05, PR.DS-01 |
| `race-condition` | 2.B | 16 | ID.RA-01, PR.PS-06 |
| `sql-injection` | 2.B | 16 | ID.RA-01, PR.PS-06 |
| `ssrf` | 2.B | 16 | ID.RA-01, PR.PS-06 |
| `supply-chain` | 3.P | 2, 16 | PR.PS-02 |
| `template-injection` | 2.B | 16 | ID.RA-01, PR.PS-06 |
| `tenant-configuration` | 3.F, 3.H, 3.L | 4, 6 | PR.PS-01, PR.AA-05 |
| `tls-verification` | 3.K | 3, 16 | PR.DS-02 |
| `unencrypted-storage` | 3.K | 3 | PR.DS-01 |
| `unsafe-deserialization` | 2.B | 16 | ID.RA-01, PR.PS-06 |
| `vulnerable-dependency` | 2.B, 3.S | 7, 16 | ID.RA-01, PR.PS-02 |
| `weak-crypto` | 3.K | 3, 16 | PR.DS-01, PR.DS-02, PR.PS-06 |
| `weak-hash` | 3.K | 3, 16 | PR.DS-01, PR.PS-06 |
| `xss` | 2.B | 16 | ID.RA-01, PR.PS-06 |
| `xxe` | 2.B | 16 | ID.RA-01, PR.PS-06 |

## Sources

The frameworks are cited by id and short title only. The ids, titles and ratings come from:

- CPG 2.0: CISA, [Cybersecurity Performance Goals 2.0](https://www.cisa.gov/cybersecurity-performance-goals-2-0-cpg-2-0) (goal ids, titles, Cost, Impact and Ease of Implementation), checked against the [CPG 2.0 Report](https://www.cisa.gov/sites/default/files/2025-12/CPG_Report_2.0_508c.pdf) of December 2025.
- CIS Controls v8.1: Center for Internet Security, [CIS Controls list](https://www.cisecurity.org/controls/cis-controls-list).
- NIST CSF 2.0: NIST, [The NIST Cybersecurity Framework (CSF) 2.0, NIST CSWP 29](https://nvlpubs.nist.gov/nistpubs/CSWP/NIST.CSWP.29.pdf), February 26, 2024.

The mapping of classes to goals is Spackle's own judgment, not CISA's, CIS's or NIST's. The New York State Comptroller's IT governance areas are not mapped yet.

## With --json

The scorecard's schema is `scorecard`, and the questionnaire's is `scorecard-questionnaire`, in [docs/schema](https://github.com/TMHSDigital/Spackle/tree/main/docs/schema).

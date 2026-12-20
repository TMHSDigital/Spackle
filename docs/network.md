# Network scans

A running-target scan covers web applications on named hosts. A network scan covers the other services an organization exposes on its addresses: remote access, file sharing, mail, databases, device management.

```shell
spackle scan net:192.0.2.0/28 --authorize scope.toml --vuln-feed vulns.json
spackle scan net:192.0.2.10 --authorize scope.toml
```

## The scope file

A network scan is authorized only by a scope file (or the `[scope]` table of a config file you pass with `--config`), never by a prompt: you write down the ranges and the port policy.

```toml
networks = ["192.0.2.0/28", "198.51.100.7"]   # IP addresses and CIDR ranges you may scan
ports = "top"                                  # "top" (common service ports, the default) or "all" (1 to 65535)
max_connections = 2000                         # TCP connections for the whole scan
connections_per_second = 20                    # at most 200
statement = "Engagement letter of 2027-01-04"
```

- A range in `networks` or as the target may cover at most 4096 addresses (an IPv4 /20). List the smaller ranges you mean.
- The target must lie wholly inside one of the scope's networks. Anything else is refused before a single connection is made.
- Every connection is checked against the scope first: the address must be inside the target and the scope's networks, and the port in the port policy. The scan stops at `max_connections`, and the run notes say how far it got: how many of the connections the scope allows were made, and which ports were tried on every address.
- The `top` ports are 21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 389, 443, 445, 465, 587, 636, 993, 995, 1433, 1521, 1723, 2049, 2375, 3306, 3389, 5432, 5900, 5985, 5986, 6379, 8000, 8080, 8443, 9200, 11211 and 27017.
- `--offline` allows a network scan of a loopback address only.

## What it does

The scan connects to each address and port over TCP from Go, without raw sockets or administrator rights. Connections start at `connections_per_second` and run side by side (at most 256 at once), so a firewall that drops connections to closed ports slows a dial, not the scan. The scan goes port by port across every address in the range: the first port on every address, then the next, so a scan that reaches `max_connections` or is interrupted has covered every host on the same ports. A connection that gets no answer within two seconds counts as closed. On an open port it reads what the service says first (SSH, FTP, SMTP and Telnet greet), sends one `HEAD /` request on web ports, and does a TLS handshake on TLS ports. That answer is the banner, stored as `evidence/net/N-0001.json` (and on) with a note in the ledger. Nothing else is sent: no login is attempted, and no exploit is run.

From the banner it identifies the service and, where the service says it, the product and version: OpenSSH and other SSH servers, ProFTPD, vsFTPd, Pure-FTPd, FileZilla Server and Microsoft FTP, Postfix, Exim, Sendmail and Microsoft SMTP, and web servers from their `Server` header.

Findings that need no CVE:

| Service | Class |
| :--- | :--- |
| Telnet | `insecure-transport` |
| Remote Desktop (3389), VNC (5900) | `network-exposure` |
| SMB (445), NetBIOS (139) | `network-exposure` |
| SQL Server, MySQL, PostgreSQL, Oracle, MongoDB, Redis, Memcached | `network-exposure` |

Each finding names the address and port and has the banner as its evidence.

## Interrupted and capped scans

A scan that is interrupted (Ctrl-C, a CI job timeout, a closed SSH session) keeps what it found: the findings from the banners recorded so far are written to the report, the run ends with outcome `interrupted`, the command exits 3, and a note names the address and port where the scan stopped. Every address and port before that point in the scan order was tried.

`spackle scan net:<range> --resume <run id>` continues such a run, or one that reached `max_connections`. The new run skips the addresses and ports the earlier run tried, takes a new `max_connections` from the scope, copies the earlier run's banners into its own evidence and carries its findings into its report, so that report is complete on its own. A resume is refused for a run of another range, after the scope's port list changed (the scan order would no longer match), and for a run that tried everything.

If a banner cannot be written to the evidence folder (a full disk, say), the scan stops connecting at once and the run fails with the position where it stopped.

## The vulnerability feed

Versions are matched to CVEs only from a feed file you supply with `--vuln-feed`. Spackle bundles no CVE data, so a finding of a vulnerable version is exactly as good as your feed. The file is JSON:

```json
{
  "entries": [
    {
      "product": "openssh",
      "below": "8.5",
      "at_or_above": "6.2",
      "cves": ["CVE-YYYY-NNNNN"],
      "severity": "high",
      "title": "OpenSSH before 8.5 ...",
      "fix": "Update OpenSSH to 8.5 or later."
    },
    {
      "product": "nginx",
      "versions": ["1.14.0", "1.14.1"],
      "cves": ["CVE-YYYY-NNNNN"],
      "severity": "medium"
    }
  ]
}
```

| Key | Meaning |
| :--- | :--- |
| `product` | The product as the scan names it, in lower case: `openssh`, `proftpd`, `vsftpd`, `postfix`, `exim`, `nginx`, `apache`, `microsoft-iis` and so on (the name in the banner or `Server` header) |
| `versions` | Affected versions, exactly as the banner gives them |
| `below` | Every version lower than this is affected |
| `at_or_above` | With `below`: the lowest affected version |
| `cves` | One or more CVE or GHSA ids. Required |
| `severity` | `critical`, `high`, `medium` or `low` |
| `title`, `fix` | Optional text for the finding |

Versions compare by their numbers first, then by what follows them, so `8.2p1` is lower than `8.2p2`, which is lower than `8.3`. A service whose banner gives no version is never matched. A feed with an entry that has no product, no versions or `below`, no CVE id, an id that is not a CVE or GHSA id, or an unknown severity is refused with every problem listed.

A matching version is a `vulnerable-dependency` finding with the CVE ids as its advisories, so the exploitation data of `spackle intel` (KEV and EPSS) applies to it.

## Not done yet

- UDP probes (DNS, SNMP, NTP, IKE).
- RDP without Network Level Authentication, SMBv1, anonymous FTP: each needs a protocol exchange beyond the banner.
- Running `nmap` for deeper version detection.
- Retesting network findings with `spackle verify`.

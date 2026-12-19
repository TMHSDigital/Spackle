# Posture mode

Small organizations and municipalities rarely own code. They own a website, often hosted by a vendor, and an email domain. Posture mode checks the outside of a domain with the same scope gate, evidence ledger and reports as every other scan:

```shell
spackle scan domain:example.gov --authorize scope.toml
```

The scope file names the domain twice, and both entries are required:

```toml
# scope.toml
domains = ["example.gov"]          # DNS names that may be queried: example.gov and the names under it
hosts = ["example.gov"]            # hosts that may receive HTTP requests
statement = "Engagement letter of 2027-01-04, signed by the town clerk"
max_requests = 200
```

- `domains` authorizes DNS queries for the domain and the names under it, such as `_dmarc.example.gov`. Nothing else is queried. A target domain the list does not name, or a scope with no `domains`, is refused before a single query or request is sent.
- `hosts` authorizes the website checks, exactly as for a running target. The website is `https://<domain>/` and `http://<domain>/`. A redirect to a host the scope does not list is not followed.
- `--offline` refuses posture mode: every check leaves the machine.

## What it checks

| Check | Finding class | How |
| :--- | :--- | :--- |
| SPF: missing, more than one record, `+all`, `?all`, no `all` | `email-authentication` | TXT record of the domain |
| DMARC: missing, more than one record (receivers then apply none), `p=none`, a `p=` that is not `none`, `quarantine` or `reject`, `pct` below 100, `sp=none`, no `rua` reporting address. A subdomain with no record of its own is judged by its organizational domain's record (`sp=`, or else `p=`), as receivers do; the organizational domain comes from the public suffix list, so `mail.client.co.uk` falls back to `client.co.uk`. If the scope's `domains` do not include the organizational domain, it is not queried and a note says so | `email-authentication` | TXT record of `_dmarc.<domain>`, and of `_dmarc.<organizational domain>` for a subdomain without one |
| MTA-STS: not published although the domain receives mail. A domain with a null MX (`0 .`, RFC 7505) receives none and is not checked; an MX lookup that fails is noted | `email-authentication` | MX of the domain, TXT record of `_mta-sts.<domain>` |
| DKIM: no key for Microsoft 365 (`selector1`, `selector2`; MX at `mail.protection.outlook.com` or `mx.microsoft`) or Google (`google`), when the MX points there. A revoked key (`p=` with no value) is no key | `email-authentication` | TXT records of `<selector>._domainkey.<domain>` |
| Certificate not valid for the name, expired, or from an untrusted issuer | `insecure-transport` | The baseline's first HTTPS request fails verification |
| Certificate expiring within 21 days | `insecure-transport` | The certificate of an HTTPS response in the baseline |
| TLS 1.0 or 1.1 accepted, or the only versions offered | `insecure-transport` | One baseline request that offers only TLS 1.0 and 1.1, or a first request refused for its TLS version |
| Plain HTTP answered without a redirect to HTTPS | `insecure-transport` | The first response to `http://<domain>/` |
| Administrator login reachable: `/wp-admin/`, `/wp-login.php`, `/phpmyadmin/`, `/admin/`, `/administrator/`, `/user/login` | `exposed-admin-interface` | A page with a password field at the path, after redirects inside the scope |
| Security headers, cookies, CORS, exposed files, reflected input and the rest of the running-target baseline | as for a running target | The website baseline, on the same client and request cap |

Every DNS query and its answer is stored in the run folder as `evidence/dns/D-0001.json` (and on), with a note in the ledger, and every HTTP request as `evidence/exchanges/X-0001.json`. Each finding names the query or exchange that shows it, so a finding of a missing record shows the empty answer. A domain whose website cannot be reached, or whose certificate fails, still gets its DNS checks: the website problem is a finding, and the baseline's absence is a run note.

The checks are read-only and the website checks are low in number: one request for the HTTP redirect, one that offers only TLS 1.0 and 1.1, one per administration path, and the baseline's crawl within `max_requests`. The DNS queries go to the resolver of this machine.

A posture run is a running-target run: `spackle verify` retests its findings by repeating the checks within the scope you authorize again (see [findings.md](findings.md#verifying-a-fix)), and it can be part of an [engagement](engagements.md) whose scope file has the domain.

## Not checked yet

- DNSSEC status, zone transfers and dangling CNAME records (possible subdomain takeover).
- WordPress core and plugin versions.
- Open risky ports (RDP, SMB, Telnet, databases).
- The MTA-STS policy file itself, which is served from `mta-sts.<domain>`.

## The new finding classes

| Class | What it means |
| :--- | :--- |
| `email-authentication` | The domain's email records let others send mail in its name, or tell receivers to do nothing about it |
| `insecure-transport` | The website's encrypted connection is missing, outdated or has a certificate problem |
| `exposed-admin-interface` | An administrator login page is reachable from the internet |

Each has a default CVSS 4.0 vector, remediation text and a plain-language description for the brief report, and maps to the CPGs, CIS Controls and NIST CSF in the [scorecard](scorecard.md).

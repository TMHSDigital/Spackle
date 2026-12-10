# Recon

A running-target or posture scan starts from hosts you already know. For a small organization the real exposure is often a host nobody remembers: an old vendor portal, a forgotten test site, a camera or VPN login page. `spackle recon` builds an inventory of the internet-facing names under a root domain. You review it and add the hosts you are authorized to test to a scope file. Recon itself never widens a scope.

```shell
spackle recon example.gov --authorize scope.toml --out inventory.json            # passive
spackle recon example.gov --authorize scope.toml --active --out inventory.json   # active, if the scope allows it
spackle scope add --from-inventory inventory.json --scope-file scope.toml --host portal.example.gov
```

## The scope file

```toml
domains = ["example.gov"]       # the root domains you are authorized to map
allow_active_recon = false      # true lets --active send queries and requests to the organization's servers
statement = "Engagement letter of 2027-01-04, signed by the town clerk"
max_requests = 300              # caps the active probes
```

A scope file for recon needs `domains` and no `hosts`. A domain it does not name is refused, as are its names.

## Passive recon

Passive recon, the default, sends nothing to any host under the domain:

- **Certificate Transparency.** The names in certificates issued for the domain and its subdomains, from [crt.sh](https://crt.sh). Only the domain is sent to crt.sh.
- **DNS.** The domain's MX and NS records, and the address and CNAME of every name found, looked up through this machine's resolver. Names outside the domain (a hosted mail provider's MX, for example) are not added to the inventory.

A test checks that a passive run makes no HTTP request at all and asks DNS only about names under the domain.

## Active recon

`--active` adds two steps and runs only when the scope file has `allow_active_recon = true`. Both are required: the flag says you mean it now, the scope file says the authorization covers it.

- **DNS brute force.** About a hundred common host names (`vpn`, `portal`, `owa`, `dev`, `gis`, `permits` and so on) are looked up under the domain. A random name is looked up first: when it resolves, the domain has a wildcard record, and a name that resolves only to the wildcard's addresses is left out.
- **HTTP and HTTPS probes.** One GET of `https://<name>/` and `http://<name>/` for every name that resolves, at most 100 names, within the scope file's `max_requests` and `requests_per_second`. The probes go through the scope gate like every running-target request, with a scope made of exactly the names found under the authorized domains. Each answer gives the status, page title, server, TLS version and certificate, and a fingerprint of the software from headers, cookies and HTML (WordPress, Drupal, Joomla, PHP, ASP.NET, Java, Outlook Web App, Citrix, FortiGate, GlobalProtect, Pulse Secure, and a generator tag).

### Authorization wording

Active recon sends traffic to every host the brute force finds under the domain, including hosts the organization may not know it has. Before you set `allow_active_recon = true`, the written authorization should say so. For example:

> The tester may enumerate hostnames under example.gov, including by DNS queries for common names, and may send HTTP and HTTPS requests to any host found under example.gov to identify the services it runs. No other testing of those hosts is authorized until they are listed by name.

Put a reference to that document in the scope file's `statement`, which goes into the inventory and the ledger of the scans that use the scope.

## The inventory

The report on standard output lists the notable assets first, then every asset with how it was found: `root-domain`, `certificate-transparency`, `dns-mx`, `dns-ns` or `dns-brute-force`, its addresses, its CNAME, and with `--active` its web services. `--out` writes the inventory as JSON for `spackle scope add`; `--format json` or `--json` prints it.

Notable assets:

| Flag | When |
| :--- | :--- |
| Dangling CNAME | A name points to another name that does not resolve. If that name can be claimed (a deleted cloud site, for example), whoever claims it controls the asset |
| Internal or test host in a certificate | A certificate names a host such as `dev`, `test`, `staging`, `intranet`, `corp` or `backup` |
| Remote access gateway | A VPN or remote desktop page, or the fingerprint of a gateway product |
| Administration page | A page whose title says admin, dashboard or phpMyAdmin |
| Login page | A page whose title says login or sign in |

## Adding assets to scope

```shell
spackle scope add --from-inventory inventory.json --scope-file scope.toml --host portal.example.gov --host vpn.example.gov
```

Only the hosts you name are added, and only names the inventory lists. The scope file is rewritten in full, so its comments are not kept, and the old file is saved next to it as `scope.toml.bak`. A scan of an asset recon found is refused by the scope gate until that host is in the scope file.

## Not done yet

- Keyed passive sources (such as paid DNS history services).
- Ports other than 80 and 443, and screenshots.
- Names in SPF includes and other TXT records.

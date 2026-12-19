# Domain exposure

`spackle exposure` answers three questions of every small-organization email review: who sends mail as the domain and what a stricter DMARC policy would block, which lookalike domains could be used against it, and which of its accounts are in known breaches. Each subcommand writes a Markdown report to standard output (or `--out`), or with `--format json` or `--json` a JSON document. None of them stores a run.

## DMARC aggregate reports

```shell
spackle exposure dmarc ~/dmarc-reports/            # a folder of reports
spackle exposure dmarc report1.zip report2.xml.gz --out dmarc.md
```

A DMARC record with `rua=mailto:...` makes every large mail provider send a daily aggregate report of the mail it received in the domain's name. Give the report files, as `.xml`, `.xml.gz` or `.zip` the way providers send them, or folders of them (one level deep). Nothing is fetched: export the attachments from the mailbox that receives them. Every file in a `.zip` is read, whatever its name, and kept when it is a report. Reports may be in UTF-8 or declare `us-ascii`, `ISO-8859-1` or `windows-1252`. A file that is not a report, or declares another encoding, is listed under "Files not read" with the reason, and the command fails only when no file is a report.

The report has:

- **Senders:** every source address that sent mail as the domain, summed over all reports, with the number of messages, how many passed DKIM and SPF *aligned* with the From domain (what DMARC judges), the domains each authenticated as, and how many messages would fail at `p=reject`.
- **Would fail at p=reject:** the senders with messages that passed neither aligned DKIM nor aligned SPF. Under `p=quarantine` those go to spam and under `p=reject` they are refused. A sender that authenticates as another domain, such as a newsletter, billing or ticketing service, gets a hint: set up DKIM for the domain in that service, or add it to SPF, before raising the policy. A sender that authenticates as nothing is usually spoofing, which the stricter policy stops.

Report files are read with size limits (32 MiB per file, also after decompression). XML is parsed with Go's parser, which does not fetch external entities.

## Lookalike domains

```shell
spackle exposure lookalikes example.gov              # list the variants
spackle exposure lookalikes example.gov --resolve    # and look each one up in DNS
```

The variants are generated from the name just left of the public suffix, taken from the public suffix list: `example` in `example.gov`, `client` in `client.co.uk`, and in `mail.client.co.uk` the `client` label, keeping `mail.`. A public suffix itself (`co.uk`, `github.io`) is refused. An internationalized domain can be given in Unicode (`bücher.de`) or punycode (`xn--bcher-kva.de`): its name is varied in Unicode and each variant is listed in punycode, which is what DNS resolves, with the Unicode form next to it. The generation is deterministic: the same domain always gives the same list, sorted by kind in the order below, then by name, without duplicates and without the domain itself.

| Kind | Rule | `example.gov` gives, for instance |
| :--- | :--- | :--- |
| `omission` | Each letter left out | `exmple.gov` |
| `repetition` | Each letter doubled | `exxample.gov` |
| `transposition` | Each pair of neighbouring letters swapped | `exmaple.gov` |
| `replacement` | Each letter replaced by each of its neighbours on a QWERTY keyboard | `exanple.gov` |
| `homoglyph` | Each occurrence of a look-alike sequence swapped: `o`/`0`, `l`/`1`, `i`/`1`, `i`/`l`, `m`/`rn`, `w`/`vv`, `d`/`cl`, `g`/`q`, `e`→`3`, `a`→`4`, `s`→`5` | `examp1e.gov`, `exarnple.gov` |
| `script-homoglyph` | Each Latin letter that has one replaced by the Cyrillic or Greek letter that looks the same (`a`, `c`, `e`, `i`, `j`, `o`, `p`, `s`, `x`, `y` by Cyrillic; `o`, `u`, `v` by Greek), then every such letter at once by its Cyrillic lookalike | `xn--xample-2of.gov`, shown as `еxample.gov` |
| `ascii-form` | For an internationalized name, the name without its accents | `bucher.de` for `bücher.de` |
| `bitsquatting` | Each single-bit flip of each letter that gives a letter, digit or hyphen | `exampme.gov` |
| `hyphenation` | A hyphen inserted between each pair of letters | `ex-ample.gov` |
| `tld` | The name with its whole public suffix replaced by `com`, `net`, `org`, `co`, `us`, `info`, `biz`, `io`, `app` and `online`, and for a two-part suffix also by its last part | `example.com`; `client.com` and `client.uk` for `client.co.uk` |

A variant that is not a valid DNS label (empty, longer than 63 characters, starting or ending with a hyphen), or not a valid internationalized label, is left out.

With `--resolve`, each variant is looked up through this machine's resolver: its addresses and its MX records. The report then lists the ones that exist; one with MX records can receive mail, which phishing in the domain's name needs. A variant whose lookup failed (other than "no such name") and that showed no records is counted in a note as not looked up, not treated as free. Only DNS queries are sent: nothing reaches the lookalike sites, and their content and registration dates are not fetched. `--offline` refuses `--resolve`. Register the most convincing variants yourself, and report one that impersonates you to its registrar.

## Breached accounts

```shell
export HIBP_API_KEY=...        # a Have I Been Pwned API key
spackle exposure breaches example.gov --breaches
```

The lookup asks [Have I Been Pwned](https://haveibeenpwned.com) which accounts of the domain appear in known breaches. The service answers only for a domain whose control the key's owner verified with it, and its API needs a paid key.

- Nothing is sent without `--breaches`, and nothing without a key. The key is read from the environment variable `[exposure] breach_key_env` names, `HIBP_API_KEY` by default; a `spackle.toml` found in the working directory cannot change that name. `--offline` refuses the lookup.
- Only the domain is sent, with the key, to `https://haveibeenpwned.com/api/v3/breacheddomain/<domain>`. A redirect in the answer is not followed, so the key goes to no other address; the lookup stops with an error that names the status.
- Account addresses are masked in the report and the JSON as their first character and the domain (`j***@example.gov`) unless you pass `--show-emails`. Reset the password of each account, make sure it is not reused, and require multi-factor authentication.

## With --json

The schemas are `exposure-dmarc`, `exposure-lookalikes` and `exposure-breaches` in [docs/schema](https://github.com/TMHSDigital/Spackle/tree/main/docs/schema).

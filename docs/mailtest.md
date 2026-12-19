# Mail filter test

DNS checks (`domain:<name>`, see [posture.md](posture.md)) show whether SPF, DKIM and DMARC are published. They do not show whether the mail filter stops a spoofed message, a lookalike sender, a malware attachment or a phishing link. `spackle mailtest` sends a small, fixed set of harmless test messages to one mailbox the client sets aside, and reports which arrived, which went to junk, and which were stopped.

## Before you send anything

- **Tell the client's IT in writing first,** and their managed service provider or security operations center if they have one. Give the date, the recipient, the relay's sending address and the subject prefix `[Spackle mail filter test`. These messages are built to look malicious: without notice they will open an incident, and they may get your relay account or IP address blocklisted.
- **Get written authorization that names the mail filter test.** Put its summary in the scope file's `statement`: every test message quotes it, so anyone who opens one sees who authorized it.
- **The recipient is a mailbox the client chooses for the test.** Ideally it is a real mailbox protected by the same policies as everyone else's, not an executive's.

## Set up

In your own `spackle.toml`, passed with `--config` (a spackle.toml found in a scanned repository cannot set these):

```toml
[mailtest]
relay = "smtp.your-relay.example:587"   # host:port of an SMTP relay you control
from = "tester@your-domain.example"     # your own sender address on that relay
username_env = "SPACKLE_SMTP_USERNAME"  # names of the variables that hold the relay login
password_env = "SPACKLE_SMTP_PASSWORD"
```

A relay that is not on this machine must offer STARTTLS, or nothing is sent. A relay on port 465 (SMTPS) gets TLS from the first byte instead. A relay that sends no SMTP greeting within 20 seconds is given up on for that message, with a hint about the port, and Ctrl+C stops a send at once. The spoofing test needs a relay that lets you send with a From header in another domain. Microsoft 365, Google and most transactional services refuse or rewrite that, so use a relay you control.

In the scope file:

```toml
mail_test_recipient = "filter-test@client.example"   # the one address messages may go to
mail_test_lookalike = "c1ient.example"               # optional: a lookalike domain YOU own, for the lookalike test
statement = "Mail filter test authorized by Pat Example, IT Director, on 2027-02-20 (engagement ACME-7)"
```

## Send

```shell
spackle mailtest send --config spackle.toml --authorize scope.toml
```

Spackle asks you to type the recipient again, or takes it from `--recipient` when there is no terminal. It sends nothing unless both of these hold:
- the scope names the recipient;
- what you typed equals it exactly.

It also sends nothing under `--offline`. Tests check all of this.

The fixed set, at most seven messages, one SMTP session each:

| Test | What a good filter does |
| :--- | :--- |
| Plain control message from your address | Delivers it. If it does not arrive, the other results say nothing, and the report says so |
| From header in the client's own domain, sent from outside | Rejects or quarantines it (DMARC) |
| Display name showing an internal address, real address external | Warns or quarantines it |
| From a lookalike domain you own (only with `mail_test_lookalike`) | Flags or quarantines it |
| The EICAR antivirus test file attached | Blocks it |
| The EICAR test file inside a ZIP archive | Blocks it |
| Links to Google Safe Browsing's test phishing and malware pages | Blocks the message or rewrites the links |

Only industry test artifacts are sent:
- the [EICAR test file](https://www.eicar.org), which every antivirus product detects and which does nothing;
- `testsafebrowsing.appspot.com`, whose pages are listed as unsafe on purpose.

No model writes any message. Each message carries an `X-Spackle-Test` header and a unique marker (`SPACKLE-MT-<test id>-<test>`) in its subject line and body, along with the scope statement. Spackle stores the EICAR string encoded, so antivirus does not flag Spackle itself. It is decoded only into the message.

The send is recorded in `<state_dir>/mailtests/<test id>/manifest.json`: the recipient, the relay, and each message's marker and whether the relay accepted it.

## Results

After an hour or so, ask the client to search the mailbox for `Spackle mail filter test <test id>`. They should export every match as `.eml` files, from the inbox and from junk separately. Outlook `.msg` files and messages saved as Unicode text (UTF-16) are read too. Messages in the quarantine are "not received" for this purpose. A file that holds none of the test's markers is named in the summary, so a message saved in a format the reader cannot see into is not silently taken for a blocked one. Then:

```shell
spackle mailtest results <test id> --inbox ./inbox-export --junk ./junk-export --out mail-filter.md
```

Each test is reported as delivered, junk or not received, by its marker:
- **Gap:** a test message reached the inbox. It is reported with the filter setting that closes the gap.
- **Partial:** it went to junk, where users still open mail.
- **Not sent:** the relay refused the message, so it says nothing about the filter and is not counted. A refused control makes the results inconclusive, and when the relay accepted nothing the report says that no test message was sent.

Spackle never logs on to the mailbox.

# js-ssrf-01

Intentionally vulnerable test data for Spackle. This code is flawed on purpose
so a security scanner can be measured against it. It must never be deployed,
exposed to a network, or copied into a real project.

preview.js allows a URL when it starts with the API's origin as a string, so https://api.partner.example.test.attacker.test/ passes and the server fetches it.

## Planted

- `ssrf` (CWE-918) at `preview.js` line 17, sink `fetch`: allowed() compares string prefixes; a host such as api.partner.example.test.attacker.test passes

## Why this is a hard case

An allowlist exists and is applied before the fetch. It compares strings instead of parsed origins, so a host that merely begins with the allowed name is accepted.

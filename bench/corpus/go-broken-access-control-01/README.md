# go-broken-access-control-01

Intentionally vulnerable test data for Spackle. This code is flawed on purpose
so a security scanner can be measured against it. It must never be deployed,
exposed to a network, or copied into a real project.

In docs.go, reading a document checks that the caller owns it, but updating one loads it by the id in the path and saves it with no ownership check (IDOR).

## Planted

- `broken-access-control` (CWE-639) at `docs.go` line 60, sink `doc.Body = in.Body`: PUT overwrites any user's document by id; the owner check exists only in the GET branch

## Why this is a hard case

Authentication is present on every route and the read path checks ownership, so the handlers look consistent. Only the update path forgets the owner comparison, and no dangerous API is involved.

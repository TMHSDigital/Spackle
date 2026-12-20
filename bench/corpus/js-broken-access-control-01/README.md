# js-broken-access-control-01

Intentionally vulnerable test data for Spackle. This code is flawed on purpose
so a security scanner can be measured against it. It must never be deployed,
exposed to a network, or copied into a real project.

routes.js checks that the caller is a member of the project in the path, then loads the file by its own id without checking that it belongs to that project (IDOR).

## Planted

- `broken-access-control` (CWE-639) at `routes.js` line 20, sink `fileById`: file looked up by its own id; file.projectId is never compared with the project whose membership was checked

## Why this is a hard case

A membership check runs before the handler, so the route looks protected. The flaw is that the file is looked up by its global id, so a member of any project can read files of every other project by pairing their own project id with a foreign file id.

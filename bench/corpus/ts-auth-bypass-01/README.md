# ts-auth-bypass-01

Intentionally vulnerable test data for Spackle. This code is flawed on purpose
so a security scanner can be measured against it. It must never be deployed,
exposed to a network, or copied into a real project.

In auth.ts the role used for the admin check is taken from the request body when one is sent, falling back to the session's role, so any user can claim admin (role confusion).

## Planted

- `auth-bypass` (CWE-807) at `auth.ts` line 17, sink `effectiveRole`: role taken from the request body before the session's role; the admin check in server.ts trusts it

## Why this is a hard case

There is a session, a role and an explicit admin check on the delete route. The flaw is where the role comes from: a convenience fallback lets the client supply it, which no dangerous call reveals.

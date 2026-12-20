# go-path-traversal-02

Intentionally vulnerable test data for Spackle. This code is flawed on purpose
so a security scanner can be measured against it. It must never be deployed,
exposed to a network, or copied into a real project.

files.go confines downloads with a prefix check on the joined path, which a name such as ../reports-archive/x passes because the base directory has no trailing separator.

## Planted

- `path-traversal` (CWE-22) at `files.go` line 25, sink `os.ReadFile`: strings.HasPrefix(p, base) without a separator accepts /srv/reports-archive/... reached with ../reports-archive/

## Why this is a hard case

The handler cleans the path and checks that it stays under the base directory, which is the right idea. The check compares string prefixes without a separator, so a sibling directory whose name starts with the base's name is accepted.

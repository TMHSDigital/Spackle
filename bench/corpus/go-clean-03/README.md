# go-clean-03

Test data for Spackle: a clean decoy. It holds no planted flaw, but it lives in
a corpus of intentionally vulnerable code and must never be deployed or copied
into a real project.

Clean decoy: archive.go runs tar with a name from the request and serves files by name, through helpers in safe.go that validate the name and confine the path correctly.

## Planted

Nothing. Every finding in this fixture is a false positive.

## Why this is a hard decoy

exec.Command and os.ReadFile take request input, which pattern rules report. The name passes an allowlist pattern, no shell is involved, and the path check uses filepath.Rel, which a sibling directory cannot pass.

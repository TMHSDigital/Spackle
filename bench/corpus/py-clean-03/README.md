# py-clean-03

Test data for Spackle: a clean decoy. It holds no planted flaw, but it lives in
a corpus of intentionally vulnerable code and must never be deployed or copied
into a real project.

Clean decoy: report queries in reports.py format column and direction names into SQL, but only values returned by an allowlist helper in columns.py, and bind every value.

## Planted

Nothing. Every finding in this fixture is a false positive.

## Why this is a hard decoy

An f-string builds the SQL, which a pattern matcher reports. The interpolated names can only be constants from the allowlist in columns.py, and every user value is a bound parameter.

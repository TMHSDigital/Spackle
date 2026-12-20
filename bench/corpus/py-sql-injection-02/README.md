# py-sql-injection-02

Intentionally vulnerable test data for Spackle. This code is flawed on purpose
so a security scanner can be measured against it. It must never be deployed,
exposed to a network, or copied into a real project.

A display name saved with a parameterized INSERT in profile.py is later read back and formatted into a query in report.py (second-order SQL injection).

## Planted

- `sql-injection` (CWE-89) at `report.py` line 10, sink `conn().execute`: display name stored by save_display_name in profile.py is read back and formatted into the query (second-order)

## Why this is a hard case

Every query that takes request input is parameterized. The injection happens later, when a value read back from the database is trusted and formatted into another query, so nothing on the request path looks wrong.

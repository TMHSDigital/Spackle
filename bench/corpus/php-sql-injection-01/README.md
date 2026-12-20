# php-sql-injection-01

Intentionally vulnerable test data for Spackle. This code is flawed on purpose
so a security scanner can be measured against it. It must never be deployed,
exposed to a network, or copied into a real project.

search.php concatenates the q query parameter into a SQLite query run with PDO::query.

## Planted

- `sql-injection` (CWE-89) at `search.php` line 7, sink `PDO::query`: q query parameter concatenated into the WHERE clause

## Why this is a hard case

The query is built by concatenation on the line that runs it, which a line rule finds. It is the PHP counterpart of the easy SQL fixtures.

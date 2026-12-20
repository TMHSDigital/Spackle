# go-sql-injection-02

Intentionally vulnerable test data for Spackle. This code is flawed on purpose
so a security scanner can be measured against it. It must never be deployed,
exposed to a network, or copied into a real project.

The sort parameter of /orders in handler.go reaches an ORDER BY clause that store.go concatenates into the query, two calls away.

## Planted

- `sql-injection` (CWE-89) at `store.go` line 18, sink `db.QueryContext`: ORDER BY column concatenated from the sort query parameter of listOrders in handler.go, passed through orderService.List

## Why this is a hard case

The handler never touches SQL and the store never touches the request: the taint crosses two files and two calls. The value parameter of the same query is bound correctly, so the query looks parameterized at a glance.

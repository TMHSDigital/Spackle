# py-command-injection-02

Intentionally vulnerable test data for Spackle. This code is flawed on purpose
so a security scanner can be measured against it. It must never be deployed,
exposed to a network, or copied into a real project.

The format parameter of /convert in views.py goes through convert.py and reaches a shell command built in runner.py, two calls away.

## Planted

- `command-injection` (CWE-78) at `runner.py` line 7, sink `subprocess.run`: dst carries the format query parameter from views.py through convert.to_format; only src is quoted

## Why this is a hard case

The view validates the uploaded file name and never runs a command; the runner never sees the request. The format string crosses two modules before shell=True, and the file name, the obvious suspect, is the part that is safe.

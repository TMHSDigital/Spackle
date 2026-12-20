# php-command-injection-01

Intentionally vulnerable test data for Spackle. This code is flawed on purpose
so a security scanner can be measured against it. It must never be deployed,
exposed to a network, or copied into a real project.

lib/Thumbnail.php builds a convert command from a size that convert.php takes from the POST body, and runs it with shell_exec.

## Planted

- `command-injection` (CWE-78) at `lib/Thumbnail.php` line 8, sink `shell_exec`: size from the POST body of convert.php is not escaped, unlike the file names

## Why this is a hard case

The file name is passed through escapeshellarg, which a reader sees first; the size, from another file, is not.

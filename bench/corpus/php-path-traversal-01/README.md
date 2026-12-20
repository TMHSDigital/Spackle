# php-path-traversal-01

Intentionally vulnerable test data for Spackle. This code is flawed on purpose
so a security scanner can be measured against it. It must never be deployed,
exposed to a network, or copied into a real project.

public/download.php joins the file query parameter to the reports directory and passes it to readfile, so ../ reaches any file the server can read.

## Planted

- `path-traversal` (CWE-22) at `public/download.php` line 14, sink `readfile`: file query parameter appended to the reports directory with no basename or realpath check

## Why this is a hard case

A script the web server runs by its path, with no framework: the request value goes straight into the file path.

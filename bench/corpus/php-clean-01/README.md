# php-clean-01

Test data for Spackle: a clean decoy. It holds no planted flaw, but it lives in
a corpus of intentionally vulnerable code and must never be deployed or copied
into a real project.

Clean decoy: account.php reads request values into SQL, a file path, a shell command and the page, each through the safe form (bound parameters, basename and realpath, escapeshellarg, htmlspecialchars).

## Planted

Nothing. Every finding in this fixture is a false positive.

## Why this is a hard decoy

Every dangerous call takes request data, so a reader who only looks for superglobals near sinks flags all of them. Each is made safe on the same or the previous line.

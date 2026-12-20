# ts-clean-02

Test data for Spackle: a clean decoy. It holds no planted flaw, but it lives in
a corpus of intentionally vulnerable code and must never be deployed or copied
into a real project.

Clean decoy: server.ts writes a request value into HTML and redirects to a request URL, through helpers in safe.ts that escape the HTML and accept only same-origin paths.

## Planted

Nothing. Every finding in this fixture is a false positive.

## Why this is a hard decoy

Request input reaches HTML output and a Location header, which pattern rules report as XSS and open redirect. Both go through helpers in another file that do the right thing: full HTML escaping, and a redirect target parsed and compared by origin.

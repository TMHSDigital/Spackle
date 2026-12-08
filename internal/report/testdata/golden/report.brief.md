# Security check summary

examples/demo-app, 22 November 2026

**Needs urgent attention.** This check found at least one serious problem that someone outside your organization could use against you. Start on the first action below this week.

3 problems need action. 1 was already fixed. 1 possible problem was checked and ruled out.

## What to do

1. **Stop website forms from passing raw text to the database** (very serious)
   Someone could type specially crafted text into the site and read or change the records it keeps, such as customer details and passwords. Confirmed: a safe test copy showed the problem is real.
   Found in 1 place. Usually done by your developer. Rough effort: a few hours.
1. **Reflected cross-site scripting in the search page** (serious)
   The full report describes this problem and how to fix it.
   Found in 1 place. Usually done by your developer. Rough effort: not estimated.
1. **The application container runs as root** (moderate)
   The full report describes this problem and how to fix it. Not confirmed yet: have it checked before fixing it.
   Found in 1 place. Usually done by your developer. Rough effort: not estimated.

## What was checked

- The code in examples/demo-app, and the running application at http\://127.0.0.1:8080.
- Checked on 22 November 2026.
- An AI model (local-coder-14b) looked into each possible problem.
- 48 files were looked at.
- Scanning tools used: semgrep, trivy.

## What was not checked

- The check stopped early at its time or cost limit.
- 3 files were not read.
- Because of a time or cost limit, 2 parts were left unexamined.
- 2 planned checks could not be completed.
- Not installed, so not used: gitleaks.
- 1 of the problems that need action is not confirmed: a pattern matched, and nobody has checked yet that the problem is real.

## Words used on this page

- **AI model:** A program that reads and writes text. When one is used, it looks into each possible problem in more depth than the built-in checks.
- **Container:** A packaged copy of an application with everything it needs to run.
- **Database:** The program that stores an application's records, such as accounts and orders.

This page leaves out the technical details, such as where each problem is in the code and how to fix it. They are in the full report of the same run, report.md. Made by Spackle 0.1.0. Run 20261122T120000Z-demo, evidence chain head 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08.

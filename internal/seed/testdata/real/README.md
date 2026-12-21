# Real scanner reports

These are the raw JSON reports the pinned scanners printed when the `scanners` workflow ran `TestExternalScannersInstalled` (run 46559323534). `TestParseRealScannerOutput` in `external_test.go` feeds each one to its parser, so a parser that stops reading a real report fails on every pull request without the tools installed.

| File | Scanner | Version |
| --- | --- | --- |
| `gitleaks-8.30.1.json` | gitleaks (run with `--redact`) | 8.30.1 |
| `hadolint-2.15.1.json` | hadolint | 2.15.1 |
| `semgrep-1.187.0.json` | semgrep (`p/default`) | 1.187.0 |
| `trivy-0.76.2.json` | trivy | 0.76.2 |
| `checkov-3.4.15.json` | checkov (default frameworks) | 3.4.15 |
| `checkov-3.4.15-terraform.json` | checkov (`--framework terraform`) | 3.4.15 |

The two Checkov reports were made on a developer machine (Windows) with the pinned Checkov, not by the workflow: `checkov-3.4.15.json` from `plantedScannerTree` plus `infra/bucket.yaml` (`cfnPublicBucket` in `checkov_test.go`), and `checkov-3.4.15-terraform.json` from `tfPublicBucket` alone as `main.tf`. Their paths were written with forward slashes, as Checkov prints them on Linux.

The scanners workflow's tree has no lockfile, so osv-scanner prints nothing there. `osv-scanner-2.7.1-orjson.json` was made on a developer machine (Windows) with the pinned osv-scanner 2.7.1, run as the adapter runs it (`scan source --config <empty file> --format json -r <root>`) on a directory holding `requirements.txt` with `orjson==3.10.10` and an `app.py` that calls `orjson.loads`. Its root is replaced with `@ROOT@`. Two of its advisories name vulnerable functions (`orjson.loads`, `orjson.dumps`); `symbols_test.go` reads them.

The scanned tree is `plantedScannerTree` in `external_test.go`. Every copy of the runner's temporary root in a report is replaced with `@ROOT@`; the test plants the same tree in a new temporary directory and puts its path there.

## Refreshing

1. Run the `scanners` workflow (Actions, `scanners`, Run workflow), or wait for the weekly run.
2. Download its `scanner-output` artifact: `gh run download <run id> --name scanner-output`.
3. For each scanner, `<name>.txt` gives the version and the `root:` the scan used. Copy `<name>.json` here as `<name>-<version>.json`, replace every occurrence of that root with `@ROOT@`, and delete the file of the version it replaces.
4. Check that no secret is in the file (gitleaks reports `REDACTED`), update the file names and expected leads in `TestParseRealScannerOutput`, and update the run id and table above.

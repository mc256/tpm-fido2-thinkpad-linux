# Contributing to tpm-fido

Read [the setup guide](Readme.md) before changing device or service behavior.
Use temporary credential stores, fake fingerprint commands and mock services
in automated tests. Keep real credentials and enrolled fingerprints private.

## Validation

- Format changed Go files with `gofmt`. Run `go vet ./...` and `go test -race ./...` for Go changes.
- For shell helper changes, run `bash scripts/test-helpers.sh` and `zsh -f scripts/test-helpers.sh`.
- For packaging changes, run `make test-packages VERSION=v0.0.0`. See the [release guide](docs/RELEASING.md) for dependencies, hardware QA and SemVer publishing.

## Pull requests

Human contributors and coding agents should use the [PR template](.github/pull_request_template.md).
Share the computer model, fingerprint reader vendor and model, USB `VID:PID`,
reader revision and firmware if known, exact OS release, kernel version and
tpm-fido version or commit. Record what you tested and each outcome.
Use `unknown` for missing details and `not tested` for checks you skipped.
A hardware report is optional for documentation and software-only changes.

When a report adds evidence, update the relevant lists in
[Compatibility](docs/COMPATIBILITY.md) and link to the report or CI run.
Keep package checks separate from physical reader tests. Only record a
successful passkey sign-in when someone actually completed one.
Omit serial numbers, account details, passkey data, biometric data and raw logs.

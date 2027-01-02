# Compatibility

Each result applies to the combination and checks listed. A package can
install in a container without a TPM, fingerprint reader or browser.

## Tested fingerprint readers

Both readers were reported with fprintd. Reader revisions and firmware
versions were not reported.

| Reader and USB VID:PID | Computer | TPM | OS and kernel | Reported result |
| --- | --- | --- | --- | --- |
| Synaptics `06cb:00f9` | Lenovo ThinkPad P14s Gen 5 (AMD) | AMD TPM 2.0 | Ubuntu 24.04+, Linux 6.14 | [Original hardware report][p14s] lists this setup as tested. Exact OS release and sign-in steps are unknown. |
| Goodix `27c6:6594` | Lenovo ThinkPad T14s Gen 6 (AMD) | Nuvoton TPM 2.0 | Linux Mint 27, Linux 7.0 | [PR #8][pr8] reports a successful passkey sign-in with fingerprint verification. |

## Tested operating systems

[Release PR #11][pr11] records the v0.2.0 candidate results. The checks
linked below show how to repeat the package tests.

| OS | Environment | tpm-fido | Checks and outcome | Evidence |
| --- | --- | --- | --- | --- |
| Ubuntu 24.04 | Clean container | v0.1.0 amd64 `.deb` | Package installed, dependencies resolved, binary ran and udev rules verified. | [Package report][ubuntu] |
| Ubuntu 26.04 | Clean container | v0.1.0 amd64 `.deb` | Package installed, dependencies resolved, binary ran and udev rules verified. | [Package report][ubuntu] |
| Ubuntu 24.04+ as reported | ThinkPad P14s Gen 5, Linux 6.14 | Unknown | Listed as tested. The report does not establish which later Ubuntu releases work. | [Original hardware report][p14s] |
| Linux Mint 27 | ThinkPad T14s Gen 6, Linux 7.0 | Unknown | Fingerprint-verified passkey sign-in succeeded. | [PR #8][pr8] |
| Ubuntu 24.04.5 LTS | amd64 build host | v0.2.0 candidate | Package extraction, dependencies, version and native messaging passed with mock verification. | [Package checks](../scripts/test-deb.sh) |
| Arch Linux rolling, image 20261227.0.654923 | x86_64 container | v0.2.0 candidate | pacman install, integrity, udev rules, mock registration and sign-in, removal passed. | [Distribution checks][distro] |
| Fedora Linux 45 | x86_64 container | v0.2.0 candidate | DNF install, RPM verification, udev rules, mock registration and sign-in, removal passed. | [Distribution checks][distro] |

## Add a report

Include the computer model, TPM, reader model and USB `VID:PID` from
`lsusb`, plus the reader revision and firmware if known. Give the exact OS
release from `/etc/os-release`, kernel from `uname -r`, architecture,
tpm-fido version or commit and installation method. Describe each check and
its outcome, including any failure. For example, distinguish package
installation, fingerprint verification, passkey registration and sign-in.

Use `unknown` for missing details or `not tested` for skipped checks. Link
the result to a PR or CI run. Share only the relevant fields and omit
serial numbers, account details, biometric data, passkeys and raw logs.

[p14s]: https://github.com/mc256/tpm-fido2-thinkpad-linux/blob/a2d75a69b44ef80f995f5d53194207c2e619b734/Readme.md#tested-hardware
[pr8]: https://github.com/mc256/tpm-fido2-thinkpad-linux/pull/8
[pr11]: https://github.com/mc256/tpm-fido2-thinkpad-linux/pull/11
[distro]: ../scripts/test-distro.sh
[ubuntu]: https://github.com/mc256/tpm-fido2-thinkpad-linux/commit/65a9a729d0daf598bcd1c6437cbcd1b277f443cd

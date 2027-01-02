# tpm-fido

tpm-fido is a FIDO2/WebAuthn authenticator for Linux that uses your system's TPM 2.0 and fingerprint reader to act as a virtual security key. It works with Chromium, Google Chrome, and Firefox — no browser extension required.

The daemon creates a virtual FIDO2 HID device via `/dev/uhid` that browsers discover automatically, just like a plugged-in YubiKey. Private keys are protected by the TPM and user verification is done through the fingerprint sensor.

## Tested Hardware

- **Lenovo ThinkPad P14s Gen 5** (AMD)
  - Fingerprint reader: Synaptics 06cb:00f9 (via fprintd)
  - TPM: AMD TPM 2.0 (`/dev/tpmrm0`)
  - OS: Ubuntu 24.04+, Linux 6.14
- **Lenovo ThinkPad T14s Gen 6** (AMD)
  - Fingerprint reader: Goodix 27c6:6594 (via fprintd)
  - TPM: Nuvoton TPM 2.0 (`/dev/tpmrm0`)
  - OS: Linux Mint 27, Linux 7.0

See the [tested fingerprint readers](docs/COMPATIBILITY.md#tested-fingerprint-readers)
and [tested operating systems](docs/COMPATIBILITY.md#tested-operating-systems)
for the checks performed on each setup. To add a result, follow the
[contributor guide](AGENTS.md) and include the reader revision, OS and kernel in your PR.

## Features

- **Virtual security key**: Appears as a USB FIDO2 device to all browsers — no extension needed
- **TPM-backed keys**: Private keys never leave the TPM hardware
- **Fingerprint verification**: User presence and verification via fprintd
- **PRF extension**: hmac-secret support for deriving cryptographic material from credentials
- **Resident keys**: Discoverable credentials stored locally
- **Multi-browser**: Works with Chromium (snap), Firefox (snap), Google Chrome, and native builds
- **System tray toggle**: GNOME top bar icon to enable/disable the virtual key (e.g. to switch to a physical YubiKey)
- **YubiKey auto-switch**: Automatically disables the virtual key when a physical YubiKey is plugged in and re-enables it on removal
- **Lid switch**: In tray mode the virtual key pauses while the lid is closed, so a docked laptop won't wait for an unreachable fingerprint reader
- **Systemd service**: Runs as a user service, starts on login

## Quick Start

Download the package for your distribution and its matching `.sha256` file
from [GitHub Releases](https://github.com/mc256/tpm-fido2-thinkpad-linux/releases).
For a release candidate, extract both from the release PR's Actions artifact.
The examples use version 0.2.0 on x86-64. After installation, complete
[User Setup](#user-setup) and [start the service](#start-the-service).

### Ubuntu 24.04 and 26.04 on amd64

The package is built on Ubuntu 24.04. Installation, dependency resolution,
the binary and udev rules have been checked on both releases.

```bash
version=0.2.0
package="tpm-fido_${version}_amd64.deb"
sha256sum --check "$package.sha256" && sudo apt install "./$package"
```

### Fedora on x86_64

```bash
package=tpm-fido-0.2.0-1.x86_64.rpm
sha256sum --check "$package.sha256" && sudo dnf install "./$package"
```

### Arch Linux on x86_64

Use an up-to-date Arch system and install the local package with pacman.

```bash
package=tpm-fido-0.2.0-1-x86_64.pkg.tar.zst
sha256sum --check "$package.sha256" && sudo pacman -U "./$package"
```

### Start the service

The packages install a systemd user unit and device rules. Activation is
opt-in. After [User Setup](#user-setup), reboot to apply the group changes
and load UHID. Run these commands in your desktop session.

```bash
/usr/bin/tpm-fido --version
systemctl --user daemon-reload
systemctl --user enable --now tpm-fido.service
systemctl --user status tpm-fido.service
```

If you previously used the source installer, check `systemctl --user cat tpm-fido`.
A unit in `~/.config/systemd/user/` overrides the packaged unit. Back up and
move the old unit out of that directory before reloading systemd. Re-enable
the packaged unit and restart the service. After a package upgrade, use
`systemctl --user restart tpm-fido` to load the new binary.

For a Snap browser, connect its [U2F interface](#snap-browser-notes) if needed.
To uninstall, run `systemctl --user disable --now tpm-fido`, then remove
`tpm-fido` with `sudo apt remove tpm-fido`, `sudo dnf remove tpm-fido` or
`sudo pacman -R tpm-fido`. Your credential store stays in your home directory.

### Build from source

The source installer below targets Ubuntu. For native packages, see
[Building the release candidate](docs/RELEASING.md#verify-the-candidate).

```bash
git clone https://github.com/mc256/tpm-fido2-thinkpad-linux.git
cd tpm-fido2-thinkpad-linux
./contrib/install-daemon.sh
```

The installer will:
1. Check prerequisites (Go, TPM, fprintd)
2. Build a static binary and install it to `~/bin/tpm-fido`
3. Install a systemd user service
4. Set up udev rules and load the `uhid` kernel module (requires sudo)
5. Detect installed browsers and connect snap interfaces as needed
6. Start the virtual security key daemon

After installation, open your browser and test at [webauthn.io](https://webauthn.io).

## Prerequisites

- **TPM 2.0**: Your system must have `/dev/tpmrm0`
- **Fingerprint reader**: Compatible with fprintd, with at least one finger enrolled
- **Go 1.24+**: Required only for source builds
- **Linux kernel**: `uhid` module (loaded automatically by the installer)

### User Setup

Only grant device access to trusted accounts. Access to `/dev/uhid` allows
the creation of virtual input devices. Choose one command for your install.

```bash
# Ubuntu package or Ubuntu source installer
sudo usermod -aG tss,plugdev "$USER"
```

```bash
# Arch Linux or Fedora package
sudo usermod -aG tss,tpm-fido "$USER"
```

Enroll a finger with `fprintd-enroll` if needed. After rebooting, run
`id -nG` to check group membership and [start the service](#start-the-service).

## System Tray Icon

When run with `--tray` (the default in the systemd service), a fingerprint icon appears in the GNOME top bar. This lets you toggle the virtual FIDO2 device on and off without restarting the daemon — useful when you want to use a physical YubiKey instead.

- **Active** (filled fingerprint): virtual key is active, browsers will use it
- **Disabled** (slashed fingerprint): virtual key is off, plug in your YubiKey

The tray uses the D-Bus StatusNotifierItem protocol via `fyne.io/systray` (pure Go, no CGo or GTK). It works with Ubuntu's pre-installed `gnome-shell-extension-appindicator`.

### YubiKey Auto-Switch

When a physical YubiKey (Yubico VID `1050`) is plugged in, the daemon automatically disables the virtual FIDO2 device so the browser uses the YubiKey. When the YubiKey is removed, the virtual device is re-enabled. This is controlled by a checkbox in the tray menu ("Auto-switch on YubiKey") and is on by default.

To start with auto-switch disabled:
```bash
tpm-fido --mode=daemon --tray --auto-switch=false
```

Lid monitoring is independent of YubiKey detection. If both rules pause the
key, both must clear before it resumes. Manual disable stays in effect.
Use `--lid-switch=false` to ignore the lid, for example with an external
reader. Systems without an ACPI lid switch skip this check.

To run without the tray icon (headless):
```bash
tpm-fido --mode=daemon
```

## Architecture

```
Browser (Chromium/Firefox/Chrome)
    |
    |  /dev/hidrawN  (FIDO2 HID, usage page 0xF1D0)
    |
  kernel HID subsystem
    |
    |  /dev/uhid
    |
  tpm-fido daemon  (systemd user service)
    |         |
    v         v
  TPM 2.0   fprintd
```

The daemon runs outside any browser sandbox, so it has full access to the TPM and fingerprint reader. Browsers discover the virtual HID device through standard OS mechanisms — the same way they find a physical YubiKey.

## Manual Installation

If you prefer to install step by step instead of using the installer script:

```bash
# Build
CGO_ENABLED=0 go build -ldflags="-s -w" -o tpm-fido tpmfido.go

# Install binary
install -m 755 tpm-fido ~/bin/tpm-fido

# Install systemd service
install -m 644 contrib/tpm-fido.service ~/.config/systemd/user/tpm-fido.service

# Install udev rules and uhid module config (requires sudo)
sudo cp contrib/90-tpm-fido-uhid.rules /etc/udev/rules.d/
sudo cp contrib/uhid.conf /etc/modules-load.d/
sudo udevadm control --reload-rules && sudo udevadm trigger
sudo modprobe uhid

# Connect snap interfaces (if using snap browsers)
sudo snap connect chromium:u2f-devices   # for Chromium snap
sudo snap connect firefox:u2f-devices    # for Firefox snap

# Start the service
systemctl --user enable --now tpm-fido
```

## Usage

Once the service is running, registering or signing in with a passkey triggers a fingerprint prompt via a desktop notification. Touch your fingerprint sensor to approve.

A mismatch allows up to three scans within the same 30-second request.
The daemon updates one notification when the desktop supports replacement.
Other reader errors end the request immediately.

```bash
# Check service status
systemctl --user status tpm-fido

# Follow logs
journalctl --user -u tpm-fido -f

# Restart after updates
systemctl --user restart tpm-fido
```

## Configuration

tpm-fido reads an optional config file from `~/.config/tpm-fido/config`. It uses
a simple `KEY=VALUE` format, one setting per line, with `#` starting a comment
(inline comments are supported too). If the file is missing, unreadable, or a
value is invalid, tpm-fido falls back to its default behavior — no restart-time
errors, no crashes.

A sample file with all supported settings is at
[`contrib/tpm-fido.conf.sample`](contrib/tpm-fido.conf.sample); copy it to
`~/.config/tpm-fido/config` and edit as needed:

```bash
mkdir -p ~/.config/tpm-fido
cp contrib/tpm-fido.conf.sample ~/.config/tpm-fido/config
```

For packaged installations, the sample is in
`/usr/share/doc/tpm-fido/examples/tpm-fido.conf.sample`.
Restart the user service after changing the file.

### `FPRINTD_FINGER` — which finger to verify

By default, `fprintd-verify` picks the enrolled finger automatically. To pin
verification to a specific finger, set `FPRINTD_FINGER` to one of:

```
left-thumb, left-index-finger, left-middle-finger, left-ring-finger, left-little-finger
```
Same with `right-`.

```
# ~/.config/tpm-fido/config
FPRINTD_FINGER=right-index-finger
```

Use `fprintd-list $USER` to see which fingers you have enrolled, and
`fprintd-enroll -f <finger>` to enroll a specific one.

## How It Works

**Registration (MakeCredential):**
1. Browser sends a WebAuthn create request to the virtual HID device
2. Daemon generates a P-256 key pair in the TPM, bound to the site's RP ID
3. Fingerprint verification confirms user presence
4. The public key and attestation are returned to the browser

**Authentication (GetAssertion):**
1. Browser sends a WebAuthn get request with credential IDs
2. Daemon loads the matching key from the TPM
3. Fingerprint verification confirms user presence
4. The TPM signs the assertion, which is returned to the browser

Before sign-in, a browser can check a supplied list of credential IDs with
`up=false`. This avoids a duplicate scan. Any application with device access
can check IDs it already knows and receive a signature with the user-presence
and user-verification flags clear. Sites must reject that response for sign-in.
Silent requests cannot enumerate stored accounts or use `hmac-secret`.
Requests for user verification (`uv=true`) still require a scan.

Key handles are a concatenation of the TPM child key's public/private blobs and a random seed. They can only be used on the same TPM that created them.

## Credential Storage

Resident credential metadata is stored at:
```
~/.local/share/tpm-fido/credentials.json
```

This file contains credential metadata only (user info, RP info, credential ID). Private keys remain in the TPM and are never written to disk.

### Managing Stored Passkeys

You can source [`contrib/helper-funcs.sh`](contrib/helper-funcs.sh) from your `~/.bashrc` or `~/.zshrc` to list and remove saved resident credentials:

```bash
source /path/to/tpm-fido2-thinkpad-linux/contrib/helper-funcs.sh
tpm-keys       # List saved passkeys with numeric IDs
tpm-rm 0       # Confirm removal of the entry currently numbered 0
```

With a packaged installation, use `source /usr/share/tpm-fido/helper-funcs.sh`.
The helpers use Python 3 and `pgrep` from `procps` or `procps-ng`. Review the site and user
before confirming deletion. The helper saves the previous file as
`credentials.json.bak`. Run `tpm-keys` again after each change because the
indices can shift. Removing local metadata does not revoke a passkey on a site.

## Snap Browser Notes

Ubuntu ships Chromium and Firefox as snap packages, which run in a confined sandbox. The virtual FIDO2 device works with snaps because:

- **AppArmor** already allows `/dev/hidraw*` access in the snap profiles
- **Device cgroup** access is granted via custom udev rules that tag the virtual hidraw device with `snap_chromium_chromium` and `snap_firefox_firefox`
- The `u2f-devices` snap interface may need to be connected for sysfs descriptor access

The source installer connects these interfaces automatically. For a package
install, run `sudo snap connect chromium:u2f-devices` or
`sudo snap connect firefox:u2f-devices` for each installed Snap browser.

## Troubleshooting

### Browser doesn't detect the security key
- Check the daemon is running: `systemctl --user status tpm-fido`
- Check a hidraw device exists: `ls -la /dev/hidraw*`
- Verify snap tags: `udevadm info /dev/hidrawN | grep TAGS`
- For snap browsers, ensure u2f-devices is connected: `snap connections chromium | grep u2f`

### "Permission denied" on /dev/tpmrm0
```bash
sudo usermod -aG tss $USER
# Log out and back in
```

### "Permission denied" on /dev/uhid
Check [User Setup](#user-setup). The Ubuntu rule uses `plugdev`. The Arch and
Fedora packages create a dedicated `tpm-fido` group. If an older source rule
exists in `/etc/udev/rules.d/`, it can override the package rule under `/usr/lib/`.

### Fingerprint prompt doesn't appear
- Check fingerprints are enrolled: `fprintd-list $USER`
- Enroll a fingerprint: `fprintd-enroll`
- Check that fprintd is running: `systemctl status fprintd`

### Service won't start after reboot
- Ensure uhid module loads: `lsmod | grep uhid`
- Run `sudo modprobe uhid` if needed. Check `/usr/lib/modules-load.d/tpm-fido.conf` for packages or `/etc/modules-load.d/uhid.conf` for source installs.

## Tests and releases

Run `go test -race ./...` for the Go suite and `make test-packages VERSION=v0.2.0`
to build and test all three packages. See the [release guide](docs/RELEASING.md)
for version selection, QA, and publishing.

## License

See [LICENSE](LICENSE) file.

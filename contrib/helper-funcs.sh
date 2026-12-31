# Helper functions to list and remove resident passkeys managed by tpm-fido.
# Compatible with Bash and Zsh.  Requires: python3 and pgrep.
# Optional: set TPM_FIDO_CREDS to override the default credentials.json path.

tpm-keys() {
	local file="${TPM_FIDO_CREDS:-${HOME}/.local/share/tpm-fido/credentials.json}"

	python3 -c '
import json, sys

path = sys.argv[1]
try:
	with open(path, "r", encoding="utf-8") as f:
		data = json.load(f)
except FileNotFoundError:
	print(f"No passkeys stored ({path} not found).")
	sys.exit(0)
except json.JSONDecodeError as e:
	print(f"Error: failed to parse {path}: {e}", file=sys.stderr)
	sys.exit(1)

if not isinstance(data, list) or not all(isinstance(item, dict) for item in data):
	sys.exit("Error: invalid credentials file.")

if not data:
	print("No passkeys stored.")
	sys.exit(0)

rows = [("ID", "Site", "User", "Created")]
for idx, v in enumerate(data):
	site = str(v.get("rp_id") or "unknown")
	user = str(v.get("user_name") or "")
	raw_date = str(v.get("created_at") or "")
	# Trim fractional seconds/timezone into readable "YYYY-MM-DD HH:MM"
	created = raw_date[:16].replace("T", " ") if len(raw_date) >= 16 else raw_date
	# Site and user names can contain terminal controls.
	rows.append(tuple("".join(c if c.isprintable() else "?" for c in s)
	                  for s in (str(idx), site, user, created)))

widths = [max(len(r[i]) for r in rows) for i in range(4)]

def fmt(r, header=False):
	if header:
		cells = [r[i].center(widths[i]) for i in range(4)]
	else:
		cells = [
			r[0].rjust(widths[0]),
			r[1].ljust(widths[1]),
			r[2].ljust(widths[2]),
			r[3].ljust(widths[3]),
		]
	return "│ " + " │ ".join(cells) + " │"

print("╭─" + "─┬─".join("─" * w for w in widths) + "─╮")
print(fmt(rows[0], header=True))
print("├─" + "─┼─".join("─" * w for w in widths) + "─┤")
for r in rows[1:]:
	print(fmt(r))
print("╰─" + "─┴─".join("─" * w for w in widths) + "─╯")
' "${file}"
}

tpm-rm() {
	local idx="${1-}"
	local file="${TPM_FIDO_CREDS:-${HOME}/.local/share/tpm-fido/credentials.json}"

	if [[ $# -ne 1 ]] || ! [[ "${idx}" =~ ^[0-9]+$ ]]; then
		echo "Usage: tpm-rm <id_number>" >&2
		return 1
	fi

	# Keep the confirmed snapshot and service cleanup in one process, even
	# when the caller has enabled errexit or another helper runs concurrently.
	python3 -c '
import fcntl, json, os, shutil, stat, subprocess, sys, tempfile
from pathlib import Path

def replace(path, content, mode):
	fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".credentials.", suffix=".tmp")
	try:
		with os.fdopen(fd, "wb") as f:
			f.write(content)
			os.fchmod(f.fileno(), mode)
		os.replace(tmp, path)
	finally:
		if os.path.exists(tmp):
			os.unlink(tmp)

def remove(path, idx):
	original = path.read_bytes()
	data = json.loads(original)
	if not isinstance(data, list) or not all(isinstance(item, dict) for item in data):
		sys.exit("Error: invalid credentials file.")
	if not 0 <= idx < len(data):
		sys.exit(f"Error: ID {idx} out of range.")

	rp = str(data[idx].get("rp_id") or "unknown")
	user = str(data[idx].get("user_name") or "")
	info = f"{rp} ({user})" if user else rp
	info = "".join(c if c.isprintable() else "?" for c in info)
	print(f"Delete passkey [{idx}] {info}? [y/N] ", end="", flush=True)
	if sys.stdin.readline().strip().lower() != "y":
		print("Aborted.")
		return

	# Lock the directory until this process exits. The file itself is replaced.
	lock = os.open(path.parent, os.O_DIRECTORY)
	fcntl.flock(lock, fcntl.LOCK_EX)
	service = ["systemctl", "--user"]
	active = shutil.which("systemctl") and subprocess.run(
		service + ["is-active", "--quiet", "tpm-fido"]).returncode == 0
	if active:
		subprocess.run(service + ["stop", "tpm-fido"], check=True)
	try:
		running = subprocess.run(["pgrep", "-u", str(os.getuid()), "-x", "tpm-fido"],
		                         stdout=subprocess.DEVNULL).returncode
		if running == 0:
			sys.exit("Error: tpm-fido is still running. Stop it before modifying credentials.")
		if running != 1:
			sys.exit("Error: cannot verify that tpm-fido has stopped.")
		if path.read_bytes() != original:
			sys.exit("Error: credentials changed. Run tpm-keys and try again.")

		mode = stat.S_IMODE(path.stat().st_mode)
		backup = Path(str(path) + ".bak")
		replace(backup, original, mode)
		del data[idx]
		replace(path, (json.dumps(data, indent=2) + "\n").encode(), mode)
		print(f"Removed [{idx}] {info} (backup saved to {backup})")
		print("Note: remaining passkey IDs have shifted; run tpm-keys before deleting another.")
	finally:
		if active:
			subprocess.run(service + ["start", "tpm-fido"], check=True)

try:
	remove(Path(sys.argv[1]).resolve(strict=True), int(sys.argv[2]))
except (OSError, ValueError, subprocess.CalledProcessError) as e:
	sys.exit(f"Error: {e}")
' "${file}" "${idx}"
}

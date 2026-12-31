# Helper functions to list and remove resident passkeys managed by tpm-fido.
# Compatible with Bash and Zsh.  Requires: python3.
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
	rows.append((str(idx), site, user, created))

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
	local idx="$1"
	local file="${TPM_FIDO_CREDS:-${HOME}/.local/share/tpm-fido/credentials.json}"

	if ! [[ "${idx}" =~ ^[0-9]+$ ]]; then
		echo "Usage: tpm-rm <id_number>" >&2
		return 1
	fi

	if [[ ! -f "${file}" ]]; then
		echo "Error: ${file} not found." >&2
		return 1
	fi

	local info rc
	info=$(python3 -c '
import json, sys

try:
	with open(sys.argv[1], "r", encoding="utf-8") as f:
		data = json.load(f)
except json.JSONDecodeError as e:
	print(f"Error: failed to parse {sys.argv[1]}: {e}", file=sys.stderr)
	sys.exit(1)

i = int(sys.argv[2])
if not (0 <= i < len(data)):
	sys.exit(2)

rp = str(data[i].get("rp_id") or "unknown")
user = str(data[i].get("user_name") or "")
print(f"{rp} ({user})" if user else rp)
' "${file}" "${idx}")
	rc=$?

	if [[ ${rc} -eq 2 ]]; then
		echo "Error: ID ${idx} out of range." >&2
		return 1
	elif [[ ${rc} -ne 0 ]]; then
		return 1
	fi

	printf "Delete passkey [%s] %s? [y/N] " "${idx}" "${info}"
	local reply
	read -r reply
	if ! [[ "${reply}" =~ ^[Yy]$ ]]; then
		echo "Aborted."
		return 0
	fi

	local was_active=0
	if command -v systemctl >/dev/null 2>&1 && systemctl --user is-active --quiet tpm-fido; then
		was_active=1
		systemctl --user stop tpm-fido || return 1
	elif command -v pgrep >/dev/null 2>&1 && pgrep -x tpm-fido >/dev/null 2>&1; then
		echo "Error: tpm-fido is running outside systemd. Stop it manually before modifying ${file}." >&2
		return 1
	fi

	if ! cp -p "${file}" "${file}.bak"; then
		[[ ${was_active} -eq 1 ]] && systemctl --user start tpm-fido
		return 1
	fi

	python3 -c '
import json, os, sys, tempfile

path = sys.argv[1]
idx = int(sys.argv[2])

with open(path, "r", encoding="utf-8") as f:
	data = json.load(f)

del data[idx]
mode = os.stat(path).st_mode
dirpath = os.path.dirname(os.path.abspath(path))
fd, tmp = tempfile.mkstemp(dir=dirpath, prefix=".credentials.", suffix=".tmp")
try:
	with os.fdopen(fd, "w", encoding="utf-8") as f:
		json.dump(data, f, indent=2)
		f.write("\n")
	os.chmod(tmp, mode)
	os.replace(tmp, path)
except Exception:
	if os.path.exists(tmp):
		os.unlink(tmp)
	raise
' "${file}" "${idx}"
	rc=$?

	if [[ ${was_active} -eq 1 ]]; then
		systemctl --user start tpm-fido || rc=1
	fi

	if [[ ${rc} -ne 0 ]]; then
		echo "Error: failed to update ${file} (original backed up at ${file}.bak)." >&2
		return 1
	fi

	echo "Removed [${idx}] ${info} (backup saved to ${file}.bak)"
	echo "Note: remaining passkey IDs have shifted; run tpm-keys before deleting another."
}

#!/usr/bin/env bash
# Run with bash or zsh. Never use the host credential store or user services.
set -eu
source "$(dirname "$0")/../contrib/helper-funcs.sh"
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
export HOME="$tmp" TPM_FIDO_CREDS="$tmp/test credentials.json" PATH="$tmp:$PATH"
export calls="$tmp/calls" active=1 manual=0 change=0
cat > "$tmp/systemctl" <<'STUB'
#!/bin/sh
set -eu
[ "$1" = --user ]
echo "$2" >> "$calls"
case "$2" in
    is-active) [ "$active" = 1 ] ;;
    stop) if [ "$change" = 1 ]; then cp "$HOME/changed" "$TPM_FIDO_CREDS"; fi ;;
    start) exit 0 ;;
    *) exit 2 ;;
esac
STUB
cat > "$tmp/pgrep" <<'STUB'
#!/bin/sh
[ "$manual" = 1 ]
STUB
chmod +x "$tmp/systemctl" "$tmp/pgrep"

fail() { echo "Failed: $*" >&2; exit 1; }
reject() {
    if tpm-rm "$@" <<< y > "$tmp/out" 2>&1; then
        fail "unexpected success for tpm-rm $*"
    fi
}

file="$TPM_FIDO_CREDS"
printf '%s\n' '[{"rp_id":"one.test","user_name":"Ada","credential_id":"YQ=="},{"rp_id":"two.test","credential_id":"Yg=="}]' > "$tmp/original"
printf '%s\n' '[{"rp_id":"two.test","credential_id":"Yg=="}]' > "$tmp/changed"
tpm-keys | grep -q 'No passkeys'
echo '{' > "$file"
reject 0
cp "$tmp/original" "$file"
chmod 600 "$file"
tpm-keys > "$tmp/list"
grep -q 'one.test.*Ada' "$tmp/list"
grep -q 'two.test' "$tmp/list"
reject -1
reject 2
tpm-rm 0 <<< n > "$tmp/out"
grep -q 'Aborted' "$tmp/out"
cmp "$file" "$tmp/original"
[[ ! -e "$calls" && ! -e "$file.bak" ]] || fail 'modified service or backup before confirmation'

# A different credential can occupy the chosen index while a prompt is open.
change=1
reject 0
cmp "$file" "$tmp/changed"
[[ ! -e "$file.bak" ]] || fail 'created a stale backup'
[[ "$(cat "$calls")" = $'is-active\nstop\nstart' ]] || fail 'did not restore service on stale input'

change=0
cp "$tmp/original" "$file"
: > "$calls"
mkdir "$file.bak"
reject 0
cmp "$file" "$tmp/original"
[[ "$(cat "$calls")" = $'is-active\nstop\nstart' ]] || fail 'did not restore service on backup failure'
rmdir "$file.bak"

active=0
manual=1
: > "$calls"
reject 0
cmp "$file" "$tmp/original"
[[ "$(cat "$calls")" = is-active && ! -e "$file.bak" ]] || fail 'touched manual service'

manual=0
active=1
: > "$calls"
tpm-rm 0 <<< y > "$tmp/out"
cmp "$file.bak" "$tmp/original"
[[ "$(stat -c %a "$file")" = 600 && "$(stat -c %a "$file.bak")" = 600 ]] || fail 'file permissions'
[[ "$(cat "$calls")" = $'is-active\nstop\nstart' ]] || fail 'service lifecycle'
python3 -c 'import json, sys; assert json.load(open(sys.argv[1])) == json.load(open(sys.argv[2]))' "$file" "$tmp/changed"

active=0
: > "$calls"
tpm-rm 0 <<< Y > "$tmp/out"
[[ "$(cat "$calls")" = is-active ]] || fail 'unexpectedly started inactive service'
tpm-keys | grep -q 'No passkeys'
echo 'Passkey helper tests passed.'

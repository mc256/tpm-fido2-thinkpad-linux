#!/usr/bin/env bash
# Validate the package in an isolated directory. Never start a user service.
set -euo pipefail
cd "$(dirname "$0")/.."
tag=${1:?Specify the release tag}
version=${tag#v}
package="tpm-fido_${version}_amd64.deb"
root=$(mktemp -d)
trap 'rm -rf -- "$root"' EXIT

for invalid in 1.2.3 v1.2 v01.2.3 v1.02.3 v1.2.03 v1.2.3-rc.1 v1.2.3+meta v1x2x3; do
    rc=0
    ./scripts/build-deb.sh "$invalid" >/dev/null 2>&1 || rc=$?
    [[ $rc == 2 ]] || { echo "Bad tag validation for $invalid" >&2; exit 1; }
done

(cd dist && sha256sum --check "$package.sha256")
deb="dist/$package"
[[ $(dpkg-deb -f "$deb" Package) == tpm-fido ]]
[[ $(dpkg-deb -f "$deb" Version) == "$version" ]]
[[ $(dpkg-deb -f "$deb" Architecture) == amd64 ]]
dpkg-deb -c "$deb" | awk '$2 != "root/root" { print "Unexpected owner:", $0; exit 1 }'
dpkg-deb -x "$deb" "$root"
bin="$root/usr/bin/tpm-fido"
[[ $("$bin" --version) == "tpm-fido $tag" ]]
grep -Fxq 'ExecStart=/usr/bin/tpm-fido --mode=daemon --tray' "$root/usr/lib/systemd/user/tpm-fido.service"
cmp contrib/90-tpm-fido-uhid.rules "$root/usr/lib/udev/rules.d/90-tpm-fido-uhid.rules"
cmp contrib/uhid.conf "$root/usr/lib/modules-load.d/tpm-fido.conf"
cmp contrib/helper-funcs.sh "$root/usr/share/tpm-fido/helper-funcs.sh"
cmp contrib/tpm-fido.conf.sample "$root/usr/share/doc/tpm-fido/examples/tpm-fido.conf.sample"
python3 test_native_msg.py "$bin"
echo "Package checks passed for $tag."

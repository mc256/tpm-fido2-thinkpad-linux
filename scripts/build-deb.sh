#!/usr/bin/env bash
# Build an Ubuntu package without root or changes to the host.
set -euo pipefail
umask 022
cd "$(dirname "$0")/.."

number='(0|[1-9][0-9]*)'
if [[ $# != 1 || ! ${1-} =~ ^v$number\.$number\.$number$ ]]; then
    echo 'Expected a stable SemVer tag such as v0.1.0' >&2
    exit 2
fi
version=${1#v}
dpkg --validate-version "$version"
export SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-$(git log -1 --format=%ct)}"
export CGO_ENABLED=0 GOOS=linux GOARCH=amd64
package="tpm-fido_${version}_amd64.deb"
mkdir -p build dist
stage=$(mktemp -d build/deb.XXXXXXXX)
trap 'rm -rf -- "$stage"' EXIT
root="$stage/root"
doc="$root/usr/share/doc/tpm-fido"

mkdir -p "$root/DEBIAN" "$root/usr/bin"
go build -mod=readonly -trimpath -buildvcs=false -ldflags="-s -w -X main.version=$1" \
    -o "$root/usr/bin/tpm-fido" .
install -Dm644 contrib/tpm-fido.service "$root/usr/lib/systemd/user/tpm-fido.service"
sed -i 's|%h/bin/tpm-fido|/usr/bin/tpm-fido|' "$root/usr/lib/systemd/user/tpm-fido.service"
install -Dm644 contrib/90-tpm-fido-uhid.rules "$root/usr/lib/udev/rules.d/90-tpm-fido-uhid.rules"
install -Dm644 contrib/uhid.conf "$root/usr/lib/modules-load.d/tpm-fido.conf"
install -Dm644 contrib/helper-funcs.sh "$root/usr/share/tpm-fido/helper-funcs.sh"
install -Dm644 contrib/tpm-fido.conf.sample "$doc/examples/tpm-fido.conf.sample"
install -m644 Readme.md "$doc/"
install -m644 LICENSE "$doc/copyright"

# Include notices for the Go runtime and modules linked into the binary.
{
    printf '\nGo runtime\n'
    cat "$(go env GOROOT)/LICENSE"
    go list -mod=readonly -deps -f '{{with .Module}}{{if not .Main}}{{.Path}} {{.Dir}}{{end}}{{end}}' . |
        LC_ALL=C sort -u | while read -r module dir; do
            [[ -n "$module" ]] || continue
            printf '\n%s\n' "$module"
            cat "$dir/LICENSE"
        done
} >> "$doc/copyright"

cat > "$root/DEBIAN/control" <<EOF
Package: tpm-fido
Version: $version
Architecture: amd64
Section: utils
Priority: optional
Maintainer: mc256 <1913688+mc256@users.noreply.github.com>
Homepage: https://github.com/mc256/tpm-fido2-thinkpad-linux
Depends: fprintd, libnotify-bin, systemd, udev, tpm-udev
Recommends: python3, procps
Installed-Size: $(du -sk "$root/usr" | cut -f1)
Description: TPM-backed FIDO2 authenticator with fingerprint verification
 Presents a virtual USB security key to browsers through Linux UHID.
 Enable the systemd user service after configuring device access.
EOF

dpkg-deb --root-owner-group -Zxz --build "$root" "$stage/$package"
mv "$stage/$package" dist/
(cd dist && sha256sum "$package" > "$package.sha256")
echo "Built dist/$package and dist/$package.sha256"

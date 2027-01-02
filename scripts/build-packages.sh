#!/usr/bin/env bash
# Stage the binary once for Ubuntu, Fedora and Arch Linux.
set -euo pipefail
umask 022
cd "$(dirname "$0")/.."

number='(0|[1-9][0-9]*)'
if [[ $# -lt 1 || $# -gt 2 || ! ${1-} =~ ^v$number\.$number\.$number$ ]]; then
    echo 'Expected a stable SemVer tag such as v0.1.0' >&2
    exit 2
fi
version=${1#v}
format=${2:-all}
case "$format" in
    deb|rpm|arch|all) ;;
    *) echo 'Expected deb, rpm, arch or all' >&2; exit 2 ;;
esac
export SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-$(git log -1 --format=%ct)}"
export CGO_ENABLED=0 GOOS=linux GOARCH=amd64
mkdir -p build dist
stage=$(mktemp -d "$PWD/build/package.XXXXXXXX")
trap 'rm -rf -- "$stage"' EXIT
root="$stage/root"
doc="$root/usr/share/doc/tpm-fido"

mkdir -p "$root/usr/bin"
go build -mod=readonly -trimpath -buildvcs=false -ldflags="-s -w -X main.version=$1" \
    -o "$root/usr/bin/tpm-fido" .
install -Dm644 contrib/tpm-fido.service "$root/usr/lib/systemd/user/tpm-fido.service"
sed -i 's|%h/bin/tpm-fido|/usr/bin/tpm-fido|' "$root/usr/lib/systemd/user/tpm-fido.service"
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

finish_package() {
    local file=$1
    mv "$stage/$file" dist/
    (cd dist && sha256sum "$file" > "$file.sha256")
    echo "Built dist/$file and dist/$file.sha256"
}

if [[ $format == deb || $format == all ]]; then
    dpkg --validate-version "$version"
    package="tpm-fido_${version}_amd64.deb"
    mkdir -p "$root/DEBIAN"
    install -Dm644 contrib/90-tpm-fido-uhid.rules "$root/usr/lib/udev/rules.d/90-tpm-fido-uhid.rules"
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
    finish_package "$package"
    [[ $format == all ]] || exit 0
fi

# Arch and Fedora supply the tss group but not Ubuntu's plugdev group.
install -Dm644 packaging/90-tpm-fido-uhid.rules "$root/usr/lib/udev/rules.d/90-tpm-fido-uhid.rules"
install -Dm644 packaging/tpm-fido.conf "$root/usr/lib/sysusers.d/tpm-fido.conf"
install -Dm644 "$doc/copyright" "$root/usr/share/licenses/tpm-fido/LICENSE"

if [[ $format == rpm || $format == all ]]; then
    package="tpm-fido-$version-1.x86_64.rpm"
    rpmbuild -bb --define "_topdir $stage" --define "tpm_fido_version $version" \
        --define "_tmppath $stage" --define "_buildhost reproducible" packaging/fedora/tpm-fido.spec
    mv "$stage/RPMS/x86_64/$package" "$stage/"
    finish_package "$package"
fi

if [[ $format == arch || $format == all ]]; then
    package="tpm-fido-$version-1-x86_64.pkg.tar.zst"
    # Use native makepkg as an unprivileged user. Only the staged files
    # and recipe enter the container. No host mounts or network are needed.
    tar -cf - -C "$stage" root/usr -C "$PWD/packaging/arch" PKGBUILD |
        docker run --rm -i --network none --user 65534:65534 --workdir /tmp \
            -e HOME=/tmp -e PACKAGER="mc256 <1913688+mc256@users.noreply.github.com>" -e SOURCE_DATE_EPOCH -e "TPM_FIDO_VERSION=$version" \
            archlinux:base-devel bash -euc '
                mkdir package && cd package
                tar --no-same-owner -xf -
                makepkg --nodeps --noconfirm >&2
                cat "tpm-fido-$TPM_FIDO_VERSION-1-x86_64.pkg.tar.zst"
            ' > "$stage/$package"
    finish_package "$package"
fi

#!/usr/bin/env bash
# Check the three archives locally before attempting native installation.
set -euo pipefail
cd "$(dirname "$0")/.."
tag=${1:?Specify the release tag}
version=${tag#v}
./scripts/test-deb.sh "$tag"

rpm_file="tpm-fido-$version-1.x86_64.rpm"
arch_file="tpm-fido-$version-1-x86_64.pkg.tar.zst"
(cd dist && sha256sum -c "$rpm_file.sha256" "$arch_file.sha256")

root=$(mktemp -d)
trap 'rm -rf -- "$root"' EXIT
mkdir "$root/arch" "$root/rpm"
dpkg-deb -x "dist/tpm-fido_${version}_amd64.deb" "$root/deb"
[[ $(rpm -qp --qf '%{NAME} %{VERSION}-%{RELEASE} %{ARCH}' "dist/$rpm_file") == "tpm-fido $version-1 x86_64" ]]
rpm -qplv "dist/$rpm_file" | awk '$3 != "root" || $4 != "root" { print "Unexpected owner:", $0; exit 1 }'
rpm2cpio "dist/$rpm_file" | (cd "$root/rpm" && cpio --quiet -id --no-absolute-filenames)
tar --zstd -tvf "dist/$arch_file" | awk '$2 != "root/root" { print "Unexpected owner:", $0; exit 1 }'
tar --zstd -xf "dist/$arch_file" -C "$root/arch"
grep -Fxq 'pkgname = tpm-fido' "$root/arch/.PKGINFO"
grep -Fxq "pkgver = $version-1" "$root/arch/.PKGINFO"
grep -Fxq 'arch = x86_64' "$root/arch/.PKGINFO"

for format in rpm arch; do
    usr="$root/$format/usr"
    for file in bin/tpm-fido lib/systemd/user/tpm-fido.service lib/modules-load.d/tpm-fido.conf \
            share/tpm-fido/helper-funcs.sh share/doc/tpm-fido/examples/tpm-fido.conf.sample; do
        cmp "$root/deb/usr/$file" "$usr/$file"
    done
    cmp packaging/90-tpm-fido-uhid.rules "$usr/lib/udev/rules.d/90-tpm-fido-uhid.rules"
    cmp packaging/tpm-fido.conf "$usr/lib/sysusers.d/tpm-fido.conf"
    cmp "$root/deb/usr/share/doc/tpm-fido/copyright" "$usr/share/licenses/tpm-fido/LICENSE"
    [[ $("$usr/bin/tpm-fido" --version) == "tpm-fido $tag" ]]
done
echo "All three packages contain the same tested executable for $tag."

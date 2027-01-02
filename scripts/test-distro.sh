#!/usr/bin/env bash
# Install and remove a candidate in a disposable container. No host mounts,
# devices, credentials or systemd session are passed into the container.
set -euo pipefail
cd "$(dirname "$0")/.."
tag=${1:?Specify the release tag}
version=${tag#v}
case ${2-} in
    arch)   image=archlinux:base-devel; package="tpm-fido-$version-1-x86_64.pkg.tar.zst" ;;
    fedora) image=fedora:45; package="tpm-fido-$version-1.x86_64.rpm" ;;
    *) echo 'Expected arch or fedora' >&2; exit 2 ;;
esac

tar -cf - test_native_msg.py -C dist "$package" "$package.sha256" |
    docker run --rm -i --workdir /qa -e SYSTEMD_OFFLINE=1 -e "tag=$tag" -e "package=$package" "$image" bash -euc '
        tar -xf -
        sha256sum -c "$package.sha256"
        source /etc/os-release
        echo "Testing $PRETTY_NAME $VERSION_ID"
        case "$ID" in
            arch)
                # The minimal image omits /usr/share/doc. Exercise all
                # packaged files, including the sample config, as on a desktop.
                sed -i "s| usr/share/doc/\\*||" /etc/pacman.conf
                pacman -Syu --needed --noconfirm python procps-ng
                pacman -U --noconfirm "./$package"
                pacman -Qkk tpm-fido
                ;;
            fedora)
                # The Fedora container sets tsflags=nodocs by default.
                dnf -y --setopt=tsflags= --setopt=install_weak_deps=False install "./$package" python3 procps-ng
                rpm -V tpm-fido
                ;;
            *) exit 1 ;;
        esac
        for tool in fprintd-verify notify-send systemctl; do command -v "$tool"; done
        test -s /usr/share/doc/tpm-fido/examples/tpm-fido.conf.sample
        getent group tss
        getent group tpm-fido
        udevadm verify /usr/lib/udev/rules.d/90-tpm-fido-uhid.rules
        [[ $(tpm-fido --version) == "tpm-fido $tag" ]]
        python3 test_native_msg.py /usr/bin/tpm-fido
        case "$ID" in
            arch) pacman -R --noconfirm tpm-fido ;;
            fedora) rpm -e tpm-fido ;;
        esac
        [[ ! -e /usr/bin/tpm-fido && ! -e /usr/lib/systemd/user/tpm-fido.service ]]
        echo "$PRETTY_NAME package installation and removal passed."
    '

# Package the prebuilt Go executable without modifying its bytes.
%global debug_package %{nil}
%global __strip /usr/bin/true
%global _build_id_links none
Name:           tpm-fido
Version:        %{tpm_fido_version}
Release:        1
Summary:        TPM-backed FIDO2 authenticator with fingerprint verification
License:        MIT
URL:            https://github.com/mc256/tpm-fido2-thinkpad-linux
ExclusiveArch:  x86_64
Requires:       fprintd, libnotify, systemd, systemd-udev, tpm2-tss
Requires(post): /usr/bin/systemd-sysusers
Recommends:     python3, procps-ng

%description
Presents a virtual USB security key to browsers through Linux UHID.
Enable the systemd user service after configuring device access.

%install
mkdir -p "%{buildroot}"
cp -a "%{_topdir}/root/usr" "%{buildroot}/"

%post
/usr/bin/systemd-sysusers tpm-fido.conf

%files
/usr/bin/tpm-fido
/usr/lib/systemd/user/tpm-fido.service
/usr/lib/udev/rules.d/90-tpm-fido-uhid.rules
/usr/lib/modules-load.d/tpm-fido.conf
/usr/lib/sysusers.d/tpm-fido.conf
/usr/share/tpm-fido/
%doc /usr/share/doc/tpm-fido/
%license /usr/share/licenses/tpm-fido/

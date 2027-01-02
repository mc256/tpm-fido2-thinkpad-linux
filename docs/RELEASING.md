# Releasing tpm-fido

The annotated Git tag is the version source. Use stable
[Semantic Versioning](https://semver.org/spec/v2.0.0.html) tags such as
`v0.2.0`. The binary prints `tpm-fido v0.2.0`. Debian uses `0.2.0`, while
Fedora and Arch use `0.2.0-1`. The publisher accepts three numeric components without leading
zeros, prerelease suffixes or build metadata.

## Select the next version

Check the published tags with `git fetch origin --tags` and
`git tag --list 'v*' --sort=-version:refname`. Treat the CLI, config file,
native messaging protocol and ability to use existing credentials as the
compatibility boundary.

- **Patch** releases fix bugs without changing the interface.
- **Minor** releases add compatible features. During initial development
  (`0.x`), also use a minor bump for breaking changes and describe migration
  in the notes.
- **Major** releases from `1.0.0` onward signal incompatible changes. Reset
  lower components when bumping a major or minor version.

Never move a published tag or replace a released package. Ship a new version
for corrections.

## Verify the candidate

Open a PR from a branch named `release/vMAJOR.MINOR.PATCH` in this repository.
CI builds that candidate version and uploads all three packages and their
checksums to the PR run. Ordinary PRs and pushes to `main` test `v0.0.0`.
Only pushing a release tag publishes a GitHub Release.

Use a clean checkout on Ubuntu 24.04 amd64 with Go 1.24 or newer, GCC,
Git, Make, dpkg, rpm, cpio, zstd, Python 3, Bash, Zsh and a working Docker
engine. Docker needs access to the Arch and Fedora images and package mirrors.

```bash
tag=v0.2.0
git switch "release/$tag"
git status --short
go vet ./...
go test -race ./...
bash scripts/test-helpers.sh
zsh -f scripts/test-helpers.sh
make test-packages VERSION="$tag"
apt-get -s install "./dist/tpm-fido_${tag#v}_amd64.deb"
```

Use `make packages VERSION="$tag"` to build all formats, or choose `deb`,
`rpm` or `arch` as the target for a single format. Each writes the package
and a SHA-256 file to `dist/`. Native makepkg runs offline in the Arch image.
The package tests compare the executables, check metadata and run native
messaging with temporary credentials and a mock reader. The Arch and Fedora
containers install dependencies, check the device rules, run the installed
host and remove it. They do not boot a desktop session or load host modules.
CI also runs i386 tests and cross-compiles for ARM.

For hardware QA, use a test account and a spare login method. Install the
package using the [instructions for your distribution](../Readme.md#quick-start).
Register and sign in with a test passkey, then check that three scans with an
unenrolled finger fail the request and leave a single notification.
Close and reopen the lid, repeat with a YubiKey inserted,
and verify that a manually disabled key stays off. Try a multi-account
sign-in and verify that checking known credential IDs does not prompt twice.
Record the reader, firmware, OS release, kernel and outcomes in the
[compatibility tables](COMPATIBILITY.md).

## Publish

After the release PR passes CI and merges, verify the exact merge commit
on `main`. Put user-facing release notes and migration steps in the tag annotation.

```bash
# Set merge_commit to the approved PR merge SHA.
git fetch origin main --tags &&
  git merge-base --is-ancestor "$merge_commit" origin/main &&
  git tag -a "$tag" "$merge_commit" &&
  git push origin "refs/tags/$tag"
```

[GitHub Actions](https://github.com/mc256/tpm-fido2-thinkpad-linux/actions/workflows/go.yml)
checks that the tagged commit is on `main`, runs QA and uploads a
`tpm-fido-vMAJOR.MINOR.PATCH-linux-x86_64` artifact. A separate publishing
job verifies the checksums and attaches those same six files to a GitHub
Release using the tag annotation as the release notes.

Check the release assets and the run's **Artifacts** section. Download all
six files into an empty directory and run `sha256sum --check *.sha256`. If a transient
failure interrupts publication, check for an existing release before rerunning
the failed job.

If the upload succeeded but the publishing job cannot be retried, use a
checkout with the annotated tag and this repository as `origin`. Confirm
the run's tag and commit match `git rev-parse "$tag^{}"`, and verify there
is no existing release or draft. Reuse the tested artifact.

```bash
# Set run_id to the numeric ID from the tag workflow URL.
dir=$(mktemp -d)
gh run download "$run_id" --name "tpm-fido-$tag-linux-x86_64" --dir "$dir" &&
  (cd "$dir" && sha256sum --check *.deb.sha256 *.rpm.sha256 *.pkg.tar.zst.sha256) &&
  gh release create "$tag" "$dir"/*.deb "$dir"/*.rpm "$dir"/*.pkg.tar.zst "$dir"/*.sha256 \
    --verify-tag --notes-from-tag --title "tpm-fido $tag"
```

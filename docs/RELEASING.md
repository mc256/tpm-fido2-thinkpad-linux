# Releasing tpm-fido

The annotated Git tag is the version source. Use stable
[Semantic Versioning](https://semver.org/spec/v2.0.0.html) tags such as
`v0.1.0`. The binary prints `tpm-fido v0.1.0` and the Debian package version
is `0.1.0`. The publisher accepts three numeric components without leading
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

Use an Ubuntu 24.04 amd64 checkout with Go 1.24 or newer, GCC for the race
detector, Git, Make, dpkg, Python 3, Bash and Zsh. Replace the example tag
with the candidate version.

```bash
git switch main
git pull --ff-only origin main
git status --short
tag=v0.1.0
go vet ./...
go test -race ./...
bash scripts/test-helpers.sh
zsh -f scripts/test-helpers.sh
make test-deb VERSION="$tag"
apt-get -s install "./dist/tpm-fido_${tag#v}_amd64.deb"
```

Build from a clean checkout. `make deb` alone writes the package and its
SHA-256 file to `dist/`. The tests extract the package and use temporary
credentials, an in-memory signer and mock fingerprint commands. CI also runs
i386 tests, cross-compiles for ARM and verifies the udev rules.

For hardware QA, use a test account and a spare login method. Install the
package using the [Ubuntu instructions](../Readme.md#ubuntu-2404-and-2604-on-amd64).
Register and sign in with a test passkey, then check that three scans with an
unenrolled finger fail the request and leave a single notification.
Close and reopen the lid, repeat with a YubiKey inserted,
and verify that a manually disabled key stays off. Record which checks ran
and the hardware used.

## Publish

Once the candidate has passed review and CI, put user-facing release notes
and any migration steps in the tag annotation. For example, from the same
checkout and shell used above, run the following commands.

```bash
git tag -a "$tag"   # Edit the release notes in your Git editor
git push origin "refs/tags/$tag"
```

[GitHub Actions](https://github.com/mc256/tpm-fido2-thinkpad-linux/actions/workflows/go.yml)
checks that the tagged commit is on `main`, runs QA and uploads the Ubuntu
amd64 package and checksum as a workflow artifact. A separate publishing
job verifies the checksum and attaches those same files to a GitHub Release
using the tag annotation as the release notes. Pull requests and pushes to
`main` use a test version of `v0.0.0` and cannot publish.

Check the release assets and the run's **Artifacts** section. Download both
release files into one directory and verify them with
`sha256sum --check "tpm-fido_${tag#v}_amd64.deb.sha256"`. If a transient
failure interrupts publication, check for an existing release before rerunning
the failed job.

If the upload succeeded but the publishing job cannot be retried, use a
checkout with the annotated tag and this repository as `origin`. Confirm
the run's tag and commit match `git rev-parse "$tag^{}"`, and verify there
is no existing release or draft. Reuse the tested artifact.

```bash
# Set run_id to the numeric ID from the tag workflow URL.
dir=$(mktemp -d)
package="tpm-fido_${tag#v}_amd64.deb"
gh run download "$run_id" --name "tpm-fido-$tag-ubuntu-24.04-amd64" --dir "$dir" &&
  (cd "$dir" && sha256sum --check "$package.sha256") &&
  gh release create "$tag" "$dir/$package" "$dir/$package.sha256" \
    --verify-tag --notes-from-tag --title "tpm-fido $tag"
```

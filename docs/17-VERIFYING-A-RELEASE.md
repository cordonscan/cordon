# Verifying a release

How to check that the wheel, the container image, the SBOM, the advisory bundle and the feed
are the ones this project built. The keys and identities behind each check are in
[12-SIGNING-KEYS.md](12-SIGNING-KEYS.md); this page is the commands and what a failure looks
like.

```
  THE RELEASE WORKFLOW (.github/workflows/release.yml, on a v* tag)
  +-------------------------------------------------------------------------------+
  |  build ---> wheels, sdist, SBOMs (sbom.cdx.json, sbom.spdx.json)              |
  |    |                                                                          |
  |    +--> attest    SLSA build provenance: wheels and sdist                      |
  |    |              Sigstore keyless signature: wheels, sdist, both SBOMs        |
  |    +--> publish   PyPI trusted publishing, with PEP 740 attestations          |
  |    +--> image     ghcr.io/cordonscan/cordon and cordon-runner:                |
  |    |              SLSA provenance and a cosign keyless signature              |
  |    +--> advisory-bundle   cordon-advisories.tar.gz and its .sig (Ed25519)     |
  +-------------------------------------------------------------------------------+
        |
        v
  YOU HOLD                  YOU RUN                                 A BAD ONE
  +--------------------+    +----------------------------------+    +-----------------+
  | wheel or sdist     |--->| gh attestation verify --repo ... |--->| exits non-zero  |
  | installed Cordon   |--->| cordon-scanner verify --online   |--->| exit 1 or 4     |
  | container image    |--->| cosign verify ...                |--->| exits non-zero  |
  | SBOM files         |--->| sigstore verify identity ...     |--->| exits non-zero  |
  | advisory bundle    |--->| advisories sync --bundle DIR     |--->| refused, intel  |
  |                    |    |                                  |    | left as it was  |
  | the intel feed     |--->| the scan itself, on every scan   |--->| error reported, |
  |                    |    |                                  |    | installed intel |
  |                    |    |                                  |    | used            |
  +--------------------+    +----------------------------------+    +-----------------+
```

Each check below ends with an **Evidence:** line: the command to run and the file its output is kept in. The files
go in `release-evidence/<version>/`, which the release holders attach to the release page as one archive; a check
with no kept output is not done.

## The wheel and the sdist

```bash
gh attestation verify cordon_scanner-<version>-py3-none-any.whl --repo cordonscan/cordon
```

This checks the SLSA build provenance, which binds the file to the workflow, repository, commit and runner
that produced it. A file changed after the build, or built elsewhere, has no attestation for its digest
and the command exits non-zero.

PyPI also holds a PEP 740 attestation for each upload. To check an installed copy against it:

```bash
cordon-scanner verify --online          # fetches the attestation and the wheel from PyPI, checks both
cordon-scanner verify                   # offline: only that the files match the installation's own RECORD
```

| Exit | Meaning |
|---|---|
| 0 | verified against the release (only after the online step, or with `--attestation` and `--wheel` given together) |
| 1 | modified: a file differs from the release |
| 4 | not verified: offline, the installation is at most consistent with its own RECORD, which anyone who can edit the files can edit too |
| 3 | `--target` is not a site-packages directory |

For the strong form, run `verify` from a separate, trusted copy (a pinned container image, or
`pipx run cordon-scanner==<version>`) with `--target` naming the installation to check.

**Evidence:** `gh attestation verify` for the wheel and for the sdist, and `cordon-scanner verify --online`; the output of each is kept in `release-evidence/<version>/wheel-sdist.txt`.

## The container image

```bash
cosign verify ghcr.io/cordonscan/cordon@sha256:<digest> \
  --certificate-identity-regexp '^https://github.com/cordonscan/cordon/.github/workflows/release.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

The runner image (`ghcr.io/cordonscan/cordon-runner`) is signed the same way. Verify by digest,
not by tag: a tag can move, a digest cannot.

**Evidence:** `cosign verify` for `cordon` and for `cordon-runner`, each by digest; the output is kept in `release-evidence/<version>/image.txt`.

To check a recorded image with no registry and no network, run the independent checker over the record a release keeps for it
(`image.json` with the repository and digest, `cosign.pub`, `signature.payload` and `signature.sig`, and `attestation.dsse.json`):

```bash
python3 scripts/release/verify_artifacts.py --image <record directory>
```

It checks, with its own standard-library P-256 and none of the scanner's code, that the signed payload names this repository and
digest, that the signature and the attestation's signature verify under the release key, and that the attestation is about this
digest; a modified payload, another digest, another key or a missing file exits 1. It checks key signatures only: a keyless
signature (a Fulcio certificate and a Rekor entry) is checked by `cosign verify` above.

## The SBOM

`sbom.cdx.json` (CycloneDX) and `sbom.spdx.json` (SPDX) are attached to the GitHub release, not
to PyPI. The workflow signs them with the same keyless identity as the wheel
(`sigstore/gh-action-sigstore-python`). With the Sigstore client:

```bash
sigstore verify identity sbom.cdx.json \
  --cert-identity 'https://github.com/cordonscan/cordon/.github/workflows/release.yml@refs/tags/v<version>' \
  --cert-oidc-issuer https://token.actions.githubusercontent.com
```

**Evidence:** `sigstore verify identity` for `sbom.cdx.json` and for `sbom.spdx.json`; the output is kept in `release-evidence/<version>/sbom.txt`.

## Release files against the checksum list

`scripts/release/verify_artifacts.py` checks a directory of release files without importing
anything from Cordon:

```bash
python3 scripts/release/verify_artifacts.py dist
```

It refuses a file missing from `SHA256SUMS`, a digest that is not the file's, an in-toto statement
(`<file>.intoto.json`) about different bytes, and a file that does not open as what its name says.
It does not check signatures: that is `gh attestation verify` and `cosign`, above.

**Evidence:** `python3 scripts/release/verify_artifacts.py dist`; the output is kept in `release-evidence/<version>/checksums.txt`.

## The advisory bundle

```bash
cordon-scanner advisories sync --bundle <directory holding the two release assets>
```

The two assets are `cordon-advisories.tar.gz` and `cordon-advisories.tar.gz.sig`, carried across
an air gap if need be. The Ed25519 signature is checked against the key pinned in the build
before anything is unpacked, then each file against the bundle's own digest list. A failure stops
with `the bundle signature did not verify; nothing was installed`, and the installed intel is left
as it was. A build that pins no key refuses every bundle (12-SIGNING-KEYS.md says whether this
build pins one). A bundle can also be checked on its own: `cordon-scanner bundle verify`.

**Evidence:** `cordon-scanner advisories sync --bundle <directory>` and `cordon-scanner bundle verify`; the output of each is kept in `release-evidence/<version>/advisory-bundle.txt`.

## The intel feed

Nothing to run: the scanner verifies every feed file against the root key pinned in the build,
by length and SHA-256, and by signature, in the order root, timestamp, snapshot, targets. A file
that fails is reported as the feed error and the scan uses the intel it already has, and says how old that is. A
build that pins no root key does not fetch the feed at all. See
[15-DATA-AND-NETWORK.md](15-DATA-AND-NETWORK.md) for what the fetch sends and how to turn it off.

**Evidence:** `cordon-scanner intel update` and `cordon-scanner intel status`; the output of each is kept in `release-evidence/<version>/feed.txt`.

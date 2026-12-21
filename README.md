# Omnia updates

Public, updates-only repository for Omnia Medical Research Software.
Source code is private and does not live here.

## What lives here
- Signed update manifests (`manifest-stable.json`, `manifest-beta.json`)
  published as assets on the fixed `updates` release tag.
- Signed-release packages (dmg/exe) on `v<version>` release tags.
  Each package's SHA-256 + size are inside the signed manifest.

## Trust
Omnia installs verify the Ed25519 manifest signature against a
public key baked into the app, then verify the package SHA-256.
Unsigned or tampered manifests/packages are refused. The private
signing seed never lives in this repo.

## URLs the app uses
- `https://github.com/mishel-0/omnia-updates/releases/download/updates/manifest-stable.json`
- `https://github.com/mishel-0/omnia-updates/releases/download/updates/manifest-beta.json`

No signed manifest is live until the first signed publish.
See `examples/` for the manifest structure (example only, unsigned).

# Release procedure

## Release policy

Enigm Scan is distributed as portable packages: a disk image for each Mac
architecture, a ZIP for Windows and an AppImage for Linux. Packages are
published only after every platform build passes and the app has been tried
with real phones.

No workflow is started by editing this document. Builds, uploads and the
publication of the download list are always manual steps.

## Preparing a version

1. Set the version in `src-tauri/tauri.conf.json`, `src-tauri/Cargo.toml` and
   `package.json`, and refresh the lock files.
2. Add the changes to [CHANGELOG.md](../CHANGELOG.md).
3. Run the checks listed in [CONTRIBUTING.md](../CONTRIBUTING.md).
4. Merge to `main`.

## Building

Start the **Build desktop app** workflow (`.github/workflows/desktop.yml`) on
the commit to release. Each platform job builds the engines from their lock
files, runs the adapter tests, builds the app, checks the bundled engines
against their hashes with `--portable-self-check`, and uploads the package
with a `.sha256` file.

Download the four artifacts and check every package against its `.sha256`.

## Signing the Mac packages

Release builds sign the Mac packages with the Developer ID certificate of
Enigm, LLC and have Apple notarize them, so they open without a warning. The
**Sign and notarize** option of the workflow is on by default; turned off, the
Mac packages are only sealed ad hoc, which is enough for testing.

When signing, each Mac job:

1. builds the engines, signs every executable and library in them with the
   hardened runtime and a secure timestamp, and records their new hashes in
   the engine catalog (`scripts/engines/sign-macos-engines.py`);
2. builds the app, which compiles that catalog in;
3. signs the app, has it notarized and staples the ticket to it;
4. puts it in the disk image, signs and notarizes the image too, and checks
   both with Gatekeeper before the self-check.

The certificate and the notary key are secrets of the `release-macos`
environment, which only the Mac jobs use. The certificate is imported into a
temporary keychain that is deleted when the job ends.

### Setting up the environment (once)

1. On the Mac whose keychain holds the certificate, open Keychain Access,
   find **Developer ID Application: Enigm, LLC (CRRU2PL879)**, expand it to
   include its private key, and export both as a `.p12` file with a strong
   password.
2. In the repository settings, under **Environments**, create
   `release-macos`. Add the maintainers who start releases as **Required
   reviewers**, and limit **Deployment branches and tags** to `main` and
   `release/*`.
3. Add these environment secrets:

   | Secret | Value |
   | --- | --- |
   | `APPLE_CERTIFICATE_P12` | The `.p12` file in base64: `base64 -i developer-id.p12 \| pbcopy` |
   | `APPLE_CERTIFICATE_PASSWORD` | The password chosen in step 1 |
   | `APPLE_API_KEY_P8` | The contents of the App Store Connect key, `AuthKey_<KEY ID>.p8` |
   | `APPLE_API_KEY_ID` | The key ID |
   | `APPLE_API_ISSUER_ID` | The issuer ID shown above the keys in App Store Connect, under Users and Access, Integrations |

4. Delete the exported `.p12` from the Mac.

If the certificate is ever exposed, revoke it in the Apple Developer account
and replace the secrets.

## Signing the Windows package

The Windows app and its engines are signed with Microsoft's Artifact Signing
(formerly Trusted Signing): the key stays in Microsoft's HSM and the
workflow signs in with OpenID Connect, so GitHub stores no password or key.
Turn on **Sign the Windows package** when starting the workflow.

The job signs every `.exe`, `.dll` and `.pyd` of the engines, records their
new hashes in the engine catalog (`scripts/engines/refresh_catalog.py`),
builds the app, signs it and checks every signature before packaging.

### Setting up Azure (once)

1. In the Azure portal, create an **Artifact Signing account** and complete
   the identity validation of the company. Then create a **Public Trust**
   certificate profile.
2. Create an app registration (Microsoft Entra ID) for the workflow and give
   it the **Artifact Signing Certificate Profile Signer** role on the
   account. Add a federated credential for GitHub Actions with the entity
   type **Environment**, organization `enigm-llc`, repository `enigm-scan` and
   environment `release-windows`: Azure then accepts only runs of that
   environment.
3. In the repository settings, create the environment `release-windows`
   with the same reviewers and branch rules as `release-macos`, and add:

   | Kind | Name | Value |
   | --- | --- | --- |
   | Secret | `AZURE_CLIENT_ID` | The app registration's client ID |
   | Secret | `AZURE_TENANT_ID` | The directory (tenant) ID |
   | Secret | `AZURE_SUBSCRIPTION_ID` | The subscription of the signing account |
   | Variable | `ARTIFACT_SIGNING_ENDPOINT` | The account's endpoint, for example `https://eus.codesigning.azure.net/` |
   | Variable | `ARTIFACT_SIGNING_ACCOUNT` | The signing account name |
   | Variable | `ARTIFACT_SIGNING_PROFILE` | The certificate profile name |

## Publishing

Packages live in a private Cloudflare R2 bucket; the download server only
serves files listed in [releases/manifest.json](../releases/manifest.json).

1. Run the **Publish installers** workflow with the ID of a successful
   **Build desktop app** run on `main`. It runs in the `release-r2`
   environment, which needs a maintainer's approval and holds R2's S3 keys
   (`R2_ACCESS_KEY_ID`, `R2_SECRET_ACCESS_KEY`) for a token limited to the
   releases bucket (object read and write).

   The workflow writes the manifest for that build's four packages (size,
   SHA-256 and MD5, the R2 ETag, under a key that includes the commit; keys
   are never reused for different bytes) with `scripts/release-manifest.py`,
   uploads them with `scripts/upload-installers.py` through R2's S3 API, with
   each file's SHA-256 signed into the request so R2 refuses different bytes,
   then downloads each one again and checks its SHA-256. It keeps the
   manifest as the `release-manifest` artifact.

   The same scripts work from a maintainer's computer, with the keys in the
   environment or an R2 API token on standard input:

   ```sh
   python scripts/release-manifest.py ARTIFACT_DIRECTORY COMMIT RUN > releases/manifest.json
   python scripts/upload-installers.py ARTIFACT_DIRECTORY < TOKEN_FILE
   ```

   It then asks the release verifier for each package's R2 upload version
   (`scripts/record-upload-versions.py`, below) and keeps
   `releases/r2-versions.json` with the manifest in the artifact.
2. Review the manifest and copy it and `releases/r2-versions.json` to
   `releases/`.
3. Push both to `main` in one commit. Cloudflare Workers Builds deploys the
   website, which then offers the new packages.
4. Download each package from scan.enigm.io and compare its SHA-256.

### Serving only the verified uploads

The download service cannot hash a whole installer on every request, so it
serves an installer only while its R2 object is the very upload that was
checked: R2 gives every write a new upload version, and
`releases/r2-versions.json` holds the version of each verified upload, one
section per deployment (`RELEASE_ENV` in `wrangler.jsonc`). Any later write
to the key, even of the same bytes, is answered with 503, for HEAD, complete
and ranged requests alike, until it is verified again. The versions are not
secret and are not content hashes; the public manifest does not list them.

The release verifier (`release-verifier/`) is a separate Worker with
read-only use of the bucket, reached only with its token. Asked about a key,
it reads the object once in full and returns that object's version only if
its size and SHA-256 match the approved package's. The maintainers deploy it
by hand, apart from the website; the `release-r2` environment holds its
address as the variable `RELEASE_VERIFIER_URL` and its token as
`RELEASE_VERIFY_TOKEN`.

A change to the download service, the verifier or the versions is checked in
a separate deployment with its own bucket before it reaches `main`: for every
package a HEAD, a complete download and a resumed download reassembled to
the full SHA-256 must succeed; an object rewritten with the same bytes, and
one with other bytes, must be refused with no content, and the verifier must
refuse a digest that does not match. The service and the versions file go to
`main` in the same commit: deployed alone, the service would refuse every
installer.

## Indicators

The signed indicator bundle has its own release cycle, described in
[intelligence/README.md](../intelligence/README.md). The signing key is kept
offline by the maintainers and never enters CI or this repository.

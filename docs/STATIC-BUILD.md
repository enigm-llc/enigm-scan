# Static build evidence v2

The existing build command emits one STATIC_BUILD_V2 record after the site is complete. It writes no files into the site. No provider credentials or additional jobs are required. The binding hashes the provider identity, target, count and digest together. Raw environment values are never printed. The scope is the static build directory, including header configuration. Worker modules, bindings and remote deployment state are separate evidence.

## Adapting a repository

Use scripts/static-build/manifest.mjs unchanged with Node 22 or newer. Copy its tests and supply a small adapter like scan.mjs naming the repository, target, final directory and mandatory paths. Call it once after the last output mutation. Set the repository name in the adapter to the expected GitHub slug. A mismatched Actions repository or a legacy v1 record fails verification. Use a clean, exclusive build directory in each provider. Never grant a build additional credentials for this step.

Paths use ASCII letters, digits, dot, underscore and hyphen separated by forward slashes. The directory must contain regular files. Reject links, special files, unsupported names, missing required files, case collisions and empty output. Sort relative paths in ASCII order. For each file concatenate the lowercase SHA-256 of its raw bytes, two spaces, ./, the relative path and one LF. The reported digest is SHA-256 of those UTF-8 bytes. Do not normalize content, omit changed paths or include timestamps in this digest.

## Comparing two builds

Use a reviewed copy of the comparator independent of the change under review. Obtain successful run metadata and individual build-step messages from authenticated provider records. Use the GitHub push on the production branch. A pull request merge ref can have a different commit. Verify repository ownership, workflow revision, issuer, run attempt and Cloudflare target before comparison. Extract plain messages without timestamp wrappers or ANSI suffixes. Preserve duplicate records.

Provide expected.json with string fields repo, target, commit, run, attempt and build. The last three are the exact GitHub run ID, attempt number and Cloudflare build UUID from the provider metadata. Use the full 40-character lowercase commit. Run the following in a private working directory.

    node scripts/static-build/compare.mjs expected.json github.log workers.log

Missing or ambiguous evidence stops comparison. A local build has no provider identity and cannot match. MATCH_ONLY means both logs assert the same file count and digest for the expected identities. The project can influence both logs. This is insufficient to authenticate an upload, grant approval or prove what is served.

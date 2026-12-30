# Fly release automation

The publisher keeps Fly's in-app update chain and public GitHub Releases in sync. It does not access developer certificates or the release-signing private key. The signed update index is prepared outside GitHub; GitHub only has the public verification key.

## Release channels

- **Maintenance:** routine bug fixes and small refinements. The signed source patch and full project are uploaded as a GitHub pre-release, not promoted to Latest. Fly's in-app updater can still fetch the exact version.
- **Stable:** selected major/feature releases. The workflow also builds an unsigned iPhone/iPad IPA on the standard arm64 `xcode-27` runner, using the project's declared iOS SDK and existing Xcode scheme. The verified signed project update is promoted to Latest and activated first on a Linux runner. A separate arm64 Mac job compiles and validates the IPA, then attaches it to that same release. The IPA job does not block subsequent maintenance updates. Users sign the IPA using their own valid certificate and provisioning profile.

Historical updates stay downloadable so older Fly installations can apply their required patch chain. A pre-release is public; it is not a private or hidden asset.

## Publishing

1. Prepare and validate the native project and its incremental patch. Bump the project version/build. Outside GitHub, append the patch record to the currently published index and sign the resulting payload with the existing offline release key.
2. Run the queue helper against the exact old index, signed new index, previous full source ZIP, and verified patch:

   ```sh
   python3 release-tools/queue_release.py \
     --prior-index previous.json --next-index next.json \
     --previous-source Fly-previous-source.zip --patch update.zip \
     --channel maintenance --notes release-notes.md --out .
   ```

   Use `--channel stable` only for an approved major/feature milestone. Signing keys, credentials and private project configuration must never be included in the queue or public project archives.

3. After approving the release, commit the generated binary parts and `release-queue/request.json` together to `main` (or stage all parts first, then update the request last). The request commit triggers the workflow. No request should be queued merely to test an unreleased draft. The workflow checks signatures, patch hashes, exact previous index, version and source content before publication.
4. Verify the workflow run and the public signed index; update the private project backup separately.

A repeat request for an already-published signed index is a no-op. Releases are uploaded as drafts before publication. If source upload or verification fails, the previous live update index is preserved. An IPA build failure leaves the already-verified app update available; rerun only the failed IPA job. Existing assets are never overwritten. Inspect the run and resolve any draft or published-but-not-activated release before retrying; never replace existing release assets silently.

## Safe verification

The workflow's manual inputs `verify` and `verify-ipa`, or a queue request containing only `{"mode":"verify"}` or `{"mode":"verify-ipa"}`, verify the existing release without publishing anything. The latter additionally compiles the existing project into an unsigned IPA for CI validation. The actual iPhone signing and installation flow is not changed.

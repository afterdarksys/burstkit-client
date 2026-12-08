# Releasing @burstkit/client

Before enabling RELEASE_READY, confirm the repository URL,
protect tags and workflow changes, and recheck every action pin in the workflow.
Create the GitHub environment `npm-publish` with required reviewers, deployment limited to `v0.*` tags, and prevent
self-review. Bind npm trusted publishing to the exact owner/repository,
`publish.yml`, and environment `npm-publish`. Confirm two npm org owners and 2FA.
Confirm current registry requirements and any first-publication bootstrap with
the package owners. No stored registry token is supplied by the workflow.

Use stable 0.x.y versions only. Prerelease and build metadata require a future
dist-tag policy. Run on a clean checkout with no tarballs:

```sh
node release/pack-check.mjs . --pack
```

Review and tag the commit v0.x.y matching package.json. The check job packs and
installs offline, imports every entry point, and uploads one checked tarball
plus SHA256SUMS. The publish job waits for environment approval, downloads that
artifact, checks SHA256SUMS, and publishes the exact filename with provenance
and scripts disabled. Never commit local tarballs or .release-tmp.

Before signing, download the CI artifact and verify it:

```sh
node release/checksums.mjs check .
npm view @burstkit/client@X dist.integrity
node release/checksums.mjs integrity burstkit-client-X.tgz
```

Replace X with the version. Require identical sha512 values; stop if either is
absent or differs. Then transfer the verified artifact to the offline signer.
Keep signing keys out of CI and distribute the public fingerprint independently.

```sh
burst-cli crypt sign --key "$RELEASE_SIGNING_KEY" --in SHA256SUMS --out SHA256SUMS.sig
burst-cli crypt verify --key "$RELEASE_PUBLIC_KEY" --in SHA256SUMS --sig SHA256SUMS.sig --expect-fingerprint "$RELEASE_KEY_FINGERPRINT"
node release/checksums.mjs check .
```

Publish signed sums through the separately reviewed goburst.dev deployment.
Announce only once registry publication and signed sums are both available.
Checksums alone do not authenticate authorship; signatures and provenance do
not establish harmless code or protect a compromised signing key.

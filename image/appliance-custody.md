# Guest custody and continued waves

Wave 5 adds native MariaDB. Wave 6 adds an authenticated, offline SearXNG projection. These are ABI 2 profiles, not production qualification. DoneTick, Jellyfin and Home Assistant have separate opt-in fixtures. Their evidence is tracked independently of the cumulative graph.

## Guest-owned initialization

A `SiteInitializer` is a closed runtime recipe bound to one reviewed image digest and exact process descriptor. It does not accept shell, scripts, arbitrary paths, principals, environment variables or secret values from the profile. The runtime locks `P0SITE`, provisions into a private sibling directory, validates layout, and syncs and atomically publishes on the same filesystem. A retained site is validated rather than initialized again. An interrupted unpublished directory blocks reseeding until a cold operator inspection. Do not delete an initialized directory to force a broken migration.

- **MariaDB** uses no network during bootstrap. SQL receives native-password verifiers, not passwords. The guest creates a new local CA, server certificate, and independent high-entropy health and app passwords. The transient signing key is not retained. The DB daemon mounts only its data and server TLS files; role client option files are outside that mount and inaccessible to the daemon. Readiness authenticates the health role, verifies the server certificate and hostname and checks the TLS cipher. The app role can read/write only the fixture schema; neither role can administer the DB. The listener is on an unpublished internal segment, not a public host. Application-specific schema migrations, delegated credential delivery, and certificate/role rotation require a separate contract; the fixture certificate expires and is not a production enrollment system.
- **SearXNG** uses a fixed synthetic FTS corpus and a read-only daemon mount. The guest generates a search password and separate native settings key. The daemon sees a verifier, not the search password. The fixed adapter admits only health without authentication and forwards authenticated search to the real SearXNG process. HTTP is **only** in a no-network container's loopback namespace; this is not an ingress/TLS proxy.
- **Home Assistant** starts the pinned Python module without the image's root startup wrapper, package installation, discovery, physical devices, or a network. The fixture prepares a read-only configuration with a single synthetic input switch. A guest-created native account turns it on; anonymous API access is rejected. The original refresh token and switch state also worked after encrypted restore.
- **DoneTick** is a fixture without networking or a published port; native signup is possible only for an operator who can enter that namespace. The fixture uses a site-owned JWT signing key and separate test actors. It is not selected in wave 6. The non-member error is recorded as a blocker, not accepted as a successful denial.

Custody files are plaintext on the guest disk where needed by the service. They are not in a release bundle or receipt. Cold recovery encrypts the whole site, including stale slots/free blocks. Keep the age identity outside the guest and treat restored raw disks as sensitive. Do not copy a production site's credentials into these fixtures.

## Bounded archives

An ordinary OCI member still has the historical 512 MiB bound. A schema-2 pin can opt into `archiveLimitMiB` up to 1536. The compiler signs the exact measured archive bytes and streamed uncompressed layer byte count (gzip, zstd with a 128 MB decoder memory cap, and uncompressed tar). The measured-zstd build requires the `zstd` executable. ABI 1 has no new fields. The runtime checks exact ingress length, archive hashes, aggregate archive limits, and disk headroom before measured imports; it uses private disk-backed temporary space and a single OCI pull at a time. Layer-byte counts are preflight inputs, not a substitute for disk quotas; a disposable `P0SITE` remains a hard disk boundary. The Jellyfin fixture's OCI is 751,061,504 bytes and its measured expanded layers are 1,724,097,024 bytes; the Home Assistant fixture's zstd OCI is 659,396,608 bytes with 2,481,131,008 expanded layer bytes. The focused large-image proof uses a 3 GiB VM and 6 GiB site rather than multiplying production defaults across services.

## Repeat the focused proof

Follow [the original wave guide](appliance-waves.md) for a pinned base, public trust key, the anonymous OCI acquisition command, and the workspace setup. Acquire the profile's missing archives by its exact `source` pin. Use a new `$out` directory for each run. With existing compatible `$wave1` bundle and image build inputs:

```sh
./gradlew --offline --max-workers=2 :compiler:slice:check :runtime:check :compiler:slice:installDist :runtime:installDist
python3 image/test-appliance-coverage.py
image/build-debian13.sh "$base_tar" "$base_sha256" runtime/build/install/p0-runtime \
    "$wave1/bundle" "$public_key" "$epoch" "$out/updated.qcow2"
image/build-profile.sh bundle release/p0-db-search-fixture.json graph/appliance/p0-debian13-amd64 \
    "$out/oci" 2 "$key" "$out/db-search"
python3 image/test-mariadb-ovmf.py "$out/updated.qcow2" "$wave1/bundle" "$out/db-proof" \
    --update "$out/db-search/bundle" --adjunct searxng --site-gib 3
```

For an integrated update, build wave 5 at sequence 5 and wave 6 at sequence 6. The continuation proof admitted both signed updates from a copy of the prior wave-4 archive and rechecked the original service witnesses alongside authenticated SQL and search. Use an authenticated wave-4 archive from the earlier proof, not its original raw file. Only the **new** restored site is expanded; the archive and release root are checked unchanged. Run well within the prior fixture retention windows:

```sh
python3 image/test-appliance-continuation.py "$out/updated.qcow2" "$wave4_archive" "$recovery_key" \
    "$out/continuation" "$wave4/bundle" "$wave5/bundle" "$wave6/bundle"
```

The measured large-image fixtures can be built separately with `image/build-profile.sh image release/p0-homeassistant-fixture.json …` or the Jellyfin fixture profile. Run `python3 image/test-large-profile-ovmf.py "$root" "$bundle" "$out/large-proof" --service homeassistant --cold` (use `--service jellyfin` for the strict media check). An authorization failure stops the proof; it does not publish anything or qualify a partial run. Repeat with `--reject-small-site` instead of `--cold` to verify a 2 GiB site refuses the measured import without setting an active release.

The runner records the guest memory setting and observed QEMU process high-water RSS, fresh OVMF variables, and serial and command logs. Normal boots and diagnostic code are separate. See [the ledger](../release/appliance-coverage.json) for what actually passed, failed, or still needs implementation.

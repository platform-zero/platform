# Jellyfin OIDC Quick Connect adapter

The generated [SSO selection](../../../../../qualification/journeys/jellyfin/stack-sso.json) opts into this adapter. The direct image and historical deployments do not load it.

The stock Jellyfin client starts Quick Connect. The user enters the displayed challenge on a same-origin sign-in form, authenticates at the fixed Keycloak realm, then confirms the authorization. Duende IdentityModel handles the code exchange with S256; the Microsoft token library checks RS256, issuer, audience, lifetime and the request nonce. The fixed issuer endpoints and key set are fetched over TLS validated against only the site's issuer CA. The site CA has no online revocation or certificate download endpoints; chain, hostname, purpose and validity checks still apply. On fresh install only, the commissioned owner can initialize the configured roster through Jellyfin's user manager. Subsequent sign-ins refuse unbound or disabled accounts, do not add users, grant roles or link by email or username, and call Jellyfin's own Quick Connect service. Jellyfin owns tokens and library permissions.

## Offline checks

In private qualification scratch with the [pinned library-scoped OCI and SDK archive](../README.md#rebuild-offline) and [v4.0.0.4 plugin ZIP](https://github.com/9p4/jellyfin-plugin-sso/releases/tag/v4.0.0.4):

```sh
python3 -B graph/components/jellyfin/oci/sso/build-plugin.py \
  "$candidate/jellyfin.oci" "$inputs/sdk.tar.gz" "$inputs/plugin.zip" "$scratch/new-plugin"
```

The builder verifies its inputs and compiles offline. It uses the two Duende assemblies from the ZIP, not the community plugin assembly, and the Microsoft IdentityModel assemblies from the pinned SDK. No package restore or image activation occurs. The tests check exact S256 redirect parameters and one accepted and nine refused assertions with disposable keys. Plugin output was byte-identical in `builder.t6QMZmRp` and `builder.DgarjKhY`; the final assembly SHA-256 was `a37d76eb26c416c43c3b170bfce78db2b1484fbd4077b1f71999a803cfaeb99b`.

`runtime-release.EpLxYPBQ` loaded that assembly in the pinned Jellyfin 12.4.0 runtime with no network, observed form GET 200 and an unbound confirmation POST 403, and removed the disposable container, config and writable store. Exclude `runtime-abi.Fief3yWJ`: its early build served the form but the plugin instance failed initialization. Receipts are under `/mnt/media/p0-qualification-scratch/jellyfin-auth.wTcwkt8U/`. None of these receipts establishes a live issuer login, playback, a generated Debian image, or a stock-client SSO pass.

## Generated image

The current adapter assembly pin is `7ba22a7e733e89131328db9a62960023d77c1d6a5c8eb79fa3205e1857a33ca0`, produced in `pki-policy.AvhU14Hn`. Use `python3 -B graph/components/jellyfin/oci/sso/derive.py BASE_OCI STAGED_PLUGIN NEW_OCI` to append the pinned files. The compiler verifies the resulting OCI manifest and config digests separately from the direct image. Fresh install uses Jellyfin's `SeedSystem` mode before serving; ingress denies startup and native password sign-in. The disposable `MEDIASSO1` selection commissions the owner, viewer, visitor and an unbound verified issuer user. See [generated-stack receipts](../../../../../qualification/journeys/jellyfin/GENERATED-STACKS.md) for the precise qualification scope.

## Unqualified full-stack candidate

The candidate adds separate Web and Android rosters and fixed synthetic libraries initialized by the Jellyfin startup service, with no administrator handoff. The scoped and direct pins stay unchanged. The full-stack compiler refuses to use the scoped OCI for this profile.

Use separate private build and inventory directories and a disposable copy of this candidate source. Build the adapter offline with `build-plugin.py` and save its output as `abi.log`; put the exit code in `abi.exit` and staged files in `plugin/` under the same directory. Then use:

```sh
python3 -B graph/components/jellyfin/oci/sso/seal-full.py \
  "$source_copy" "$abi_source" "$abi" "$scoped_inventory" "$output"
```

Here `abi_source` is the `sso` directory actually built, `scoped_inventory` contains the pinned prior `jellyfin.oci`, and `output` is a new private staging directory. The sealer verifies source and output correspondence, checks the old plugin layer and unchanged dependencies, writes a replacement OCI, and installs its exact manifest/config pin in the disposable source copy. Do not use the canonical inventory as the output directory. Assemble a separate full inventory with only this OCI replaced, then compile and render before any boot. An offline ABI pass, a sealed archive, and a render do not establish playback or terminal qBittorrent transport qualification.

# Jellyfin local-library playback candidate (linux/amd64)

The canonical Debian guest accepts one derived Jellyfin image. It changes the server's streaming helper, not Caddy, the stock players, the catalog, or the actors' permissions. Before it resolves a local file, the helper requires a current Jellyfin user, an item visible to that user, playback permission and membership in a visible collection folder. A local playback job is not a substitute for that decision. A failed check returns not found. This is a scoped local-library correction, **not** a review of every delivery path or a production security attestation.

## Rebuild offline

Use Python 3.13 (tested: Debian 13, Python 3.13.5), GNU `patch`, a writable private scratch directory, and three previously acquired inputs:

- The original `jellyfin.oci` from the upstream acquisition. Required manifest `sha256:7da5184caa38c553f219f6772476540081f392a68049e2b68c923f6daf877f8e`, config `sha256:995797bf87597b4247190e0034827f7887b34e75a4f603374591eab4f44172cb`.
- [Jellyfin source](https://github.com/jellyfin/jellyfin/tree/83d0d0e7f76e23e2e085c8ff67d28b772d35967d), v12.4, [commit archive](https://codeload.github.com/jellyfin/jellyfin/tar.gz/83d0d0e7f76e23e2e085c8ff67d28b772d35967d). SHA-256 `fa96b3e173525c871d3d0b2b3afd512bd692e2b2314935c223c1c44035ec7ea1`. This commit is not signed. The source and patch remain subject to the upstream [license](https://github.com/jellyfin/jellyfin/blob/83d0d0e7f76e23e2e085c8ff67d28b772d35967d/LICENSE).
- Microsoft's [.NET SDK 10.0.403 for Linux x64](https://builds.dotnet.microsoft.com/dotnet/Sdk/10.0.403/dotnet-sdk-10.0.403-linux-x64.tar.gz); the full SHA-512 in `derive.py` is from Microsoft's [release metadata](https://builds.dotnet.microsoft.com/dotnet/release-metadata/10.0/releases.json).

From the repository root, with an **unused** archive name in a separate input directory:

```sh
umask 077
python3 -B graph/components/jellyfin/oci/derive.py \
  "$upstream/jellyfin.oci" "$inputs/source.tar.gz" "$inputs/sdk.tar.gz" "$candidate/jellyfin.oci"
```

Keep the original inventory and acquisition receipt. Use the derived file alongside the other, unchanged OCI archives for `image/build-profile.sh image release/p0-qual-jellyfin.json …` ([VM guide](../../../../image/README.md)). The builder checks the source, SDK, base manifest/config/layers, original assembly, patched source, and compiled assembly. It compiles the API sources against the packaged managed dependencies, appends one layer containing `/jellyfin/Jellyfin.Api.dll`, and publishes exclusively. No NuGet fetch, upstream container execution, in-place image mutation, guest bootstrap patching or build tool in the appliance. GNU `patch` and the build host are local build inputs, not an upstream signature.

| Output | SHA-256 |
|---|---|
| Patched `Jellyfin.Api.dll` | `1f3af632a2f2213f5f525b47d28a43da161a9e2e2d8a8a71553307af0d70d417` |
| OCI config | `a81663f07062e519e0caabb60c00f5e76730e47e66e317ecc5a416791cc8cf09` |
| OCI manifest | `cb7eb6203ef4e07cde8bc3ca38960f17502cae559f728654b56b8e625cdca9a7` |
| OCI archive, repeated offline builds | `136f17909385eb14a5e4b69ddfef6ef3134a6f251d64bed474f5a39a3e0bcd34` |

`GuestJellyfinPlayback.kt` checks both derived identities; the original archive was refused in a real canonical bundle build. These pins identify a **local candidate**. They do not update installed sites, replace production provenance or approve a release. User-visible evidence and limits: [Jellyfin journey](../../../../qualification/journeys/jellyfin/README.md).

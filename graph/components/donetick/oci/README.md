# Pinned DoneTick backends for disposable chore journeys

The stock v0.1.85 backend already restricts chore lookups by the current user and circle. For an unreachable row it returns a GORM not-found error, which the stock HTTP detail handler treats like a database fault. The local candidate maps **only** `errors.Is(err, gorm.ErrRecordNotFound)` to 404 on the scoped single-chore, details and history reads. It does not change a query, membership, write permission or general 500 handling. The check on the browser's actual details request matters: changing only the single-chore handler would not fix it.

[`derive-circle.py`](derive-circle.py) is the recipe for the measured linux/amd64 artifact, not the older `Containerfile`. Inputs:

- Stock `donetick.oci`: manifest `sha256:a1e0a69634b1f8ca83a4a62a00e8187003ac2ce64a3e73dea6e7aba1e77a025d`, config `sha256:2affe46e11129417c5ec88225e4295c5c313fe419b99de53e0ddf569745e13f7`.
- [Tagged source archive](https://codeload.github.com/donetick/donetick/tar.gz/refs/tags/v0.1.85): SHA-256 `23603105fb1c9feef4b0175813651c68f771086ca5ce6b9e804e69f93847cf4a`.
- [Go 1.24.13 linux/amd64 SDK](https://go.dev/dl/go1.24.13.linux-amd64.tar.gz): SHA-256 `1fc94b57134d51669c72173ad5d49fd62afb0f1db9bf3f798fd98ee423f8d730`. Prefetch dependencies from the tagged `go.mod`/`go.sum` with `go mod download` in a dedicated module cache. The derivation uses `GOPROXY=off`, `go mod verify`, and `-mod=readonly`.

The tagged backend has a placeholder frontend. The recipe takes the 245 embedded public web files from the verified original server binary and verifies the digest of their file manifest before compiling. It applies both patches with zero fuzz and verifies the resulting source and executable. The only new layer contains `/donetick`; the parent layers, config entrypoint and runtime filesystem permissions otherwise remain unchanged. Do not substitute the frontend from a mutable branch, build an APK from this source or reuse an installed site's writable volumes.

```sh
python3 -B graph/components/donetick/oci/derive-circle.py \
  "$original/donetick.oci" "$source_tar" "$go_sdk_tar" "$module_cache" "$new/donetick.oci"
```

From a second build, the archive compared byte-for-byte equal to the one used by the [browser journey](../../../../qualification/journeys/donetick/README.md):

| Identity | SHA-256 |
| --- | --- |
| `/donetick` | `4fa2db46afb43b4b778c2e70cc92a198f1abafa59e8cd7f66a6ec7fe79e358c3` |
| OCI config | `9d1f549a3f2104f547878237de9f62295227313a951f7afb5ce0711b9554b7c4` |
| OCI manifest | `a5a7c4d97fe1eb35c4157bae03af89bbd333ce73506b3d01b5f63e58ae443032` |
| OCI archive | `b0e61e236c2cff84753c1a937f9305d3b89daeee8535363bdf141a31b373d63f` |

The off-guest compiler checks that config, manifest and platform for the direct roster and historical CHORE1 selection. The journey observer also checks the running container image ID. These are local candidate identities, not an upstream signature, a release approval, an in-place upgrade, or evidence for Android. The upstream acquisition inventory remains separate.

## SSO-only build

Use `derive-circle.py --subject-sso` with the same stock archive, source and SDK. Prefetch the extra `github.com/coreos/go-oidc/v3@v3.17.0` module in the dedicated cache; its checksums are in [the patch](sso/subject.patch). The recipe installs the [callback](sso/subject.go), runs the [local account binding test](sso/subject_test.go), and checks the executable and manifest against the [SSO pins](sso/pin.json). The result is a **different** OCI archive (`29793168371b5fe3e7feb2f6e7a6c2895566e16b18a8190219b12dfa9ce12878`); the generated SSO selection refuses the circle-only backend. Its only browser callback is `https://donetick.p0.home.arpa/auth/oauth2`. Do not use this derivative to migrate or link existing users by email. See [generated stack receipts](../../../../qualification/journeys/donetick/GENERATED-STACKS.md).

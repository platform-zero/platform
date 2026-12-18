# Wiki.js member handbook

The [canonical Debian lock](../release/upstream-refresh-2026-12-11.json) pins **Wiki.js 3.9.0**. It serves the shared handbook at `https://wiki.p0.home.arpa/` using private PostgreSQL. It is not a portal.

## Build a fresh handbook site

Acquire the pinned linux/amd64 Wiki.js input by digest, not by a moving tag:

```sh
python3 image/acquire-upstream-oci.py release/upstream-refresh-2026-12-11.json "$oci_dir" wikijs
```

Follow the [VM build guide](../image/README.md) for the Debian base and remaining inputs. Use the [direct](../qualification/journeys/wikijs/stack-direct.json) or [SSO](../qualification/journeys/wikijs/stack-sso.json) selection. The guest compiler checks the Wiki.js source before applying the [3.9.0 integration](../compiler/compat/kotlin/net/datamancy/platform/GuestWikiV3.kt). On first boot the migration role applies the native migrations; it is then disabled. The serving role has no DDL grant. SSO binds a member by issuer and subject, not by email.

## What was tested

On two fresh sites per mode, one member published a page, another found and revised it, and independent readback verified both authors. A nonmember was denied the page and saw no matching search result. The SSO runs also verified separate Wiki.js and issuer sign-outs. The [December qualification report](../qualification/docs/upstream-refresh-2026-12-11.md) records the image hashes and receipts. These are scoped Web journeys, not a full-stack or recovery pass.

Wiki.js 2.5.317 belongs to the predecessor images. Keep an existing site's matching release and encrypted backup; the fresh-site results do not establish an in-place upgrade or content migration.

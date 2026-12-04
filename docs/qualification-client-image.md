# Controller native client inputs

The host controller’s native diagnostics and the [canonical Debian VM](../image/README.md) have separate inputs. A VM journey does not require a controller client image.

The native client launcher accepts `HEADLESS/NATIVE` only. It verifies the case and runner bytes, uses the selected private CA, and checks the CA set loaded by native TLS. Seafile additionally checks the signed `seaf-cli`/`seaf-daemon` closure, including its Python modules. Alloy and Loki have a distinct network-denial mode; it does not run an application adapter.

`QualificationClientImageBuild` binds the final recipe, launcher, Python, OpenSSL and Seafile tool inputs. The old combined base-image acquisition and build commands are not available. Their frozen base recipes are test resources only, not part of the controller JAR. The corresponding byte-compatibility fixtures can be checked with `./gradlew :archivedClientInputsTest --offline`; they do not run in `:check`. A new native build still needs an independently reviewed base and production provenance; neither a unit fixture nor an existing image tag supplies that evidence.

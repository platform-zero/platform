package net.datamancy.platform

import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.Path
import java.util.jar.JarFile
import kotlinx.serialization.json.*

/** Byte closure of the selected release. This is not a qualification or runtime ACK. */
internal class PortableReleaseDistribution private constructor(
    val controllerLauncher: Path,
    val controllerJar: Path,
    val acceptanceLauncher: Path,
    val acceptanceProducts: ActivationInput,
    val acceptanceManifest: ActivationInput,
    val acceptanceDefinition: ActivationInput,
    private val originalDefinition: ByteArray
) {
    /** Compare RAW output of the pinned Acceptance `definition-preimage` command. The
     * Platform byte reader deliberately does not substitute its own requirements policy. */
    fun requireRecomputedDefinition(raw: ByteArray) {
        require(raw.contentEquals(originalDefinition)) { "Pinned Acceptance definition producer disagrees with the installed preimage" }
    }

    /** Use at Platform's production boundary, not from a source-tree harness. */
    fun requireExecutingController(currentJar: Path) {
        require(currentJar == controllerJar) { "Executing Platform is not the selected installed controller JAR" }
    }

    companion object {
        private val hex = Regex("[a-f0-9]{64}")
        private fun directory(path: Path, owner: Long) {
            require(path.isAbsolute && path.normalize() == path && path.toRealPath() == path &&
                Files.isDirectory(path, NOFOLLOW_LINKS) &&
                (Files.getAttribute(path, "unix:uid", NOFOLLOW_LINKS) as Number).toLong() == owner &&
                ((Files.getAttribute(path, "unix:mode", NOFOLLOW_LINKS) as Number).toInt() and 0xE12) == 0) {
                "Unsafe installed release directory: ${path.fileName}"
            }
        }

        internal fun controllerLauncher(context: PortableInstallContext, inputs: PortableReleaseInputs,
            owner: Long): ActivationInput {
            inputs.requireContext(context)
            directory(context.releaseRoot, owner)
            val platform = context.releaseRoot.resolve("controller")
            val platformBin = platform.resolve("bin/p0-v3-platform")
            PinnedBackupController.verifyDistribution(platform, inputs.controllerSha256, "p0-v3-platform", owner)
            val boot = requireNotNull(context.bootstrap.tools["platform-controller"]) { "Missing controller launcher pin" }
            require(boot.path == platformBin.toString() && RecoveryCapsule.fileHash(platformBin) == boot.sha256) {
                "Bootstrap selected a foreign Platform launcher"
            }
            return ActivationInput(boot.path, boot.sha256)
        }

        internal fun open(context: PortableInstallContext, inputs: PortableReleaseInputs,
            owner: Long): PortableReleaseDistribution {
            val root = context.releaseRoot
            val platformBin = Path.of(controllerLauncher(context, inputs, owner).path)
            val platformJar = root.resolve("controller/lib/p0-v3-platform.jar")
            val acceptance = root.resolve("acceptance")
            val acceptanceBin = acceptance.resolve("bin/p0-v3-acceptance")
            PinnedBackupController.verifyDistribution(acceptance, inputs.acceptanceSha256, "p0-v3-acceptance", owner)

            verifyGraph(platformJar, inputs.graphResources)
            val suite = readSuite(root.resolve("suite"), inputs.suiteSha256, owner)
            return PortableReleaseDistribution(platformBin, platformJar, acceptanceBin, suite.products, suite.catalog,
                suite.definition, suite.original)
        }

        internal fun verifyGraph(platformJar: Path, selected: Map<String, String>) {
            // Read the JAR itself, not ambient classpath resources.
            JarFile(platformJar.toFile(), false).use { jar ->
                require(selected.keys.all { it.startsWith("fragments/v2/") || it.startsWith("fragments/v3/") })
                val nodes = jar.entries().asSequence().filter { it.name in selected }.groupBy { it.name }
                require(nodes.keys == selected.keys && nodes.values.all { it.size == 1 }) { "Missing or duplicate packaged graph resource" }
                for ((name, hash) in selected) {
                    val item = nodes.getValue(name).single()
                    require(!item.isDirectory && item.size in 1..4194304)
                    val bytes = jar.getInputStream(item).use { it.readNBytes(4194305) }
                    require(bytes.size.toLong() == item.size && ReleaseLocks.sha256(bytes) == hash) {
                        "Packaged graph bytes changed: $name"
                    }
                }
            }

        }

        internal data class Suite(val products: ActivationInput, val catalog: ActivationInput,
            val definition: ActivationInput, val original: ByteArray, val sources: Map<String, String>, val executables: Set<String>)

        internal fun readSuite(suite: Path, sha256: String, owner: Long): Suite {
            directory(suite, owner)
            val definition = ActivationInput(suite.resolve("preflight-definition-v2.json").toString(), sha256)
            val original = QualificationSuiteClosure.readPinnedDocument(definition)
            val text = original.decodeToString(throwOnInvalidSequence = true)
            val doc = Json.parseToJsonElement(text).jsonObject
            require(text == doc.toString() && doc.keys.toList() == listOf("inventorySha256", "manifestSha256",
                "runnerHashes", "requirementsSha256")) { "Noncanonical installed Acceptance preimage" }
            fun hash(key: String) = (doc[key] as? JsonPrimitive).let {
                require(it != null && it.isString && hex.matches(it.content)); it.content
            }
            hash("requirementsSha256")
            val products = ActivationInput(suite.resolve("inventory.json").toString(), hash("inventorySha256"))
            QualificationSuiteClosure.readPinnedDocument(products)
            val manifest = ActivationInput(suite.resolve("cases/manifest.json").toString(), hash("manifestSha256"))
            directory(suite.resolve("cases"), owner)
            val manifestBytes = QualificationSuiteClosure.readPinnedDocument(manifest)
            val hashes = QualificationCandidateIdentity.selectedDefinitionSources(manifestBytes, doc.getValue("runnerHashes").jsonObject)
            val declared = QualificationSuitePin(suite, definition, hashes)
            // Match Acceptance's stageSourceSuite: runners and non-null adapters are
            // launchers; runnerFiles are pinned dependencies, not implicitly executable.
            val executables = Json.parseToJsonElement(manifestBytes.decodeToString(throwOnInvalidSequence = true)).jsonObject
                .getValue("cases").jsonArray.flatMap { case ->
                    val row = case.jsonObject
                    listOfNotNull(row.getValue("runner"), row["adapter"]?.takeUnless { it == JsonNull })
                        .map(QualificationSuiteClosure::declaredSourceName)
                }.toSet()
            require(executables.isNotEmpty() && hashes.keys.containsAll(executables) && "cases/manifest.json" !in hashes) {
                "Packaged suite launchers must be pinned executable source files"
            }
            hashes.keys.forEach { name ->
                require(QualificationSuiteClosure.readPinnedSource(declared, name).isNotEmpty() &&
                    (name !in executables || Files.isExecutable(suite.resolve(name)))) { "Unusable packaged suite source: $name" }
            }
            return Suite(products, manifest, definition, original, hashes, executables)
        }
    }
}

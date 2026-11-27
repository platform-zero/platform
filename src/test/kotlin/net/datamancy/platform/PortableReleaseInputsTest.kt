package net.datamancy.platform

import com.sun.security.auth.module.UnixSystem
import java.io.ByteArrayOutputStream
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermissions
import java.security.MessageDigest
import java.util.Comparator
import java.util.Random
import java.util.zip.DeflaterOutputStream
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import kotlin.test.*

/** Disposable release bytes only: no native tools, keys, runtime store or receipts. */
internal object PortableReleaseFixture {
    private val json = Json { encodeDefaults = true }
    private fun sha(data: ByteArray) = ReleaseLocks.sha256(data)
    private fun digest(data: ByteArray) = "sha256:${sha(data)}"
    private fun permissions(path: Path, raw: String) = Files.setPosixFilePermissions(path, PosixFilePermissions.fromString(raw))
    private fun tar(vararg entries: Pair<String, ByteArray>): ByteArray = ByteArrayOutputStream().apply {
        for ((path, bytes) in entries) {
            val header = ByteArray(512)
            path.encodeToByteArray().copyInto(header)
            fun octal(at: Int, width: Int, value: Int) {
                value.toString(8).padStart(width - 1, '0').encodeToByteArray().copyInto(header, at)
            }
            octal(100, 8, 420); octal(108, 8, 0); octal(116, 8, 0)
            octal(124, 12, bytes.size); octal(136, 12, 0)
            "ustar".encodeToByteArray().copyInto(header, 257)
            "00".encodeToByteArray().copyInto(header, 263)
            header[156] = '0'.code.toByte()
            for (i in 148..155) header[i] = 32
            octal(148, 8, header.sumOf { it.toInt() and 255 })
            write(header); write(bytes); write(ByteArray((512 - (bytes.size % 512)) % 512))
        }
        write(ByteArray(1024))
    }.toByteArray()

    private fun oci(label: String): Pair<PortableReleaseImage, ByteArray> {
        val layer = tar("fixture.txt" to label.encodeToByteArray())
        val diff = digest(layer)
        val config = """{"os":"linux","architecture":"amd64","rootfs":{"type":"layers","diff_ids":["$diff"]}}""".encodeToByteArray()
        val id = digest(config)
        val manifest = """{"schemaVersion":2,"config":{"mediaType":"application/vnd.oci.image.config.v1+json","digest":"$id","size":${config.size}},"layers":[{"mediaType":"application/vnd.oci.image.layer.v1.tar","digest":"$diff","size":${layer.size}}]}""".encodeToByteArray()
        val md = digest(manifest)
        val index = """{"schemaVersion":2,"manifests":[{"mediaType":"application/vnd.oci.image.manifest.v1+json","digest":"$md","size":${manifest.size},"platform":{"architecture":"amd64","os":"linux"}}]}""".encodeToByteArray()
        val archive = tar("oci-layout" to """{"imageLayoutVersion":"1.0.0"}""".encodeToByteArray(), "index.json" to index,
            "blobs/sha256/${id.substringAfter(':')}" to config, "blobs/sha256/${md.substringAfter(':')}" to manifest,
            "blobs/sha256/${diff.substringAfter(':')}" to layer)
        return PortableReleaseImage(id, md, "localhost/$label@$md", listOf(diff), 1024L * 1048576L) to archive
    }

    private fun bundle(workflow: ByteArray): Pair<String, ByteArray> {
        fun hash(bytes: ByteArray) = MessageDigest.getInstance("SHA-1").digest(bytes)
        fun ByteArray.hex() = joinToString("") { "%02x".format(it) }
        val objects = mutableListOf<Pair<Int, ByteArray>>()
        fun add(type: Int, kind: String, raw: ByteArray): ByteArray {
            objects += type to raw
            return hash("$kind ${raw.size}\u0000".encodeToByteArray() + raw)
        }
        val blob = add(3, "blob", workflow)
        val files = add(2, "tree", "100644 install.yml\u0000".encodeToByteArray() + blob)
        val nested = add(2, "tree", "40000 workflows\u0000".encodeToByteArray() + files)
        val tree = add(2, "tree", "40000 .forgejo\u0000".encodeToByteArray() + nested)
        val commit = add(1, "commit", ("tree ${tree.hex()}\nauthor Fixture <fixture@example.invalid> 0 +0000\n" +
            "committer Fixture <fixture@example.invalid> 0 +0000\n\nOffline fixture\n").encodeToByteArray()).hex()
        val pack = ByteArrayOutputStream().apply {
            write("PACK".encodeToByteArray()); write(byteArrayOf(0, 0, 0, 2, 0, 0, 0, objects.size.toByte()))
            for ((type, raw) in objects) {
                var size = raw.size shr 4
                write((type shl 4) or (raw.size and 15) or (if (size > 0) 128 else 0))
                while (size != 0) {
                    val digit = size and 127; size = size shr 7
                    write(digit or (if (size != 0) 128 else 0))
                }
                DeflaterOutputStream(this).use { it.write(raw) }
            }
        }.toByteArray()
        return commit to ("# v2 git bundle\n$commit refs/heads/main\n\n".encodeToByteArray() + pack + hash(pack))
    }

    /** The combined fixture may select real graph product names. The six adapted identities
     * still come from the actual tiny fixture archives, never from unrelated inventory rows. */
    fun create(root: Path, graphInventory: AcquiredInventory? = null,
        graphResources: Map<String, String> = mapOf("fragments/v3/canonical/r10/index.yaml" to "4".repeat(64))): PortableReleaseManifest {
        Files.createDirectory(root); permissions(root, "rwx------")
        val artifacts = root.resolve("assets"); Files.createDirectory(artifacts); permissions(artifacts, "rwx------")
        val table = mutableMapOf<String, PortableReleaseArtifact>()
        fun put(role: String, raw: ByteArray, executable: Boolean = false, image: PortableReleaseImage? = null) {
            val relative = "assets/$role"
            Files.write(root.resolve(relative), raw)
            permissions(root.resolve(relative), if (executable) "r-x------" else "r--------")
            table[role] = PortableReleaseArtifact(relative, sha(raw), raw.size.toLong(), if (executable) "0500" else "0400", image)
        }
        val adapted = mutableListOf<AcquiredImage>()
        for (role in PortableReleaseInputs.roles.filter { it.endsWith("-image") || it.startsWith("adapted-") }.sorted()) {
            val (image, archive) = oci(role)
            put(role, archive, image = image)
            if (role.startsWith("adapted-")) adapted += AcquiredImage(role.removePrefix("adapted-"), "fixture",
                image.reference, image.reference, image.imageId.substringAfter(':'), listOf(image.reference), image.manifestDigest, "amd64", "linux")
        }
        val job = requireNotNull(table.getValue("ci-job-image").image)
        val noise = ByteArray(2048).also { Random(73).nextBytes(it) }.joinToString("") { "%02x".format(it) }
        val workflow = """name: isolated-fixture
            |on: workflow_dispatch
            |jobs:
            |  once:
            |    runs-on: p0v3-rootless-oci
            |    container: ${job.reference}
            |    steps:
            |      - run: printf fixture
            |# $noise
            |""".trimMargin().encodeToByteArray()
        put("ci-workflow", workflow)
        val (commit, archive) = bundle(workflow)
        put("ci-repository", archive)
        for (role in listOf("worklane", "ci-runner", "caddy-tool"))
            put(role, ("#!/never-execute-fixture\n# $role\n" + "x".repeat(1024)).encodeToByteArray(), executable = true)
        val standard = (listOf("openbao", "mastodon") + (1..57).map { "fixture-$it" }).map { role ->
            val md = digest("manifest $role".encodeToByteArray())
            val ref = "localhost/$role@$md"
            AcquiredImage(role, "fixture", ref, ref, sha(role.encodeToByteArray()), listOf(ref), md, "amd64", "linux")
        }
        val rows = if (graphInventory == null) adapted + standard else {
            val replacements = adapted.associateBy { it.product }
            require(graphInventory.images.size == 65 && graphInventory.images.map { it.product }.toSet().containsAll(replacements.keys))
            graphInventory.images.map { replacements[it.product] ?: it }
        }
        put("inventory", json.encodeToString(AcquiredInventory(1, "unit-fixture-source-only", rows)).encodeToByteArray())
        put("mastodon-rendered-lua", json.encodeToString(PortableMastodonLua(
            imageManifestSha256 = rows.single { it.product == "mastodon" }.selectedManifestDigest.substringAfter(':'),
            versions = listOf("mastodon-4.7.4", "sidekiq-8.1.6", "sidekiq-unique-jobs-8.1.0", "sidekiq-scheduler-6.0.2"),
            renderedSha256 = (1..13).associate { it.toString(16).padStart(40, '0') to sha("fixture-lua-$it".encodeToByteArray()) }
        )).encodeToByteArray())
        return PortableReleaseManifest(controllerSha256 = "1".repeat(64), acceptanceSha256 = "2".repeat(64),
            suiteSha256 = "3".repeat(64), graphResources = graphResources,
            artifacts = table.toMap(), ci = PortableReleaseCi("fixture/local-reviewed", commit)).also { manifest(root, it) }
    }

    fun manifest(root: Path, doc: PortableReleaseManifest, bytes: ByteArray = PortableReleaseInputs.manifestBytes(doc)): String {
        val path = root.resolve("portable-release.json")
        if (Files.exists(path)) Files.delete(path) // Disposable test fixture only.
        Files.write(path, bytes); permissions(path, "r--------")
        return sha(bytes)
    }
}

class PortableReleaseInputsTest {
    private fun fixture(block: (Path, Path, PortableReleaseManifest) -> Unit) {
        val scratch = Files.createTempDirectory("pr-")
        val release = scratch.resolve("r")
        try {
            block(scratch, release, PortableReleaseFixture.create(release))
        } finally {
            Files.walk(scratch).use { paths -> paths.sorted(Comparator.reverseOrder()).forEach(Files::delete) }
        }
    }

    private fun context(scratch: Path, release: Path, manifestSha: String, generation: String = "q-111111111111",
        site: String = "atlas", domain: String = "atlas.internal"): PortableInstallContext {
        val policy = PortableSitePolicy(siteId = site, profile = PortableInstallContract.PROFILE, privateDomain = domain)
        val identity = UnixSystem()
        val bootstrap = PortableHostBootstrap(siteId = site, sitePolicySha256 = PortableInstallContract.policySha256(policy),
            releaseManifestSha256 = manifestSha, ownerUid = identity.uid, ownerGid = identity.gid,
            dataRoot = scratch.resolve("$site-d").toString(), runtimeRoot = scratch.resolve("$site-u").toString(),
            releaseRoot = release.toString(), tools = mapOf(
                "podman" to PortablePathDigest(scratch.resolve("podman").toString(), "d".repeat(64)),
                "python3" to PortablePathDigest(scratch.resolve("python3").toString(), "e".repeat(64))))
        return PortableInstallContract.detached(PortableInstallContract.policyBytes(policy),
            PortableInstallContract.canonical(Json { encodeDefaults = true }.encodeToJsonElement(PortableHostBootstrap.serializer(), bootstrap)),
            generation, scratch)
    }

    @Test fun portableReadersAndProducersSelectIdenticalReleaseForTwoRunsAndDifferentSite() = fixture { scratch, release, doc ->
        val manifest = PortableReleaseFixture.manifest(release, doc)
        val first = context(scratch, release, manifest)
        val second = context(scratch, release, manifest, "q-222222222222")
        val other = context(scratch, release, manifest, second.generation, "boreal", "boreal.internal")
        val inputs = PortableReleaseInputs.open(first)
        assertEquals(first.candidateSha256, second.candidateSha256)
        assertNotEquals(first.candidateSha256, other.candidateSha256)
        val a = PortableReleaseInputProducer.forgejoCi(first, inputs)
        val b = PortableReleaseInputProducer.forgejoCi(second, inputs)
        val c = PortableReleaseInputProducer.forgejoCi(other, inputs)
        assertEquals(a.workflow, b.workflow)
        assertEquals(a.jobArchive, c.jobArchive)
        assertNotEquals(a.registrationToken.path, b.registrationToken.path)
        assertNotEquals(b.registrationToken.path, c.registrationToken.path)
        assertEquals("forgejo.boreal.internal", c.portableRun?.forgejoHost)
        assertNotEquals(b.portableRun?.unitPrefix, c.portableRun?.unitPrefix)
        assertEquals(first.generationRoot.resolve("ci/fresh-registration.token").toString(), a.registrationToken.path)
        assertFalse(Files.exists(first.dataRoot)); assertFalse(Files.exists(first.runRoot))
        assertEquals(doc.artifacts.getValue("inventory").sha256, ReleaseLocks.sha256(inputs.inventoryBytes))
        assertEquals(6, inputs.adaptedImages().size)
        assertEquals(13, inputs.mastodonLua().renderedSha256.size)
        val managed = PortableReleaseInputProducer.managed(first, inputs)
        val tool = PortableReleaseInputProducer.caddyTool(first, inputs)
        assertTrue(listOf(managed.worklane, managed.image.archive, tool, a.workflow, a.runnerBinary,
            requireNotNull(a.trustedRepositoryBundle)).all { Path.of(it.path).startsWith(release) })
        ForgejoCiNativeSourceAdmission.checkPortable(first, inputs, a)
        for ((context, plan) in listOf(first to a, second to b, other to c)) {
            val run = requireNotNull(plan.portableRun)
            val preview = ForgejoCiSourcePlan.previewPortable(context, inputs, plan)
            val unit = preview.getValue("unit-${run.unitPrefix}-transport.container")
            assertContains(unit, "NetworkAlias=forgejo.${context.policy.privateDomain}")
            assertContains(preview.getValue("unit-${run.unitPrefix}-guard.service"), "ExecStart=${scratch.resolve("python3")} ")
            assertContains(preview.getValue("unit-${run.unitPrefix}-runner.container"), "Volume=${run.guardSocket}:")
            assertContains(preview.getValue("runner-config.yaml"), "${run.accountRoot}/.runner")
            assertEquals(ForgejoCiGraphUpstreamPending(context.generation, run.forgejoHost, "ingress-control"),
                Json.decodeFromString<ForgejoCiGraphUpstreamPending>(preview.getValue("transport-upstream.pending.json")))
            assertTrue(preview.values.none { old -> listOf("datamancy.net", "/home/webservices", ".coord", "/usr/bin/python3").any(old::contains) })
        }
        assertFails { ForgejoCiNativeUnits.render(a) }
        assertFails { ForgejoCiNativeSourceAdmission.checkPortable(first, inputs, b) }
        assertFails { ForgejoCiSourcePlan.previewPortable(first, inputs, b) }
        assertFails { ForgejoCiNativeSourceAdmission.checkProspective(a) } // Stops before any native admission.
        assertFails { ForgejoCiSourcePlan.prepare(first.generationRoot, a) } // Not authorized by source evidence.
        assertFails { inputs.artifact("unselected") }
    }

    @Test fun selectedReaderPinsMetadataWithoutHashingUnconsumedExports() = fixture { scratch, release, doc ->
        val ctx = context(scratch, release, PortableReleaseFixture.manifest(release, doc))
        val pristine = PortableReleaseInputs.open(ctx)
        val role = "ci-job-image"
        val archive = release.resolve(doc.artifacts.getValue(role).path)
        fun replaceReadOnly(path: Path, bytes: ByteArray) {
            Files.delete(path)
            Files.write(path, bytes)
            Files.setPosixFilePermissions(path, PosixFilePermissions.fromString("r--------"))
        }
        // Keep valid path, file mode and exact length: only streaming the unused archive
        // would detect the mutation. Item access and full verification must still reject it.
        replaceReadOnly(archive, Files.readAllBytes(archive).also { it[it.lastIndex] = 1 })
        val selected = PortableReleaseInputs.openSelected(ctx)
        assertEquals(pristine.inventorySha256, selected.inventorySha256)
        assertEquals(pristine.artifact("worklane"), selected.artifact("worklane"))
        assertEquals(pristine.image("worklane-image"), selected.image("worklane-image"))
        assertFails { selected.artifact(role) }
        assertFails { selected.image(role) }
        assertFails { PortableReleaseInputs.open(ctx) }
        assertFails { PortableReleaseInputs.verifyBytes(release, UnixSystem().uid, PortableReleaseInputs.manifestBytes(doc)) }

        val inventory = release.resolve(doc.artifacts.getValue("inventory").path)
        replaceReadOnly(inventory, Files.readAllBytes(inventory).also { it[it.lastIndex] = 32 })
        assertFails { PortableReleaseInputs.openSelected(ctx) }
    }

    @Test fun managedSelectionReopensExactPackageAndBrokerScopeWithoutReadingCustody() = fixture { scratch, release, doc ->
        val ctx = context(scratch, release, PortableReleaseFixture.manifest(release, doc))
        val inputs = PortableReleaseInputs.open(ctx)
        val selected = PortableReleaseInputProducer.managed(ctx, inputs)
        fun pin(path: Path) = ActivationInput(path.toString(), "a".repeat(64))
        val source = ctx.sourceRoot.resolve("managed")
        val root = ctx.generationRoot.resolve("managed")
        val lanes = ManagedLaneKind.entries.map { kind ->
            ManagedLaneSpec(kind, "11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222",
                "fixture-session", "home", "home/workspace", if (kind == ManagedLaneKind.WORKLANE) 512 else 0,
                if (kind == ManagedLaneKind.WORKLANE) 1024 else 0)
        }
        val host = ManagedBrokerHostBinding(pin(source.resolve("agent.secret")), pin(source.resolve("reader.secret")),
            pin(ctx.custodyRoot.resolve("pi-subscription/script-v3.result.json")), graphOwnedLatePublicTrust = true,
            authenticationMode = "pi-openai-oauth-v2", portable = ctx.binding)
        val plan = ManagedLanePlan(ctx.generation, lanes, ManagedLaneHostBinding(selected.worklane, selected.podman,
            pin(root.resolve("inputs/target-lane.toml")), pin(root.resolve("control/storage.conf")),
            ManagedBrokerServiceBinding(inputs.controllerSha256, "b".repeat(64), pin(root.resolve("inputs/broker.json"))),
            host, selected.image))
        FreshManagedNativeSelection.requireProspectiveSelectedPlan(plan, ctx, inputs)
        assertFalse(Files.exists(ctx.dataRoot))
        assertFails { FreshManagedNativeSelection.requireProspectiveSelectedPlan(plan.copy(native = plan.native.copy(brokerHost = null)), ctx, inputs) }
        assertFails { FreshManagedNativeSelection.requireProspectiveSelectedPlan(plan.copy(native = plan.native.copy(
            imageArchive = selected.image.copy(archive = selected.image.archive.copy(sha256 = "b".repeat(64))))), ctx, inputs) }
        val other = context(scratch, release, ctx.bootstrap.releaseManifestSha256, site = "boreal", domain = "boreal.internal")
        assertFails { FreshManagedNativeSelection.requireProspectiveSelectedPlan(plan, other, inputs) }
        Unit
    }

    @Test fun releaseCannotUseMissingOrMutatedOrAliasedInputs() = fixture { scratch, release, doc ->
        val ctx = context(scratch, release, PortableReleaseFixture.manifest(release, doc))
        val pin = PortableReleaseInputs.open(ctx)
        val tool = Path.of(pin.artifact("caddy-tool").path)
        val original = Files.readAllBytes(tool)
        Files.delete(tool)
        assertFails { PortableReleaseInputs.open(ctx) }
        Files.write(tool, original + 9.toByte())
        Files.setPosixFilePermissions(tool, PosixFilePermissions.fromString("r-x------"))
        assertFails { pin.artifact("caddy-tool") }
        Files.delete(tool)
        val foreign = scratch.resolve("foreign")
        Files.write(foreign, original)
        Files.setPosixFilePermissions(foreign, PosixFilePermissions.fromString("r-x------"))
        Files.createSymbolicLink(tool, foreign)
        assertFails { PortableReleaseInputs.open(ctx) }
        Files.delete(tool)
        Files.createLink(tool, foreign)
        assertFails { PortableReleaseInputs.open(ctx) }
        Files.delete(tool)
        Files.write(tool, original)
        assertFails { PortableReleaseInputs.open(ctx) } // Not executable/immutable.
    }

    @Test fun releaseCannotSubstituteIdentityCommitManifestOrActivationContext() = fixture { scratch, release, doc ->
        fun open(d: PortableReleaseManifest, encoded: ByteArray = PortableReleaseInputs.manifestBytes(d)): PortableReleaseInputs {
            val sha = PortableReleaseFixture.manifest(release, d, encoded)
            return PortableReleaseInputs.open(context(scratch, release, sha))
        }
        assertFails { open(doc, " ".encodeToByteArray() + PortableReleaseInputs.manifestBytes(doc)) }
        assertFails { PortableReleaseInputs.open(context(scratch, release, "f".repeat(64))) }
        val role = "adapted-mailserver-adapted"
        val asset = doc.artifacts.getValue(role)
        assertFails { open(doc.copy(artifacts = doc.artifacts + (role to asset.copy(path = "../foreign")))) }
        assertFails { open(doc.copy(artifacts = doc.artifacts - role)) }
        assertFails { open(doc.copy(artifacts = doc.artifacts + (role to asset.copy(image =
            requireNotNull(asset.image).copy(imageId = "sha256:${asset.sha256}"))))) }
        val wrongCommit = open(doc.copy(ci = doc.ci.copy(trustedCommit = "0".repeat(40))))
        assertFails { wrongCommit.repository() }
        val worklane = doc.artifacts.getValue("worklane-image")
        val forged = open(doc.copy(artifacts = doc.artifacts + ("worklane-image" to worklane.copy(image =
            requireNotNull(worklane.image).copy(layerDiffIds = listOf("sha256:${"b".repeat(64)}"))))))
        assertFails { forged.image("worklane-image") }
        val correct = open(doc)
        assertFails { PortableReleaseInputProducer.managed(context(scratch, release, "c".repeat(64)), correct) }
        Unit
    }
}

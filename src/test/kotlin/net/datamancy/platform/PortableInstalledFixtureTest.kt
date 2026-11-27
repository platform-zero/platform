package net.datamancy.platform

import com.sun.security.auth.module.UnixSystem
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermissions
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.util.UUID
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.encodeToJsonElement
import kotlin.test.*

/** Prepare isolated synthetic policy/assembly input for the installed-package gate.
 * No privileged runtime, artifact import, Caddy tool, host trust or native checkout. */
class PortableInstalledFixtureTest {
    private val json = PortableInstallContract.json
    private val dirMode = PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------"))
    private val identity = UnixSystem()
    private fun dir(path: Path) = Files.createDirectory(path,dirMode)
    private fun pin(path: Path, bytes: ByteArray): ActivationInput =
        ActivationInput(path.toString(),ReleaseLocks.sha256(bytes))
    private fun syntheticInventory(): AcquiredInventory {
        val selection = PackagedGraphFragment.pendingV3R10().first
        val products = (FragmentRecipes.fragments(5) + selection.fragments.drop(2).map {
            PackagedGraphFragment.loadPendingV3(it.id,it.revision,10)
        }).flatMap { it.definition.artifacts }.toSortedSet() + "kopia"
        val graphProducts = products - NativeBaoCandidate.LEGACY_ARTIFACT
        // The release inventory includes images outside the running graph. Keep these extra rows
        // unambiguously synthetic; the graph and adapted archive roles still use their real names.
        val closure = graphProducts + (1..(65 - graphProducts.size)).map { "synthetic-reserve-$it" }
        return NativeBaoCandidate.inventory(AcquiredInventory(1,"detached-test-only",closure.map { role ->
            val digest = ReleaseLocks.sha256(role.encodeToByteArray())
            val image = "localhost/$role@sha256:$digest"
            AcquiredImage(role,"detached-test-only",image,image,digest,listOf(image),"sha256:$digest","amd64","linux")
        })).also { assertEquals(65,it.images.size) }
    }
    private fun managed(context: PortableInstallContext, release: PortableReleaseInputs, subjects: FreshIdentityBootstrap) {
        val generation = context.generation
        val root = dir(context.sourceRoot.resolve("managed"))
        val managed = context.generationRoot.resolve("managed")
        val laneId = UUID.randomUUID().toString()
        val agent = UUID.randomUUID().toString()
        val reader = UUID.randomUUID().toString()
        val lanes = ManagedLaneKind.entries.map { kind -> ManagedLaneSpec(kind,laneId,agent,"p0v3-managed",
            "home","home/workspace",if (kind == ManagedLaneKind.WORKLANE) 4096 else 0,
            if (kind == ManagedLaneKind.WORKLANE) 16384 else 0) }
        val native = PortableReleaseInputProducer.managed(context,release)
        val broker = ManagedBrokerConfiguration(generation,laneId,"p0v3-managed",agent,PortablePrivateRoutes.from(context).issuer)
        val control = managed.resolve("control")
        val home = control.resolve("data/containers/storage")
        val manifest = """schema_version = 5
id = "$laneId"
name = "p0v3-managed"
container_name = "worklane-p0v3-managed-$laneId"
session_name = "p0v3-managed"
container_home = "/home/dev"
profile_name = "v3"
created_at = "2026-11-25T00:00:00Z"
image_digest = "${native.image.expectedImageId}"
[profile]
image = "${native.image.expectedImageId}"
agent = "pi"
terminal_backend = "tuios-v3"
embedded_containerfile = false
network = "none"
runtime = "systemd"
mount_codex_credentials = false
mount_gh_credentials = false
[[profile.mounts]]
source = "${control.resolve("run/broker.sock")}"
target = "/run/worklane-pi/broker.sock"
read_only = true
""".encodeToByteArray()
        val storage = """[storage]
driver = "vfs"
graphroot = "$home"
runroot = "${control.resolve("run/containers")}"
rootless_storage_path = "$home"
""".encodeToByteArray()
        val brokerBytes = json.encodeToString(broker).encodeToByteArray()
        fun secret(name: String, value: String): ActivationInput {
            val path = root.resolve(name)
            val bytes = (value + "\n").encodeToByteArray()
            ReleasePrivateFiles.save(path,bytes)
            return pin(path,bytes)
        }
        val host = ManagedBrokerHostBinding(secret("agent.secret","a".repeat(64)),secret("reader.secret","b".repeat(64)),
            ActivationInput(context.custodyRoot.resolve("pi-subscription/script-v3.result.json").toString(),"d".repeat(64)),
            graphOwnedLatePublicTrust = true, authenticationMode = "pi-openai-oauth-v2",portable = context.binding)
        val plan = ManagedLanePlan(generation,lanes,ManagedLaneHostBinding(native.worklane,native.podman,
            pin(managed.resolve("inputs/target-lane.toml"),manifest),pin(control.resolve("storage.conf"),storage),
            ManagedBrokerServiceBinding(release.controllerSha256,"e".repeat(64),pin(managed.resolve("inputs/broker.json"),brokerBytes)),
            host,native.image),readerSubject = reader, ownerSubject = subjects.ownerUuid)
        listOf("source-target-lane.toml" to manifest,"source-storage.conf" to storage,"source-broker.json" to brokerBytes).forEach { (name,bytes) ->
            ReleasePrivateFiles.save(root.resolve(name),bytes)
        }
        ReleasePrivateFiles.save(PortableInstallSource.managedPlanPath(context),json.encodeToString(plan).encodeToByteArray())
    }
    private fun assertPairedOfficeIdentity(context: PortableInstallContext) {
        val routes = PortablePrivateRoutes.from(context)
        val files = routes.host("files")
        val office = routes.host("office")
        val generated = OfficeRuntime.renderDetachedPair(context,"a".repeat(64),"b".repeat(64),"c".repeat(64),
            PrivateWebPki.generate("mariadb").getValue("ca.pem"),mapOf(
                "files" to PrivateWebPki.generate("seafile-files",listOf("seafile-files",files)),
                "office" to PrivateWebPki.generate("onlyoffice-front",listOf("onlyoffice-front",office))))
        val paired = generated.seafile + generated.onlyoffice
        assertContains(paired.getValue("seafile-app.env"),"SEAFILE_SERVER_HOSTNAME=$files\n")
        val seahub = paired.getValue("seafile-seahub-settings.py")
        assertContains(seahub,"CSRF_TRUSTED_ORIGINS=['https://$files']")
        assertContains(seahub,"https://$office/web-apps/")
        assertContains(seahub,"VERIFY_ONLYOFFICE_CERTIFICATE=True")
        assertContains(paired.getValue("seafile-office-callback-guard.py"),"('onlyoffice-front:8443','$office')")
        assertContains(paired.getValue("onlyoffice-office.json"),"\"address\":\"$files\"")
        fun dnsNames(input: String): Set<String> {
            val leaf = CertificateFactory.getInstance("X.509").generateCertificate(
                paired.getValue(input).byteInputStream()) as X509Certificate
            return leaf.subjectAlternativeNames.filter { it[0] == 2 }.map { it[1] as String }.toSet()
        }
        assertEquals(setOf("seafile-files",files),dnsNames("seafile-web.pem"))
        assertEquals(setOf("onlyoffice-front",office),dnsNames("onlyoffice-office-web.pem"))
    }
    private fun exerciseMemberWriteAheadOnIndependentFixture(context: PortableInstallContext, inputs: PortableReleaseInputs) {
        val fixture = context.copy(generation = "q-feedfeedfeed")
        val spec = CanonicalSharedYamlGraph.pendingPrincipalBaoSpec(inputs.inventory,fixture.member,
            controllerSha256 = inputs.controllerSha256,controllerUid = fixture.bootstrap.ownerUid.toInt(),
            controllerGid = fixture.bootstrap.ownerGid.toInt(),portable = fixture)
        // Plain markers, never a sealed generation or native-ready credentials/config.
        val markers = PrivateDeployment.inputNames(spec).associateWith { "detached-source-namespace-marker:$it\n" }
        assertFails { RuntimePreparation.preparePortable(spec,context) { error("foreign selection must fail before supplier") } }
        val path = RuntimePreparation.preparePortable(spec,fixture) { markers }
        assertEquals(spec,PrivateDeployment.read(path))
        assertTrue(markers.all { (name,expected) -> Files.readString(fixture.memberRoot.resolve(name)) == expected })
        assertFails { RuntimePreparation.preparePortable(spec,fixture) { error("replay must not use supplier") } }
        assertFalse(Files.exists(fixture.generationRoot))
    }
    @Test fun prepareThreeRunDeckAndExerciseOrdinaryReaderWhenSelected() {
        val raw = System.getenv("P0V3_PORTABLE_OFFLINE_FIXTURE") ?: return // Other focused suites do not create persistent decks.
        val fixture = Path.of(raw)
        ReleasePrivateFiles.directory(fixture)
        require(Files.list(fixture).use { it.count() } == 0L)
        val synthetic = syntheticInventory()
        val resources = requireNotNull(CanonicalSharedYamlGraph.pendingPrincipalBaoSpec(synthetic,"q-0123456789ab-v2").fragmentBinding).resources
        val pins = ("P0V3_FIXTURE_CONTROLLER" to "P0V3_FIXTURE_ACCEPTANCE").let { (a,b) ->
            listOf(a,b,"P0V3_FIXTURE_SUITE").map { name -> requireNotNull(System.getenv(name)).also {
                require(PortableInstallContract.digest.matches(it))
            } }
        }
        var candidate: String? = null
        for ((site,ids) in listOf("cedar" to listOf("q-0123456789ab","q-abcdef012345"),"birch" to listOf("q-0123456789ab"))) {
            val root = dir(fixture.resolve(site.take(1)))
            val release = root.resolve("r")
            val data = dir(root.resolve("d"))
            val run = dir(root.resolve("u"))
            dir(data.resolve("sources")); dir(data.resolve("releases")); dir(data.resolve("members")); dir(data.resolve("custody"))
            val toolRoot = dir(root.resolve("tools"))
            val policy = PortableSitePolicy(siteId = site,profile = PortableInstallContract.PROFILE,privateDomain = "$site.example.test")
            val doc = PortableReleaseFixture.create(release,synthetic,resources).copy(controllerSha256 = pins[0],
                acceptanceSha256 = pins[1],suiteSha256 = pins[2])
            val manifestSha = PortableReleaseFixture.manifest(release,doc)
            // Only literal inert pins used by rendering; no tool at these fixture paths can execute.
            val tools = listOf("java","podman","sudo","systemctl","setpriv","quadlet-generator","python3").associateWith { role ->
                PortablePathDigest((if (role == "java") toolRoot.resolve("jdk/bin/java") else toolRoot.resolve(role)).toString(),"c".repeat(64))
            } + ("platform-controller" to PortablePathDigest(release.resolve("controller/bin/p0-v3-platform").toString(),"c".repeat(64)))
            val boot = PortableHostBootstrap(siteId = site,sitePolicySha256 = PortableInstallContract.policySha256(policy),
                releaseManifestSha256 = manifestSha,ownerUid = identity.uid,ownerGid = identity.gid,dataRoot = data.toString(),
                runtimeRoot = run.toString(),releaseRoot = release.toString(),tools = tools)
            ReleasePrivateFiles.save(root.resolve("policy.json"),PortableInstallContract.policyBytes(policy))
            ReleasePrivateFiles.save(root.resolve("bootstrap.json"),PortableInstallContract.canonical(json.encodeToJsonElement(boot)))
            for (id in ids) {
                val context = PortableInstallOfflineGate.detached(root,id)
                val values = FreshIdentityBootstrap(ownerUuid = UUID.randomUUID().toString(),outsiderUuid = UUID.randomUUID().toString(),
                    appNonMemberUuid = UUID.randomUUID().toString())
                PortableInstallSource.issueSubjects(context,values)
                GenerationFreshPlankaGrant.issuePortable(context)
                val inputs = PortableReleaseInputs.open(context)
                managed(context,inputs,values)
                PortableReleaseInputProducer.issueForgejoCi(context,inputs)
                PortableInstallOfflineGate.issueAcceptanceSource(context,inputs)
                PortableInstallSource.compose(context)
                dir(context.runRoot.resolve(context.member))
                val report = PortableInstallOfflineGate.inspect(context)
                assertEquals(78,report.daemons); assertEquals(54,report.initializers)
                assertTrue(report.routes.any { it.host == "auth.$site.example.test" })
                if (id == ids.first()) {
                    assertPairedOfficeIdentity(context)
                    exerciseMemberWriteAheadOnIndependentFixture(context,inputs)
                }
                if (site == "cedar") {
                    candidate?.let { assertEquals(it,report.binding.candidateSha256) }
                    candidate = report.binding.candidateSha256
                } else assertNotEquals(candidate,report.binding.candidateSha256)
                // Create metadata-only evidence parent after prospective render; no sealed generation is fabricated.
                dir(context.generationRoot); dir(context.generationRoot.resolve("qualification-evidence"))
            }
        }
    }
}

package net.datamancy.platform

import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermissions
import com.sun.security.auth.module.UnixSystem
import kotlinx.serialization.json.Json
import org.junit.jupiter.api.io.TempDir
import kotlin.test.*

class PortableHostRuntimeTest {
    @TempDir lateinit var scratch: Path
    private val generation = "q-123456abcdef"
    private val json = Json { encodeDefaults = true }

    private fun host(site: String, uid: Long = 1850, gid: Long = 1851, fixture: Path = scratch): PortableHostRuntime {
        val policy = PortableSitePolicy(siteId = site, profile = PortableInstallContract.PROFILE, privateDomain = "$site.test")
        val home = fixture.resolve(site)
        val release = home.resolve("distribution")
        val tools = mapOf("java" to home.resolve("java/bin/java"), "podman" to home.resolve("tools/podman"),
            "platform-controller" to release.resolve("controller/bin/p0-v3-platform"),
            "setpriv" to home.resolve("tools/setpriv"))
        val boot = PortableHostBootstrap(siteId = site,
            sitePolicySha256 = PortableInstallContract.policySha256(policy), releaseManifestSha256 = "a".repeat(64),
            ownerUid = uid, ownerGid = gid, dataRoot = home.resolve("state").toString(),
            runtimeRoot = home.resolve("run").toString(), releaseRoot = release.toString(),
            tools = tools.mapValues { (_, path) -> PortablePathDigest(path.toString(), "b".repeat(64)) })
        return PortableHostRuntime.from(PortableInstallContract.detached(PortableInstallContract.policyBytes(policy),
            PortableInstallContract.canonical(json.encodeToJsonElement(PortableHostBootstrap.serializer(), boot)),
            generation, fixture))
    }

    @Test fun `actual quadlet renderer and effective audit share exact site store and owner`() {
        val west = host("west")
        val east = host("east", 2331, 2504)
        val legacy = FragmentAssemblyFixture.plan().specs.single()
        fun projected(host: PortableHostRuntime) = legacy.copy(name = host.member,
            fragmentBinding = legacy.fragmentBinding!!.copy(recipe = NativeBaoPrincipalCandidate.RECIPE,
                portable = host.context.binding, controllerUid = host.ownerUid.toInt(), controllerGid = host.ownerGid.toInt()))
        val spec = projected(west)
        val p = spec.processes.single { it.id == "forgejo" }
        val bundle = RuntimeQuadlets.render(spec, west)
        val unit = west.unitName(p.id)
        val source = bundle.files.getValue("$unit.container")
        val dropIn = bundle.files.getValue("$unit.service.d/50-p0-lifecycle.conf")
        assertNotEquals(unit, east.unitName(p.id))
        assertTrue(RuntimeQuadlets.render(projected(east), east).files.keys.none { it in bundle.files })
        assertContains(source, "GlobalArgs=${spec.store.globals(west).joinToString(" ")}")
        assertContains(source, "Environment=JAVA_HOME=${west.javaHome}")
        assertContains(source, west.memberRoot.toString())
        assertContains(dropIn, "--reuid=1850 --regid=1851")
        assertContains(dropIn, "unit-run-portable west $generation ${spec.name} ${p.id}")
        assertFalse((source + dropIn).contains("/mnt/media/p0-v3"))
        assertFails { RuntimeQuadlets.render(spec) }
        assertFails { RuntimeQuadlets.render(spec, east) }
        assertFails { RuntimeQuadlets.render(spec.copy(fragmentBinding = spec.fragmentBinding!!.copy(controllerUid = 2504)), west) }
        val start = "${west.pinnedTool("podman").path} ${spec.store.globals(west).joinToString(" ")} " +
            "run --name p0v3-live-${spec.name}-${p.id} --replace --rm --pull never --read-only " +
            "--security-opt=no-new-privileges --user ${p.userId}:${p.groupId} --replace=false --rm=false " +
            "--memory=${p.memoryMiB}m --pids-limit=512 ${p.image} web"
        val effective = buildString {
            append("LoadState=loaded\nFragmentPath=/run/systemd/generator/$unit.service\n")
            append("SourcePath=${west.quadletDestination("$unit.container")}\n")
            append("DropInPaths=${west.quadletDestination("$unit.service.d/50-p0-lifecycle.conf")}\n")
            append("Type=notify\nRestart=no\nUser=\nDelegate=yes\nDelegateSubgroup=p0v3-supervisor\nDelegateControllers=memory pids\n")
            dropIn.lineSequence().filter { it.startsWith("Exec") && it.substringAfter('=').isNotEmpty() }.forEach { line ->
                val value = line.substringAfter('=')
                append("${line.substringBefore('=')}={ path=${west.pinnedTool("setpriv").path} ; argv[]=${value.removePrefix("-")} ; ")
                append("ignore_errors=${if (value.startsWith('-')) "yes" else "no"} ; start_time=[n/a] ; stop_time=[n/a] ; pid=0 ; code=(null) ; status=0/0 }\n")
            }
        }
        val command = RuntimeQuadletGeneratedStart.parse(spec, p, start, west)
        fun audit(show: String, argv: List<String>) = RuntimeQuadletEffectiveAudit.audit(spec, bundle, p,
            source.encodeToByteArray(), dropIn.encodeToByteArray(), show, argv, west)
        assertEquals(64, audit(effective, command).length)
        assertFails { audit(effective.replace("unit-run-portable west", "unit-run-portable east"), command) }
        assertFails { audit(effective, command.toMutableList().apply { add(2, "--root=${east.canonicalGraphRoot}") }) }
        assertFails { audit(effective, command.map { it.replace(west.canonicalModule.toString(), east.canonicalModule.toString()) }) }
    }

    @Test fun `root destinations are derived fixed and exclusive copy guards owner and symlinks`() {
        val west = host("west")
        val unit = west.unitName("db")
        assertEquals(Path.of("/etc/containers/systemd/p0-v3/$unit.container"), west.quadletDestination("$unit.container"))
        for (path in listOf("../$unit.container", "$unit.service", "${host("east").unitName("db")}.container",
            "$unit.service.d/other.conf", "/tmp/$unit.container")) assertFails { west.quadletDestination(path) }
        assertFails { west.requireDestination("$unit.container", scratch.resolve("$unit.container")) }
        val out = scratch.resolve("only/new.conf")
        val uid = UnixSystem().uid
        assertFails { RuntimeQuadletRootCopy.createExclusive(out, byteArrayOf(1), scratch, uid + 1) }
        RuntimeQuadletRootCopy.createExclusive(out, byteArrayOf(1), scratch, uid)
        assertFails { RuntimeQuadletRootCopy.createExclusive(out, byteArrayOf(2), scratch, uid) }
        assertContentEquals(byteArrayOf(1), Files.readAllBytes(out))
        Files.createSymbolicLink(scratch.resolve("alias"), out.parent)
        assertFails { RuntimeQuadletRootCopy.createExclusive(scratch.resolve("alias/foreign.conf"), byteArrayOf(2), scratch, uid) }
    }

    @Test fun `portable store bytes and empty registry have no historical roster`() {
        val owner = UnixSystem()
        val west = host("west", owner.uid, owner.gid)
        assertFalse(west.canonicalGraphRoot.startsWith(west.context.dataRoot))
        assertFalse(west.canonicalRunRoot.startsWith(west.context.runRoot))
        assertEquals(ReleaseLocks.sha256(west.configuration.encodeToByteArray()) + "\n", west.ready)
        assertContains(west.configuration, "static_dir = \"${west.canonicalGraphRoot.resolve("libpod")}\"")
        assertFails { RuntimeStore.LEGACY.globals(west) }
        assertFails { RuntimeStore.CANONICAL_V2.verifyConfiguration(west) }
        val base = west.context.generationBase
        val mode = PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------"))
        Files.createDirectories(base, mode)
        assertEquals(emptyList(), GenerationCapacityRegistry.portableGenerations(base, west))
        Files.createDirectory(base.resolve(generation), mode)
        assertEquals(listOf(base.resolve(generation)), GenerationCapacityRegistry.portableGenerations(base, west))
        assertFails { GenerationCapacityRegistry.portableGenerations(base, host("west", owner.uid + 1, owner.gid)) }
        Files.createSymbolicLink(base.resolve("q-cccccccccccc"), base.resolve(generation))
        assertFails { GenerationCapacityRegistry.portableGenerations(base, west) }
        Files.delete(base.resolve("q-cccccccccccc"))
        Files.createDirectory(base.resolve("qualification-client-builds"), mode)
        assertFails { GenerationCapacityRegistry.portableGenerations(base, west) }
    }

    @Test fun `actual managed broker unit is site qualified with bounded local socket`() {
        val west = host("west", fixture = Path.of("/detached"))
        val east = host("east", fixture = Path.of("/detached"))
        val digest = "c".repeat(64)
        val unit = ManagedLaneBrokerService.portableUnit(west, digest)
        assertNotEquals(unit.name, ManagedLaneBrokerService.portableUnit(east, digest).name)
        assertEquals(west.generationRoot.resolve("managed/control/run/broker.sock"), unit.socket)
        assertContains(unit.text, "ExecStart=${west.controllerPath()} managed-broker-serve-portable west $generation $digest")
        assertContains(unit.text, "Environment=JAVA_HOME=${west.javaHome}")
        assertFalse(unit.text.contains("/home/gerald") || unit.text.contains("/mnt/media/p0-v3"))
        assertFails { ManagedLaneBrokerService.portableUnit(west, "not-a-pin") }
        assertFails { ManagedLaneBrokerService.portableUnit(host("west", fixture = Path.of("/" + "x".repeat(108))), digest) }
    }

    @Test fun `qualification image USER and kernel host owner are distinct`() {
        assertEquals(listOf("--uidmap", "0:0:1", "--uidmap", "1000:1850:1", "--gidmap", "0:0:1", "--gidmap", "1000:1851:1"),
            QualificationClientUidMapping.launchMapping(1850, 1851))
        assertEquals(1850L, QualificationClientUidMapping.hostId("0 0 1\n1000 1850 1\n", 1000))
        QualificationClientUidMapping.credentials("Uid: 1850 1850 1850 1850\nGid: 1851 1851 1851 1851\n", 1850, 1851)
        assertFails { QualificationClientUidMapping.credentials("Uid: 1000 1000 1000 1000\nGid: 1851 1851 1851 1851", 1850, 1851) }
        assertFails { QualificationClientUidMapping.hostId("0 0 1001\n1000 1850 1\n", 1000) }
        assertFails { PortableHostRuntime.cleanPath("/tmp/site\nExecStart=/bin/sh") }
        assertFails { PortableHostRuntime.cleanPath("/tmp/site/../foreign") }
    }
}

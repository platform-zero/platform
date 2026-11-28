package net.datamancy.appliance.runtime

import java.nio.file.Files
import java.nio.file.Path
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue
import net.datamancy.appliance.contracts.SliceBundle
import net.datamancy.appliance.contracts.SliceImage
import net.datamancy.appliance.contracts.sha256

/** Exercises the real filesystem transaction with synthetic payloads and no host commands. */
class SliceRuntimeTest {
    @Test fun updateSurvivesBoot() = fixture {
        runtime.boot()
        val valkey = site.resolve("state/valkey/appendonly.aof")
        Files.writeString(valkey, "synthetic state")
        val update = bundle("update", 2)
        runtime.update(update)
        assertEquals(sha256(update.resolve("bundle.json")), active())
        runtime.update(update) // An inbox still present on reboot is idempotent.
        Files.delete(config.resolve("Caddyfile"))
        runtime.boot()
        assertEquals("sequence 2", Files.readString(config.resolve("Caddyfile")))
        assertEquals("synthetic state", Files.readString(valkey))
        assertEquals(identity, Files.readString(site.resolve("site-id")))
    }

    @Test fun failingActivationRestoresPriorUnitsWithoutCommitting() = fixture {
        runtime.boot()
        val initial = active()
        rejectCaddy = "sequence 2"
        assertFailsWith<IllegalStateException> { runtime.update(bundle("update", 2)) }
        assertEquals(initial, active())
        assertEquals("sequence 1", Files.readString(config.resolve("Caddyfile")))
        assertTrue(caddyRunning)
    }

    @Test fun failedImportNeverStopsRunningUnits() = fixture {
        runtime.boot()
        val initial = active()
        rejectImage = true
        assertFailsWith<IllegalStateException> { runtime.update(bundle("failed-import", 6)) }
        assertEquals(0, stops)
        assertEquals(initial, active())
        assertTrue(caddyRunning)
    }

    @Test fun invalidCommittedBundleFailsClosedInsteadOfStartingSeed() = fixture {
        runtime.boot()
        Files.writeString(site.resolve("bundles/${active()}/bundle.json"), "malformed manifest")
        assertFailsWith<IllegalArgumentException> { runtime.boot() }
        assertEquals(0, stops)
    }

    private fun fixture(action: Fixture.() -> Unit) {
        val root = Files.createTempDirectory("p0-runtime-test-")
        try {
            Fixture(root).action()
        } finally {
            root.toFile().deleteRecursively()
        }
    }

    private class Fixture(val root: Path) : SliceHost {
        val site = Files.createDirectory(root.resolve("site"))
        val config = root.resolve("config")
        val units = root.resolve("units")
        val identity = "daabc797-3cf3-40e6-b6c7-0227ddfa84c0\n"
        val seed = bundle("seed", 1)
        val runtime = SliceRuntime(site, seed, config, units, this)
        private var loaded = false
        var caddyRunning = false
        var rejectCaddy: String? = null
        var stops = 0
        private val manifests = mutableMapOf<String, SliceImage>()
        var rejectImage = false

        init { Files.writeString(site.resolve("site-id"), identity) }

        fun bundle(name: String, sequence: Long) =
            Files.createDirectory(root.resolve(name)).also { dir ->
                val images = SliceBundle.SERVICES.associateWith { service ->
                    val revision = if (service == "caddy") sequence else 1
                    val bytes = Files.writeString(dir.resolve("$service.oci"), "not a container: $service $revision")
                    val hash = sha256(bytes)
                    SliceImage("sha256:$hash", hash)
                }
                val files = SliceBundle.FILES.associateWith { file ->
                    when (file) {
                        "Caddyfile" -> "sequence $sequence"
                        "valkey.conf" -> "persistent"
                        else -> "fake quadlet"
                    }
                }
                val bytes = SliceBundle(SliceBundle.PROFILE, 1, 1, sequence, images, files).encode()
                Files.write(dir.resolve("bundle.json"), bytes)
            }

        fun active(): String = Files.readString(site.resolve("active")).trim()
        override fun checkSite(site: Path) = Unit
        override fun ownState(state: Path) = Unit
        override fun run(vararg args: String) {
            when (args[1]) {
                "pull" -> {
                    val path = Path.of(args.last().removePrefix("oci-archive:"))
                    val manifest = SliceBundle.decode(Files.readAllBytes(path.resolveSibling("bundle.json")))
                    val image = manifest.images.getValue(path.fileName.toString().removeSuffix(".oci"))
                    check(!rejectImage) { "mock Podman import failed" }
                    manifests[image.id] = image
                }
                "stop" -> { caddyRunning = false; stops++ }
                "daemon-reload" -> loaded = true
                "start" -> if (args.last() == "p0-slice-caddy.service") {
                    check(Files.readString(config.resolve("Caddyfile")) != rejectCaddy)
                    caddyRunning = true
                }
                "-f" -> Unit
                else -> error("unexpected mock call: ${args.toList()}")
            }
        }
        override fun query(vararg args: String): String? = when (args[1]) {
            "list-units" -> if (!loaded) "" else "p0-slice-caddy.service loaded\np0-slice-valkey.service loaded"
            "image" -> if (args.last() in manifests) "" else null
            else -> error("unexpected mock call: ${args.toList()}")
        }
    }
}

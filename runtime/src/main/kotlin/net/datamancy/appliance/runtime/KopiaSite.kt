package net.datamancy.appliance.runtime

import java.io.InputStream
import java.io.OutputStream
import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.Path
import java.util.concurrent.FutureTask
import java.util.concurrent.TimeUnit
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import net.datamancy.appliance.contracts.ApplianceSelection
import net.datamancy.appliance.contracts.readBounded

/** Closed local repository job; never starts a daemon or saves a credential. */
internal object KopiaSite {
    private const val uid = SiteCustody.SERVICE_UID
    private const val marker = "kopia-repository-v1\n"
    private const val maxPayload = 1024 * 1024
    private val objectPattern = Regex("[a-z0-9]{20,100}")

    private fun validate(state: Path) {
        SiteCustody.initialized(state, marker)
        SiteCustody.checkPath(state.resolve("repository"), uid, "rwx------", true)
    }

    fun prepare(state: Path) = SiteCustody.prepare(state, marker, ::validate) { work ->
        SiteCustody.owner(Files.createDirectory(work.resolve("repository")), uid, "rwx------")
    }

    internal fun checkOperation(action: String, objectId: String?) {
        require(when (action) {
            "init", "snapshot" -> objectId == null
            "restore" -> objectId?.matches(objectPattern) == true
            else -> false
        }) { "expected Kopia init, snapshot, or restore OBJECT_ID" }
    }

    fun execute(state: Path, action: String, objectId: String?, input: InputStream, out: OutputStream) {
        checkOperation(action, objectId)
        validate(state)
        val repo = state.resolve("repository")
        Files.walk(repo).use { paths ->
            var total = 0L
            var count = 0
            for (entry in paths) {
                require(++count <= 8192) { "repository exceeds task entry budget" }
                if (Files.isRegularFile(entry, NOFOLLOW_LINKS)) total += Files.size(entry)
                else require(Files.isDirectory(entry, NOFOLLOW_LINKS)) { "unrecognized repository member" }
                require(total <= 128L * maxPayload) { "repository exceeds task byte budget" }
            }
        }
        if (action == "init") Files.list(repo).use { require(it.findAny().isEmpty) { "repository already exists or is incomplete" } }
        if (action != "restore") require(Files.getFileStore(repo).usableSpace >= 256L * maxPayload) { "insufficient repository headroom" }
        // Fixed-width disposable operator credential, passed out of band. No Strings, argv, host env, or files.
        val password = input.readNBytes(65)
        try {
            require(password.size == 65 && password.last() == 10.toByte() && password.take(64).all {
                it.toInt() in 'a'.code..'f'.code || it.toInt() in '0'.code..'9'.code
            }) { "expected 64 lowercase hexadecimal credential bytes and newline on stdin" }
            val payload = input.readNBytes(if (action == "snapshot") maxPayload + 1 else 1)
            require(if (action == "snapshot") payload.size in 1..maxPayload else payload.isEmpty()) { "unexpected or oversized input payload" }
            val work = Files.createTempDirectory(Path.of("/run"), "p0-kopia-job-")
            try {
                val config = Files.createDirectory(work.resolve("config"))
                val source = Files.createDirectory(work.resolve("input"))
                val output = Files.createDirectory(work.resolve("output"))
                listOf(config, source, output).forEach { SiteCustody.owner(it, uid, "rwx------") }
                if (action == "snapshot") {
                    val file = Files.write(source.resolve("witness"), payload)
                    SiteCustody.owner(file, uid, "r--------")
                }
                val readonly = action == "restore"
                fun native(vararg args: String, capture: Boolean = false): ByteArray {
                    val command = listOf("/usr/bin/podman", "run", "-i", "--rm", "--timeout=45", "--pull=never",
                        "--network=none", "--user=$uid:$uid", "--read-only", "--cap-drop=all", "--security-opt=no-new-privileges",
                        "--image-volume=ignore", "--pids-limit=128", "--memory=384m", "--memory-swap=384m", "--log-driver=none",
                        "--ulimit=core=0:0", "--entrypoint=/bin/sh", "--volume=$repo:/repository:${if (readonly) "ro" else "rw"}",
                        "--volume=$config:/config:rw", "--volume=$source:/input:ro", "--volume=$output:/output:rw",
                        ApplianceSelection.KOPIA_IMAGE, "-ec", """
                            IFS= read -r KOPIA_PASSWORD
                            export KOPIA_PASSWORD HOME=/tmp KOPIA_CACHE_DIRECTORY=/tmp/cache KOPIA_CHECK_FOR_UPDATES=false
                            export KOPIA_PERSIST_CREDENTIALS_ON_CONNECT=false
                            exec /bin/kopia --config-file=/config/repository.config --disable-file-logging "${'$'}@"
                        """.trimIndent(), "sh", *args)
                    val builder = ProcessBuilder(command).redirectError(ProcessBuilder.Redirect.DISCARD)
                    if (!capture) builder.redirectOutput(ProcessBuilder.Redirect.DISCARD)
                    val process = builder.start()
                    val result = FutureTask { process.inputStream.use { it.readNBytes(512 * 1024 + 1) } }
                    if (capture) Thread(result, "p0-kopia-output").apply { isDaemon = true }.start()
                    try {
                        process.outputStream.use { it.write(password) }
                        check(process.waitFor(60, TimeUnit.SECONDS) && process.exitValue() == 0) { "Kopia native operation refused or failed" }
                        return if (capture) result.get(3, TimeUnit.SECONDS).also {
                            require(it.size <= 512 * 1024) { "Kopia result exceeds task budget" }
                        } else byteArrayOf()
                    } finally {
                        if (process.isAlive) process.destroyForcibly().waitFor(3, TimeUnit.SECONDS)
                    }
                }
                fun snapshots() = Json.parseToJsonElement(native("snapshot", "list", "--all", "--json", capture = true)
                    .decodeToString()).jsonArray.map {
                    val item = it.jsonObject
                    require(item.getValue("source").jsonObject.getValue("path").jsonPrimitive.content == "/input/witness")
                    item.getValue("id").jsonPrimitive.content to item.getValue("rootEntry").jsonObject.getValue("obj").jsonPrimitive.content
                }.toMap()
                when (action) {
                    "init" -> native("repository", "create", "filesystem", "--path=/repository")
                    "snapshot" -> {
                        native("repository", "connect", "filesystem", "--path=/repository")
                        val before = snapshots()
                        native("snapshot", "create", "/input/witness")
                        val objectResult = (snapshots() - before.keys).values.single()
                        require(objectResult.matches(objectPattern)) { "unexpected native snapshot object" }
                        out.write("$objectResult\n".encodeToByteArray())
                    }
                    "restore" -> {
                        native("repository", "connect", "filesystem", "--path=/repository", "--readonly")
                        require(objectId in snapshots().values) { "object is not a recorded fixture snapshot" }
                        native("snapshot", "verify", "--verify-files-percent=100")
                        native("snapshot", "restore", "--no-overwrite-files", "--skip-owners", requireNotNull(objectId), "/output/recovered")
                        val file = output.resolve("recovered")
                        require(Files.isRegularFile(file, NOFOLLOW_LINKS)) { "expected a restored regular file" }
                        out.write(readBounded(file, maxPayload))
                    }
                }
                out.flush()
            } finally {
                payload.fill(0)
                SiteCustody.deleteUnfollowed(work)
            }
        } finally {
            password.fill(0)
        }
    }
}

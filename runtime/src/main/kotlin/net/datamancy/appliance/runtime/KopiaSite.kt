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

/** Closed local repository job; never starts a daemon or saves a credential. */
internal object KopiaSite {
    private const val uid = SiteCustody.SERVICE_UID
    private const val marker = "kopia-repository-v1\n"
    private val objectPattern = Regex("[a-z0-9]+")

    private fun validate(state: Path) {
        SiteCustody.checkPath(state, 0, "rwx------", true)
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

    fun execute(state: Path, image: String, action: String, objectId: String?, input: InputStream, out: OutputStream) {
        checkOperation(action, objectId)
        validate(state)
        val repo = state.resolve("repository")
        // Fixed-width disposable operator credential, passed out of band. No Strings, argv, host env, or files.
        val password = input.readNBytes(65)
        try {
            require(password.size == 65 && password.last() == 10.toByte() && password.take(64).all {
                it.toInt() in 'a'.code..'f'.code || it.toInt() in '0'.code..'9'.code
            }) { "expected 64 lowercase hexadecimal credential bytes and newline on stdin" }
            if (action != "snapshot") require(input.read() == -1) { "unexpected input payload" }
            val work = Files.createTempDirectory(Path.of("/run"), "p0-kopia-job-")
            try {
                val config = Files.createDirectory(work.resolve("config"))
                val source = Files.createDirectory(work.resolve("input"))
                val output = Files.createDirectory(work.resolve("output"))
                listOf(config, source, output).forEach { SiteCustody.owner(it, uid, "rwx------") }
                if (action == "snapshot") {
                    val file = source.resolve("witness")
                    Files.copy(input, file)
                    SiteCustody.owner(file, uid, "r--------")
                }
                val readonly = action == "restore"
                fun native(vararg args: String, capture: Boolean = false): ByteArray {
                    val command = listOf("/usr/bin/podman", "run", "-i", "--rm", "--timeout=45", "--pull=never",
                        "--network=none", "--user=$uid:$uid", "--read-only", "--cap-drop=all", "--security-opt=no-new-privileges",
                        "--image-volume=ignore", "--pids-limit=128", "--memory=384m", "--memory-swap=384m", "--log-driver=none",
                        "--ulimit=core=0:0", "--entrypoint=/bin/sh", "--volume=$repo:/repository:${if (readonly) "ro" else "rw"}",
                        "--volume=$config:/config:rw", "--volume=$source:/input:ro", "--volume=$output:/output:rw",
                        image, "-ec", """
                            IFS= read -r KOPIA_PASSWORD
                            export KOPIA_PASSWORD HOME=/tmp KOPIA_CACHE_DIRECTORY=/tmp/cache KOPIA_CHECK_FOR_UPDATES=false
                            export KOPIA_PERSIST_CREDENTIALS_ON_CONNECT=false
                            exec /bin/kopia --config-file=/config/repository.config --disable-file-logging "${'$'}@"
                        """.trimIndent(), "sh", *args)
                    val builder = ProcessBuilder(command).redirectError(ProcessBuilder.Redirect.DISCARD)
                    if (!capture) builder.redirectOutput(ProcessBuilder.Redirect.DISCARD)
                    val process = builder.start()
                    val result = FutureTask { process.inputStream.use { it.readAllBytes() } }
                    if (capture) Thread(result, "p0-kopia-output").apply { isDaemon = true }.start()
                    try {
                        process.outputStream.use { it.write(password) }
                        check(process.waitFor(60, TimeUnit.SECONDS) && process.exitValue() == 0) { "Kopia native operation refused or failed" }
                        return if (capture) result.get(3, TimeUnit.SECONDS) else byteArrayOf()
                    } finally {
                        if (process.isAlive) process.destroyForcibly().waitFor(3, TimeUnit.SECONDS)
                    }
                }
                fun snapshots() = Json.parseToJsonElement(native("snapshot", "list", "--all", "--json", capture = true)
                    .decodeToString()).jsonArray.map {
                    val item = it.jsonObject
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
                        native("snapshot", "restore", "--no-overwrite-files", "--skip-owners", requireNotNull(objectId), "/output/recovered")
                        val file = output.resolve("recovered")
                        require(Files.isRegularFile(file, NOFOLLOW_LINKS)) { "expected a restored regular file" }
                        Files.newInputStream(file, NOFOLLOW_LINKS).use { it.copyTo(out) }
                    }
                }
                out.flush()
            } finally {
                SiteCustody.deleteUnfollowed(work)
            }
        } finally {
            password.fill(0)
        }
    }
}

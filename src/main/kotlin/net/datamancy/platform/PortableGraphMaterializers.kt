package net.datamancy.platform

import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.Path
import java.nio.file.StandardOpenOption.CREATE_NEW
import java.nio.file.StandardOpenOption.WRITE
import java.nio.file.attribute.PosixFilePermissions
import java.util.concurrent.TimeUnit

/** Effectful fresh-source supplier. The graph opens it only after its durable prepare intent.
 * Pure render and original-state RESTORE never open this class. */
internal class PortableGraphMaterializers private constructor(
    val routes: PortablePrivateRoutes,
    private val host: PortableHostRuntime,
    private val openssl: ActivationInput,
) {
    fun requireContext(selected: PortablePrivateRoutes) {
        require(selected.context == routes.context) { "Foreign portable materializer" }
    }

    fun tls(internalHost: String, vararg routeRoles: String): Map<String, String> =
        webTls(internalHost, dnsNames(routes, internalHost, *routeRoles))

    /** Exact transport SANs for the represented Hub and two notebook daemons. */
    fun jupyterHubTls(internalHost: String): Map<String, String> = webTls(internalHost, when (internalHost) {
        "hub" -> listOf("hub", "alice.hub", "bob.hub")
        "alice", "bob" -> listOf(internalHost, "$internalHost.hub")
        else -> error("No selected JupyterHub TLS role")
    })

    private fun webTls(internalHost: String, dns: List<String>): Map<String, String> {
        val scratchParent = routes.context.runRoot
        host.requireOwner()
        return PrivateWebPki.generateSelected(internalHost, dns, scratchParent, ::runOpenSsl).also {
            CanonicalPrivateIngressTrust.requireTlsMaterial(it.getValue("ca.pem"), it.getValue("web.pem"),
                it.getValue("web-key.pem"), dns.toSet())
        }
    }

    /** Support exact local search/Kafka certificate recipes without exposing an arbitrary command runner.
     * The producer writes its extension profiles inside the provided workspace; its callback is scoped to it. */
    fun <T> withPkiScratch(produce: (Path, (Path, List<String>) -> Unit) -> T): T {
        host.requireOwner()
        val parent = routes.context.runRoot
        ReleasePrivateFiles.directory(parent)
        val scratch = Files.createTempDirectory(parent, "pki-",
            PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------")))
        return try {
            produce(scratch) { cwd, args ->
                require(cwd == scratch) { "Foreign private PKI workspace" }
                runOpenSsl(cwd, args)
            }
        } finally {
            Files.walk(scratch).use { it.sorted(Comparator.reverseOrder()).forEach(Files::delete) }
        }
    }

    private fun runOpenSsl(scratch: Path, args: List<String>) {
        requirePkiCommand(args)
        require(scratch.parent == routes.context.runRoot)
        ReleasePrivateFiles.directory(scratch)
        verifyPkiFiles(scratch, args)
        // A minimal explicit config avoids system/user config and module directives.
        val config = scratch.resolve("openssl.cnf")
        val configText = "[req]\ndistinguished_name = subject\n[subject]\n"
        if (!Files.exists(config, NOFOLLOW_LINKS)) Files.writeString(config, configText, CREATE_NEW, WRITE)
        require(Files.isRegularFile(config, NOFOLLOW_LINKS) && config.toRealPath() == config &&
            Files.newInputStream(config, NOFOLLOW_LINKS).use { it.readNBytes(configText.length + 1) }
                .contentEquals(configText.encodeToByteArray()))
        require(host.tool("openssl") == openssl) { "Selected OpenSSL pin changed" }
        val process = ProcessBuilder(listOf(openssl.path) + args).directory(scratch.toFile())
            .redirectOutput(ProcessBuilder.Redirect.DISCARD).redirectError(ProcessBuilder.Redirect.DISCARD)
            .apply {
                environment().clear()
                environment()["LANG"] = "C"
                environment()["HOME"] = scratch.toString()
                environment()["TMPDIR"] = scratch.toString()
                environment()["OPENSSL_CONF"] = config.toString()
            }.start()
        try {
            process.outputStream.close()
            require(process.waitFor(90, TimeUnit.SECONDS) && process.exitValue() == 0) {
                "Pinned private PKI producer failed"
            }
        } finally {
            if (process.isAlive) {
                process.destroyForcibly()
                check(process.waitFor(10, TimeUnit.SECONDS)) { "Pinned private PKI producer did not exit" }
            }
        }
    }

    private fun verifyPkiFiles(scratch: Path, args: List<String>) {
        fun absent(name: String) = require(!Files.exists(scratch.resolve(name), NOFOLLOW_LINKS))
        fun input(name: String): Path = scratch.resolve(name).also { path ->
            val m = Files.readAttributes(path, "unix:uid,mode,nlink", NOFOLLOW_LINKS)
            val mode = (m.getValue("mode") as Number).toInt()
            require(Files.isRegularFile(path, NOFOLLOW_LINKS) && path.toRealPath() == path &&
                (m.getValue("uid") as Number).toLong() == host.ownerUid &&
                (m.getValue("nlink") as Number).toInt() == 1 && mode and 0xE12 == 0 &&
                (!name.endsWith("-key.pem") || mode and 0xFFF == 0x180) && Files.size(path) in 1..65536)
        }
        if (args[0] == "req") {
            absent(args[args.indexOf("-keyout") + 1]); absent(args[args.indexOf("-out") + 1])
            return
        }
        absent(args[15]); input(args[6]); input("ca.pem"); input("ca-key.pem")
        if (Files.exists(scratch.resolve("ca.srl"), NOFOLLOW_LINKS)) input("ca.srl")
        val ext = Files.newInputStream(input(args[13]), NOFOLLOW_LINKS).use { it.readNBytes(4097) }
        require(ext.size in 1..4096)
        requirePkiExtensions(args[13], ext.decodeToString(throwOnInvalidSequence = true))
    }

    companion object {
        fun open(context: PortableInstallContext): PortableGraphMaterializers {
            val trusted = PortableInstallContract.reopen(context.binding)
            require(trusted == context) { "Portable materialization requires the exact trusted context" }
            val host = PortableHostRuntime.from(trusted)
            host.requireOwner()
            ReleasePrivateFiles.directory(trusted.runRoot)
            return PortableGraphMaterializers(PortablePrivateRoutes.from(trusted), host, host.tool("openssl"))
        }

        /** Known RSA CA/CSR/signature recipes, without config flags or paths from caller arguments. */
        internal fun requirePkiCommand(args: List<String>) {
            val subject = Regex("/CN=[a-z][a-z0-9-]{0,63}")
            val ids = listOf("web", "node", "admin", "reader", "client")
            val allowed = (args.size == 18 && subject.matches(args[9]) && args == listOf("req", "-x509", "-newkey",
                "rsa:3072", "-nodes", "-sha256", "-days", "365", "-subj", args[9], "-keyout", "ca-key.pem",
                "-out", "ca.pem", "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign")) ||
                (args.size == 12 && subject.matches(args[7]) && ids.any { id -> args == listOf("req", "-new", "-newkey",
                    "rsa:3072", "-nodes", "-sha256", "-subj", args[7], "-keyout", "$id-key.pem", "-out", "$id.csr") }) ||
                ids.any { id -> args == listOf("x509", "-req", "-sha256", "-days", "365", "-in", "$id.csr", "-CA",
                    "ca.pem", "-CAkey", "ca-key.pem", "-CAcreateserial", "-extfile", "$id.ext", "-out", "$id.pem") }
            require(allowed) { "Unselected private PKI command shape" }
        }

        internal fun requirePkiExtensions(name: String, body: String) {
            val rows = body.removeSuffix("\n").split('\n')
            require(rows.take(2) == listOf("basicConstraints=critical,CA:FALSE", "keyUsage=critical,digitalSignature,keyEncipherment"))
            when (name) {
                "admin.ext", "client.ext", "reader.ext" -> require(rows.drop(2) == listOf("extendedKeyUsage=clientAuth"))
                "web.ext", "node.ext" -> {
                    require(rows.size == 4 && (rows[2] == "extendedKeyUsage=serverAuth" ||
                        name == "node.ext" && rows[2] == "extendedKeyUsage=serverAuth,clientAuth"))
                    val san = "subjectAltName="
                    require(rows[3].startsWith(san))
                    val entries = rows[3].removePrefix(san).split(',')
                    require(entries.size in 1..8 && entries.distinct().size == entries.size && entries.all { entry ->
                        val dns = entry.removePrefix("DNS:")
                        dns != entry && dns.length <= 253 && dns.split('.').all {
                            it.matches(Regex("[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"))
                        }
                    })
                }
                else -> error("Unselected private PKI profile")
            }
        }

        private fun requireTrustedContext(context: PortableInstallContext) {
            require(PortableInstallContract.reopen(context.binding) == context)
            PortableHostRuntime.from(context).requireOwner()
            ReleasePrivateFiles.directory(context.runRoot)
        }

        internal fun requireCaddy(context: PortableInstallContext, release: PortableReleaseInputs, pin: ActivationInput) {
            requireTrustedContext(context)
            release.requireContext(context)
            require(release.artifact("caddy-tool") == pin) { "Foreign portable Caddy tool" }
        }

        internal fun bcrypt(context: PortableInstallContext, release: PortableReleaseInputs,
            pin: ActivationInput, secret: String): String {
            require(secret.matches(Regex("[a-f0-9]{64}")))
            requireCaddy(context, release, pin)
            val scratch = Files.createTempDirectory(context.runRoot, "caddy-hash-",
                PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------")))
            try {
                val child = ProcessBuilder(pin.path, "hash-password", "--algorithm", "bcrypt", "--bcrypt-cost", "14")
                    .directory(scratch.toFile()).redirectError(ProcessBuilder.Redirect.DISCARD).apply {
                        environment().clear()
                        environment()["LANG"] = "C"
                        environment()["HOME"] = scratch.toString()
                        environment()["TMPDIR"] = scratch.toString()
                        environment()["XDG_CONFIG_HOME"] = scratch.toString()
                        environment()["XDG_DATA_HOME"] = scratch.toString()
                    }.start()
                try {
                    child.outputStream.bufferedWriter().use { it.write(secret); it.newLine() }
                    require(child.waitFor(30, TimeUnit.SECONDS) && child.exitValue() == 0) {
                        "Pinned Caddy password producer failed"
                    }
                    return child.inputStream.use { it.readNBytes(256).decodeToString(throwOnInvalidSequence = true) }.trim()
                } finally {
                    if (child.isAlive) {
                        child.destroyForcibly()
                        check(child.waitFor(10, TimeUnit.SECONDS)) { "Pinned Caddy password producer did not exit" }
                    }
                }
            } finally {
                Files.walk(scratch).use { it.sorted(Comparator.reverseOrder()).forEach(Files::delete) }
            }
        }

        internal fun dnsNames(routes: PortablePrivateRoutes, internalHost: String, vararg routeRoles: String): List<String> {
            require(internalHost.matches(Regex("[a-z][a-z0-9-]{0,39}")))
            require(routeRoles.size <= 7 && routeRoles.distinct().size == routeRoles.size)
            return listOf(internalHost) + routeRoles.map(routes::host)
        }
    }
}

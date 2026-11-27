package net.datamancy.platform

import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermissions

/** Ephemeral private TLS. For renewable identities use managed(); neither path modifies host trust. */
internal object PrivateWebPki {
    fun generate(host: String, dnsNames: List<String> = listOf(host), run: (Path, List<String>) -> Unit = ::openssl): Map<String, String> =
        generate(host, dnsNames, null, run)

    /** Caller supplies both the verified execution callback and the selected private scratch parent. */
    fun generateSelected(host: String, dnsNames: List<String>, scratchParent: Path,
        run: (Path, List<String>) -> Unit): Map<String, String> {
        ReleasePrivateFiles.directory(scratchParent)
        return generate(host, dnsNames, scratchParent, run)
    }

    private fun generate(host: String, dnsNames: List<String>, scratchParent: Path?,
        run: (Path, List<String>) -> Unit): Map<String, String> {
        require(host.matches(Regex("[a-z][a-z0-9-]{0,39}")))
        require(dnsNames.size in 1..8 && dnsNames.distinct() == dnsNames && host in dnsNames)
        require(dnsNames.all { dns -> if (scratchParent == null) {
            dns.length <= 128 && dns.split('.').all { it.matches(Regex("[a-z][a-z0-9-]{0,39}")) }
        } else dns.length <= 253 && dns.split('.').all { it.matches(Regex("[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")) } })
        val mode = PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------"))
        val root = if (scratchParent == null) Files.createTempDirectory("p0v3-web-pki-", mode)
            else Files.createTempDirectory(scratchParent, "pki-", mode)
        try {
            run(root, listOf("req", "-x509", "-newkey", "rsa:3072", "-nodes", "-sha256", "-days", "365",
                "-subj", "/CN=p0v3-private-$host-ca", "-keyout", "ca-key.pem", "-out", "ca.pem",
                "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign"))
            Files.writeString(root.resolve("web.ext"), "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=${dnsNames.joinToString(",") { "DNS:$it" }}\n")
            run(root, listOf("req", "-new", "-newkey", "rsa:3072", "-nodes", "-sha256", "-subj", "/CN=$host",
                "-keyout", "web-key.pem", "-out", "web.csr"))
            run(root, listOf("x509", "-req", "-sha256", "-days", "365", "-in", "web.csr", "-CA", "ca.pem",
                "-CAkey", "ca-key.pem", "-CAcreateserial", "-extfile", "web.ext", "-out", "web.pem"))
            return listOf("ca.pem", "web.pem", "web-key.pem").associateWith { file ->
                val path = root.resolve(file)
                if (scratchParent == null) Files.readString(path) else readSelectedOutput(path)
            }
        } finally { Files.walk(root).use { it.sorted(Comparator.reverseOrder()).forEach(Files::delete) } }
    }
    private fun readSelectedOutput(path: Path): String {
        val noFollow = java.nio.file.LinkOption.NOFOLLOW_LINKS
        val attrs = Files.readAttributes(path, "unix:mode,uid,nlink", noFollow)
        val mode = (attrs.getValue("mode") as Number).toInt()
        require(Files.isRegularFile(path, noFollow) && path.toRealPath() == path &&
            (attrs.getValue("uid") as Number).toLong() == com.sun.security.auth.module.UnixSystem().uid &&
            (attrs.getValue("nlink") as Number).toLong() == 1L && mode and 0xE12 == 0 &&
            (path.fileName.toString() != "web-key.pem" || mode and 0xFFF == 0x180))
        return Files.newInputStream(path, noFollow).use { it.readNBytes(65537) }.also {
            require(it.size in 1..65536)
        }.decodeToString(throwOnInvalidSequence = true)
    }

    fun managed(authority: ManagedPrivatePki, operation: String, host: String, dnsNames: List<String> = listOf(host)): Map<String, String> =
        authority.issue(operation, PrivatePkiProfile(PrivatePkiKind.WEB, host, dnsNames)).material

    private fun openssl(root: Path, args: List<String>) = privatePkiOpenSsl(root, args)
}

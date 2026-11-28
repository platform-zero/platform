package net.datamancy.appliance.runtime

import java.io.InputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import net.datamancy.appliance.contracts.ProbeKind
import net.datamancy.appliance.contracts.ServiceProbe

/** Invoked only with a signed service's bounded descriptor, within its network namespace. */
internal fun probeService(probe: ServiceProbe) {
    probe.checked()
    require(probe.kind !in setOf(ProbeKind.MARIADB_TLS, ProbeKind.OPENBAO_TLS, ProbeKind.OPERATOR_TASK)) { "TLS probes require guest custody" }
    Socket().use { socket ->
        socket.connect(InetSocketAddress(InetAddress.getByAddress(byteArrayOf(127, 0, 0, 1)), probe.port), 1000)
        val request = when (probe.kind) {
            ProbeKind.HTTP_200 -> "GET ${probe.path} HTTP/1.0\r\nHost: localhost\r\n\r\n"
            ProbeKind.VALKEY_ACL -> "*1\r\n\$4\r\nPING\r\n"
            ProbeKind.QBITTORRENT_AUTH -> "GET ${probe.path} HTTP/1.0\r\nHost: 127.0.0.1:${probe.port}\r\n\r\n"
            ProbeKind.MEMCACHED_VERSION -> "version\r\n"
            ProbeKind.MARIADB_TLS, ProbeKind.OPENBAO_TLS, ProbeKind.OPERATOR_TASK -> error("TLS probes require guest custody")
        }
        socket.getOutputStream().write(request.encodeToByteArray())
        val deadline = System.nanoTime() + 1_200_000_000L
        val line = boundedLine(socket.getInputStream()) {
            val millis = (deadline - System.nanoTime()) / 1_000_000
            check(millis > 0) { "health response timeout" }
            socket.soTimeout = millis.toInt()
        }
        check(when (probe.kind) {
            ProbeKind.HTTP_200 -> line.matches(Regex("HTTP/1\\.[01] 200(?: [ -~]*)?"))
            ProbeKind.VALKEY_ACL -> line == "-NOAUTH Authentication required."
            ProbeKind.QBITTORRENT_AUTH -> line.matches(Regex("HTTP/1\\.[01] 403(?: [ -~]*)?"))
            ProbeKind.MEMCACHED_VERSION -> line.matches(Regex("VERSION [0-9][a-zA-Z0-9.+_-]{0,60}"))
            ProbeKind.MARIADB_TLS, ProbeKind.OPENBAO_TLS, ProbeKind.OPERATOR_TASK -> false
        }) { "protocol readiness check failed" }
    }
    println("ready")
}

private fun boundedLine(input: InputStream, beforeRead: () -> Unit): String = buildString {
    repeat(256) {
        beforeRead()
        val c = input.read()
        if (c == 10) return@buildString
        require(c in 32..126 || c == 13) { "invalid response line" }
        if (c != 13) append(c.toChar())
    }
    error("oversized response line")
}

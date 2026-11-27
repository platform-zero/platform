package net.datamancy.platform

import java.nio.file.Files
import java.nio.file.Path
import java.time.Instant
import kotlin.test.*
import org.junit.jupiter.api.io.TempDir
import kotlinx.serialization.json.*

class QualificationClientOfflineDiagnosticTest {
    @TempDir lateinit var temp: Path
    private val d = QualificationClientOfflineDiagnostic.Companion
    private val t = Instant.parse("2026-11-24T15:00:00Z")
    private val id = "qad-0123456789ab"
    private val imageId = d.IMAGE.substringAfter(':')
    private val tag = "localhost/p0v3-qualified-client:build-${d.BUILD}"
    private val inventory = AcquiredImage("qualification-client", "FIRST_PARTY_LOCAL_QCLIENT_IMAGE", tag,
        d.IMAGE, imageId, emptyList(), d.OCI, "amd64", "linux")
    private val pins = QualificationClientImageBuild.toolPaths.keys.associateWith { "a".repeat(64) }
    private val hostNs = "net:[123]"
    private val cid = "b".repeat(64)
    private val capacity = GenerationCapacity(48000, 2_750_000, 3500)
    private fun actor(run: (List<String>) -> RuntimeCommandResult) =
        QualificationClientOfflineDiagnostic({ a, _ -> run(a) }, { capacity }, hostNs, 993,
            { listOf("p0v3-private-v1 (enforce)", "crun (unconfined)") }) { t }
    private fun proof(api: String, bad: String? = null): String {
        val fields = if (api == "preflight") "" else """, "serial":"emulator-5564","bootCompleted":"1",
          "sdk":"$api","qemu":"1","avd":"p0v3-api$api","launcherPid":7,"enginePid":8,"engineParent":7,
          "kvmDescriptors":true,"emulatorExit":0,"engineAbsent":true,"transportAbsent":true"""
        val json = """{"schemaVersion":1,"scope":"OFFLINE_ENGINEERING_ONLY","api":"$api","engineSha256":"${"a".repeat(64)}",
          "sandbox":{"uid":1000,"gid":1000,"kvmApi":12,"network":"net:[456]","interfaces":["lo"],"hostVsockBlocked":true,
          "tmpfsBytes":15032385536,"appArmor":"p0v3-private-v1 (enforce)"}$fields}""".replace("\n", "")
        return "P0V3_OFFLINE_ANDROID_DIAGNOSTIC " + (if (bad != null) json.replace("net:[456]", bad) else json) + "\n"
    }
    private inner class Studio(val mode: String = "ok") {
        val calls = mutableListOf<List<String>>()
        var create: List<String> = emptyList()
        var status = "created"
        var created = 0
        var inspected = 0
        fun run(a: List<String>): RuntimeCommandResult {
            calls += a
            fun out(s: String = "") = RuntimeCommandResult(0, s)
            return when (a.first()) {
                "ps" -> out(if (mode == "outstanding") cid else "")
                "image" -> out("""[{"Id":"$imageId","Os":"linux","Architecture":"amd64","RepoTags":["$tag"],"Digest":"${if(mode=="image") d.OCI else d.NATIVE}"}]""")
                "container" -> RuntimeCommandResult(if (mode == "unobserved-remove" && a.last() == cid) 125 else 1, "")
                "create" -> { create = a; created++; inspected=0; status = "created"; out(if(mode=="uncertain-create") "" else cid) }
                "inspect" -> {
                    inspected++
                    val name = create.single { it.startsWith("--name=") }.substringAfter('=')
                    val cmd = JsonArray(create.drop(create.indexOf(d.IMAGE) + 1).map(::JsonPrimitive))
                    val effective = if (mode == "foreign" && inspected >= 2) "a".repeat(64) else cid
                    val running = status == "running"
                    val argv = JsonArray((RuntimeStore.CANONICAL_V2.prefix().drop(2) + create).map(::JsonPrimitive))
                    val ip = if (mode == "routed-sentinel") "10.1.0.2" else ""
                    out("""[{"Id":"$effective","Image":"$imageId","Name":"$name","Config":{"Labels":{"io.p0v3.offline-android-diagnostic":"$name"},"User":"1000:1000","Cmd":$cmd,"Entrypoint":"/usr/bin/python3","CreateCommand":$argv,"Env":["HOSTNAME=qclient-offline-boot"],"WorkingDir":"/"},
                        "HostConfig":{"NetworkMode":"${if(mode=="network") "host" else "none"}","Privileged":false,"ReadonlyRootfs":true,"Memory":19327352832,"PidsLimit":256,
                        "SecurityOpt":["no-new-privileges","apparmor=p0v3-private-v1"],"IpcMode":"private","PidMode":"private","UTSMode":"private",
                        "Devices":[{"PathOnHost":"/dev/kvm","PathInContainer":"/dev/kvm","CgroupPermissions":""}]},
                        "AppArmorProfile":"p0v3-private-v1","Mounts":[],"NetworkSettings":{"Networks":{"none":{"NetworkID":"none","IPAddress":"$ip","IPPrefixLen":0,"GlobalIPv6PrefixLen":0}}},
                        "State":{"Running":$running,"Pid":${if(running) 9999999 else 0},"Status":"$status"}}]""")
                }
                "start" -> { status = "running"; if (mode == "lost-start") error("simulated lost ACK") else out(cid + "\n") }
                "wait" -> { status = "exited"; out(if (mode == "failed-boot") "137\n" else "0\n") }
                "logs" -> out(proof(create.single { it.startsWith("--name=") }.substringAfterLast('-'), if (mode == "bad-readback") hostNs else null))
                "stop" -> { assertEquals(cid, a.last()); status = "exited"; out(cid) }
                "rm" -> { assertEquals(cid, a.last()); assertEquals(false, "--force" in a); check(status != "running"); out(cid) }
                else -> error("unexpected mocked operation")
            }
        }
    }

    @Test fun `exact operator admission and no generic dispatch or host mounts`() {
        d.admit(id,"boot-pair",t)
        for (invalid in listOf("/../ops", "qad-012", "../qad-0123456789ab")) assertFails { d.admit(invalid,"boot-pair",t) }
        assertFails { d.admit(id,"exec",t) }
        assertFails { d.admit(id,"boot-pair",Instant.parse("2026-11-24T20:00:00Z")) }
        val a=actor { error("no commands") }.createArgv("p0v3-$id-34", "34", pins)
        assertTrue(listOf("--network=none","--read-only","--pull=never","--device=/dev/kvm:/dev/kvm:rw","--user=1000:1000","--timeout=530").all { it in a })
        assertFalse(a.any { it.startsWith("--volume") || it.startsWith("--mount") || it.startsWith("--publish") || it.startsWith("--privileged") })
        assertFails { actor { error("no commands") }.createArgv("p0v3-$id-34", "36", pins) }
    }
    @Test fun `pair must retain actual proofs with original absence before next create`() {
        val s=Studio(); val r=actor(s::run).run(temp,id,"boot-pair",inventory,pins)
        assertEquals(JsonPrimitive(false),r.getValue("qualificationEvidenceProduced"))
        assertEquals(JsonPrimitive(false),r.getValue("productionControllerLaunchVerified"))
        assertEquals(listOf("34","36"),r.getValue("diagnostics").jsonArray.map { it.jsonObject.getValue("api").jsonPrimitive.content })
        val second=s.calls.indexOfLast { it.first()=="create" }
        assertEquals(listOf("container","exists","p0v3-$id-34"),s.calls[second-2])
        assertTrue(Files.isRegularFile(temp.resolve("$id/34/fenced.json")))
        assertFails { actor(s::run).run(temp,id,"boot-pair",inventory,pins) }
    }
    @Test fun `bad creation live image or prior container never starts`() {
        for ((n,m) in listOf("uncertain-create","network","routed-sentinel","image","outstanding").withIndex()) {
            val s=Studio(m); val root=d.folder(temp,"deny-$n")
            assertFails { actor(s::run).run(root,id,"boot-pair",inventory,pins) }
            assertTrue(s.calls.none { it.first()=="start" })
            assertTrue(s.created <= 1)
            assertEquals(m in setOf("network","routed-sentinel"),s.calls.any { it.first()=="rm" })
        }
    }
    @Test fun `first slot failures fence only original and never reach API36`() {
        for ((n,m) in listOf("lost-start","failed-boot","bad-readback","foreign","unobserved-remove").withIndex()) {
            val s=Studio(m); val r=d.folder(temp,"failed-$n")
            assertFails { actor(s::run).run(r,id,"boot-pair",inventory,pins) }
            assertEquals(1,s.created); assertFalse(Files.exists(r.resolve("$id/36")))
            assertEquals(m == "lost-start",s.calls.any { it.first()=="stop" })
            assertEquals(m != "foreign",s.calls.any { it.first()=="rm" })
            if (m == "lost-start") assertFalse(Files.exists(r.resolve("$id/34/04-start.ack.json")))
            if (m == "foreign" || m == "unobserved-remove") assertFalse(Files.exists(r.resolve("$id/34/fenced.json")))
            assertFalse(Files.exists(r.resolve("$id/session-result.json")))
        }
    }
    @Test fun `complain profile fails before any effect even if image and namespace intent are pinned`() {
        val s=Studio()
        val x=QualificationClientOfflineDiagnostic({ a,_ -> s.run(a) }, { capacity }, hostNs, 993,
            { listOf("p0v3-private-v1 (complain)", "crun (unconfined)") }) { t }
        assertFails { x.run(temp,id,"boot-pair",inventory,pins) }
        assertTrue(s.calls.none { it.first() in setOf("create","start","stop","rm") })
    }
    @Test fun `preflight cannot produce a guest proof and boot requires exact serial SDK and ownership`() {
        val x=actor { error("no command") }
        x.bootProof(proof("preflight"),"preflight")
        for (bad in listOf(proof("preflight"),proof("36"),proof("34")+proof("34"),
            proof("34").replace("engineParent\":7","engineParent\":2"),
            proof("34").replace("emulator-5564","emulator-5554"))) assertFails { x.bootProof(bad,"34") }
    }
}

package net.datamancy.platform

import java.nio.file.Path
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

/** Detached source tests and a final-boundary Bao transport double; never opens the host or a socket. */
class PortableOriginalStateRecoveryTest {
    private val pin = "a".repeat(64)
    private val sourceId = "q-0123456789ab"
    private val targetId = "q-abcdef012345"
    private val capture = "cap-012345abcdef"
    private val verification = "ver-012345abcdef"
    private fun context(generation: String, site: String = "cedar") = PortableInstallContext(
        PortableSitePolicy(siteId=site,profile=NativeBaoPrincipalCandidate.RECIPE,privateDomain="$site.example.test"),
        PortableHostBootstrap(siteId=site,sitePolicySha256=pin,releaseManifestSha256=pin,ownerUid=17231,
            ownerGid=17232,dataRoot="/fixture/$site/data",runtimeRoot="/fixture/$site/run",releaseRoot="/fixture/dist",
            tools=emptyMap()),pin,generation)

    @Test fun `only one authenticated extraction in the same original site can supply isolated volume imports`() {
        val source = context(sourceId)
        val target = context(targetId)
        val base = source.generationRoot.resolve("kopia-verifications")
        val recovered = base.resolve("$verification/recovered/${source.member}/volumes")
        val archives = mapOf("bao" to recovered.resolve("bao.tar"),"caddy-data" to recovered.resolve("caddy-data.tar"))
        val readback = target.generationRoot.resolve("native-volume-readback")
        RuntimeQuadletColdImport.requireOriginalLayout(source,target,archives,readback)
        assertFailsWith<IllegalArgumentException> {
            RuntimeQuadletColdImport.requireOriginalLayout(source,source,archives,readback)
        }
        assertFailsWith<IllegalArgumentException> {
            RuntimeQuadletColdImport.requireOriginalLayout(context(sourceId,"birch"),target,archives,readback)
        }
        assertFailsWith<IllegalArgumentException> {
            RuntimeQuadletColdImport.requireOriginalLayout(source,target,archives + ("bao" to base.resolve(
                "ver-abcdef012345/recovered/${source.member}/volumes/bao.tar")),readback)
        }
        assertFailsWith<IllegalArgumentException> {
            RuntimeQuadletColdImport.requireOriginalLayout(source,target,archives,source.generationRoot.resolve("native-volume-readback"))
        }
    }

    @Test fun `Kopia rejects another site's custody or mixing verification with snapshot operations`() {
        val source = context(sourceId)
        val repository = source.generationRoot.resolve("kopia-store/repository")
        val custody = source.custodyRoot.resolve("kopia/$sourceId.env")
        val stored = source.generationRoot.resolve("kopia-captures/$capture")
        val extract = source.generationRoot.resolve("kopia-verifications/$verification")
        KopiaGenerationStore.requireLayout(source,sourceId,repository,custody,stored,capture,restore=false)
        KopiaGenerationStore.requireLayout(source,sourceId,repository,custody,extract,verification,restore=true)
        assertFailsWith<IllegalArgumentException> {
            KopiaGenerationStore.requireLayout(source,sourceId,repository,custody,extract,verification,restore=false)
        }
        assertFailsWith<IllegalArgumentException> {
            KopiaGenerationStore.requireLayout(source,sourceId,repository,context(sourceId,"birch").custodyRoot.resolve("kopia/$sourceId.env"),
                stored,capture,restore=false)
        }
        assertFailsWith<IllegalArgumentException> {
            KopiaGenerationStore.requireLayout(source,targetId,repository,custody,extract,verification,restore=true)
        }
    }

    @Test fun `selected volume must be a local volume for the precise member and fingerprint`() {
        val source = context(sourceId)
        val name = "p0v3-live-${source.member}-volume-bao"
        val mount = Path.of("/fixture/store/volumes/$name/_data")
        val original = """[{"Name":"$name","Driver":"local","Mountpoint":"$mount","Labels":{"io.p0v3.private-deployment":"${source.member}","io.p0v3.runtime-fingerprint":"$pin"}}]"""
        ColdVolumeMetadata.requireVolume(original,mount,name,source.member,pin)
        assertFailsWith<IllegalArgumentException> {
            ColdVolumeMetadata.requireVolume(original.replace(pin,"b".repeat(64)),mount,name,source.member,pin)
        }
        assertFailsWith<IllegalArgumentException> {
            ColdVolumeMetadata.requireVolume(original.replace("local","nfs"),mount,name,source.member,pin)
        }
        assertFailsWith<IllegalArgumentException> {
            ColdVolumeMetadata.requireVolume(original,mount.resolveSibling("foreign"),name,source.member,pin)
        }
    }

    private val cluster = "d1fc9e80-c576-4cb6-9cd6-c6344d95ddaf"
    private val init = """{"keys_base64":["aaaaaaaaaaaaaaaa","bbbbbbbbbbbbbbbb","cccccccccccccccc"],"root_token":"retired-fixture"}""".encodeToByteArray()
    private val events = mutableListOf<String>()
    private fun bao(bootInitialized: Boolean = true, firstProgress: Int = 1, finalCluster: String = cluster,
        rootStatus: Int = 403): GenerationBaoInfrastructure.Exchange {
        var seals = 0
        var writes = 0
        fun result(status: Int, value: String = "{}") = GenerationBaoInfrastructure.Reply(status,value.encodeToByteArray())
        return GenerationBaoInfrastructure.Exchange { method,path,body,token ->
            events += "$method $path"
            when (method to path) {
                "GET" to "sys/init" -> result(200,"""{"initialized":$bootInitialized}""")
                "GET" to "sys/seal-status" -> {
                    val sealed = seals++ == 0
                    result(200,"""{"initialized":true,"sealed":$sealed,"t":2,"n":3,"progress":0,"type":"shamir","storage_type":"raft","cluster_id":"$finalCluster"}""")
                }
                "PUT" to "sys/unseal" -> {
                    assertTrue(body?.containsKey("key") == true && token == null)
                    if (writes++ == 0) result(200,"""{"sealed":true,"t":2,"n":3,"progress":$firstProgress}""")
                    else result(200,"""{"sealed":false}""")
                }
                "GET" to "auth/token/lookup-self" -> {
                    assertEquals("retired-fixture", token)
                    result(rootStatus)
                }
                else -> error("Unexpected original-state effect")
            }
        }
    }

    @Test fun `reopening real original state requires two ordered acknowledged shares and retired root`() {
        GenerationBaoColdRestore.proveReopened(bao(),cluster,init) { events += "durable $it" }
        assertEquals(listOf("GET sys/init","GET sys/seal-status","durable 1","PUT sys/unseal","durable 2",
            "PUT sys/unseal","GET sys/seal-status","GET auth/token/lookup-self"),events)
    }

    @Test fun `uninitialized or unacknowledged effects never proceed to a later share`() {
        assertFailsWith<IllegalArgumentException> {
            GenerationBaoColdRestore.proveReopened(bao(bootInitialized=false),cluster,init) { error("No unseal allowed") }
        }
        assertEquals(listOf("GET sys/init"),events)
        events.clear()
        assertFailsWith<IllegalArgumentException> {
            GenerationBaoColdRestore.proveReopened(bao(firstProgress=0),cluster,init) { events += "durable $it" }
        }
        assertEquals(listOf("GET sys/init","GET sys/seal-status","durable 1","PUT sys/unseal"),events)
    }

    @Test fun `wrong restored cluster or a still valid original root is not a restart acknowledgement`() {
        assertFailsWith<IllegalArgumentException> {
            GenerationBaoColdRestore.proveReopened(bao(finalCluster="other"),cluster,init) {}
        }
        assertTrue(events.none { it == "GET auth/token/lookup-self" })
        assertFailsWith<IllegalArgumentException> {
            GenerationBaoColdRestore.proveReopened(bao(rootStatus=200),cluster,init) {}
        }
        assertEquals("GET auth/token/lookup-self",events.last())
    }
}

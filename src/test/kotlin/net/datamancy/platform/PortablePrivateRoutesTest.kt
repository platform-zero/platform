package net.datamancy.platform

import kotlinx.serialization.json.*
import kotlin.test.*

/** Detached source fixtures; no controller/host command, key issuance, or service startup. */
class PortablePrivateRoutesTest {
    private val pin = "a".repeat(64)
    private val original = "q-0123456789ab"

    private fun context(site: String = "cedar", generation: String = original) = PortableInstallContext(
        PortableSitePolicy(siteId=site,profile=NativeBaoPrincipalCandidate.RECIPE,privateDomain="$site.example.test"),
        PortableHostBootstrap(siteId=site,sitePolicySha256=pin,releaseManifestSha256=pin,ownerUid=17231,
            ownerGid=17232,dataRoot="/fixture/$site/data",runtimeRoot="/fixture/$site/run",releaseRoot="/fixture/dist",
            tools=emptyMap()),pin,generation)

    private fun inventory(): AcquiredInventory {
        val graph = PackagedGraphFragment.pendingV3R10().first
        val products = (FragmentRecipes.fragments(5) + graph.fragments.drop(2).map {
            PackagedGraphFragment.loadPendingV3(it.id,it.revision,10)
        }).flatMap { it.definition.artifacts }.toSet() + "kopia"
        return NativeBaoCandidate.inventory(AcquiredInventory(1,"offline-synthetic",products.map { product ->
            val sha = ReleaseLocks.sha256(product.encodeToByteArray())
            val image = "localhost/$product@sha256:$sha"
            AcquiredImage(product,"offline",image,image,sha,listOf(image),"sha256:$sha","amd64","linux")
        }))
    }

    @Test fun selectedGraphAndTrustUseExactAlternateHostSets() {
        for (site in listOf("cedar","birch")) {
            val c = context(site)
            val routes = PortablePrivateRoutes.from(c)
            val graph = NativeBaoCandidate.manifest(PackagedGraphFragment.pendingV3R10().first)
            val spec = CanonicalSharedYamlGraph.pendingPrincipalBaoSpec(inventory(),c.member,controllerSha256=pin,
                controllerUid=c.bootstrap.ownerUid.toInt(),controllerGid=c.bootstrap.ownerGid.toInt(),portable=c)
            assertEquals("https://auth.$site.example.test/realms/p0v3",routes.issuer)
            assertEquals("$site.example.test",routes.host("apex"))
            assertEquals("api.bookstack.$site.example.test",routes.host("api.bookstack"))
            val selected = CanonicalPrivateIngressTrust.project(graph,spec,routes)
            assertEquals(routes.hosts.values.toSet(),selected.keys)
            assertEquals("identity-ca.pem",selected.getValue(routes.host("auth")).caInput)
            assertTrue(CanonicalGraphCaddyfile.siteRoutes(graph,spec,routes).all { it.host in selected })
            val rendered = CanonicalGraphCaddyfile.render(graph,spec,routes=routes)
            assertTrue("https://auth.$site.example.test {" in rendered)
            assertTrue("path /identity/operator/callback" in rendered)
            assertFalse("datamancy.net" in rendered)
            assertFails { routes.host("missing") }
            assertFails { routes.requireIssuer(NativeBaoCandidate.ISSUER) }
            assertFails { CanonicalPrivateIngressTrust.requireHost(graph,spec,"keycloak","auth.datamancy.net",routes) }
            assertFails { CanonicalGraphCaddyfile.render(graph,spec,routes=PortablePrivateRoutes.from(context("other"))) }
        }
    }

    @Test fun issuerClientsNtfyAndOriginalCustodyCannotCrossSitesOrGenerations() {
        val c = context()
        val routes = PortablePrivateRoutes.from(c)
        val gateway = CanonicalAuthGatewaySource.client(pin,routes)
        assertEquals("https://keycloak-auth.cedar.example.test/oauth2/callback",
            gateway.getValue("redirectUris").jsonArray.single().jsonPrimitive.content)
        val operator = IdentityRuntime.canonicalOperatorClient(original,routes)
        assertEquals(routes.operatorCallback,operator.getValue("redirectUris").jsonArray.single().jsonPrimitive.content)
        val ntfy = FreshNtfyGrants("tk_"+"a".repeat(32), "\$2b\$14\$"+"a".repeat(53),
            "tk_"+"b".repeat(32), "\$2b\$14\$"+"b".repeat(53), "tk_"+"c".repeat(32), "\$2b\$14\$"+"c".repeat(53))
        val ntfyConfig = CanonicalFreshNtfySource.principalBrowserInputs(ntfy,routes).getValue("ntfy-config.yml")
        assertTrue("https://ntfy.cedar.example.test" in ntfyConfig)
        assertFalse("ntfy-sso" in ntfyConfig)
        val target = context(generation="q-abcdef012345")
        assertEquals(c.binding,PortablePrivateRoutes.originalContext(target,original).binding)
        val input = ActivationInput(GenerationBaoPrincipalSetup.portableReviewPath(c).toString(),pin)
        val op = GenerationFreshBaoOperation.principals(original,input,c)
        assertFails { op.validate(original,context("birch")) }
        assertFails { op.validate(original) }
        assertFails { OwnerRecoveryAgeIdentity.identityPath(original,target) }
        assertNotEquals(OwnerRecoveryAgeIdentity.identityPath(original,c),OwnerRecoveryAgeIdentity.identityPath(original,context("birch")))
        assertFails { GenerationBaoLocalAgeDecrypt.decryptOriginal(original,input,pin,pin,target) }
        assertFails { NativeBaoPrincipalCandidate.Principal(NativeBaoCandidate.ISSUER,"a7289124-cf5f-48ac-8d1f-3f7b6ed94601",routes) }
    }
}

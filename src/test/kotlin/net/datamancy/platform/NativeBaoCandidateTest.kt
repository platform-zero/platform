package net.datamancy.platform

import kotlinx.serialization.json.*
import kotlin.test.*

/** No Bao, PKI generation, Caddy binary, retained rig, or network. Image IDs are synthetic. */
class NativeBaoCandidateTest {
    private val source = "q-000000000101"
    private val target = "q-000000000102"
    private val owner = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
    private val machineSubject = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
    private val oidc = "a".repeat(64)
    private val machineSecret = "b".repeat(64)
    private val fakeCa = "-----BEGIN CERTIFICATE-----\nnot-a-certificate-source-test\n-----END CERTIFICATE-----\n"
    private val selector = NativeBaoCandidate.IdentitySelection(owner)
    private val machine = NativeBaoCandidate.MachineReadback(NativeBaoCandidate.ISSUER,
        NativeBaoCandidate.MACHINE_CLIENT, machineSubject, NativeBaoCandidate.MACHINE_CLIENT, true)
    private val managed = KeykeeperRuntime.canonicalManagedLaneClient("c".repeat(64), source)
    private val reader = KeykeeperRuntime.canonicalManagedLaneReaderClient("d".repeat(64), source)
    private val realm = Json.parseToJsonElement("""{
        "realm":"p0v3", "clients":[$managed,$reader], "groups":[{"name":"users"}], "users":[
          {"id":"$owner","enabled":true,"groups":["users"],"requiredActions":["CONFIGURE_TOTP"]},
          {"id":"outsider","enabled":true,"groups":[]},
          {"id":"agent","enabled":true,"serviceAccountClientId":"managed-lane-agent"}
        ]
    }""").jsonObject

    private fun inventory(): AcquiredInventory {
        val selected = PackagedGraphFragment.pendingV3R10().first
        val products = (FragmentRecipes.fragments(5) + selected.fragments.drop(2).map {
            PackagedGraphFragment.loadPendingV3(it.id, it.revision, 10)
        }).flatMap { it.definition.artifacts }.toSet() + "kopia"
        return AcquiredInventory(1, "synthetic", products.map { product ->
            val hash = ReleaseLocks.sha256(product.toByteArray()); val digest = "sha256:$hash"
            val image = "localhost/$product@$digest"
            AcquiredImage(product, "source-test", image, image, hash, listOf(image), digest, "amd64", "linux")
        })
    }

    @Test fun `candidate graph excludes keeper before binding artifacts in both phases`() {
        val historical = inventory()
        val new = NativeBaoCandidate.inventory(historical)
        val name = "$source-v2"
        assertTrue(historical.images.any { it.product == "keykeeper-adapted" })
        assertFalse(new.images.any { it.product.startsWith("keykeeper") })
        assertFailsWith<IllegalArgumentException> { CanonicalSharedYamlGraph.pendingNativeBaoSpec(historical, name) }
        val manifest = PackagedGraphFragment.pendingV3R10().first
        val candidate = NativeBaoCandidate.manifest(manifest)
        assertEquals(manifest.fragments.size - 1, candidate.fragments.size)
        assertTrue(manifest.extraBindings.any { it.id == "keykeeper" })
        assertFalse(candidate.extraBindings.any { it.id == "keykeeper" })
        for (phase in FragmentPhase.entries) {
            val old = CanonicalSharedYamlGraph.pendingR10Spec(historical, name, phase)
            val spec = CanonicalSharedYamlGraph.pendingNativeBaoSpec(new, name, phase)
            assertEquals(old.processes.filterNot { it.id in setOf("keeper", "keeper-trust-init") }.map { it.id },
                spec.processes.map { it.id })
            val bao = spec.processes.single { it.id == "bao" }
            assertEquals(listOf(RuntimeMount("bao-data", "/bao/data")), bao.volumes)
            assertEquals(setOf("bao-private", "bao-web", "identity-web"), bao.networks.toSet())
            assertFalse(bao.oneShot)
            assertFalse(spec.networks.contains("keeper-web"))
            assertTrue(PrivateDeployment.inputNames(spec).none { it.startsWith("keeper") })
            assertTrue(spec.volumes.none { it.id == "keeper-trust" })
            assertTrue(spec.processes.none { it.lateEnvironmentFile == "keeper-bao-late.env" })
            assertNull(spec.ingress)
            val binding = requireNotNull(spec.fragmentBinding)
            assertEquals(NativeBaoCandidate.RECIPE, binding.recipe)
            val v2 = NativeBaoPrincipalCandidate.spec(new, name, phase)
            assertEquals(NativeBaoPrincipalCandidate.RECIPE, v2.fragmentBinding?.recipe)
            assertEquals(spec, v2.copy(fragmentBinding = binding))
            assertNull(binding.controllerSha256)
            assertFalse(CanonicalSharedYamlGraph.sharedSourceBinding(binding.copy(controllerSha256 = oidc)))
            assertTrue(binding.resources.keys.none { it.startsWith("fragments/v3/keykeeper/") })
            val routes = CanonicalGraphCaddyfile.siteRoutes(candidate, spec)
            assertEquals(CanonicalGraphCaddyfile.siteRoutes(manifest, old), routes)
            assertEquals(CanonicalGraphCaddyfile.render(manifest, old), CanonicalGraphCaddyfile.render(candidate, spec))
            assertTrue(routes.none { it.product in setOf("keykeeper", "openbao") })
        }
    }

    @Test fun `principal recipe does not select access during either login and JWT is explicitly opt in`() {
        val principal = NativeBaoPrincipalCandidate
        val onlyOidc = principal.realmSource(realm, NativeBaoPrincipalCandidate.AuthenticationSelection(), oidc)
        assertEquals(realm["users"], onlyOidc["users"])
        assertEquals(realm["groups"], onlyOidc["groups"])
        assertNull(onlyOidc.getValue("clients").jsonArray.last().jsonObject["protocolMappers"])
        assertTrue(principal.authentication(FragmentPhase.INSTALL, onlyOidc, fakeCa).none { "keykeeper-jwt" in it.path })
        val both = principal.realmSource(realm, NativeBaoPrincipalCandidate.AuthenticationSelection(machineSecret), oidc)
        assertFails { principal.authentication(FragmentPhase.INSTALL, both, fakeCa) }
        assertFails { principal.authentication(FragmentPhase.INSTALL, both, fakeCa, machine.copy(subject = owner)) }
        assertFails { principal.authentication(FragmentPhase.RESTORE, both, fakeCa, machine) }
        val steps = principal.authentication(FragmentPhase.INSTALL, both, fakeCa, machine)
        val roles = steps.filter { it.path.endsWith("/role/principal") }.map { it.payload }
        assertEquals(2, roles.size)
        val sessionShape = setOf("token_type", "token_policies", "token_no_default_policy", "token_ttl", "token_explicit_max_ttl")
        assertEquals(roles[0].filterKeys { it in sessionShape }, roles[1].filterKeys { it in sessionShape })
        assertEquals(JsonArray(listOf(JsonPrimitive("keykeeper-session"))), roles[0]["token_policies"])
        assertEquals(JsonPrimitive(300), roles[0]["token_ttl"])
        assertTrue(roles.none { "groups_claim" in it || "keykeeper_groups" in it.toString() })
        val expectedPolicies = setOf("sys/policies/acl/keykeeper-session", "sys/policies/acl/keykeeper-vault-member")
        assertEquals(expectedPolicies, steps.filter { it.path.startsWith("sys/policies/") }.map { it.path }.toSet())
        assertTrue(steps.none { "identity/" in it.path })
    }

    @Test fun `one explicit assignment operates on verified separate entity aliases not methods`() {
        val p = NativeBaoPrincipalCandidate
        fun link(subject: String, mount: NativeBaoPrincipalCandidate.Mount, eid: String, alias: String): NativeBaoPrincipalCandidate.LinkedPrincipal {
            val identity = NativeBaoPrincipalCandidate.Principal(NativeBaoCandidate.ISSUER, subject)
            val entity = NativeBaoPrincipalCandidate.EntityReadback(eid, identity.entityName, identity.metadata)
            val create = p.entity(FragmentPhase.INSTALL, identity)
            assertNull(create.payload["policies"])
            val bind = p.alias(FragmentPhase.INSTALL, identity, entity, mount)
            assertEquals(JsonPrimitive(subject), bind.payload["name"])
            assertEquals(JsonPrimitive(eid), bind.payload["canonical_id"])
            assertEquals(JsonPrimitive(mount.accessorId), bind.payload["mount_accessor"])
            assertFails { p.alias(FragmentPhase.RESTORE, identity, entity, mount) }
            return NativeBaoPrincipalCandidate.LinkedPrincipal(identity, entity, mount,
                NativeBaoPrincipalCandidate.AliasReadback(alias, eid, subject, mount.accessorId))
        }
        val oidc = link(owner, NativeBaoPrincipalCandidate.Mount("keykeeper-oidc", "oidc", "auth_oidc_test"),
            "10000000-0000-4000-8000-000000000001", "20000000-0000-4000-8000-000000000001")
        val jwt = link(machineSubject, NativeBaoPrincipalCandidate.Mount("keykeeper-jwt", "jwt", "auth_jwt_test"),
            "10000000-0000-4000-8000-000000000002", "20000000-0000-4000-8000-000000000002")
        val roster = listOf(oidc, jwt)
        for (selection in listOf(emptySet(), setOf(oidc.principal), setOf(jwt.principal), roster.map { it.principal }.toSet())) {
            val step = p.assignment(FragmentPhase.INSTALL, roster, selection)
            assertEquals("identity/group/name/keykeeper-vault-members", step.path)
            assertEquals(JsonArray(listOf(JsonPrimitive("keykeeper-vault-member"))), step.payload["policies"])
            assertEquals(roster.filter { it.principal in selection }.map { it.entity.id },
                step.payload.getValue("member_entity_ids").jsonArray.map { it.jsonPrimitive.content })
        }
        assertFails { p.assignment(FragmentPhase.RESTORE, roster, emptySet()) }
        assertFails { p.assignment(FragmentPhase.INSTALL, listOf(jwt), setOf(oidc.principal)) }
        assertFails { jwt.copy(alias = jwt.alias.copy(mountAccessor = oidc.mount.accessorId)) }
        assertFails { jwt.copy(entity = oidc.entity) }
    }

    @Test fun `native UI reuses private TLS listener and original raft configuration`() {
        val old = OpenBaoRuntime.inputs { mapOf("ca.pem" to fakeCa, "web.pem" to "leaf", "web-key.pem" to "key") }
        val candidate = NativeBaoCandidate.runtimeInputs(old)
        assertEquals(old.keys, candidate.keys)
        assertEquals(setOf("bao.hcl"), candidate.keys.filter { candidate[it] != old[it] }.toSet())
        assertEquals(old.getValue("bao.hcl"), candidate.getValue("bao.hcl").replace("ui = true", "ui = false"))
        assertEquals("https://bao:8200/ui/", NativeBaoCandidate.UI)
    }

    @Test fun `fresh authority is separate from managed identities and does not implicitly enroll outsiders`() {
        val fresh = NativeBaoCandidate.addFreshRealmSource(realm, selector, oidc)
        val clients = fresh.getValue("clients").jsonArray
        assertEquals(listOf(managed, reader), clients.take(2))
        val userFixture = realm.getValue("users").jsonArray
        val users = fresh.getValue("users").jsonArray
        assertEquals(userFixture.drop(1), users.drop(1))
        assertEquals(listOf("users", "/keepers-example"), users.first().jsonObject.getValue("groups")
            .jsonArray.map { it.jsonPrimitive.content })
        val client = clients.last().jsonObject
        assertEquals(JsonPrimitive("keykeeper-bao-human"), client["clientId"])
        assertEquals(JsonPrimitive(false), client["publicClient"])
        assertEquals(JsonPrimitive(false), client["serviceAccountsEnabled"])
        assertEquals(JsonPrimitive("S256"), client["attributes"]?.jsonObject?.get("pkce.code.challenge.method"))
        assertEquals(JsonPrimitive("true"), client["protocolMappers"]?.jsonArray?.single()?.jsonObject
            ?.get("config")?.jsonObject?.get("full.path"))
        assertFails { NativeBaoCandidate.addFreshRealmSource(fresh, selector, oidc) }
        assertFails { NativeBaoCandidate.addFreshRealmSource(realm, NativeBaoCandidate.IdentitySelection(machineSubject), oidc) }
    }

    @Test fun `human setup only writes CAS mount and exact native grants`() {
        val fresh = NativeBaoCandidate.addFreshRealmSource(realm, selector, oidc)
        val steps = NativeBaoCandidate.originalSetup(FragmentPhase.INSTALL, fresh, fakeCa)
        assertEquals(listOf("sys/mounts/keykeeper-team-example", "keykeeper-team-example/config",
            "sys/policies/acl/keykeeper-example-human", "sys/auth/keykeeper-oidc", "auth/keykeeper-oidc/config",
            "auth/keykeeper-oidc/role/team-example"), steps.map { it.path })
        assertEquals(JsonPrimitive(true), steps[1].payload["cas_required"])
        val expectedPolicy = setOf(
            "path \"keykeeper-team-example/data/*\" { capabilities = [\"create\",\"read\",\"update\"] }",
            "path \"keykeeper-team-example/metadata\" { capabilities = [\"list\"] }",
            "path \"keykeeper-team-example/metadata/*\" { capabilities = [\"list\",\"read\"] }",
            "path \"sys/capabilities-self\" { capabilities = [\"update\"] }",
            "path \"auth/token/lookup-self\" { capabilities = [\"read\"] }",
            "path \"auth/token/revoke-self\" { capabilities = [\"update\"] }",
        )
        assertEquals(expectedPolicy, steps[2].payload.getValue("policy").jsonPrimitive.content.trim().lines().toSet())
        val config = steps[4].payload
        assertEquals(JsonPrimitive(NativeBaoCandidate.ISSUER), config["bound_issuer"])
        assertEquals(JsonPrimitive(oidc), config["oidc_client_secret"])
        assertNull(config["default_role"])
        assertFalse(oidc in steps.toString())
        val role = steps.last().payload
        assertEquals(JsonPrimitive(true), role["token_no_default_policy"])
        assertEquals(JsonPrimitive("15m"), role["token_explicit_max_ttl"])
        assertEquals(fresh.getValue("clients").jsonArray.last().jsonObject["redirectUris"], role["allowed_redirect_uris"])
        assertEquals(JsonPrimitive("/keepers-example"), role["bound_claims"]?.jsonObject?.get("keykeeper_groups"))
    }

    @Test fun `optional machine requires original native subject and only exact read`() {
        val fresh = NativeBaoCandidate.addFreshRealmSource(realm, NativeBaoCandidate.IdentitySelection(owner, machineSecret), oidc)
        assertFailsWith<IllegalArgumentException> { NativeBaoCandidate.originalSetup(FragmentPhase.INSTALL, fresh, fakeCa) }
        assertFailsWith<IllegalArgumentException> { NativeBaoCandidate.originalSetup(FragmentPhase.INSTALL, fresh, fakeCa,
            machine.copy(subject = owner)) }
        assertFailsWith<IllegalArgumentException> { NativeBaoCandidate.originalSetup(FragmentPhase.INSTALL, fresh, fakeCa,
            machine.copy(clientId = NativeBaoCandidate.HUMAN_CLIENT)) }
        val steps = NativeBaoCandidate.originalSetup(FragmentPhase.INSTALL, fresh, fakeCa, machine)
        assertEquals("auth/keykeeper-jwt/role/automation-example", steps.last().path)
        val role = steps.last().payload
        assertEquals(JsonPrimitive(machineSubject), role["bound_subject"])
        assertEquals(JsonPrimitive("5m"), role["token_explicit_max_ttl"])
        assertEquals(JsonPrimitive("Bearer"), role["bound_claims"]?.jsonObject?.get("typ"))
        assertNull(role["allowed_redirect_uris"])
        assertNull(steps.first { it.path == "auth/keykeeper-jwt/config" }.payload["oidc_client_secret"])
        assertEquals(setOf("path \"keykeeper-team-example/data/automation/example\" { capabilities = [\"read\"] }",
            "path \"auth/token/revoke-self\" { capabilities = [\"update\"] }"),
            steps.first { it.path == "sys/policies/acl/keykeeper-example-machine" }.payload.getValue("policy")
                .jsonPrimitive.content.trim().lines().toSet())
    }

    @Test fun `restore cannot replay bootstrap and retains only protected original linkage`() {
        val fresh = NativeBaoCandidate.addFreshRealmSource(realm, selector, oidc)
        assertFailsWith<IllegalArgumentException> { NativeBaoCandidate.originalSetup(FragmentPhase.RESTORE, fresh, fakeCa) }
        val inputs = NativeBaoCandidate.RestoreInputs(source, target, oidc, oidc, oidc, oidc, oidc, oidc)
        assertFailsWith<IllegalArgumentException> { inputs.copy(targetGeneration = source) }
        assertFailsWith<IllegalArgumentException> { inputs.copy(raftSha256 = "") }
        val value = NativeBaoCandidate.OriginalValue("demos/sample", 2, oidc)
        val restore = NativeBaoCandidate.RestoreContract(inputs, value, owner)
        assertEquals("keykeeper-team-example/data/demos/sample", restore.dataPath)
        assertEquals("keykeeper-example-human", restore.humanPolicy)
        assertTrue(restore.restoreWrites.isEmpty())
        assertNull(restore.machineReadPath)
        assertTrue("sys/policies/acl" in restore.denyPaths)
        assertFailsWith<IllegalArgumentException> { value.copy(version = 0) }
        val observed = NativeBaoCandidate.RestoreReadback(inputs, oidc,
            NativeBaoCandidate.CallerReadback(owner, "keykeeper-oidc", "team-example",
                setOf("keykeeper-example-human"), value), machineSubject, 400, restore.denyPaths)
        restore.requireReadback(observed)
        assertFailsWith<IllegalArgumentException> { restore.requireReadback(observed.copy(outsiderLoginStatus = 200)) }
        assertFailsWith<IllegalArgumentException> { restore.requireReadback(observed.copy(decryptedOriginalInitSha256 = machineSecret)) }
        assertFailsWith<IllegalArgumentException> { restore.requireReadback(observed.copy(human =
            observed.human.copy(effectivePolicies = observed.human.effectivePolicies + "default"))) }
        assertFailsWith<IllegalArgumentException> { restore.requireReadback(observed.copy(human =
            observed.human.copy(value = value.copy(version = value.version + 1)))) }
        val machineValue = NativeBaoCandidate.OriginalValue("automation/example", 1, machineSecret)
        val withMachine = restore.copy(machine = machine, machineOriginal = machineValue)
        val machineObserved = observed.copy(outsiderSubject = "cccccccc-cccc-4ccc-8ccc-cccccccccccc",
            machine = NativeBaoCandidate.CallerReadback(machineSubject, "keykeeper-jwt", "automation-example",
                setOf("keykeeper-example-machine"), machineValue), machineDeniedCapabilities = setOf(
                    "list:keykeeper-team-example/metadata/", "update:keykeeper-team-example/data/automation/example",
                    "read:keykeeper-team-example/data/demos/sample"))
        withMachine.requireReadback(machineObserved)
        assertFailsWith<IllegalArgumentException> { withMachine.requireReadback(observed) }
        assertFailsWith<IllegalArgumentException> { withMachine.requireReadback(machineObserved.copy(machineDeniedCapabilities = emptySet())) }
    }
}

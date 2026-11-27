package net.datamancy.platform

import java.nio.file.Files
import java.nio.file.Path
import java.util.concurrent.TimeUnit
import kotlinx.serialization.json.*
import org.junit.jupiter.api.Assumptions.assumeTrue
import org.junit.jupiter.api.io.TempDir
import kotlin.test.*

/** Artifact-backed offline checks. Do not start Caddy, the gateway, or ntfy. */
class FreshNtfyPrincipalIngressTest {
    @TempDir lateinit var scratch: Path
    private val grants = FreshNtfyGrants("tk_" + "a".repeat(32),
        "\$2a\$12\$0un/uJ8ntkji/FFOdcPUgeK4Zo/x0qsj.n6yfmRLORMk8mTKBCPu2",
        "tk_" + "b".repeat(32), "\$2a\$12\$xCgDJoYpBHHl2rsALcb/VOW8zuP/BwHHj1jFQLNdMOOVlg8EMP7t.",
        "tk_" + "c".repeat(32), "\$2a\$12\$Vm1xWeGnz3ws/cmDpvRWb.X/Z3uBmDYswlYYNaIT6Pypgx3VhIKEK")

    private fun fixture(): Path {
        val root = System.getenv("P0V3_NTFY_OFFLINE_INPUTS")
        assumeTrue(root != null, "explicit offline binary and image inventory directory required")
        return Path.of(requireNotNull(root)).toRealPath()
    }

    private fun hosts(document: String): Map<String, JsonObject> = Json.parseToJsonElement(document).jsonObject
        .getValue("apps").jsonObject.getValue("http").jsonObject.getValue("servers").jsonObject.values
        .flatMap { it.jsonObject.getValue("routes").jsonArray }.flatMap { route ->
            route.jsonObject.getValue("match").jsonArray.flatMap { it.jsonObject.getValue("host").jsonArray }
                .map { it.jsonPrimitive.content to route.jsonObject }
        }.toMap()

    private fun nodes(value: JsonElement): Sequence<JsonObject> = when (value) {
        is JsonObject -> sequenceOf(value) + value.values.asSequence().flatMap(::nodes)
        is JsonArray -> value.asSequence().flatMap(::nodes)
        else -> emptySequence()
    }

    @Test fun `actual adapted r10 ingress forwards caller credentials only after separate SSO admission`() {
        val input = fixture()
        val inventory = Json.decodeFromString<AcquiredInventory>(Files.readString(input.resolve("inventory.json")))
        val manifest = PackagedGraphFragment.pendingV3R10().first
        val name = "q-000000000074-v2"
        val spec = CanonicalSharedYamlGraph.pendingR10Spec(inventory, name)
        val native = FreshNativeIngressGrants("e".repeat(64), grants.ssoPasswordHash,
            ntfySsoToken = grants.ssoToken, bookstackApiId = "p0v3-" + "e".repeat(32),
            bookstackApiSecret = "f".repeat(64))
        assertFailsWith<IllegalArgumentException> {
            CanonicalSharedYamlGraph.freshBrowserAndIngressInputs(manifest, spec, grants, native,
                input.resolve("caddy"), controlSource = null, requireFeatureClosure = false)
        }
        assertFailsWith<IllegalArgumentException> {
            CanonicalGraphCaddyfile.adaptFresh(manifest, spec, native, input.resolve("caddy"),
                principalNtfyBrowser = true)
        }
        val refused = assertFailsWith<IllegalArgumentException> {
            CanonicalGraphCaddyfile.adaptFresh(manifest, spec, native, input.resolve("caddy"),
                requireFeatureClosure = true)
        }
        assertContains(requireNotNull(refused.message), "refusing legacy reader adaptation")
        val priorJson = CanonicalGraphCaddyfile.adaptFresh(manifest, spec, native, input.resolve("caddy"))
        val currentJson = verifyMemberPreparation(spec, priorJson) {
            // Test the same paired graph producer. Managed-control pin checks need the
            // live custody namespace; this offline probe does not claim feature closure.
            CanonicalSharedYamlGraph.freshBrowserAndIngressInputs(manifest, spec, grants,
                native.copy(ntfySsoToken = null), input.resolve("caddy"),
                controlSource = null, requireFeatureClosure = false)
        }
        val prior = hosts(priorJson)
        val current = hosts(currentJson)
        // Caddy auto-numbers mutually exclusive route groups across the file.
        // Normalize only the names, retaining each group's identity per host.
        fun normalized(route: JsonObject): String {
            val names = linkedMapOf<String, Int>()
            return Regex("\"group\":\"(group[0-9]+)\"").replace(route.toString()) { match ->
                "\"group\":\"group${names.getOrPut(match.groupValues[1]) { names.size }}\""
            }
        }
        assertEquals(prior.keys, current.keys)
        for (host in prior.keys - "ntfy.datamancy.net") {
            assertEquals(normalized(prior.getValue(host)), normalized(current.getValue(host)), host)
        }
        assertContains(prior.getValue("ntfy.datamancy.net").toString(), grants.ssoToken)
        val browser = current.getValue("ntfy.datamancy.net")
        assertFalse(browser.toString().contains(grants.ssoToken))
        val proxies = nodes(browser).filter { it["handler"] == JsonPrimitive("reverse_proxy") }.toList()
        val auth = proxies.single { it["rewrite"]?.jsonObject?.get("uri") == JsonPrimitive("/oauth2/auth") }
        assertTrue(auth.getValue("headers").jsonObject.getValue("request").jsonObject
            .getValue("delete").jsonArray.contains(JsonPrimitive("Authorization")))
        val policy = nodes(browser).single { "header_regexp" in it && it.toString().contains("Remote-Groups") }
        assertContains(policy.toString(), "admins|operators")
        assertContains(policy.toString(), "X-Webservices-Sso-Subject", ignoreCase = true)
        val browserBackend = proxies.filter { it.toString().contains("ntfy:8080") }
        assertEquals(1, browserBackend.size)
        val poll = browserBackend.single()
        assertFalse(poll.toString().contains("Authorization"))
        assertContains(poll.toString(), "X-Poll")
        val body = nodes(browser).mapNotNull { it["body"]?.jsonPrimitive?.content }.toList()
        assertEquals(CanonicalFreshNtfySource.browserPage, body.single { it.startsWith("<!doctype html>") }.trim())
        val script = body.single { it.startsWith("'use strict';") }.trim()
        assertEquals(CanonicalFreshNtfySource.browserScript, script)
        exerciseBrowserCaller(script)
        assertTrue(nodes(browser).any { it["query"]?.jsonObject?.containsKey("auth") == true })
        assertTrue(nodes(browser).any { it["query"]?.jsonObject?.containsKey("authorization") == true })
        assertFalse(browser.toString().contains("/v1/users"))
        val redirects = nodes(browser).filter { it["handler"] == JsonPrimitive("static_response") &&
            it["status_code"] == JsonPrimitive(302) }.toList()
        assertEquals(1, redirects.size)
        assertEquals("https://keycloak-auth.datamancy.net/oauth2/start?rd=https%3A%2F%2Fntfy.datamancy.net%2F",
            redirects.single().getValue("headers").jsonObject.getValue("Location").jsonArray.single().jsonPrimitive.content)
        val cold = CanonicalSharedYamlGraph.pendingR10Spec(inventory, name, FragmentPhase.RESTORE)
        assertFailsWith<IllegalArgumentException> {
            CanonicalGraphCaddyfile.render(manifest, cold, native, principalNtfyBrowser = true)
        }
    }

    private fun verifyMemberPreparation(spec: PrivateDeploymentSpec, legacy: String,
        pairedInputs: () -> Map<String, String>): String {
        val owner = com.sun.security.auth.module.UnixSystem()
        val bound = spec.copy(fragmentBinding = requireNotNull(spec.fragmentBinding).copy(
            controllerSha256 = "a".repeat(64), controllerUid = owner.uid.toInt(), controllerGid = owner.gid.toInt()))
        val inputKeys = (bound.processes.mapNotNull { it.environmentFile } +
            bound.processes.flatMap { p -> p.files.map { it.file } }).toSet()
        fun sources(config: String, ntfy: Map<String, String>) = inputKeys.associateWith { "offline input\n" } +
            ntfy + ("caddy.json" to config)
        fun snapshot(base: Path): Map<String, String> = Files.walk(base).use { files ->
            files.filter { Files.isRegularFile(it) }.toList().associate {
                base.relativize(it).toString() to ReleaseLocks.sha256(Files.readAllBytes(it))
            }
        }
        val newBase = scratch.resolve("new")
        val prepared = CanonicalSharedYamlGraph.prepareFreshGraphMember(bound, newBase, null, 10) {
            val outputs = pairedInputs()
            assertTrue(outputs.values.none { grants.ssoToken in it || "ntfy-sso:" in it })
            inputKeys.associateWith { "offline input\n" } + outputs
        }
        val poll = Files.readString(newBase.resolve(spec.name).resolve("caddy.json"))
        val newSnapshot = snapshot(newBase)
        assertEquals(prepared, CanonicalSharedYamlGraph.prepareFreshGraphMember(bound, newBase, null, 10) {
            error("prepared input must not rerender")
        })
        assertEquals(newSnapshot, snapshot(newBase))

        val oldBase = scratch.resolve("retained")
        val retained = RuntimePreparation.prepare(bound, oldBase) {
            sources(legacy, CanonicalFreshNtfySource.inputs(grants))
        }
        val retainedSnapshot = snapshot(oldBase)
        assertEquals(retained, CanonicalSharedYamlGraph.prepareFreshGraphMember(bound, oldBase, null, 10) {
            error("legacy prepared input must not rerender")
        })
        assertEquals(retainedSnapshot, snapshot(oldBase))

        val partial = scratch.resolve("partial")
        assertFailsWith<IllegalStateException> {
            RuntimePreparation.prepare(bound, partial) { error("simulate interrupted original preparation") }
        }
        val partialSnapshot = snapshot(partial)
        assertFailsWith<IllegalArgumentException> {
            CanonicalSharedYamlGraph.prepareFreshGraphMember(bound, partial, null, 10) {
                error("uncertain preparation must not rerender")
            }
        }
        assertEquals(partialSnapshot, snapshot(partial))
        return poll
    }

    private fun exerciseBrowserCaller(script: String) {
        val js = scratch.resolve("actual-adapted-client.js")
        Files.writeString(js, script)
        val check = scratch.resolve("browser-check.cjs")
        Files.writeString(check, """
            const assert = require('node:assert/strict');
            const {readFileSync} = require('node:fs');
            const {runInNewContext} = require('node:vm');
            const elements = {topic: {value: 'webservices-alerts'}, token: {value: ''}, result: {}};
            let submit, status = 200, calls = 0;
            const token = 'tk_' + 'x'.repeat(29);
            elements.poll = {addEventListener(name, fn) { assert.equal(name, 'submit'); submit = fn; }};
            runInNewContext(readFileSync(process.argv[2], 'utf8'), {
                document: {getElementById(id) { return elements[id]; }}, TextDecoder, AbortSignal,
                fetch(path, options) {
                    calls++;
                    assert.equal(elements.token.value, '');
                    assert.equal(path, '/webservices-alerts/json?poll=1');
                    assert.equal(options.headers.Authorization, 'Bearer ' + token);
                    assert.equal(options.credentials, 'same-origin');
                    assert.equal(options.redirect, 'error');
                    return new Response('<receipt>native message</receipt>', {status});
                }
            });
            (async () => {
                const event = {preventDefault() {}};
                await submit(event);
                assert.equal(calls, 0);
                elements.token.value = token;
                await submit(event);
                assert.equal(elements.result.textContent, '<receipt>native message</receipt>');
                status = 403;
                elements.token.value = token;
                await submit(event);
                assert.equal(calls, 2);
                assert.equal(elements.result.textContent, 'Access refused or session expired.');
                assert.equal(elements.token.value, '');
            })().catch(() => { process.exitCode = 1; });
        """.trimIndent())
        val child = ProcessBuilder("/usr/bin/node", check.toString(), js.toString()).directory(scratch.toFile())
            .redirectOutput(ProcessBuilder.Redirect.DISCARD).redirectError(ProcessBuilder.Redirect.DISCARD).start()
        try {
            assertTrue(child.waitFor(30, TimeUnit.SECONDS))
            assertEquals(0, child.exitValue(), "the generated browser caller did not use native header authentication")
        } finally { if (child.isAlive) child.destroyForcibly() }
    }

    @Test fun `new backend source keeps publisher scoped and never provisions shared reader`() {
        val current = CanonicalFreshNtfySource.principalBrowserInputs(grants).getValue("ntfy-config.yml")
        val prior = CanonicalFreshNtfySource.inputs(grants).getValue("ntfy-config.yml")
        assertEquals(prior.lineSequence().filterNot { "ntfy-sso:" in it }.joinToString("\n"), current)
        assertContains(current, "auth-default-access: deny-all")
        assertContains(current, "enable-signup: false")
        assertFalse(grants.ssoToken in current)
        assertFalse(grants.ssoPasswordHash in current)
    }

    @Test fun `pinned ntfy ACL CLI applies one native grant and revocation path and retained DB does not regrant`() {
        val input = fixture()
        val ntfy = input.resolve("ntfy")
        assertEquals("573de72bfac6ea2df48eb846063586ba5411e94549a369f4cf5558a0b667ad8c",
            ReleaseLocks.sha256(Files.readAllBytes(ntfy)))
        val db = scratch.resolve("auth.db")
        val config = scratch.resolve("server.yml")
        val original = CanonicalFreshNtfySource.principalBrowserInputs(grants).getValue("ntfy-config.yml")
        Files.writeString(config, original.replace("/var/cache/ntfy", scratch.toString()))
        // The pinned CLI rejects absent DB paths, but initializes an empty file;
        // no serving process, socket or original authority is needed.
        Files.createFile(db)
        fun run(vararg args: String): String {
            val output = scratch.resolve("cli.log")
            val command = ProcessBuilder(listOf(ntfy.toString()) + args.toList()).directory(scratch.toFile())
                .redirectErrorStream(true).redirectOutput(output.toFile())
            command.environment().clear()
            command.environment()["HOME"] = scratch.toString()
            command.environment()["NTFY_PASSWORD"] = "offline-only-test-password"
            val child = command.start()
            try {
                assertTrue(child.waitFor(30, TimeUnit.SECONDS), "ntfy offline CLI timed out")
                assertEquals(0, child.exitValue(), "ntfy offline CLI refused ${args.first()}")
                return Files.readString(output)
            } finally { if (child.isAlive) child.destroyForcibly() }
        }
        fun access(vararg args: String) = run("access", "--config", config.toString(), *args)
        assertContains(access(), "no access to any (other) topics")
        val users = listOf("reviewer-one", "reviewer-two")
        for (name in users) {
            run("user", "--config", config.toString(), "add", name)
            assertContains(access(name), "no topic-specific permissions")
            access(name, "webservices-alerts", "ro")
            assertContains(access(name), "read-only access to topic webservices-alerts")
        }
        fun token(vararg args: String) = run("token", "--config", config.toString(), *args)
        val actorTokens = users.associateWith { actor ->
            token("add", actor)
            requireNotNull(Regex("tk_[A-Za-z0-9]{29}\\b").find(token("list", actor))).value
        }
        assertEquals(2, actorTokens.values.toSet().size)
        access("--reset", users.first(), "webservices-alerts")
        assertContains(access(users.first()), "no topic-specific permissions")
        assertContains(access(users.last()), "read-only access to topic webservices-alerts")
        // Copy an offline, closed DB; check independently without any enqueue or account creation.
        assertFalse(Files.exists(scratch.resolve("auth.db-wal")))
        Files.copy(db, scratch.resolve("isolated.db"))
        Files.writeString(config, Files.readString(config).replace(db.toString(), scratch.resolve("isolated.db").toString()))
        assertContains(access(users.first()), "no topic-specific permissions")
        assertContains(access(users.last()), "read-only access to topic webservices-alerts")
        for (actor in users) {
            assertTrue(actorTokens.getValue(actor) in token("list", actor))
            assertFalse(actorTokens.getValue(users.single { it != actor }) in token("list", actor))
        }
    }
}

package net.datamancy.platform

import java.nio.file.Files
import java.nio.file.Path
import kotlinx.serialization.json.*

/** Pre-OCI review only. Never serialize a fragment, command, template, configuration or site value. */
internal object GuestStatePlan {
    @JvmStatic fun main(args: Array<String>) {
        println(describe(GuestPlanning.resolve(Files.readString(Path.of(args.single())))))
    }

    fun describe(plan: GuestPlan): JsonObject {
        val boot = plan.loaded.filter { it.taskBytes == null }.associate { it.ref to it.fragment }
        val pki = CanonicalGuestPki.plan(boot)
        val outputs = pki.outputs.associateBy { it.name }
        val templates = GuestSiteRender.forPlan(plan).associateBy { it.name }
        val release = boot.flatMap { (ref, f) -> GuestReleaseInputs.forFragment(ref, f).keys }.toSet()
        val oci = plan.boot.flatMap(GuestOciSiteInputs::plannedNames).toSet()
        val inputs = plan.boot.flatMap { it.inputs }.groupBy { it.name }
        val volumes = plan.loaded.flatMap { it.fragment.volumes }.map { it.id }
        require(volumes.distinct().size == volumes.size)
        return buildJsonObject {
            put("stage", "resolved-pre-oci")
            put("requestedFragments", Json.encodeToJsonElement(plan.selected.fragments))
            put("capabilities", Json.encodeToJsonElement(plan.capabilities))
            plan.auth?.let { put("auth", Json.encodeToJsonElement(it.report)) }
            put("identities", Json.encodeToJsonElement(pki.identities))
            putJsonObject("products") {
                for ((ref, f, task) in plan.loaded.sortedBy { it.ref }) putJsonObject(f.product) {
                    put("ref", ref)
                    put("manual", task != null)
                    put("providers", Json.encodeToJsonElement(f.providers.sorted()))
                    putJsonArray("endpointLinks") {
                        for (link in f.existingEndpoints.orEmpty().sortedWith(compareBy({ it.provider }, { it.daemon }, { it.network }))) {
                            addJsonObject {
                                put("provider", link.provider); put("daemon", link.daemon); put("network", link.network)
                            }
                        }
                    }
                    put("volumes", Json.encodeToJsonElement(f.volumes))
                    put("databaseAccess", Json.encodeToJsonElement(f.install.databaseAccess))
                    putJsonObject("processes") {
                        for (p in f.processes) putJsonObject(p.id) {
                            put("initializer", task == null && p.oneShot)
                            val networks = GuestNetworks.memberships(p.id, p.networks, plan.attachments)
                            put("networks", Json.encodeToJsonElement(networks.sorted()))
                            put("mounts", Json.encodeToJsonElement(p.volumes))
                            put("requires", Json.encodeToJsonElement(f.install.dependencies.getValue(p.id)))
                        }
                    }
                }
            }
            putJsonObject("inputs") {
                for ((name, uses) in inputs.toSortedMap()) putJsonObject(name) {
                    val file = templates[name]
                    val pem = outputs[name]
                    put("owner", uses.map { it.owner }.distinct().single())
                    put("purpose", uses.map { it.purpose.name }.distinct().single())
                    put("consumers", Json.encodeToJsonElement(uses.flatMap { it.consumers }.distinct().sorted()))
                    put("source", when {
                        name in oci -> "release-oci"
                        name in release || file?.releaseScript() == true -> "release"
                        pem != null -> "site-pki"
                        file != null -> "site-render"
                        name == "mastodon-rss-tokens.json" -> "native-handoff"
                        else -> "unresolved-before-oci"
                    })
                    put("references", Json.encodeToJsonElement(pem?.refs ?: file?.references().orEmpty()))
                }
            }
        }
    }
}

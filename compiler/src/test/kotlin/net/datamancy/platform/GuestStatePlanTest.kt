package net.datamancy.platform

import java.nio.file.Files
import java.nio.file.Path
import kotlinx.serialization.json.*
import kotlin.test.*

class GuestStatePlanTest {
    @Test fun preOciReviewTracksWiredPlansWithoutTemplateBodies() {
        val release = Files.readString(Path.of("release/p0-canonical-full.json"))
        val sso = buildJsonObject {
            put("schemaVersion", 2); put("authMode", "sso"); put("fullStack", true)
            put("fragments", Json.parseToJsonElement(release).jsonObject.getValue("fragments"))
        }
        for (selection in listOf(release, sso.toString(), Files.readString(Path.of("workplace/tests/stack-workplace.json")))) {
            val plan = GuestPlanning.resolve(selection)
            val review = GuestStatePlan.describe(plan)
            val products = review.getValue("products").jsonObject
            assertEquals(plan.loaded.map { it.fragment.product }.toSet(), products.keys)
            assertEquals(Json.encodeToJsonElement(plan.selected.fragments), review["requestedFragments"])
            assertEquals(plan.auth?.report?.let { Json.encodeToJsonElement(it) }, review["auth"])
            if (plan.selected.fullStack) {
                val edge = products.getValue("caddy").jsonObject
                assertFalse(JsonPrimitive("opensearch") in edge.getValue("providers").jsonArray)
                assertTrue(edge.getValue("endpointLinks").jsonArray.any { it.jsonObject["provider"] == JsonPrimitive("grafana") })
                val grafana = products.getValue("grafana").jsonObject
                assertTrue(JsonPrimitive("postgres") in grafana.getValue("providers").jsonArray)
                fun links(id: String) = products.getValue(id).jsonObject.getValue("processes").jsonObject
                    .getValue(id).jsonObject.getValue("networks").jsonArray
                assertTrue(JsonPrimitive("grafana-pg") in links("postgres"))
                assertTrue(JsonPrimitive("grafana-pg") in links("grafana"))
                assertFalse(JsonPrimitive("db-admin") in links("grafana"))
            }
            for ((_, f) in plan.loaded) {
                val product = products.getValue(f.product).jsonObject
                assertEquals(Json.encodeToJsonElement(f.install.databaseAccess), product["databaseAccess"])
                assertEquals(Json.encodeToJsonElement(f.volumes), product["volumes"])
                assertEquals(f.processes.filter { it.oneShot && f.product != "kopia" }.map { it.id }.toSet(),
                    product.getValue("processes").jsonObject.filterValues { it.jsonObject.getValue("initializer").jsonPrimitive.boolean }.keys)
            }
            val inputs = review.getValue("inputs").jsonObject
            assertEquals(plan.boot.flatMap { f -> f.inputs.map { it.name } }.toSet(), inputs.keys)
            for ((name, input) in inputs) {
                assertEquals(setOf("purpose", "owner", "references", "consumers", "source"), input.jsonObject.keys)
                assertNotEquals("unresolved-before-oci", input.jsonObject.getValue("source").jsonPrimitive.content, name)
            }
            assertFalse("{{p0:" in review.toString())
            assertFalse("BEGIN PRIVATE KEY" in review.toString())
            assertEquals(review, GuestStatePlan.describe(plan))
        }
    }
}

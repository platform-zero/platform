package net.datamancy.platform

import java.nio.file.Files
import java.nio.file.Path
import kotlinx.serialization.json.*
import kotlin.test.*

class GuestSiteRenderPlanTest {
    private fun selection(which: String) = Json.parseToJsonElement(Files.readString(Path.of("release/p0-canonical-$which.json")))
        .jsonObject.getValue("fragments").jsonArray.map { it.jsonPrimitive.content }.associateWith { ref ->
            GraphFragment.lint(Files.readAllBytes(Path.of("graph/resources/fragments/$ref/fragment.yaml"))) }

    @Test fun `full site render plan is reproducible and cannot overwrite release content or seed enrollment`() {
        val map = selection("full"); val fs = map.values.toList(); val plan = GuestSiteRender.plan(fs)
        assertEquals(plan, GuestSiteRender.plan(fs.reversed()))
        val byName = plan.associateBy { it.name }
        assertEquals(plan.size, byName.size)
        assertFalse("mastodon-rss-tokens.json" in byName)
        val release = map.flatMap { (ref, f) -> GuestReleaseInputs.forFragment(ref, f).keys }
        assertTrue(byName.keys.intersect(release.toSet()).isEmpty(), (byName.keys intersect release.toSet()).toString())
        assertTrue(plan.none { it.name.endsWith(".pem") }); assertTrue(plan.size > 50)
        assertContains(byName.getValue("identity-db-admin.env").text, "{{p0:hex:postgres-admin}}")
        assertContains(byName.getValue("forgejo-db-admin.env").text,"{{p0:hex:postgres-admin}}")
        byName["rtc-registration.yaml"]?.let { assertEquals("0440",it.mode) }
        assertTrue(GuestSiteRender.plan(selection("pair").values.toList()).isEmpty())
    }
}

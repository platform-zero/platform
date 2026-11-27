plugins {
    kotlin("jvm") version "2.2.20"
    kotlin("plugin.serialization") version "2.2.20"
    application
    jacoco
}

repositories { mavenCentral() }

// Compatibility distribution: keep v1's one-JAR graph/resource contract. Neither
// the appliance runtime nor the image builder depends on this root project.
kotlin {
    jvmToolchain(21)
    sourceSets.named("main") {
        kotlin.srcDirs("compiler/compat/kotlin", "compiler/graph-core/kotlin", "runtime/compat/kotlin",
            "compiler/src/main/kotlin/net/datamancy/platform")
    }
}
sourceSets.main { resources.setSrcDirs(listOf("graph/resources")) }

dependencies {
    implementation(project(":contracts"))
    implementation("org.jetbrains.kotlinx:kotlinx-serialization-json:1.9.0")
    implementation("org.snakeyaml:snakeyaml-engine:2.9")
    testImplementation(kotlin("test"))
    testRuntimeOnly("org.junit.platform:junit-platform-launcher:1.11.4")
}

application { mainClass.set("net.datamancy.platform.MainKt") }
// Keep archive metadata/order from changing the candidate identity on an unchanged rebuild.
tasks.withType<org.gradle.api.tasks.bundling.AbstractArchiveTask>().configureEach {
    isPreserveFileTimestamps = false
    isReproducibleFileOrder = true
}
// Unit imports may create local Python caches; these are not runtime source artifacts.
tasks.processResources {
    exclude("**/__pycache__/**", "**/*.pyc")
    from("runtime/compat/resources") { into("runtime") }
    from("release/fragment-provenance.json") {
        into("fragments/v2")
        rename { "provenance.json" }
    }
}

// Keep the source suite; do not replace hundreds of tests with a tiny allowlist.
// These known retained-rig diagnostics inspect actual host state, not fixtures.
val retainedRigTests = listOf(
    "**/Q74ImportedImageInstalledUnitTerminalTest*",
    "**/Q5962TerminalNativeReadOnlyDiagnosticTest*",
)
tasks.test {
    exclude("**/*RealIntegrationTest*")
    exclude(retainedRigTests)
    useJUnitPlatform {
        excludeTags("native", "integration", "real-domain", "sandbox-web", "native-read-only", "native-effects")
    }
}

fun Test.requireNativeOptIn(property: String) {
    doFirst {
        if (providers.gradleProperty(property).orNull != "true")
            throw GradleException("Explicit -P$property=true is required; this task is not a source-only test")
        val context = providers.gradleProperty("nativeTestContext").orNull
        if (context.isNullOrBlank() || !context.matches(Regex("[A-Za-z0-9_.:-]{8,120}")))
            throw GradleException("Explicit -PnativeTestContext=<selected-rig-or-isolated-fixture> is required")
        // Declaring context does not authorize a live test.
    }
}

tasks.register<Test>("nativeReadOnlyTest") {
    description = "Explicit opt-in inspection of retained rig state; never part of test/check"
    group = "verification"
    testClassesDirs = sourceSets.test.get().output.classesDirs
    classpath = sourceSets.test.get().runtimeClasspath
    include(retainedRigTests)
    useJUnitPlatform()
    requireNativeOptIn("nativeReadOnly")
}

tasks.register<Test>("nativeIntegrationTest") {
    description = "Explicit opt-in native checks; never part of test/check or unit coverage"
    group = "verification"
    testClassesDirs = sourceSets.test.get().output.classesDirs
    classpath = sourceSets.test.get().runtimeClasspath
    include("**/*RealIntegrationTest*")
    useJUnitPlatform()
    requireNativeOptIn("nativeIntegration")
}

jacoco { toolVersion = "0.8.13" }
tasks.jacocoTestReport {
    dependsOn(tasks.test)
    reports {
        xml.required.set(true)
        html.required.set(true)
    }
}
// Coverage reports are opt-in diagnostics. The release gate is two complete functional cycles.

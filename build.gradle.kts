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
        kotlin.srcDirs("compiler/compat/kotlin", "compiler/graph-core/kotlin", "graph/planning/kotlin", "runtime/compat/kotlin",
            "compiler/src/main/kotlin/net/datamancy/platform")
    }
}
sourceSets.main { resources.setSrcDirs(listOf("graph/resources")) }

dependencies {
    implementation("org.jetbrains.kotlinx:kotlinx-serialization-json:1.9.0")
    implementation("org.snakeyaml:snakeyaml-engine:2.9")
    testImplementation(kotlin("test"))
    testRuntimeOnly("org.junit.platform:junit-platform-launcher:1.11.4")
}

application { mainClass.set("net.datamancy.platform.MainKt") }

// Reuse the packaged graph and compatibility renderer already built by the root project.
tasks.register<JavaExec>("compileCanonicalGuest") {
    group = "distribution"
    description = "Generate the standalone canonical VM bundle from local OCI archives"
    mainClass.set("net.datamancy.platform.CompileCanonicalGuest")
    classpath = sourceSets.main.get().runtimeClasspath
    javaLauncher.set(javaToolchains.launcherFor { languageVersion.set(JavaLanguageVersion.of(21)) })
    val arguments = listOf("canonicalSelection", "canonicalOciDir", "canonicalOutputDir")
        .map { providers.gradleProperty(it) } + providers.gradleProperty("canonicalSkopeo").orElse("skopeo")
    doFirst { setArgs(arguments.map { it.get() }) }
}
tasks.register<JavaExec>("exportOperatorProfile") {
    group = "distribution"
    description = "Export a separate review-only owner projection from a full domain bundle"
    mainClass.set("net.datamancy.platform.ExportOperatorProfile")
    classpath = sourceSets.main.get().runtimeClasspath
    javaLauncher.set(javaToolchains.launcherFor { languageVersion.set(JavaLanguageVersion.of(21)) })
    val arguments = listOf("operatorReviewBundle", "operatorReviewOutput").map { providers.gradleProperty(it) }
    doFirst { setArgs(arguments.map { it.get() }) }
}
// Keep archive metadata/order from changing the candidate identity on an unchanged rebuild.
tasks.withType<org.gradle.api.tasks.bundling.AbstractArchiveTask>().configureEach {
    isPreserveFileTimestamps = false
    isReproducibleFileOrder = true
}
// ZIP external attributes otherwise inherit the checkout's umask. Only normalize
// the compiler JAR: distribution archives also contain executable launchers.
tasks.jar {
    filePermissions { unix("0644") }
    dirPermissions { unix("0755") }
}
// Unit imports may create local Python caches; these are not runtime source artifacts.
tasks.processResources {
    exclude("**/__pycache__/**", "**/*.pyc")
    from("runtime/compat/resources") {
        into("runtime")
        exclude("qualified-client-base*.Containerfile")
    }
    // Bind retained-controller provenance to the source used for this build, not a host path.
    from("src/main/kotlin/net/datamancy/platform/SiteOwnership.kt") { into("provenance") }
    from("release/fragment-provenance.json") {
        into("fragments/v2")
        rename { "provenance.json" }
    }
}

// Historical readback tests compare the original bytes. These are not build inputs
// or executable recipes in the distributed controller.
tasks.processTestResources {
    from("runtime/compat/resources") {
        include("qualified-client-base*.Containerfile")
        into("runtime")
    }
}

// Keep the source suite; do not replace hundreds of tests with a tiny allowlist.
// These known retained-rig diagnostics inspect actual host state, not fixtures.
val retainedRigTests = listOf(
    "**/Q74ImportedImageInstalledUnitTerminalTest*",
    "**/Q5962TerminalNativeReadOnlyDiagnosticTest*",
    // verifyLive attests the retired host's real Podman/Worklane store, not a VM fixture.
    "**/WorklaneFullPrepareReturnProbeTest*",
)
// Byte- and path-sensitive readbacks for a discontinued local image producer.
// They can inspect its original inputs, but must not specify a current client matrix.
val archivedClientInputTests = listOf(
    "**/QualificationClientBaseMaterializationTest*", "**/QualificationClientExecutablePathsTest*",
    "**/QualificationImageOnlyRecipeSourceTest*", "**/QualificationClientOfficialAssetAcquisitionTest*",
)
tasks.test {
    exclude(archivedClientInputTests)
    exclude("**/*RealIntegrationTest*")
    exclude(retainedRigTests)
    useJUnitPlatform {
        excludeTags("native", "integration", "native-read-only", "native-effects")
    }
}

tasks.register<Test>("archivedClientInputsTest") {
    description = "Optional offline readback of archived controller input fixtures"
    group = "verification"
    testClassesDirs = sourceSets.test.get().output.classesDirs
    classpath = sourceSets.test.get().runtimeClasspath
    include(archivedClientInputTests)
    useJUnitPlatform()
}

tasks.register<Test>("nativeReadOnlyTest") {
    description = "Optional inspection of retained rig state; never part of test/check"
    group = "verification"
    testClassesDirs = sourceSets.test.get().output.classesDirs
    classpath = sourceSets.test.get().runtimeClasspath
    include(retainedRigTests)
    useJUnitPlatform()
}

tasks.register<Test>("nativeIntegrationTest") {
    description = "Optional native checks; never part of test/check or unit coverage"
    group = "verification"
    testClassesDirs = sourceSets.test.get().output.classesDirs
    classpath = sourceSets.test.get().runtimeClasspath
    include("**/*RealIntegrationTest*")
    useJUnitPlatform()
}

jacoco { toolVersion = "0.8.13" }
tasks.jacocoTestReport {
    dependsOn(tasks.test)
    reports {
        xml.required.set(true)
        html.required.set(true)
    }
}
// Coverage reports are optional diagnostics, not appliance release prerequisites.

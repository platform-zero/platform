plugins {
    kotlin("jvm") version "2.2.20"
    kotlin("plugin.serialization") version "2.2.20"
    jacoco
}

repositories { mavenCentral() }

kotlin {
    jvmToolchain(21)
    sourceSets.main { kotlin.setSrcDirs(listOf("compiler/src/main/kotlin")) }
    sourceSets.test { kotlin.setSrcDirs(listOf("compiler/src/test/kotlin")) }
}
sourceSets.main { resources.setSrcDirs(listOf("graph/resources", "compiler/src/main/resources")) }
sourceSets.test { resources.setSrcDirs(listOf("compiler/src/test/resources")) }
tasks.test {
    useJUnitPlatform()
    inputs.files("compiler/src/test/fixture-oci.py", "image/tests/test-guest-oci-inputs.py",
        "image/derive-guest-oci-inputs.py", "scripts/derive_r9_mastodon_rendered_lua.py")
    inputs.files(fileTree("release") { include("p0-*.json", "canonical-vm-support-images.json", "upstream-refresh-*.json") },
        fileTree("qualification/journeys") { include("**/stack-*.json") },
        fileTree("workplace/tests") { include("stack-*.json") })
}

dependencies {
    implementation("org.jetbrains.kotlinx:kotlinx-serialization-json:1.9.0")
    implementation("org.snakeyaml:snakeyaml-engine:2.9")
    testImplementation(kotlin("test"))
    testRuntimeOnly("org.junit.platform:junit-platform-launcher:1.11.4")
}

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
tasks.register<JavaExec>("describeGuestState") {
    group = "verification"
    description = "Describe planned state without acquiring images or starting a guest"
    mainClass.set("net.datamancy.platform.GuestStatePlan")
    classpath = sourceSets.main.get().runtimeClasspath
    javaLauncher.set(javaToolchains.launcherFor { languageVersion.set(JavaLanguageVersion.of(21)) })
    val selection = providers.gradleProperty("stateSelection")
    doFirst { args(selection.get()) }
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
// ZIP external attributes otherwise inherit the checkout's umask.
tasks.jar {
    filePermissions { unix("0644") }
    dirPermissions { unix("0755") }
}
// Unit imports may create local Python caches; these are not runtime source artifacts.
tasks.processResources {
    exclude("**/__pycache__/**", "**/*.pyc")
    from("release/p0-canonical-full.json") { into("release") }
    from("release/fragment-provenance.json") {
        into("fragments/v2")
        rename { "provenance.json" }
    }
}

val verifyGuestCompiler by tasks.registering {
    group = "verification"
    description = "Reject controller classes and references in the VM compiler artifact"
    val artifact = tasks.jar.flatMap { it.archiveFile }
    inputs.file(artifact)
    doLast {
        val forbidden = listOf("MainKt", "GenerationRuntime", "GenerationAssembly", "PrivateDeployment",
            "PortableHostRuntime", "ReleaseTransaction", "RuntimeCommands", "RuntimeStore")
            .map { "net/datamancy/platform/$it" } + listOf("net/datamancy/appliance/contracts/", "p0-v3-platform/bin/",
                "managed-restore-controller", "identity-controller", "managed-lane-reader")
        val classes = zipTree(artifact.get()).matching { include("**/*.class") }
        check(classes.files.isNotEmpty()) { "Empty guest compiler" }
        classes.forEach { file ->
            val bytes = file.readText(Charsets.ISO_8859_1)
            for (symbol in forbidden) check(symbol !in bytes) { "${file.name} references $symbol" }
            if (file.name.substringBefore('$').substringBefore('.') == "RuntimeQuadlets") {
                val permitted = setOf("RuntimeQuadlets", "GuestUnitPlan", "GuestUnitPolicy", "GuestQuadlets",
                    "GuestDeployment", "GuestHandoff", "RuntimeProcess", "RuntimeFile", "RuntimeMount",
                    "RuntimeNetworkAlias", "ReleaseLocks", "GuestDeploymentKt")
                for (match in Regex("net/datamancy/platform/([A-Za-z0-9_]+)").findAll(bytes)) {
                    check(match.groupValues[1] in permitted) { "Renderer depends on ${match.value}" }
                }
            }
        }
    }
}
tasks.check { dependsOn(verifyGuestCompiler) }

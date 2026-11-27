plugins {
    kotlin("jvm") version "2.2.20"
    kotlin("plugin.serialization") version "2.2.20"
    application
    jacoco
}

repositories { mavenCentral() }
kotlin { jvmToolchain(21) }
dependencies {
    implementation("org.jetbrains.kotlinx:kotlinx-serialization-json:1.9.0")
    testImplementation(kotlin("test"))
    testImplementation("com.microsoft.playwright:playwright:1.55.0")
    testRuntimeOnly("org.junit.platform:junit-platform-launcher:1.11.4")
}
application { mainClass.set("net.datamancy.acceptance.MainKt") }
jacoco { toolVersion = "0.8.13" }
tasks.withType<org.gradle.api.tasks.bundling.AbstractArchiveTask>().configureEach {
    isPreserveFileTimestamps = false
    isReproducibleFileOrder = true
}
tasks.jacocoTestReport {
    dependsOn(tasks.test)
    reports { xml.required.set(true) }
}
// Coverage reports are opt-in diagnostics, not an additional qualification gate.
tasks.test {
    useJUnitPlatform { excludeTags("real-domain", "sandbox-web") }
}

tasks.register<JavaExec>("installChromium") {
    description = "Download Playwright Chromium into PLAYWRIGHT_BROWSERS_PATH"
    group = "verification"
    classpath = sourceSets.test.get().runtimeClasspath
    mainClass.set("com.microsoft.playwright.CLI")
    args("install", "chromium")
}

// Live diagnostics are never part of test/check. A task name alone is not consent:
// both an explicit opt-in and the exact live context are required before test launch.
fun Test.requireLiveContext(context: String) {
    val optIn = providers.gradleProperty("acceptanceLiveOptIn").orNull
    val declaredContext = providers.gradleProperty("acceptanceLiveContext").orNull
    doFirst {
        check(optIn == "true" && declaredContext == context) {
            "Live $name requires -PacceptanceLiveOptIn=true and -PacceptanceLiveContext=$context"
        }
    }
    // Direct JUnit runs must supply these properties independently; the test checks them too.
    systemProperty("p0v3.acceptance.liveOptIn", optIn ?: "")
    systemProperty("p0v3.acceptance.liveContext", declaredContext ?: "")
}

tasks.register<Test>("sandboxWeb") {
    description = "Independent Playwright human/agent share-revoke journey against a local Keykeeper test instance"
    group = "verification"
    testClassesDirs = sourceSets.test.get().output.classesDirs
    classpath = sourceSets.test.get().runtimeClasspath
    useJUnitPlatform { includeTags("sandbox-web") }
    requireLiveContext("sandbox-web")
}

tasks.register<Test>("realWeb") {
    description = "Diagnostic Playwright checks against real datamancy.net (not a service acceptance run)"
    group = "verification"
    testClassesDirs = sourceSets.test.get().output.classesDirs
    classpath = sourceSets.test.get().runtimeClasspath
    useJUnitPlatform { includeTags("real-domain") }
    requireLiveContext("real-domain")
    val origin = providers.gradleProperty("acceptanceRealWebOrigin").orNull
    doFirst {
        check(origin == "https://datamancy.net/") {
            "realWeb requires -PacceptanceRealWebOrigin=https://datamancy.net/ (exact diagnostic target)"
        }
    }
    systemProperty("p0v3.acceptance.realWebOrigin", origin ?: "")
    shouldRunAfter(tasks.test)
}

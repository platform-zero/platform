plugins {
    kotlin("jvm")
    kotlin("plugin.serialization")
}
repositories { mavenCentral() }
kotlin {
    jvmToolchain(21)
    sourceSets.named("main") { kotlin.srcDir(rootProject.file("graph/planning/kotlin")) }
}
dependencies { implementation("org.jetbrains.kotlinx:kotlinx-serialization-json:1.9.0") }
tasks.withType<AbstractArchiveTask>().configureEach {
    isPreserveFileTimestamps = false
    isReproducibleFileOrder = true
}

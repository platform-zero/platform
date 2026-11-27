plugins {
    kotlin("jvm")
    kotlin("plugin.serialization")
    application
}
repositories { mavenCentral() }
kotlin {
    jvmToolchain(21)
    sourceSets.named("main") { kotlin.srcDir("../graph-core/kotlin") }
}
sourceSets.test { resources.srcDir(rootProject.file("graph/appliance")) }
dependencies {
    implementation(project(":contracts"))
    implementation("org.jetbrains.kotlinx:kotlinx-serialization-json:1.9.0")
    implementation("org.snakeyaml:snakeyaml-engine:2.9")
    testImplementation(kotlin("test"))
    testRuntimeOnly("org.junit.platform:junit-platform-launcher:1.11.4")
}
tasks.test { useJUnitPlatform() }
application {
    mainClass.set("net.datamancy.appliance.compiler.SliceCompilerKt")
    applicationName = "p0-slice-compiler"
}

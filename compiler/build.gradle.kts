plugins {
    kotlin("jvm")
    kotlin("plugin.serialization")
    application
}
repositories { mavenCentral() }
kotlin { jvmToolchain(21) }
dependencies {
    implementation(project(":contracts"))
    implementation("org.jetbrains.kotlinx:kotlinx-serialization-json:1.9.0")
}
tasks.processResources {
    from(rootProject.file("graph/resources")) { include("products.json", "services.json") }
}
application {
    mainClass.set("net.datamancy.appliance.compiler.CompilerMainKt")
    applicationName = "p0-compiler"
}

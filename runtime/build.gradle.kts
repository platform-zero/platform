plugins {
    kotlin("jvm")
    application
}
repositories { mavenCentral() }
kotlin { jvmToolchain(21) }
dependencies { implementation(project(":contracts")) }
application {
    mainClass.set("net.datamancy.appliance.runtime.RuntimeMainKt")
    applicationName = "p0-runtime"
}

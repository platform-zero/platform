// The root application retains the original v1 controller artifact name.
rootProject.name = "p0-v3-platform"
include(":contracts", ":compiler", ":compiler:slice", ":runtime")
includeBuild("qualification") { name = "qualification" }

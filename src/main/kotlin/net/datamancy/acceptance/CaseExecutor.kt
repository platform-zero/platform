package net.datamancy.acceptance

import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermission
import java.util.concurrent.TimeUnit

/** Executes declared case runners. A zero exit is only a case result, never restore/2-of-2 evidence. */
data class CaseResult(val serviceId: String, val surface: Surface, val passed: Boolean)

object CaseExecutor {
    private val privatePermissions = setOf(PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE,
        PosixFilePermission.OWNER_EXECUTE)

    fun execute(inventoryPath: Path, manifestPath: Path, artifactRoot: Path, timeoutSeconds: Long = 300): List<CaseResult> {
        require(timeoutSeconds in 1..1800) { "Unbounded case timeout" }
        val suiteRoot = manifestPath.toAbsolutePath().normalize().parent.parent
        val inventory = Coverage.inventory(inventoryPath)
        val manifest = Coverage.manifest(manifestPath)
        val gaps = Coverage.gaps(inventory, manifest, suiteRoot)
        require(gaps.isEmpty()) { "Incomplete case declarations: ${gaps.size} gaps" }
        require(manifest.cases.isNotEmpty()) { "No executable cases" }
        require(!Files.exists(artifactRoot)) { "New private artifact directory required" }
        Files.createDirectory(artifactRoot)
        Files.setPosixFilePermissions(artifactRoot, privatePermissions)
        val results = mutableListOf<CaseResult>()
        for (case in manifest.cases.sortedWith(compareBy(FunctionalCase::serviceId, { it.surface.name }))) {
            require(case.serviceId.matches(Regex("[a-z][a-z0-9-]{0,63}"))) { "Unsafe case identifier" }
            val runner = suiteRoot.resolve(case.runner).toRealPath()
            require(runner.startsWith(suiteRoot.toRealPath()) && Files.isExecutable(runner)) { "Non-executable case runner" }
            val log = artifactRoot.resolve("${case.serviceId}-${case.surface.name.lowercase()}.log")
            val process = ProcessBuilder(runner.toString()).directory(suiteRoot.toFile())
                .redirectErrorStream(true).redirectOutput(log.toFile())
            // No inherited ambient tokens. Approved, host-local P0V3_* inputs must be explicitly supplied.
            val permitted = process.environment().filterKeys { it in setOf("PATH", "HOME", "JAVA_HOME", "PLAYWRIGHT_BROWSERS_PATH",
                "ANDROID_HOME", "ANDROID_AVD_HOME", "XDG_RUNTIME_DIR") || it.startsWith("P0V3_") }
            process.environment().clear()
            process.environment().putAll(permitted)
            process.environment()["P0V3_CASE_ID"] = case.serviceId
            process.environment()["P0V3_CASE_SURFACE"] = case.surface.name
            if (case.url != null) process.environment()["P0V3_CASE_URL"] = case.url
            val child = process.start()
            val finished = child.waitFor(timeoutSeconds, TimeUnit.SECONDS)
            if (!finished) child.destroyForcibly().waitFor()
            val passed = finished && child.exitValue() == 0
            results += CaseResult(case.serviceId, case.surface, passed)
        }
        return results
    }
}

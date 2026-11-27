package net.datamancy.platform

import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.NoSuchFileException
import java.nio.file.Path

/** Only for detached pre-effect denials: the production authority factory has no test override. */
internal fun detachedRefusalSelection(context: PortableInstallContext, executingJar: Path): PortableOwnedInstall {
    check(context.detachedFixture)
    val host = PortableHostRuntime.from(context)
    val release = PortableReleaseInputs.openSelected(context)
    val launcher = context.releaseRoot.resolve("controller/bin/p0-v3-platform")
    val constructor = PortableOwnedInstall::class.java.declaredConstructors.single { it.parameterCount == 5 }
    constructor.isAccessible = true
    return constructor.newInstance(context,host,release,executingJar,launcher) as PortableOwnedInstall
}

internal fun detachedRefusalRuntime(fixture: PortableOwnedInstall): GenerationRuntime {
    val context = fixture.context
    check(context.detachedFixture)
    return GenerationRuntime(context.generationBase,context.memberBase,
        backend = { error("Forbidden: detached command reached native backend") },
        capacity = { error("Forbidden: detached command reached native capacity") },
        rssSchedule = { error("Forbidden: detached command reached RSS schedule") },
        portableInstall = fixture)
}

/** Executed as a test-only main with the installed production JARs, not Gradle's
 * main class directory. It substitutes the authority opener only to test denials
 * on unprepared detached sites. The normal installed opener still rejects them.
 * No made-up bundle, owner ACK, installed unit, capture, or import is provided. */
object PortableJoinedRefusalFixture {
    @JvmStatic fun main(args: Array<String>) {
        check(args.size == 2)
        val deck = Path.of(args[0]).toRealPath()
        val executingJar = Path.of(args[1]).toRealPath()
        check(Path.of(PortableOwnerCommand::class.java.protectionDomain.codeSource.location.toURI()) == executingJar)
        check(Path.of(GenerationRuntime::class.java.protectionDomain.codeSource.location.toURI()) == executingJar)
        val selection = listOf(Triple("cedar", "c", "q-0123456789ab"), Triple("cedar", "c", "q-abcdef012345"),
            Triple("birch", "b", "q-0123456789ab"))
        val bundle = "b".repeat(64)
        val first = "e-0123456789ab"
        val second = "e-abcdef012345"
        val capture = "cap-0123456789ab"
        val verification = "ver-0123456789ab"
        for ((site, key, run) in selection) {
            val target = "q-9876543210ab"
            val contexts = listOf(run,target).associateWith { input -> PortableInstallOfflineGate.detached(deck.resolve(key),input) }
            fun entries(path: Path): List<Path> = if (Files.notExists(path,NOFOLLOW_LINKS)) emptyList()
                else Files.walk(path).use { it.sorted().toList() }
            fun protectedPaths() = contexts.values.flatMap { entries(it.generationRoot) + entries(it.memberRoot) }
            val before = protectedPaths()
            check(contexts.values.all { Files.notExists(it.generationRoot.resolve("bundle.json"),NOFOLLOW_LINKS) })
            val open: (String, String) -> PortableOwnedInstall = { inputSite,inputRun ->
                check(inputSite == site)
                val context = contexts.getValue(inputRun)
                check(context.policy.siteId == site && context.generation == inputRun)
                detachedRefusalSelection(context, executingJar)
            }
            for (command in listOf("prepare-owned", "verify-release", "install-quadlet")) {
                val words = listOf("release", "generation-portable-$command",site,run) +
                    if (command == "install-quadlet") listOf(bundle) else emptyList()
                val parsed = checkNotNull(PortableOwnerCommand.parse(words.toTypedArray()))
                try {
                    dispatchPortableOwner(parsed,{ error("Refused operation emitted a result") },open) {
                        error("Uninstalled controller selection reached runtime construction")
                    }
                    error("Missing installed distributions unexpectedly accepted by $command")
                } catch (failure: NoSuchFileException) {
                    check(Path.of(failure.file).startsWith(contexts.getValue(run).releaseRoot)) { "Unexpected selection refusal: ${failure.file}" }
                }
                check(protectedPaths() == before) { "A controller refusal changed an owner receipt path" }
                println("$site $run $command REFUSED_NO_INSTALLED_CONTROLLERS")
            }
            val cases = listOf(
                "serve" to listOf(first), "status" to listOf(first), "request-stop" to listOf(first),
                "restart" to listOf(second,first), "request-case" to listOf(first,"a".repeat(64)),
                "capture" to listOf(first,capture), "verify-capture" to listOf(first,capture,verification),
                "import-capture" to listOf(first,capture,verification,target), "restore" to listOf(first),
            )
            for ((command, tail) in cases) {
                val parsed = checkNotNull(PortableOwnerCommand.parse((listOf("release", "generation-portable-$command",site,run,bundle) + tail).toTypedArray()))
                try {
                    dispatchPortableOwner(parsed,{ error("Refused operation emitted a result") },open,::detachedRefusalRuntime)
                    error("Unprepared $command unexpectedly accepted")
                } catch (failure: NoSuchFileException) {
                    val expected = contexts.getValue(run).generationRoot
                    check(Path.of(failure.file) in setOf(expected,expected.resolve("bundle.json"))) { "Unexpected pre-effect refusal: ${failure.file}" }
                }
                check(protectedPaths() == before) { "A bundle refusal changed an owner receipt path" }
                println("$site $run $command REFUSED_NO_ORIGINAL_BUNDLE")
            }
        }
    }
}

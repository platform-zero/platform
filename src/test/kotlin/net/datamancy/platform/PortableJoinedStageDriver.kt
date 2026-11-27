package net.datamancy.platform

import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.NoSuchFileException
import java.nio.file.Path
import java.nio.file.StandardCopyOption.COPY_ATTRIBUTES
import java.nio.file.attribute.PosixFilePermissions

/** Test classpath launcher. Runs the production member/installer/retained stage from
 * the installed JAR on a reduced graph; it is not GenerationRuntime.servePortable. */
object PortableJoinedStageDriver {
    @JvmStatic fun main(args: Array<String>) {
        check(args.size == 4 && args[3] in setOf("artifacts","retained"))
        val artifacts = args[3] == "artifacts"
        val scratch = Path.of(args[0]).toRealPath()
        val released = Path.of(args[1]).toRealPath()
        val installed = Path.of(args[2]).toRealPath()
        check(Path.of(PortableRetainedLifecycle::class.java.protectionDomain.codeSource.location.toURI()) == installed)
        check(Path.of(RuntimeQuadletInstaller::class.java.protectionDomain.codeSource.location.toURI()) == installed)
        val mode = PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------"))
        val manifest = released.resolve("portable-release.json")
        val selectedSha = ReleaseLocks.sha256(Files.readAllBytes(manifest))
        if (artifacts) PortableJoinedArtifacts.capsule(scratch)
        val cases = listOf(Triple("cedar", "q-0123456789ab", false), Triple("cedar", "q-abcdef012345", true),
            Triple("birch", "q-0123456789ab", false))
        for ((site,run,loseAck) in cases) {
            val area = Files.createDirectory(scratch.resolve("$site-$run"),mode)
            fun makeRelease(destination: Path): String {
                Files.walk(released).use { paths -> paths.sorted().forEach { src ->
                    val target = destination.resolve(released.relativize(src))
                    check(!Files.isSymbolicLink(src))
                    if (Files.isDirectory(src,NOFOLLOW_LINKS)) {
                        Files.createDirectory(target, PosixFilePermissions.asFileAttribute(Files.getPosixFilePermissions(src,NOFOLLOW_LINKS)))
                    } else {
                        check(Files.isRegularFile(src,NOFOLLOW_LINKS))
                        Files.copy(src,target,COPY_ATTRIBUTES,NOFOLLOW_LINKS)
                    }
                } }
                return selectedSha
            }
            fun refuseCapture(context: PortableInstallContext, expected: String, episode: String) {
                val selection = detachedRefusalSelection(context,installed)
                val parsed = checkNotNull(PortableOwnerCommand.parse(arrayOf("release", "generation-portable-capture",
                    site, run, expected, episode, "cap-0123456789ab")))
                val root = context.generationRoot
                val entry = PortableOwnerEpisodes.current(root)
                val retained = entry.directory.resolve("stop.intent.json")
                val before = ReleasePrivateFiles.read(retained)
                try {
                    dispatchPortableOwner(parsed,{ error("Lost STOP emitted capture output") },{ s, r ->
                        check(s == site && r == run)
                        selection
                    },::detachedRefusalRuntime)
                    error("CAPTURE accepted after losing the original STOP ACK")
                } catch (failure: NoSuchFileException) {
                    check(Path.of(failure.file) == entry.directory.resolve("terminal.json")) {
                        "Did not refuse at the original STOP journal: ${failure.file}"
                    }
                }
                check(ReleasePrivateFiles.read(retained).contentEquals(before))
                check(listOf("quadlet-kopia-cap-0123456789ab.intent.json", "kopia-captures", "kopia-store")
                    .all { Files.notExists(root.resolve(it),NOFOLLOW_LINKS) })
                println("$site $run capture REFUSED_LOST_ORIGINAL_STOP_ACK")
            }
            if (artifacts) {
                PortableJoinedOwnerFixture.preparedFixture(area,siteId = site,generation = run,makeRelease = ::makeRelease) { host,_,_,_ ->
                    PortableJoinedArtifacts.images(host,PortableReleaseInputs.openSelected(host.context))
                }
            } else {
                val scenario = if (loseAck) PortableJoinedOwnerFixture.Scenario.LOST_NATIVE_STOP_ACK
                    else PortableJoinedOwnerFixture.Scenario.START_STOP_RESTART
                PortableJoinedOwnerFixture.preparedFixture(area,scenario,site,run,::makeRelease,
                    afterLostStop = if (loseAck) ::refuseCapture else null) { host,bundle,expected,verify ->
                    val release = PortableReleaseInputs.openSelected(host.context)
                    val tree = host.context.releaseRoot.resolve("controller")
                    val installedSha = RecoveryCapsule.fileHash(installed)
                    PortableJoinedOwnerFixture.exercise(host,bundle,expected,verify,delegation = { audit,bound ->
                        RuntimeQuadletDelegation(host.generationRoot,host.context.memberBase,host.context.generationBase,
                            installed = audit,host = host,requireBoundBundle = bound,detachedControllerReadback = { authority,hash ->
                                check(authority.context == host.context && hash == release.controllerSha256)
                                PinnedBackupController.verifyDistribution(tree,hash,"p0-v3-platform",host.ownerUid)
                                check(RecoveryCapsule.fileHash(tree.resolve("lib/p0-v3-platform.jar")) == installedSha)
                            })
                    },scenario = scenario)
                }
                val label = if (loseAck) "LOST_STOP_WITHOUT_REPLAY" else "INIT_READY_STOP_RESTART_STOP"
                println("$site $run reduced-retained-stage $label")
            }
        }
    }
}

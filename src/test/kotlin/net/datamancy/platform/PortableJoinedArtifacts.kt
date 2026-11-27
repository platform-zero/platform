package net.datamancy.platform

import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermissions
import kotlinx.serialization.json.*

/** Positive synthetic artifact slices, separate from the reduced retained stage. */
internal object PortableJoinedArtifacts {
    private val privateDir = PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------"))

    fun capsule(root: Path) {
        check(Path.of(RecoveryCapsule::class.java.protectionDomain.codeSource.location.toURI()).fileName.toString() == "p0-v3-platform.jar")
        val capture = PortablePositiveRecoveryFixture.capture(Files.createDirectory(root.resolve("capsule"),privateDir))
        val original = capture.source.mapValues { (_,path) -> Files.readAllBytes(path) }
        fun command(words: List<String>, expected: Int): String? {
            val lines = mutableListOf<String>()
            val errors = mutableListOf<String>()
            val returned = runCommand(words.toTypedArray(),{ lines += it },{ errors += it })
            check(returned == expected) { "Capsule parser exit $returned instead of $expected: ${errors.joinToString()}" }
            if (expected == 0) check(errors.isEmpty() && lines.size == 1) else check(lines.isEmpty() && errors.size == 1)
            return lines.singleOrNull()
        }
        val verified = Json.decodeFromString<CapsuleVerification>(checkNotNull(command(capture.verifyArgs(),0)))
        check(verified == capture.verification && verified.authenticated && !verified.functionalRestoreVerified)
        command(capture.verifyArgs("f".repeat(64)),1)
        Files.writeString(capture.source.getValue("fixture/config.json"),"changed after capture")
        Files.delete(capture.source.getValue("fixture/original.bin"))
        val target = root.resolve("capsule-extracted")
        val extracted = Json.decodeFromString<CapsuleManifest>(checkNotNull(command(capture.extractArgs(target),0)))
        check(extracted == capture.manifest)
        check(original.all { (name,bytes) -> Files.readAllBytes(target.resolve(name)).contentEquals(bytes) })
        println("capsule authenticated-verify wrong-lineage-refused fresh-extraction ORIGINAL_BYTES")
    }

    fun images(host: PortableHostRuntime, released: PortableReleaseInputs) {
        val context = host.context
        val selected = PortableImageInstall.selectShipment(released)
        check(selected.size == 65 && selected.map { it.product } == selected.map { it.product }.sorted())
        val byReference = selected.associateBy { it.archive.sourceImageReference }
        val byFile = selected.associateBy { it.archive.archive.path }
        val present = mutableSetOf<String>()
        val loads = mutableListOf<String>()
        val journal = Files.createDirectory(context.dataRoot.resolve("image-shipment-fixture"),privateDir)
        val commands = RuntimeCommands { args ->
            when (args.take(2)) {
                listOf("image","exists") -> {
                    check(args.size == 3 && args[2] in byReference)
                    RuntimeCommandResult(if (args[2] in present) 0 else 1,"")
                }
                listOf("image","inspect") -> {
                    check(args.size == 3 && args[2] in present)
                    val image = byReference.getValue(args[2]).archive
                    val row = buildJsonObject {
                        put("Id",image.expectedImageId); put("Digest",image.expectedManifestDigest)
                        put("Os","linux"); put("Architecture","amd64")
                    }
                    RuntimeCommandResult(0,JsonArray(listOf(row)).toString())
                }
                listOf("image","load") -> {
                    check(args.size == 4 && args[2] == "--input")
                    val image = byFile.getValue(args[3]).archive
                    check(present.add(image.sourceImageReference))
                    loads += image.sourceImageReference
                    RuntimeCommandResult(0,"synthetic offline load transport acknowledgement")
                }
                else -> error("Unselected image transport request")
            }
        }
        fun apply() = PortableImageInstall.apply(journal,context.policy.siteId,host.canonicalGraphRoot,
            context.bootstrap.releaseManifestSha256,selected,commands)
        val first = apply()
        check(first.map { it.product } == selected.map { it.product } && first.size == 65)
        check(loads == selected.map { it.archive.sourceImageReference }.distinct())
        check(first.count { it.importedByThisInvocation } == loads.size)
        val journals = Files.list(journal).use { it.sorted().toList() }
        check(journals.size == 1 + 3 * loads.size)
        val reobserved = apply()
        check(reobserved.none { it.importedByThisInvocation } && reobserved == first.map { it.copy(importedByThisInvocation=false) })
        check(loads.size == byReference.size && Files.notExists(host.canonicalGraphRoot,NOFOLLOW_LINKS))
        check(Files.list(journal).use { it.sorted().toList() } == journals)
        println("${context.policy.siteId} ${context.generation} image-install 65-ARCHIVES LOAD_AND_REOBSERVE_WITHOUT_REPLAY")
    }
}

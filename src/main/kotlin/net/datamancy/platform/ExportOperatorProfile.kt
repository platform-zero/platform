package net.datamancy.platform

import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.Path
import java.nio.file.StandardOpenOption.CREATE_NEW
import java.nio.file.StandardOpenOption.WRITE
import java.nio.file.attribute.PosixFilePermissions
import kotlin.system.exitProcess
import kotlinx.serialization.json.*

/** Offline compiler projection. It writes a review tree, never into the bundle. */
internal object ExportOperatorProfile {
    private val fields = listOf("owner-email","owner-login","planka-terms","qbt-legal")
    private val deliveryFields = listOf("identity-realm.json","identity-runtime.env","mail-seed.json","mail-users.json")
    private val privateMode = PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------"))

    fun export(bundle: Path, destination: Path) {
        val root = bundle.toRealPath()
        val output = destination.toAbsolutePath().normalize()
        val parent = requireNotNull(output.parent).toRealPath()
        val target = parent.resolve(output.fileName)
        require(!target.startsWith(root) && !Files.exists(target,NOFOLLOW_LINKS))
        fun member(dir: Path,name: String): String {
            val file=dir.resolve(name)
            require(Files.isDirectory(dir,NOFOLLOW_LINKS) && Files.isRegularFile(file,NOFOLLOW_LINKS) && Files.size(file) in 1..1048576)
            return Files.readString(file)
        }
        require("full-stack-sso-roster" in member(root,"site-policy.list").lineSequence().toSet())
        val inventory=member(root,"site-render.tsv")
        val bindings=member(root,"inputs.tsv")
        val names=inventory.lineSequence().filter(String::isNotEmpty).map { it.substringBefore('\t') }.toList()
        require(names.size==names.toSet().size && names.all { it.matches(Regex("[a-z][a-z0-9.-]{0,79}")) })
        val rendered=names.associateWith { member(root.resolve("site-templates"),it) }
        val mail=deliveryFields.associateWith { member(root.resolve("site-mail-templates"),it) }
        val realm=member(root.resolve("site-full-sso-templates"),"identity-realm.json")
        val projection=GuestOperatorSiteInputs.project(rendered,mail,realm)
        require(names.toSet()==projection.keys)
        val profile=buildJsonObject {
            put("profile","operator-only-sso-v1"); put("schema",5)
            putJsonObject("templates") {
                for ((file,value) in projection.toSortedMap()) put(file,ReleaseLocks.sha256(value.toByteArray(Charsets.UTF_8)))
            }
        }
        fun save(path: Path,value: String) { Files.writeString(path,value,CREATE_NEW,WRITE) }
        val created=Files.createDirectory(target,privateMode)
        val templates=Files.createDirectory(created.resolve("site-operator-sso-templates"),privateMode)
        for ((name,value) in projection) save(templates.resolve(name),value)
        val original=Files.createDirectory(created.resolve("site-full-sso-templates"),privateMode)
        save(original.resolve("identity-realm.json"),realm)
        save(created.resolve("site-render.tsv"),inventory)
        save(created.resolve("inputs.tsv"),bindings)
        save(created.resolve("site-operator-policy.list"),fields.joinToString("\n",postfix="\n"))
        // The installer separately checks this manifest against the reviewed
        // release lock. Exporting templates cannot add anything to that lock.
        save(created.resolve("site-operator-sso.json"),profile.toString()+"\n")
    }

    @JvmStatic fun main(args: Array<String>) {
        if (args.size!=2) { System.err.println("Expected FULL_DOMAIN_BUNDLE NEW_REVIEW_DIRECTORY"); exitProcess(2) }
        try { export(Path.of(args[0]),Path.of(args[1])) }
        catch (_:Exception) { System.err.println("Operator template export refused; no admission or publication."); exitProcess(1) }
        println("Wrote operator templates for review. No image admission, commissioning or publication.")
    }
}

package net.datamancy.appliance.runtime

import java.nio.file.Files
import java.nio.file.Path
import net.datamancy.appliance.contracts.UnitBundle

fun main(args: Array<String>) {
    require(args.size == 2 && args[0] == "inspect") { "usage: p0-runtime inspect BUNDLE" }
    val limit = 16 * 1024 * 1024
    val bytes = Files.newInputStream(Path.of(args[1])).use { it.readNBytes(limit + 1) }
    require(bytes.size <= limit) { "oversized bundle" }
    val bundle = UnitBundle.decode(bytes.decodeToString(throwOnInvalidSequence = true))
    println("unit-bundle v${bundle.version}: ${bundle.units.size} units; source lock ${bundle.lockSha256} (not authorized for install)")
}

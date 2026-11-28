package net.datamancy.appliance.runtime

import java.nio.file.Files
import java.nio.file.Path
import net.datamancy.appliance.contracts.UnitBundle
import net.datamancy.appliance.contracts.ProbeKind
import net.datamancy.appliance.contracts.ServiceProbe

fun main(args: Array<String>) {
    when {
        // The legacy trailing verify key and middle stage-seed key are ignored.
        args.size in 2..3 && args[0] == "verify" -> return reportSlice(Path.of(args[1]))
        args.size in 3..4 && args[0] == "stage-seed" -> return stageSeed(Path.of(args[1]), Path.of(args.last()))
        args.size == 4 && args[0] == "probe" -> return probeService(ServiceProbe(ProbeKind.valueOf(args[1]), args[2].toInt(), args[3]))
        args.size == 1 && args[0] == "boot" -> return sliceRuntime.boot()
        args.size == 2 && args[0] == "update" -> return sliceRuntime.update(Path.of(args[1]))
        args.size in 2..3 && args[0] == "kopia" -> return sliceRuntime.kopia(args[1], args.getOrNull(2))
    }
    require(args.size == 2 && args[0] == "inspect") {
        "usage: p0-runtime inspect UNIT_BUNDLE | verify SLICE_DIR (manifest report) | stage-seed SEED_DIR OUTPUT_DIR | boot | update SLICE_DIR"
    }
    val bytes = Files.readAllBytes(Path.of(args[1]))
    val bundle = UnitBundle.decode(bytes.decodeToString(throwOnInvalidSequence = true))
    println("unit-bundle v${bundle.version}: ${bundle.units.size} units; source lock ${bundle.lockSha256} (not authorized for install)")
}

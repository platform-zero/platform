package net.datamancy.appliance.compiler

import java.nio.file.Path
import net.datamancy.appliance.contracts.UnitBundle
import net.datamancy.platform.PrivateQuadlets
import net.datamancy.platform.ReleaseLocks

/** Legacy full-selection admission; the appliance profile is compiled by :compiler:slice. */
fun main(args: Array<String>) {
    require(args.size == 6) { "usage: p0-compiler LOCK CHECKSUM SIGNATURE TRUSTED_KEY APPROVED_HOSTS GUEST_STORE_ROOT" }
    val (lock, digest) = ReleaseLocks.validate(Path.of(args[0]), Path.of(args[1]), Path.of(args[2]), Path.of(args[3]), Path.of(args[4]))
    val units = PrivateQuadlets.render(lock, ReleaseLocks.approvedHosts(Path.of(args[4])), Path.of(args[5]))
    println(UnitBundle(1, digest, units.files).encode())
}

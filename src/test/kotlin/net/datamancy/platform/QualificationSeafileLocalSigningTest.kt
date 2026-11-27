package net.datamancy.platform

import kotlin.test.Test
import kotlin.test.assertFails

class QualificationSeafileLocalSigningTest {
    private val exact=QualificationSeafileSignRequest(
        id="qsign-49e46a41770d",acquisitionId="qca-40ada7004550",
        selectionSha256="cac573b19dbc5744ef63b69f1697c710537357ea06fd5679670712b1e9e531fd",
        lineageSha256="1dc0f62ac970fe6f9e879f1edd2ade3c04a9ea015a3eae2161f8e9d4500bf99b",
        publicPemSha256="a37bc6cca419af9673e1673416d83901438ce09618a91c3c782c7596393db29d")
    @Test fun `only exact approved first party Seafile evidence can enter one use signer`() {
        QualificationSeafileLocalSigning.validate(exact)
        for(foreign in listOf(exact.copy(id="qsign-not-hex"),
            exact.copy(acquisitionId="qca-906bb0474951"),
            exact.copy(selectionSha256="0".repeat(64)),
            exact.copy(lineageSha256="0".repeat(64)),
            exact.copy(publicPemSha256="0".repeat(64)),
            exact.copy(schemaVersion=2))) {
            assertFails { QualificationSeafileLocalSigning.validate(foreign) }
        }
    }
}

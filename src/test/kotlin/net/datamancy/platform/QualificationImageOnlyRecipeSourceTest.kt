package net.datamancy.platform

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/** Source-only proposal integrity. A resource SHA is not a root review or image result. */
class QualificationImageOnlyRecipeSourceTest {
    @Test fun `v4 nonroot smoke proposal changes only two more measured real CLI behaviors`() {
        fun resource(name:String)=requireNotNull(javaClass.getResourceAsStream("/runtime/$name")).use { it.readAllBytes() }
        val prior=resource("qualified-client-base-image-only-v3.Containerfile").decodeToString()
        val current=resource("qualified-client-base-image-only-v4.Containerfile")
        assertEquals("a18c07f02a980b9f592096f17581d9e346df12125dd1e030c5b62905989ed232",
            ReleaseLocks.sha256(prior.encodeToByteArray()))
        assertEquals("5696dfa33a2f2967e182559e9d0509792131270ed4f5ac2ac39523b7eeb3c4a3",
            ReleaseLocks.sha256(current))
        val avd="""# The genuine SDK returns 1 for --help; read back all FOUR generated AVDs
# instead, without starting a guest or writing into its immutable SDK root.
avds = subprocess.run(['/opt/android-sdk/cmdline-tools/latest/bin/avdmanager', 'list', 'avd'],
                      stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=25,
                      check=True, env=os.environ.copy())
if not (0 < len(avds.stdout) <= 32768 and all(
        ('Name: ' + name).encode() in avds.stdout
        for name in ('p0v3-api34', 'p0v3-api34-reader', 'p0v3-api36', 'p0v3-api36-reader'))):
    raise SystemExit('Actual non-root AVD inventory is incomplete')"""
        val seafile="""# The original upstream daemon's --help prints this exact usage and exits 1;
# --version also exits 1 silently. Demand its real signed-source CLI behavior,
# not an invented successful version response or a daemon/server start.
daemon_help = subprocess.run(['/opt/qualified-tools/seafile-v9.0.15/bin/seaf-daemon', '--help'],
                             stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                             timeout=25, check=False, env=os.environ.copy())
if (daemon_help.returncode != 1 or daemon_help.stdout !=
        b'usage: seaf-daemon [-c config_dir] [-d seafile_dir] [-w worktree_dir] [--daemon]\n'):
    raise SystemExit('Wrong actual signed Seafile daemon help behavior')"""
        assertEquals(prior.replace("checked(['/opt/android-sdk/cmdline-tools/latest/bin/avdmanager', '--help'])",avd)
            .replace("checked(['/opt/qualified-tools/seafile-v9.0.15/bin/seaf-daemon', '--version'], '9.0.15')",seafile),
            current.decodeToString())
        assertEquals(prior.substringBefore("RUN /usr/bin/python3 - <<'PY'"),
            current.decodeToString().substringBefore("RUN /usr/bin/python3 - <<'PY'"))
    }
    @Test fun `new nonroot smoke proposal has only two measured CLI corrections`() {
        fun resource(name:String)=requireNotNull(javaClass.getResourceAsStream("/runtime/$name")).use { it.readAllBytes() }
        val prior=resource("qualified-client-base-image-only-v2.Containerfile").decodeToString()
        val corrected=resource("qualified-client-base-image-only-v3.Containerfile")
        assertEquals("2fa0756a6f7f25425267ddf40d6d8c71b03708665b0783c5e5a636a4c6db1854",
            ReleaseLocks.sha256(prior.encodeToByteArray()))
        assertEquals("a18c07f02a980b9f592096f17581d9e346df12125dd1e030c5b62905989ed232",
            ReleaseLocks.sha256(corrected))
        val nss="""# NSS certutil -H prints usage but returns 1. Exercise a real ephemeral, empty
# non-root certificate DB instead; no login, trust import or host NSS changes.
with tempfile.TemporaryDirectory(prefix='p0v3-nss-source-', dir='/tmp') as nss:
    init = subprocess.run(['/opt/qualified-tools/bin/certutil', '-N', '-d', 'sql:' + nss,
                           '--empty-password'], stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                          timeout=25, check=True, env=os.environ.copy())
    if init.stdout:
        raise SystemExit('Unexpected non-root NSS initialization output')
    checked(['/opt/qualified-tools/bin/certutil', '-L', '-d', 'sql:' + nss], 'Certificate Nickname')"""
        assertEquals(prior.replace("checked(['/opt/qualified-tools/bin/certutil', '-H'])",nss)
            .replace("checked(['/opt/android-sdk/emulator/qemu/linux-x86_64/qemu-system-x86_64', '--version'])",
                "checked(['/opt/android-sdk/emulator/qemu/linux-x86_64/qemu-system-x86_64', '-version'])"),
            corrected.decodeToString())
    }
    @Test fun `new exact image-only proposal keeps original resource and inventories retained bytes`() {
        fun resource(name:String)=requireNotNull(javaClass.getResourceAsStream("/runtime/$name")).use { it.readAllBytes() }
        val old=resource("qualified-client-base.Containerfile")
        val candidate=resource("qualified-client-base-image-only-v2.Containerfile")
        assertEquals(QualificationClientBaseMaterialization.RECIPE_SHA256,ReleaseLocks.sha256(old))
        assertEquals("2fa0756a6f7f25425267ddf40d6d8c71b03708665b0783c5e5a636a4c6db1854",ReleaseLocks.sha256(candidate))
        val text=candidate.decodeToString()
        val firstRun=text.indexOf("RUN python3 - <<'PY'")
        assertTrue(firstRun>0)
        for(path in listOf("lib/x86_64-linux-gnu/ld-linux-x86-64.so.2", "lib64/ld-linux-x86-64.so.2")) {
            val marker="COPY --chown=0:0 --chmod=0755 assets/native/usr/$path /usr/$path"
            assertEquals(1,text.split(marker).size-1)
            assertTrue(text.indexOf(marker)<firstRun)
        }
        assertTrue("if device_link_libraries != 24:" in text)
        assertTrue("source.seek(0)\n        if hashlib.file_digest(source, 'sha256')" in text)
        assertTrue("values.get('avd.id') != '<build>'" in text)
        assertTrue("if len(additional_executables) != 43:" in text)
        val audited=text.substringAfter("additional_executables = set('''").substringBefore("'''.split())")
        assertFalse("/opt/android-sdk/build-tools/36.0.0/bcc_compat" in audited)
        assertFalse("/opt/android-sdk/build-tools/36.0.0/llvm-rs-cc" in audited)
        assertTrue("/opt/android-sdk/build-tools/36.0.0/apksigner" in text)
        assertTrue("/opt/android-sdk/platform-tools/adb" in text)
        assertTrue("/opt/android-sdk/emulator/qemu/linux-x86_64/qemu-system-x86_64" in text)
    }
}

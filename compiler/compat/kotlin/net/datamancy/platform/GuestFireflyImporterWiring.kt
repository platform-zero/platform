package net.datamancy.platform

/** Select read-only ServerSideUp inputs after loading the pinned r5 graph. Keep the
 * canonical descriptor and original template digests intact. */
internal object GuestFireflyImporterWiring {
    private const val config = "finance-importer-nginx.conf"
    private const val importer = "firefly-importer"

    fun project(f: GraphFragment): GraphFragment {
        if (f.id != "private-firefly-iii" || f.revision != 5) return f
        val daemon = f.processes.single { it.id == importer }
        require(daemon.userId == 33 && daemon.groupId == 33 && daemon.capabilities.isEmpty() && daemon.tmpfs == listOf("/tmp") &&
            daemon.command == listOf("/init") && f.templates.single { it.output == "finance-bootstrap-hook.sh" }.resource == "bootstrap-hook.sh")
        return f.copy(inputs = f.inputs + FragmentInput(config, f.product, FragmentInputPurpose.RUNTIME, listOf(importer)),
            templates = f.templates.map { if (it.output != "finance-bootstrap-hook.sh") it else it.copy(resource = "guest-bootstrap-hook.sh") } +
                FragmentTemplateSpec(config, "nginx.conf", FragmentTemplateFormat.LITERAL, emptyMap()),
            processes = f.processes.map { if (it != daemon) it else it.copy(tmpfs = it.tmpfs + "/run",
                files = it.files + RuntimeFile(config, "/etc/nginx/nginx.conf")) }).validate()
    }

    fun bindLaravelKey(source: String): String {
        val hook = "\u0024app->afterResolving(Kernel::class,"
        require(source.split(hook).size == 2)
        // Pinned app.php has a literal key. Bind only this site's APP_KEY before Laravel caches its configuration.
        val binding = """
            ${'$'}app->afterBootstrapping(\Illuminate\Foundation\Bootstrap\LoadConfiguration::class,
                static function (Application ${'$'}app): void {
                    if (!${'$'}app->configurationIsCached()) {
                        ${'$'}app['config']->set('app.key', env('APP_KEY'));
                    }
                });
        """.trimIndent()
        return source.replace(hook, "$binding\n\n$hook")
    }
}

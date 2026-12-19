package net.datamancy.platform

/** Select read-only ServerSideUp inputs after loading the pinned r5 graph. Keep the
 * canonical descriptor and original template digests intact. */
internal object GuestFireflyImporterWiring {
    private const val config = "finance-importer-nginx.conf"
    private const val importer = "firefly-importer"

    private val proxies = setOf("firefly-sso", "firefly-importer-sso")
    fun native(f: GraphFragment) = f.product == "firefly-iii" && f.revision == 5 && f.processes.none { it.id in proxies }

    private fun withoutIssuer(f: GraphFragment): GraphFragment {
        require(f.providers.toSet() == setOf("caddy", "postgres", "keycloak") &&
            f.processes.filter { it.entrypoint == "/bin/oauth2-proxy" }.map { it.id }.toSet() == proxies)
        val retired = proxies + "keycloak"
        fun phase(p: FragmentPhaseGraph) = p.copy(processes = p.processes - proxies,
            dependencies = (p.dependencies - proxies).mapValues { (_, deps) -> deps - retired })
        return f.copy(providers = f.providers - "keycloak", providerNetworks = f.providerNetworks - "keycloak",
            providerProcesses = f.providerProcesses - "keycloak", networks = f.networks - "identity-web",
            artifacts = f.artifacts - "firefly-sso", processes = f.processes.filterNot { it.id in proxies },
            inputs = f.inputs.mapNotNull { i -> (i.consumers - proxies).takeIf { it.isNotEmpty() }?.let { i.copy(consumers = it) } },
            install = phase(f.install), restore = phase(f.restore)).validate()
    }

    /** The remote-user guard is not a Laravel StatefulGuard. Only the generated
     * issuer stack needs a read-only bridge at Passport's consent controller. */
    fun auth(raw: GraphFragment, mode: GuestAuthGraph.Mode): GraphFragment {
        require(raw.id == "private-firefly-iii" && raw.revision == 5)
        val sso = mode == GuestAuthGraph.Mode.sso
        val f = if (sso) raw else withoutIssuer(raw)
        val provider = f.templates.single { it.output == "finance-core-authserviceprovider.php" }
        require(provider.resource == "authserviceprovider.php" && provider.format == FragmentTemplateFormat.LITERAL)
        val target = "/var/www/html/app/Http/Controllers/TokenController.php"
        val input = "finance-guest-token-controller.php"
        val daemon = f.processes.single { it.id == importer && it.artifact == "firefly-importer" }
        require(daemon.files.none { it.target == target })
        return f.copy(inputs = f.inputs + FragmentInput(input, f.product, FragmentInputPurpose.RUNTIME, listOf(importer)),
            templates = f.templates.map { if (it == provider) it.copy(resource = if (sso) "guest-consent-provider.php" else "guest-native-provider.php") else it } +
                FragmentTemplateSpec(input, "guest-token-controller.php", FragmentTemplateFormat.LITERAL, emptyMap()),
            processes = f.processes.map { if (it != daemon) it else it.copy(files = it.files + RuntimeFile(input, target)) }).validate()
    }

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

    /** The r5 literal is locked by the historical r9/r10 indexes. Select by the
     * inspected image config, which survives registry-to-OCI manifest conversion. */
    fun importerConfig(source: String, imageId: String): String {
        require(ReleaseLocks.sha256(source.encodeToByteArray()) ==
            "39d98504440b4369f1d978182ef4eaa9fc8dfdbce70701d5c5fbbf5eb31fb304") {
            "Firefly importer policy template changed; review provider restrictions"
        }
        return when (imageId) {
            // Historical canonical-vm-support-images.json.
            "4e3281b5f29ab7d6606b99b7920b95974a513805352d9450ae2e95cc84f017b1" -> source
            // v2.3.12 config/importer.php, retaining the file-only provider policy.
            "a9538afea13019071d16a4ad0f1f12c22f0870410fecee201e3b474f1ad6db2e" -> source
                .replace("'2.3.5'", "'2.3.12'")
                .replace("1790141955", "1797000780")
                .replace("['description', 'notes']", "['description', 'notes', 'note']")
                .replace("'6.6.0'", "'6.7.12'")
                .replace("'Windows-1251',", "'Windows-1251',\n        'SJIS',")
            else -> throw IllegalArgumentException("Unreviewed Firefly importer image; compare config/importer.php before upgrading")
        }
    }

    /** Keep the original owner check, job encoding and read path. Change only
     * the local save operation in the generated Debian repository. */
    fun bindJobFile(source: String): String {
        require(ReleaseLocks.sha256(source.encodeToByteArray()) ==
            "a59aed1d67ea0f01a7abda64dc7d1ee5d6ce59db3b898437205ff64586e7fda6")
        val start = source.indexOf("        if (\$disk->exists(\$path)) {", source.indexOf("public function saveToDisk("))
        val end = source.indexOf("\n    }", start)
        require(start > 0 && end > start && source.substring(start, end).endsWith("\$disk->put(\$path, \$importJob->toString());"))
        val helper = requireNotNull(javaClass.getResourceAsStream("/fragments/v3/firefly-iii/r5/guest-job-file.php"))
            .use { it.readAllBytes().decodeToString(throwOnInvalidSequence = true) }
        require(helper.startsWith("<?php\nnamespace P0\\Finance;"))
        return source.replaceRange(start, end, "        \\P0\\Finance\\GuestJobFile::save(\$disk->path(\$path), \$importJob);") +
            "\n" + helper.removePrefix("<?php\n")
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

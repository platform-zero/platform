package net.datamancy.platform

import kotlinx.serialization.json.*

/** Off-guest site templates. Only P0SITE may materialize the persistent secret slots. */
internal object GuestBusinessSiteInputs {
    private const val DOMAIN = GuestIdentitySiteInputs.ZONE
    private const val ISSUER = GuestIdentitySiteInputs.ISSUER
    private const val FINANCE_ORIGIN = "https://firefly.$DOMAIN"
    private const val IMPORTER_ORIGIN = "https://firefly-importer.$DOMAIN"
    private const val OWNER_SUB = GuestIdentitySiteInputs.OWNER_SUBJECT
    private const val OWNER_LOGIN = "{{p0:policy:owner-login}}"
    private const val OWNER_EMAIL = "{{p0:policy:owner-email}}"
    private const val GENERATION = "q-{{p0:hex12:site-generation}}"
    private const val IMPORTER_CLIENT = "{{p0:uuid:firefly-passport-client}}"

    private fun hex(slot: String) = "{{p0:hex:$slot}}"
    // The marker is unpadded; these native consumers use the padded form of 32 bytes.
    private fun base64(slot: String) = "{{p0:b64:$slot}}="

    fun forSelection(fragments: List<GraphFragment>, deskWriter: Boolean = false): Map<String, String> {
        require(fragments.map { it.product }.distinct().size == fragments.size) { "Select one revision per product" }
        return buildMap {
            for (fragment in fragments.sortedBy { it.product }) {
                val files = when (Triple(fragment.product, fragment.id, fragment.revision)) {
                    Triple("firefly-iii", "private-firefly-iii", 5) -> financeInputs(fragment)
                    Triple("bookstack", "private-bookstack", 4) -> BookStackRuntime.guestInputs(
                        "https://bookstack.$DOMAIN", ISSUER, "base64:${base64("bookstack-app-key")}",
                        hex("oidc-bookstack"), hex("mariadb-bookstack"), hex("mariadb-bookstack-migration"),
                        OWNER_LOGIN, OWNER_EMAIL, OWNER_SUB, GENERATION,
                        "p0v3-{{p0:hex32:bookstack-api-id}}", hex("bookstack-api-secret"))
                    Triple("erpnext", "private-erpnext", 1) -> ErpNextRuntime.guestInputs(
                        "https://erp.$DOMAIN", hex("mariadb-erp-migration"), hex("erp-bridge-client"), hex("valkey-erp"), subjectSso = GuestDeskAuth.wired(fragment), deskWriter = deskWriter)
                        .minus("erp-source-attestation.json") + ErpNextRuntime.guestBootstrapInputs(
                        hex("mariadb-erp-migration"), hex("mariadb-erp"), hex("mariadb-erp-cutover"),
                        hex("erp-administrator"), hex("erp-owner-password"), OWNER_LOGIN, OWNER_EMAIL, GENERATION).let { bootstrap ->
                            if (!GuestDeskAuth.wired(fragment)) bootstrap else bootstrap + mapOf(
                                "erp-oidc.json" to GuestDeskAuth.config(), "erp-site-bootstrap.env" to
                                    (bootstrap.getValue("erp-site-bootstrap.env") + "ERP_OWNER_SUB=$OWNER_SUB\n")) }
                    else -> emptyMap()
                }
                for ((name, bytes) in files) {
                    require(fragment.inputs.singleOrNull { it.name == name }?.owner == fragment.product &&
                        !name.endsWith(".pem")) { "Undeclared business site input $name" }
                    require(put(name, bytes) == null) { "Duplicate business site input $name" }
                }
            }
        }
    }

    fun erpRosterAvailable(fs: List<GraphFragment>) = GuestOwnerMail.available(fs) &&
        listOf("private-erpnext" to 1, "private-keycloak-auth-gateway" to 1, "private-caddy" to 3).all { (id, rev) ->
            fs.any { it.id == id && it.revision == rev }
        }

    fun erpRoster(delivery: Map<String,String>, files: Map<String,String>, deskWriter: Boolean = false): Map<String,String> {
        val field = "erp-restricted"
        val visitor = GuestRosterPrincipal(field, "erpvisitor", "$field-issuer", "$field-mailbox", "/erp-web")
        val writer = GuestRosterPrincipal("erp-writer", "erpwriter", "erp-writer-issuer", "erp-writer-mailbox", "/erp-web")
        val people = if (deskWriter) listOf(visitor,writer) else listOf(visitor)
        val base = guestRosterTemplates(delivery, "p0v3-edge", people, "erp-web") +
            ("caddy.json" to GuestIngressInputs.erpRoster(files.getValue("caddy.json"))) + erpWorkshop(files)
        if (!deskWriter) return base
        require("erp-oidc.json" in files)
        val realm = Json.parseToJsonElement(base.getValue("identity-realm.json")).jsonObject
        val users = realm.getValue("users").jsonArray
        val writerLogin = JsonPrimitive("{{p0:policy:erp-writer}}")
        require(users.count { it.jsonObject["username"] == writerLogin } == 1)
        val self = buildJsonObject { putJsonArray("account") { add("view-profile") } }
        return base + mapOf("identity-realm.json" to JsonObject(realm + ("users" to JsonArray(users.map { u ->
            if (u.jsonObject["username"] != writerLogin) u else JsonObject(u.jsonObject + ("clientRoles" to self))
        }))).toString(), "erp-site-bootstrap.env" to base.getValue("erp-site-bootstrap.env") +
            "ERP_SITE_PROFILE=workshop-with-writer-v1\nERP_CUSTOMER_WRITER_SUB={{p0:uuid:erp-writer-sub}}\n")
    }

    fun erpOperator(files: Map<String,String>): Map<String,String> {
        val bootstrap = files.getValue("erp-site-bootstrap.env")
        require("erp-oidc.json" in files && bootstrap.endsWith("\n"))
        val keys = bootstrap.lineSequence().filter(String::isNotEmpty).map {
            require('=' in it); it.substringBefore('=')
        }.toList()
        require(keys.size == keys.toSet().size && keys.toSet() == setOf("ERP_MIGRATION_PASSWORD",
            "ERP_RUNTIME_PASSWORD", "ERP_ADMIN_PASSWORD", "ERP_GENERATION", "ERP_OWNER_LOGIN",
            "ERP_OWNER_EMAIL", "ERP_OWNER_PASSWORD", "ERP_OWNER_SUB", "PYTHONDONTWRITEBYTECODE"))
        return mapOf("erp-site-bootstrap.env" to bootstrap + "ERP_SITE_PROFILE=operator-pending-setup-v1\n")
    }

    fun erpWorkshop(files: Map<String,String>): Map<String,String> {
        val bootstrap = files.getValue("erp-site-bootstrap.env")
        require("ERP_OWNER_EMAIL=" in bootstrap && "ERP_DESK_FIXTURE" !in bootstrap && bootstrap.endsWith("\n"))
        return mapOf(
            "erp-site-bootstrap.env" to bootstrap + "ERP_DESK_FIXTURE=workshop-v1\n" +
                "ERP_VISITOR_LOGIN={{p0:policy:erp-restricted}}\nERP_VISITOR_PASSWORD={{p0:hex:erp-restricted-native}}\n" +
                (if ("erp-oidc.json" in files) "ERP_VISITOR_SUB={{p0:uuid:erp-restricted-sub}}\n" else ""))
    }

    private fun financeInputs(fragment: GraphFragment): Map<String, String> {
        val native = GuestFireflyImporterWiring.native(fragment)
        val importer = FreshFinanceImporterSource.guestInputs(IMPORTER_CLIENT, base64("firefly-importer-app-key"),
            IMPORTER_ORIGIN, FINANCE_ORIGIN, ISSUER, hex("firefly-importer-generation"))
        return FireflyCanonical.guestDatabaseInputs(FINANCE_ORIGIN, IMPORTER_ORIGIN, "base64:${base64("firefly-app-key")}",
            hex("postgres-admin"), hex("firefly-runtime"), hex("firefly-migration"),
            OWNER_EMAIL, OWNER_SUB, ISSUER, GENERATION, IMPORTER_CLIENT, native) + (if (native) emptyMap() else mapOf(
            "firefly-sso.env" to GuestIdentitySiteInputs.oauth2ProxyEnvironment(FreshFinanceSsoSource.guestEnvironment("firefly-sso")),
            "firefly-importer-sso.env" to GuestIdentitySiteInputs.oauth2ProxyEnvironment(FreshFinanceSsoSource.guestEnvironment("firefly-importer-sso")))) +
            mapOf("firefly-importer.env" to if (!native) importer else importer.replaceOne("FIREFLY_OIDC_ISSUER=$ISSUER\n", "")) + financePolicies(fragment)
    }

    private fun financePolicies(fragment: GraphFragment): Map<String, String> {
        val base = "/fragments/v3/firefly-iii/r5/"
        fun literal(name: String): String {
            val t = fragment.templates.single { it.output == name && it.format == FragmentTemplateFormat.LITERAL }
            val source = requireNotNull(javaClass.getResourceAsStream(base + t.resource)).use {
                it.readAllBytes().decodeToString(throwOnInvalidSequence = true) }
            return FragmentTemplates.render(t, source, emptyMap())
        }
        val d = '$'
        val files = mapOf(
            "finance-native-api.caddyfile" to literal("finance-native-api.caddyfile")
                .replaceOne("header_up X-Forwarded-Host firefly.datamancy.net", "header_up X-Forwarded-Host firefly.$DOMAIN"),
            "finance-importersubjects.php" to literal("finance-importersubjects.php")
                // Pinned importer 2.3.5 also declares these four disabled providers. Only file may be enabled.
                .replaceOne("'lunchflow', 'eb', 'akahu'", "'lunchflow', 'obg', 'eb', 'teller', 'fints', 'basiq', 'akahu'")
                .replaceOne("!preg_match('~^https://auth\\.[a-z0-9.-]+/realms/p0v3${d}~D', ${d}issuer)", "${d}issuer !== '$ISSUER'"),
            "finance-subjectboundary.php" to literal("finance-subjectboundary.php")
                .replaceOne("!preg_match('~^https://auth\\.([a-z0-9.-]+)/realms/p0v3${d}~D', ${d}issuer, ${d}match)\n" +
                    "                || (string) config('importer.url') !== 'https://firefly.'.${d}match[1]",
                    "${d}issuer !== '$ISSUER'\n                || (string) config('importer.url') !== '$FINANCE_ORIGIN'"),
            "finance-initialize-policy.php" to literal("finance-initialize-policy.php")
                .replaceOne("'https://firefly.datamancy.net'", "'$FINANCE_ORIGIN'")
                .replaceOne("    umask(0077);\n", "    umask(0077);\n" + importerGenerationAdapter()))
        val directFiles = if (!GuestFireflyImporterWiring.native(fragment)) files else files + mapOf(
            "finance-subjectboundary.php" to requireNotNull(javaClass.getResourceAsStream(base + "guest-native-boundary.php")).use { it.readAllBytes().decodeToString(throwOnInvalidSequence = true) },
            "finance-importersubjects.php" to files.getValue("finance-importersubjects.php")
                .replaceOne("getenv('FIREFLY_OIDC_ISSUER') ?: ''", "(string) config('importer.url')")
                .replaceOne("${d}issuer !== '$ISSUER'", "${d}issuer !== '$FINANCE_ORIGIN'")
                .replaceOne("'issuer' => ${d}issuer", "'nativeLedger' => ${d}issuer")
                .replaceOne("request()->server('HTTP_X_FORWARDED_USER')", "request()->attributes->get('p0_native_finance_id')")
                .replaceOne("!self::uuid(${d}subject)", "!preg_match('/^[1-9][0-9]{0,18}${d}/D', ${d}subject)")
                .replaceOne("getenv('FIREFLY_OIDC_ISSUER').", "(string) config('importer.url')."))
        val deferred = requireNotNull(javaClass.getResourceAsStream(base + "guest-site-templates.json"))
            .use { Json.decodeFromString<Set<String>>(it.readAllBytes().decodeToString(throwOnInvalidSequence = true)) }
        require(files.keys == deferred) { "Firefly site policy inventory changed" }
        return directFiles
    }

    // Keep RestoreAccessReset's compact generation ABI. The persisted, independent slot gives
    // each guest importer a stable label, not evidence of restore or Passport client issuance.
    private fun importerGenerationAdapter(): String {
        val d = '$'
        return """
                ${d}seed = getenv('P0_GUEST_IMPORTER_GENERATION_SEED');
                if (!is_string(${d}seed) || !preg_match('/^[a-f0-9]{64}${d}/D', ${d}seed)
                    || getenv('P0V3_GENERATION') !== false
                    || !putenv('P0V3_GENERATION=q-'.substr(hash('sha256', ${d}seed), 0, 12))) {
                    throw new RuntimeException('Importer guest generation refused');
                }
        """.trimIndent().prependIndent("    ") + "\n"
    }

    private fun String.replaceOne(from: String, to: String): String {
        require(split(from).size == 2) { "Canonical business template anchor changed" }
        return replace(from, to)
    }
}

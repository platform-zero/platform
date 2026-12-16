package net.datamancy.platform

import java.nio.file.Path
import kotlinx.serialization.json.*

/** Private native SMTP/IMAP fixture; no public mail, relay, auto-updates or serving recovery administrator. */
internal object MailRuntime {
    const val IMAGE = "localhost/p0v3-mail-server@sha256:418138750a79ff8a41c33f6aa9bd3513c8986e4926423cbb9449ff34ba8ccad1"
    const val ID = "403ca11f84a0233623d5055a905af47a2ab805823dda9c525eac16ac9cc56a1b"
    const val INIT_IMAGE = "localhost/p0v3-mail-bootstrap@sha256:4bf167ae8a50da33fd8981247deda2195cf3cb835ecddfbb0a983ce74d8cff9c"
    const val INIT_ID = "2e5756b3310d047ff636e3c8bac4f50e2e64312309f3167cb93a181013374a41"
    fun spec(name: String = "mail"): PrivateDeploymentSpec {
        fun files(vararg names: String) = names.map { RuntimeFile(it, "/run/secrets/$it") }
        val data = listOf(RuntimeMount("mail", "/data"))
        return PrivateDeploymentSpec(name = name, volumes = listOf(RuntimeVolume("mail", 2000)), processes = listOf(
            RuntimeProcess("mail-init", INIT_IMAGE, INIT_ID, 2000, entrypoint = "/usr/bin/python3", command = listOf("/run/secrets/mail-bootstrap.py"),
                files = files("mail-bootstrap.py", "mail-seed.json", "users.json", "generation", "mail-store.json"), environmentFile = "bootstrap.env", volumes = data,
                oneShot = true, memoryMiB = 2048, apparmorProfile = "p0v3-private-v1"),
            RuntimeProcess("mail", IMAGE, ID, 2000, dependencies = listOf("mail-init"), entrypoint = "/bin/sh", command = listOf("-ec", "test -s /data/store/CURRENT; cmp /data/ready /run/secrets/generation; exec /usr/local/bin/stalwart --config /run/secrets/mail-store.json"),
                files = files("mail-store.json", "generation", "ca.pem"), environmentFile = "mail.env", volumes = data, memoryMiB = 2048, apparmorProfile = "p0v3-private-v1",
                readiness = listOf("/usr/bin/curl", "--fail", "--silent", "--max-time", "5", "--cacert", "/run/secrets/ca.pem", "https://mail:8443/healthz/live"))
        )).also { PrivateDeployment.validate(it) }
    }
    // Native recovery inserts a WebUI before the API is available. Deny its HTTP fetch
    // at a closed loopback proxy, then disable that exact built-in object before serving.
    private const val OFFLINE_HTTP = "HTTP_PROXY=http://127.0.0.1:9\nHTTPS_PROXY=http://127.0.0.1:9\nALL_PROXY=http://127.0.0.1:9\nNO_PROXY=127.0.0.1,localhost,mail\n"

    fun storeConfig(): String = """{"@type":"RocksDb","path":"/data/store","poolWorkers":2}"""

    fun runtimeEnvironment(): String =
        "STALWART_HOSTNAME=mail\nSTALWART_PUBLIC_URL=https://mail:8443\nTOKIO_WORKER_THREADS=2\nHOME=/tmp\n" + OFFLINE_HTTP

    internal fun bootstrapEnvironment(recoveryPassword: String): String =
        "STALWART_RECOVERY_MODE=1\nSTALWART_RECOVERY_ADMIN=admin:$recoveryPassword\nSTALWART_RECOVERY_MODE_LOG_LEVEL=warn\nTOKIO_WORKER_THREADS=2\nHOME=/tmp\n" + OFFLINE_HTTP

    private fun bootstrapScript(): String = requireNotNull(javaClass.getResourceAsStream("/runtime/mail-bootstrap.py"))
        .use { it.readAllBytes().decodeToString(throwOnInvalidSequence = true) }

    internal fun siteBootstrapScript(ownerMailCapable: Boolean = false, wikiRosterCapable: Boolean = false,
        seafileRosterCapable: Boolean = false, ntfyRosterCapable: Boolean = false, alertmanagerRosterCapable: Boolean = false,
        sogoRosterCapable: Boolean = false, prometheusRosterCapable: Boolean = false,
        masRosterCapable: Boolean = false, hubRosterCapable: Boolean = false, grafanaRosterCapable: Boolean = false,
        erpRosterCapable: Boolean = false, searchRosterCapable: Boolean = false, financeRosterCapable: Boolean = false,
        choreRosterCapable: Boolean = false, localMailCapable: Boolean = false, financeSsoRoster: Boolean = false, forgeSsoRoster: Boolean = false,
        homeSsoRoster: Boolean = false, mediaSsoRoster: Boolean = false, socialSsoRoster: Boolean = false,
        boardSsoRoster: Boolean = false, sogoSsoRoster: Boolean = false, fullStack: Boolean = false, laneReview: Boolean = false, workplace: Boolean = false): String {
        require(!workplace || (!laneReview && !fullStack && localMailCapable && !sogoSsoRoster &&
            forgeSsoRoster && masRosterCapable && searchRosterCapable && boardSsoRoster && mediaSsoRoster && homeSsoRoster && socialSsoRoster))
        require(!laneReview || (forgeSsoRoster && masRosterCapable && !fullStack && !localMailCapable))
        require(!(forgeSsoRoster || homeSsoRoster || mediaSsoRoster || socialSsoRoster || boardSsoRoster || sogoSsoRoster) || ownerMailCapable)
        require(!financeSsoRoster || financeRosterCapable)
        require(!localMailCapable || sogoRosterCapable)
        require(ownerMailCapable || !(wikiRosterCapable || seafileRosterCapable || ntfyRosterCapable ||
            alertmanagerRosterCapable || prometheusRosterCapable || masRosterCapable || hubRosterCapable || grafanaRosterCapable || erpRosterCapable || searchRosterCapable || financeRosterCapable || choreRosterCapable))
        // Keep native provisioning, response checks and durable fences verbatim.
        // Narrow the compatibility script's fixture import to the empty directory.
        val script = bootstrapScript()
        val start = "    users = json.loads((configuration / 'users.json').read_text()); passwords = {}\n"
        val end = "    credential = os.environ['STALWART_RECOVERY_ADMIN']\n"
        val (before, usersAndAfter) = script.split(start).also { require(it.size == 2) }
        val (hashing, after) = usersAndAfter.split(end).also { require(it.size == 2) }
        if (ownerMailCapable || sogoRosterCapable) {
            val historical = "user not in ('alice', 'bob', 'outsider') or "
            require(historical in hashing)
            val allowed = listOfNotNull("{'mailbox', 'sender'}".takeIf { ownerMailCapable },
                "{'mailbox', 'sender', 'sogovisitor', 'sogoexcluded', 'groupwriter', 'groupvisitor'}".takeIf { sogoSsoRoster && !localMailCapable },
                "{'mailbox', 'sender', 'sogovisitor', 'sogoexcluded', 'sogoreader', 'alice', 'bob', 'outsider'}".takeIf { sogoSsoRoster && localMailCapable },
                "{'mailbox', 'sender', 'fjowner', 'fjcollab', 'fjvisitor', 'fjexcluded'}".takeIf { forgeSsoRoster },
                "{'mailbox', 'sender', 'homeresident', 'homeexcluded'}".takeIf { homeSsoRoster },
                "{'mailbox', 'sender', 'mediaviewer', 'mediavisitor', 'mediaexcluded'}".takeIf { mediaSsoRoster },
                "{'mailbox', 'sender', 'socialreader', 'socialvisitor', 'socialexcluded'}".takeIf { socialSsoRoster },
                "{'mailbox', 'sender', 'boardeditor', 'boardviewer', 'boardoutsider', 'boardexcluded'}".takeIf { boardSsoRoster },
                "{'mailbox', 'sender', 'alertsvisitor'}".takeIf { alertmanagerRosterCapable },
                "{'mailbox', 'sender', 'membera', 'memberb', 'nonmember'}".takeIf { wikiRosterCapable },
                "{'mailbox', 'sender', 'filereader', 'fileoutsider'}".takeIf { seafileRosterCapable },
                "{'mailbox', 'sender', 'notifysubscriber', 'notifyvisitor'}".takeIf { ntfyRosterCapable },
                "{'groupwriter', 'groupvisitor'}".takeIf { sogoRosterCapable },
                "{'alice', 'bob', 'outsider'}".takeIf { localMailCapable },
                "{'mailbox', 'sender', 'metricsvisitor'}".takeIf { prometheusRosterCapable },
                "{'mailbox', 'sender', 'masmembera', 'masmemberb', 'masnonmember'}".takeIf { masRosterCapable },
                "{'mailbox', 'sender', 'elementmembera', 'elementmemberb', 'elementnonmember'}".takeIf { masRosterCapable },
                "{'mailbox', 'sender', 'hubalice', 'hubbob', 'huboutsider'}".takeIf { hubRosterCapable },
                "{'mailbox', 'sender', 'grafanamaintainer', 'grafanaviewer'}".takeIf { grafanaRosterCapable },
                "{'mailbox', 'sender', 'erpvisitor'}".takeIf { erpRosterCapable },
                "{'mailbox', 'sender', 'searchreader', 'searchexcluded'}".takeIf { searchRosterCapable },
                (if (financeSsoRoster) "{'mailbox', 'sender', 'financemember', 'financepeer', 'financeexcluded'}" else "{'mailbox', 'sender', 'financepeer'}").takeIf { financeRosterCapable },
                "{'mailbox', 'sender', 'choreassignee', 'chorevisitor'}".takeIf { choreRosterCapable })
            // Full sites must have the exact combined roster, not an arbitrary subset or
            // the union of every historically supported profile (especially local submission).
            val fullIds = ("mailbox sender groupwriter groupvisitor postwriter postreader postvisitor " +
                "sogowriter sogoguest sogosender sogoreceiver sogoother sogodraftdenied sogopostdenied membera memberb nonmember " +
                "filereader fileoutsider hubalice hubbob huboutsider hubnotelab hubnotevisitor elementmembera elementmemberb elementnonmember " +
                "boardlead boardeditor boardviewer boardoutsider boardexcluded fjowner fjcollab fjvisitor fjexcluded " +
                "homewebexcluded homewebresident homewebobserver homephoneexcluded homephoneresident homephoneobserver mediawebexcluded mediawebviewer mediawebvisitor mediaphoneexcluded mediaphoneviewer mediaphonevisitor socialreader socialvisitor socialexcluded " +
                "socialwriter socialphoneposter socialphonereceiver socialphonevisitor socialphoneexcluded importermember importerpeer importerexcluded " +
                "erpvisitor erpwriter grafanamaintainer grafanaviewer financemember financepeer financeexcluded choreassignee chorevisitor chorelead " +
                "metricsoperator metricsdenied exporteroperator exporterdenied identityoperator identitydenied " +
                "backupoperator backupdenied guardoperator guarddenied metricsvisitor searchreader searchexcluded grafanaexcluded seafilewriter officewriter officereader officeoutsider " +
                "filesphonewriter filesphonereader filesphoneoutsider qbtoperator qbtdenied").split(' ') +
                listOf("chatphone", "callweb", "callphone").flatMap { case -> listOf("membera", "memberb", "nonmember").map { case + it } }
            val refused = if (workplace) {
                val ids = ("mailbox sender alice bob outsider boardeditor boardexcluded boardoutsider boardviewer " +
                    "elementmembera elementmemberb elementnonmember fjcollab fjexcluded fjowner fjvisitor " +
                    "membera memberb nonmember fileoutsider filereader searchexcluded searchreader hubalice hubbob huboutsider " +
                    "homeexcluded homeresident mediaexcluded mediaviewer mediavisitor socialexcluded socialreader socialvisitor").split(' ')
                "set(users) != {${ids.joinToString(", ") { "'$it'" }}} or len(set(users.values())) != len(users)"
            } else if (laneReview) {
                "set(users) != {'mailbox', 'sender', 'elementmembera', 'elementmemberb', 'elementnonmember', " +
                    "'fjowner', 'fjcollab', 'fjvisitor', 'fjexcluded'} or len(set(users.values())) != len(users)"
            } else if (fullStack) {
                require(ownerMailCapable && sogoSsoRoster && !localMailCapable)
                "set(users) != {${fullIds.joinToString(", ") { "'$it'" }}} or len(set(users.values())) != len(users)"
            } else "users != {} and (set(users) not in [${allowed.joinToString(", ")}] or len(set(users.values())) != len(users))"
            val guard = if (fullStack) """
                profile = os.environ.get('P0_MAIL_PROFILE')
                if profile == 'operator-private-drafts-v1':
                    expected = {'mailbox', 'sender', 'groupoperator'}
                    if type(users) is not dict or frozenset(users) != expected or len(set(users.values())) != len(users):
                        raise RuntimeError('Unexpected operator mail principals')
                    matches = [s['arguments']['create'] for s in json.loads(seed) if s['method'] == 'x:Account/set']
                    if len(matches) != 1 or set(matches[0]) != expected:
                        raise RuntimeError('Unexpected operator mail account recipe')
                    accounts = matches[0]
                    permissions = {k: a['permissions']['enabledPermissions'] for k,a in accounts.items()}
                    if (len({a['name'] for a in accounts.values()}) != 3 or accounts['sender']['name'] != 'p0verify' or
                            accounts['groupoperator']['name'] != 'groupoperator' or any(a['roles'] != {'@type': 'User'} or
                            a['domainId'] != '#domain' or a['permissions']['@type'] != 'Replace' or
                            a['credentials'] != {'0': {'@type': 'Password', 'secret': '@password:'+k}}
                            for k,a in accounts.items()) or permissions['sender'] != {'authenticate':True,'emailSend':True} or
                            permissions['mailbox'] != dict.fromkeys(('authenticate','emailReceive','imapAuthenticate',
                                'imapCapability','imapExamine','imapSearch','imapFetch'), True) or
                            {'emailSend','emailReceive'} & permissions['groupoperator'].keys()):
                        raise RuntimeError('Operator verification and draft mail are not isolated')
                elif profile is not None or $refused:
                    raise RuntimeError('Unexpected private mail principals')
            """.trimIndent().prependIndent("    ") + "\n" else
                "    if $refused:\n        raise RuntimeError('Unexpected private mail principals')\n"
            return before + start + guard + hashing.replace(historical, "") + end + after
        }
        return before + "    if json.loads((configuration / 'users.json').read_text()) != {}:\n" +
            "        raise RuntimeError('Site mail initializer requires an empty account directory')\n" +
            "    passwords = {}\n" + end + after
    }

    internal fun siteSeed(domain: String, certificate: String, key: String): String =
        seed(domain, certificate, key, includeFixtureAccounts = false)

    /** Extra native objects only in the opt-in fresh-site recipe. The transport user cannot
     * read mail, and the owner is not given delivery/administration rights on the mail service. */
    internal fun ownerDeliverySeed(base: String): String {
        val original = Json.parseToJsonElement(base).jsonArray
        require(original.none { it.jsonObject["method"] == JsonPrimitive("x:Account/set") })
        // The pinned native server rejects p0.invalid as a managed domain. Preserve the
        // original signed identity/address and To header: map one local SMTP envelope
        // recipient to the same owner's mailbox in our existing domain, never relay it.
        val rewrite = Json.parseToJsonElement("""{"match":{"0":{"if":"sender == 'p0verify@p0.home.arpa' && rcpt == '{{p0:policy:owner-email}}'","then":"'{{p0:policy:owner-login}}@p0.home.arpa'"}},"else":"false"}""")
        val stage = original.single { it.jsonObject["method"] == JsonPrimitive("x:MtaStageRcpt/set") }.jsonObject
        val rcpt = stage.getValue("arguments").jsonObject.getValue("update").jsonObject.getValue("singleton").jsonObject
        require(rcpt["allowRelaying"]?.jsonObject?.get("else") == JsonPrimitive("false") && "rewrite" !in rcpt)
        val addressed = JsonObject(stage + ("arguments" to buildJsonObject { putJsonObject("update") {
            put("singleton", JsonObject(rcpt + ("rewrite" to rewrite))) } }))
        val accounts = buildJsonObject {
            put("method", "x:Account/set"); putJsonObject("arguments") { putJsonObject("create") {
                for ((id, name) in mapOf("mailbox" to "{{p0:policy:owner-login}}", "sender" to "p0verify")) putJsonObject(id) {
                    put("@type", "User"); put("name", name); put("domainId", "#domain")
                    putJsonObject("credentials") { putJsonObject("0") { put("@type", "Password"); put("secret", "@password:$id") } }
                    putJsonObject("roles") { put("@type", "User") }
                    putJsonObject("permissions") { put("@type", "Replace"); putJsonObject("enabledPermissions") {
                        put("authenticate", true)
                        val rights = if (id == "sender") listOf("emailSend") else listOf("emailReceive", "imapAuthenticate",
                            "imapCapability", "imapExamine", "imapSearch", "imapFetch")
                        rights.forEach { put(it, true) }
                    } }
                    putJsonObject("quotas") { put("maxDiskQuota", 4194304); put("maxEmails", 16) }
                }
            } }
        }
        return JsonArray(original.map { if (it == stage) addressed else it } + accounts).toString()
    }

    private fun seed(domain: String, certificate: String, key: String, includeFixtureAccounts: Boolean): String {
        fun obj(text: String) = Json.parseToJsonElement(text).jsonObject
        val steps = mutableListOf<JsonObject>()
        fun step(type: String, operation: String, value: JsonObject) { steps += buildJsonObject { put("method", "x:$type/set"); putJsonObject("arguments") { put(operation, value) } } }
        fun update(type: String, text: String) = step(type, "update", buildJsonObject { put("singleton", obj(text)) })
        step("Domain", "create", obj("""{"domain":{"name":"$domain","certificateManagement":{"@type":"Manual"},"dkimManagement":{"@type":"Manual"},"dnsManagement":{"@type":"Manual"}}}"""))
        step("Certificate", "create", buildJsonObject { putJsonObject("certificate") {
            putJsonObject("certificate") { put("@type", "Text"); put("value", certificate) }
            putJsonObject("privateKey") { put("@type", "Text"); put("secret", key) }
        } })
        update("SystemSettings", """{"defaultHostname":"mail.$domain","defaultDomainId":"#domain","defaultCertificateId":"#certificate","maxConnections":128,"maxBufferedMemory":67108864,"includeSecrets":false}""")
        for (store in listOf("BlobStore", "InMemoryStore", "SearchStore")) update(store, """{"@type":"Default"}""")
        // Updating the synthesized Disabled default is a no-op and is not persisted in 1.0.1.
        step("Asn", "create", obj("""{"asn":{"@type":"Disabled"}}"""))
        update("SpamSettings", """{"enable":false,"spamFilterRulesUrl":null}""")
        steps += obj("""{"method":"x:Application/get","arguments":{},"bindBuiltinApplication":"builtin-ui"}""")
        step("Application", "update", obj("""{"#builtin-ui":{"enable":false}}"""))
        update("MtaStageAuth", """{"require":{"else":"true"},"mustMatchSender":{"else":"true"},"saslMechanisms":{"else":"[plain, login]"}}""")
        update("MtaStageRcpt", """{"allowRelaying":{"else":"false"},"maxRecipients":{"else":"5"}}""")
        step("Tracer", "create", obj("""{"console":{"@type":"Stdout","enable":true,"level":"info","ansi":false}}"""))
        step("MtaVirtualQueue", "create", obj("""{"queue":{"name":"local","threadsPerNode":2}}"""))
        step("MtaRoute", "create", obj("""{"local-route":{"@type":"Local","name":"local"}}"""))
        step("MtaDeliverySchedule", "create", obj("""{"local-schedule":{"name":"local","queueId":"#queue","expiry":{"@type":"Ttl"}}}"""))
        update("MtaOutboundStrategy", """{"route":{"else":"'local'"},"schedule":{"else":"'local'"}}""")
        step("NetworkListener", "create", buildJsonObject {
            for ((protocol, port) in listOf("smtp" to 2465, "imap" to 2993, "http" to 8443)) putJsonObject(protocol) {
                put("name", protocol); put("protocol", protocol); put("useTls", true); put("implicitTls", true); put("maxConnections", 64)
                putJsonObject("bind") { put("0.0.0.0:$port", true) }
            }
        })
        if (includeFixtureAccounts) steps += fixtureAccounts()
        return JsonArray(steps).toString()
    }

    private fun fixtureAccounts(): JsonObject = buildJsonObject {
        put("method", "x:Account/set")
        val permissions = listOf("authenticate", "emailSend", "emailReceive", "imapAuthenticate", "imapCapability", "imapId", "imapList", "imapLsub", "imapNamespace", "imapSelect", "imapExamine", "imapStatus", "imapSearch", "imapSort", "imapFetch", "imapStore", "imapAppend", "imapCreate", "imapDelete", "imapRename", "imapCopy", "imapMove", "imapExpunge", "imapSubscribe", "imapThread", "imapIdle", "imapEnable", "imapMyRights", "imapAclGet", "imapListRights", "imapMetadataGet", "imapMetadataPrivate")
        putJsonObject("arguments") { putJsonObject("create") {
            for (user in listOf("alice", "bob", "outsider")) putJsonObject(user) {
                put("@type", "User"); put("name", user); put("domainId", "#domain")
                putJsonObject("credentials") { putJsonObject("0") { put("@type", "Password"); put("secret", "@password:$user") } }
                putJsonObject("roles") { put("@type", "User") }
                putJsonObject("permissions") { put("@type", "Replace"); putJsonObject("enabledPermissions") { permissions.forEach { put(it, true) } } }
                putJsonObject("quotas") { put("maxDiskQuota", 33554432); put("maxEmails", 100) }
            }
        } }
    }

    fun inputs(pki: () -> Map<String, String> = { PrivateWebPki.generate("mail") }): Map<String, String> {
        val certificates = pki()
        return mapOf("ca.pem" to certificates.getValue("ca.pem"), "mail-seed.json" to seed("p0v3.example.org",
            certificates.getValue("web.pem"), certificates.getValue("web-key.pem"), includeFixtureAccounts = true),
            "mail-store.json" to storeConfig(),
            "generation" to RuntimePreparation.password() + "\n",
            "users.json" to buildJsonObject { listOf("alice", "bob", "outsider").forEach { put(it, RuntimePreparation.password()) } }.toString(),
            "bootstrap.env" to bootstrapEnvironment(RuntimePreparation.password()),
            "mail.env" to runtimeEnvironment(),
            "mail-bootstrap.py" to bootstrapScript())
    }
    fun prepare(base: Path = PrivateDeployment.BASE, name: String = "mail", store: RuntimeStore = RuntimeStore.LEGACY): Path = RuntimePreparation.prepare(spec(name).copy(store = store), base) { inputs() }
}

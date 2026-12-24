package net.datamancy.platform

/** Compose only selected producers. Ownership and modes come from the actual canonical mounts. */
internal object GuestSiteRender {
    data class File(val name: String, val text: String, val owner: String, val mode: String, val purpose: FragmentInputPurpose) {
        fun row() = "$name\t$owner\t$mode\t$purpose"
        fun releaseScript() = "{{p0:" !in text && name.substringAfterLast('.') in setOf("js","cjs","php","sh","py","rb")
        fun references() = slot.findAll(text).map { it.groupValues[1] + ":" + it.groupValues[2] }.distinct().sorted().toList()
    }
    private val slot = Regex("\\{\\{p0:(hex|hex12|hex32|uuid|b64|b64url|json-pem|vapid-private|vapid-public|policy|qbt-pbkdf|bcrypt):([a-z][a-z0-9-]{0,63})}}")
    fun policyFields(files: List<File>): List<String> = files.flatMap { file -> slot.findAll(file.text)
        .filter { it.groupValues[1] == "policy" }.map { it.groupValues[2] }.toList() }.distinct().sorted()

    fun forPlan(plan: GuestPlan, fragments: List<GraphFragment> = plan.boot) = with(plan.selected) {
        plan(fragments, grafanaTokens = disposableGrafanaTokens, financeTokens = disposableFinanceTokens,
            laneReview = disposableLaneReview, grafanaRoster = disposableGrafanaRoster, erpRoster = disposableErpRoster,
            searchRoster = disposableSearchRoster, financeRoster = disposableFinanceRoster, choreRoster = disposableChoreRoster,
            localMail = disposableLocalMail, fullStack = fullStack, auth = plan.auth, homeRoster = disposableHomeRoster,
            mediaRoster = disposableMediaRoster, socialRoster = disposableSocialRoster, boardRoster = disposableBoardRoster)
    }

    fun plan(fragments: List<GraphFragment>, grafanaRoster: Boolean = false, erpRoster: Boolean = false,
        searchRoster: Boolean = false, financeRoster: Boolean = false, choreRoster: Boolean = false, localMail: Boolean = false,
        auth: GuestAuthGraph.Plan? = null, homeRoster: Boolean = false, mediaRoster: Boolean = false, socialRoster: Boolean = false, boardRoster: Boolean = false, fullStack: Boolean = false,
        grafanaTokens: Boolean = false, financeTokens: Boolean = false, laneReview: Boolean = false): List<File> {
        val workplace = auth?.workplace == true
        require(!financeTokens || (financeRoster && !fullStack && (workplace || (!grafanaTokens && auth?.mode == GuestAuthGraph.Mode.direct))))
        require(!grafanaTokens || (grafanaRoster && !fullStack && (workplace || auth?.mode == GuestAuthGraph.Mode.direct)))
        val inputs = fragments.flatMap { it.inputs }.groupBy { it.name }
        val processes = fragments.flatMap { it.processes }
        val outputs = mutableMapOf<String,String>()
        for (producer in listOf(GuestDatabaseInputs::forSelection, GuestCoreSiteInputs::forSelection,
                { fs -> GuestAppSiteInputs.forSelection(fs, auth?.report?.routeLabels?.get("jupyterhub") == "native", fullStack) }, GuestGrafanaAuth::inputs, { fs -> GuestFederationSiteInputs.forSelection(fs, grafanaRoster, erpRoster, searchRoster, financeRoster, choreRoster, localMail, homeRoster, mediaRoster,
                    baoRoster = auth?.report?.journeys?.get(GuestOpenBaoAuth.ref) in setOf("private_bao_human", "private_bao_parity"),
                    kopiaOperator = auth?.report?.journeys?.get("v3/kopia/r1") == "scoped_operator_sso", socialRoster = socialRoster, boardRoster = boardRoster, fullStack = fullStack, laneReview = laneReview, workplace = workplace) }, GuestIdentitySiteInputs::forSelection,
                { fs -> GuestBusinessSiteInputs.forSelection(fs, fullStack) }, { fs -> GuestSocialSiteInputs.forSelection(fs, auth != null, fullStack) }, { fs -> GuestLocalSiteInputs.forSelection(fs, choreRoster, workplace || auth?.mode == GuestAuthGraph.Mode.direct, fullStack) })) {
            for ((name,text) in producer(fragments)) {
                require(outputs.put(name,text) == null) { "Duplicate site renderer: $name" }
            }
        }
        GuestPostgres.render(fragments, outputs)
        if (fragments.any { it.id == "private-caddy" && it.revision == 3 }) {
            for ((name, text) in GuestIngressInputs.forSelection(fragments, auth, grafanaTokens, financeTokens)) require(outputs.put(name, text) == null)
        }
        return outputs.toSortedMap().map { (name,text) ->
            val uses = inputs[name] ?: error("Renderer for unselected input $name")
            require(text.isNotBlank() && '\u0000' !in text && "{{p0:" !in text.replace(slot, "") &&
                !text.contains("BEGIN PRIVATE KEY") && !text.contains(".datamancy.net")) { "Invalid private site template: $name" }
            require(slot.findAll(text).filter { it.groupValues[1] == "json-pem" }.all {
                name == "mail-seed.json" && it.groupValues[2] in setOf("mail-cert","mail-key") }) { "Foreign embedded key or certificate in $name" }
            require(slot.findAll(text).filter { it.groupValues[1].startsWith("vapid-") }.all {
                name in setOf("mastodon.env","mastodon-migrate.env") && it.groupValues[2] == "mastodon" })
            for (m in slot.findAll(text)) {
                val (format, key) = m.destructured
                when (format) {
                    "policy" -> require(when (key) {
                        "owner-login", "owner-email" -> true
                        "planka-terms" -> name == "fixture-terms.md" && text.trimEnd('\n') == m.value
                        "qbt-legal" -> name == "qbittorrent-qbittorrent.conf"
                        "chore-lead" -> fullStack && name == GuestChoreAuth.leadSignup && uses.singleOrNull()?.let {
                            it.owner == "donetick" && it.purpose == FragmentInputPurpose.BOOTSTRAP &&
                                it.consumers == listOf("donetick-actors-init")
                        } == true && processes.filter { p -> p.files.any { it.file == name } }.map { it.id } == listOf("donetick-actors-init")
                        else -> false
                    }) { "Invalid operator policy binding in $name" }
                    "qbt-pbkdf", "bcrypt" -> require(key == "qbt-native" && name ==
                        if (format == "bcrypt") "caddy.json" else "qbittorrent-qbittorrent.conf")
                }
            }
            val readers = processes.filter { p -> p.files.any { it.file == name } }
            val uids = readers.map { it.userId }.distinct().sorted()
            val owner = when (uids.size) {
                0 -> "0:0" // Podman reads EnvironmentFile as root.
                1 -> "${uids.single()}:${readers.map { it.groupId }.distinct().singleOrNull() ?: uids.single()}"
                2 -> { // Isolated, read-only mounts in both containers; never make their shared token world-readable.
                    val gid = readers.filter { it.userId == uids.last() }.map { it.groupId }.distinct().single(); require(gid > 0)
                    "${uids.first()}:$gid"
                }
                else -> error("No scoped private file mode for $name")
            }
            File(name,if (name == "fixture-terms.md" && text.trimEnd('\n') == "{{p0:policy:planka-terms}}") text.trimEnd('\n') else text,owner,if (uids.size == 2) "0440" else "0400",uses.map { it.purpose }.distinct().single())
        }
    }
}

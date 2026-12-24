package net.datamancy.platform

/** Offline site templates. The site worker owns slot materialization and all PEM files.
 * MAS requires the site realm's confidential matrix-mas client (oidc-mas slot, S256,
 * exact upstream callback). Its native Synapse admin traffic and Synapse's MAS
 * API traffic need a private reciprocal network binding; neither is a public route.
 * The RTC authorizer also needs the site WSS route and its trusted ingress CA.
 */
internal object GuestFederationSiteInputs {
    private const val zone = "p0.home.arpa"
    private const val issuer = "https://auth.$zone/realms/p0v3"
    private const val matrix = "matrix.$zone"
    private const val mas = "https://matrix-auth.$zone"
    private const val rtc = "matrix-rtc.$zone"
    private const val rtcOrigin = "https://$rtc"
    private const val chat = "chat.$zone"

    private val audited = mapOf(
        "element" to ("private-element" to 2),
        "livekit" to ("private-livekit-matrix-rtc" to 1),
        "mailserver" to ("private-native-mailserver" to 1),
        "matrix-authentication-service" to ("private-matrix-authentication-service" to 3),
        "sogo" to ("private-sogo-mail-groupware" to 2),
        "synapse" to ("private-synapse" to 1))

    fun sogoDraftsCapable(fs: List<GraphFragment>) = fs.any { it.product == "mailserver" && it.id == "private-native-mailserver" && it.revision == 1 } &&
        fs.any { it.product == "sogo" && it.id == "private-sogo-mail-groupware" && it.revision == 2 }

    fun forSelection(fragments: List<GraphFragment>, grafanaRoster: Boolean = false, erpRoster: Boolean = false,
        searchRoster: Boolean = false, financeRoster: Boolean = false, choreRoster: Boolean = false, localMail: Boolean = false, homeRoster: Boolean = false, mediaRoster: Boolean = false,
        kopiaOperator: Boolean = false, socialRoster: Boolean = false, boardRoster: Boolean = false, fullStack: Boolean = false, laneReview: Boolean = false, workplace: Boolean = false,
        baoRoster: Boolean = false): Map<String, String> {
        require(fragments.map { it.product }.distinct().size == fragments.size) { "Select one revision per product" }
        val selected = fragments.filter { audited[it.product] == (it.id to it.revision) }
        val owners = selected.map { it.product }.toSet()
        val admin = hex("postgres-admin")
        val matrixShared = hex("matrix-mas-shared")
        val apiKey = hex("livekit-api-key")
        val apiSecret = hex("livekit-api-secret")
        val result = sortedMapOf<String, String>()
        for (fragment in selected) {
            val outputs = when (fragment.product) {
                "element" -> mapOf("element.json" to MatrixRuntime.elementConfig(matrix, mas, rtcOrigin, chat))
                "livekit" -> mapOf(
                    "livekit.yaml" to LiveKitRuntime.serverConfig(rtc, apiKey, apiSecret, guestMedia = true),
                    // The fragment starts only livekit.yaml. No site template activates TURN or publishes a port.
                    "livekit-turn-template.yaml" to LiveKitRuntime.serverConfig(rtc, apiKey, apiSecret, turnEnabled = true, guestMedia = true),
                    "rtc-authorizer.env" to LiveKitRuntime.authorizerEnvironment(matrix, "wss://$rtc/livekit/sfu", apiKey, apiSecret) +
                        "SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt\n")
                "mailserver" -> mapOf(
                    "mail-bootstrap.env" to MailRuntime.bootstrapEnvironment(hex("mail-recovery-admin")),
                    "mail-bootstrap.py" to MailRuntime.siteBootstrapScript(GuestOwnerMail.available(fragments),
                        GuestOwnerMail.available(fragments) && fragments.any(GuestWiki::selected), GuestSeafileRoster.available(fragments),
                        baoRoster = baoRoster, ntfyRosterCapable = GuestNtfyRoster.available(fragments),
                        alertmanagerRosterCapable = GuestAlertmanagerRoster.available(fragments),
                        sogoRosterCapable = sogoDraftsCapable(fragments),
                        localMailCapable = localMail && sogoDraftsCapable(fragments),
                        prometheusRosterCapable = GuestOwnerMail.prometheusRoster(fragments) || GuestCrowdsecAuth.enabled(fragments) || kopiaOperator || fragments.any(GuestTransferAuth::wired),
                        masRosterCapable = GuestMasRoster.capable(fragments),
                        hubRosterCapable = GuestHubRoster.available(fragments),
                        grafanaRosterCapable = grafanaRoster && GuestGrafanaRoster.available(fragments),
                        erpRosterCapable = erpRoster && GuestBusinessSiteInputs.erpRosterAvailable(fragments),
                        searchRosterCapable = searchRoster && fragments.any { it.id == "private-searxng" && it.revision == 1 },
                        forgeSsoRoster = fragments.any(GuestForgejoAuth::wired), laneReview = laneReview, workplace = workplace,
                        homeSsoRoster = homeRoster && fragments.any(GuestHomeAuth::wired),
                        mediaSsoRoster = mediaRoster && fragments.any(GuestMediaAuth::wired),
                        socialSsoRoster = socialRoster && fragments.any(GuestSocialAuth::wired),
                        boardSsoRoster = boardRoster && fragments.any(GuestBoardAuth::wired),
                        sogoSsoRoster = fragments.any(GuestGroupwareAuth::wired), fullStack = fullStack,
                        financeSsoRoster = financeRoster && fragments.any { f -> f.product == "firefly-iii" && f.templates.any { it.resource == "guest-consent-provider.php" } },
                        financeRosterCapable = financeRoster && fragments.any { it.id == "private-firefly-iii" && it.revision == 5 },
                        choreRosterCapable = choreRoster && fragments.any { it.id == "private-donetick" && it.revision == 3 }),
                    "mail-generation" to hex("mail-generation") + "\n",
                    "mail-seed.json" to MailRuntime.siteSeed(zone, "{{p0:json-pem:mail-cert}}", "{{p0:json-pem:mail-key}}"),
                    // Stalwart can serve its native listeners with no accounts.
                    "mail-users.json" to "{}")
                "matrix-authentication-service" -> MatrixIdentityRuntime.serverInputs(admin, hex("postgres-mas"),
                    hex("oidc-mas"), hex("mas-encryption"), matrixShared, mas, issuer, matrix, "https://$chat",
                    allowedUsernames = "", providerName = "Private Keycloak", localPasswords = GuestElementAuth.native(fragment))
                "sogo" -> SogoRuntime.siteInputs(admin, hex("postgres-sogo"), zone, "groupware.$zone").let {
                    if (GuestGroupwareAuth.wired(fragment)) it + GuestGroupwareAuth.inputs(localMail, fullStack) else it
                }
                "synapse" -> SynapseRuntime.serverInputs(admin, hex("postgres-synapse"), matrix).toMutableMap().apply {
                    if ("matrix-authentication-service" in owners) {
                        this["synapse-homeserver.yaml"] = getValue("synapse-homeserver.yaml") +
                            MatrixRtcRuntime.delegatedAuthentication(matrixShared)
                    }
                    if ("livekit" in owners) {
                        this["synapse-homeserver.yaml"] = getValue("synapse-homeserver.yaml") +
                            MatrixRtcRuntime.rtcTransport(rtcOrigin) + "serve_server_wellknown: true\n"
                    }
                    this["rtc-registration.yaml"] = MatrixRtcRuntime.registrationConfig(matrix,
                        hex("rtc-as-token"), hex("rtc-hs-token"))
                }
                else -> error("No federation renderer for ${fragment.product}")
            }
            val ref = "v3/${fragment.product}/r${fragment.revision}"
            val sourced = GuestReleaseInputs.forFragment(ref, fragment).keys +
                GuestReleaseInputs.privateEnvironmentTemplates(ref).keys
            val owned = fragment.inputs.filter { it.owner == fragment.product }.map { it.name }.toSet()
            for ((name, text) in outputs) {
                require(!name.endsWith(".pem")) { "PEM belongs to the site PKI worker: $name" }
                if (name in owned && name !in sourced) {
                    require(result.put(name, text) == null) { "Duplicate federation template: $name" }
                }
            }
        }
        return result
    }

    private fun hex(slot: String) = "{{p0:hex:$slot}}"
}

package net.datamancy.platform

import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json

/** Same endpoint and file mapping for controller and guest. Material is never requested by the guest compiler. */
internal data class ServerTlsInputs(val host: String, val ca: String, val cert: String, val key: String) {
    fun bind(material: Map<String, String>) = mapOf(ca to material.getValue("ca.pem"),
        cert to material.getValue("web.pem"), key to material.getValue("web-key.pem"))
}

internal object CanonicalGuestPki {
    @Serializable data class Identity(val id: String, val authority: String, val cn: String, val usage: String,
        val dns: List<String> = emptyList()) {
        fun row() = "identity\t$id\t$authority\t$cn\t$usage\t${dns.joinToString(",").ifEmpty { "-" }}"
    }
    @Serializable private data class Recipe(val identities: List<Identity> = emptyList(),
        val outputs: Map<String,List<String>> = emptyMap(), val privateOutputs: Set<String> = emptySet(),
        // Explicit additional readers of the same site identity, emitted only when the graph
        // asks for the scoped Caddy mount. The regular service copies retain their owners.
        val ingressAliases: Map<String,List<String>> = emptyMap())
    data class Output(val name: String, val refs: List<String>, val reader: String, val purpose: FragmentInputPurpose) {
        fun row() = "output\t$name\t${refs.joinToString(",")}\t$reader\t$purpose"
    }
    data class Plan(val identities: List<Identity>, val outputs: List<Output>) {
        fun rows() = identities.map { it.row() } + outputs.map { it.row() }
    }
    private val slug = Regex("[a-z][a-z0-9-]{0,39}")
    fun plan(selected: Map<String,GraphFragment>): Plan {
        val fragments = selected.values
        val inputs = fragments.flatMap { it.inputs }.groupBy { it.name }
        val processes = fragments.flatMap { it.processes }
        val recipes = selected.mapValues { (ref, _) -> javaClass.getResourceAsStream("/fragments/$ref/guest-identities.json")?.use {
            Json.decodeFromString<Recipe>(it.readAllBytes().decodeToString()) } ?: Recipe() }.toMutableMap()
        val tls = FragmentRecipes.postgresTls
        selected["v2/postgres/r1"]?.let { pg ->
            require(tls.host in pg.processes.map { it.id } && tls.ca in pg.exportedInputs)
            require(recipes.getValue("v2/postgres/r1") == Recipe())
            recipes["v2/postgres/r1"] = Recipe(listOf(Identity(tls.host,tls.host,tls.host,"server",listOf(tls.host))),
                buildMap { put(tls.cert,listOf("cert:${tls.host}")); put(tls.key,listOf("key:${tls.host}"));
                    if (tls.ca in inputs) put(tls.ca,listOf("ca:${tls.host}")) })
        }
        selected["v3/firefly-iii/r5"]?.let { f ->
            require("postgres" in f.providers && "v2/postgres/r1" in selected)
            val r = recipes.getValue("v3/firefly-iii/r5"); require(FireflyCanonical.databaseCaInput !in r.outputs)
            recipes["v3/firefly-iii/r5"] = r.copy(outputs = r.outputs + (FireflyCanonical.databaseCaInput to listOf("ca:${tls.host}")))
        }
        selected["v3/jupyterhub/r1"]?.takeIf { f -> f.processes.any { it.id == GuestHubRoster.notebookUser } }?.let {
            val ref = "v3/jupyterhub/r1"
            val r = recipes.getValue(ref)
            val host = GuestHubRoster.notebookUser
            val id = "jupyterhub-$host"
            require(r.identities.none { it.id == id })
            val trust = "jupyterhub-trust.pem"
            recipes[ref] = r.copy(identities=r.identities + Identity(id,id,host,"server",listOf(host)), outputs=r.outputs + mapOf(
                "$id-web.pem" to listOf("cert:$id"), "$id-web-key.pem" to listOf("key:$id"),
                trust to (r.outputs.getValue(trust) + "ca:$id")))
        }
        val ids = recipes.values.flatMap { it.identities }.sortedBy { it.id }
        val byId = ids.associateBy { it.id }; require(byId.size == ids.size) { "Duplicate site identity" }
        val cas = ids.filter { it.usage != "sign" }.map { it.authority }.toSet()
        for (identity in ids) with(identity) {
            require(slug.matches(id) && slug.matches(cn) && usage in setOf("server","client","node","sign")) { "Invalid identity: $id" }
            require(if (usage == "sign") authority == "-" && id !in cas else slug.matches(authority))
            require(dns.size <= 16 && dns.distinct() == dns && dns.all { h -> h.length <= 253 && h.split('.').all(slug::matches) &&
                (!h.contains('.') || h.endsWith(".p0.home.arpa") || h in setOf("alice.hub","bob.hub")) }) { "Invalid private SAN for $id: $dns" }
            require(dns.isEmpty() == (usage == "client" || usage == "sign"))
        }
        val selectedRecipes = recipes.mapValues { (ref,r) ->
            val f = selected.getValue(ref)
            val copies = CanonicalPrivateIngressTrust.frontLeaves.filter { it.product == f.product }
                .flatMap { it.guestCopies.entries }.associate { (original, alias) -> alias to original }
            require(r.outputs.keys.containsAll(r.privateOutputs) && r.ingressAliases.keys.none { it in r.outputs } &&
                r.ingressAliases.all { (name, sources) ->
                    copies[name]?.let { r.outputs[it] == sources } == true
                }) { "Invalid scoped ingress copy in $ref" }
            val selectedCopies = r.ingressAliases.filterKeys { it in inputs }
            require(selectedCopies.isEmpty() || selectedCopies.keys == copies.keys) { "Incomplete Caddy leaf/key pair in $ref" }
            r.copy(outputs = r.outputs + selectedCopies, ingressAliases = selectedCopies)
        }
        val outputs = selectedRecipes.flatMap { (ref,r) -> r.outputs.map { (name, sources) ->
            val f = selected.getValue(ref); val uses = inputs.getValue(name)
            require(name.endsWith(".pem") && uses.all { it.owner == f.product } && sources.isNotEmpty() && sources.distinct() == sources)
            val readers = processes.filter { p -> p.files.any { it.file == name } }
            require(readers.map { it.id }.toSet() == uses.flatMap { it.consumers }.toSet())
            for (value in sources) {
                val type = value.substringBefore(':'); val id = value.substringAfter(':'); require(value == "$type:$id")
                when (type) {
                    "ca" -> require(id in cas) { "Missing issuer for $name: $id" }
                    "key", "cert" -> require(sources.size == 1 && r.identities.any { it.id == id } &&
                        (type == "key" || byId.getValue(id).usage != "sign")) { "Invalid private identity reference $value for $name" }
                    else -> error("Unknown identity reference $value")
                }
            }
            if (name in r.ingressAliases) {
                val front = CanonicalPrivateIngressTrust.frontLeaves.single { it.product == f.product }
                val target = front.files.single { front.guestCopies[it.file] == name }.target
                require(readers.singleOrNull()?.let { p -> p.id == "caddy" && p.userId == 1000 && p.groupId == 1000 &&
                    !p.oneShot && p.files.contains(RuntimeFile(name, target)) } == true &&
                    uses.all { it.purpose == FragmentInputPurpose.RUNTIME }) { "Wrong Caddy ingress reader for $name" }
            }
            val reader = if (name in r.privateOutputs || name in r.ingressAliases || sources.first().startsWith("key:")) {
                val uid = readers.map { it.userId }.distinct().single(); val gid = readers.map { it.groupId }.distinct().singleOrNull() ?: uid
                "$uid:$gid"
            } else "0:0"
            Output(name,sources,reader,uses.map { it.purpose }.distinct().single())
        } }.sortedBy { it.name }
        val names = outputs.map { it.name }.toSet(); val needed = inputs.keys.filter { it.endsWith(".pem") }.toSet()
        require(names.size == outputs.size && needed == names) { "Unbound PEMs: ${needed - names}; extra outputs: ${names - needed}" }
        return Plan(ids,outputs)
    }
}

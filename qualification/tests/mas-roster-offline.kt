package net.datamancy.platform

import java.nio.file.Files
import java.nio.file.Path
import kotlinx.serialization.json.*

// Narrow data carriers for isolated evaluation of the proposed transforms, not a
// replacement guest compiler. No process, site, initializer or database is created.
internal data class Endpoint(val id: String, val readinessHttpPort: Int, val networks: List<String>, val oneShot: Boolean=false)
internal data class Restore(val processes: List<String>, val dependencies: Map<String,List<String>> = emptyMap())
internal enum class FragmentInputPurpose { RUNTIME }
internal data class FragmentInput(val name: String, val owner: String, val purpose: FragmentInputPurpose)
internal data class GraphFragment(val product: String, val id: String, val revision: Int,
    val processes: List<Endpoint> = listOf(), val networks: List<String> = listOf(),
    val providers: List<String> = listOf(), val providerNetworks: Map<String,List<String>> = emptyMap(),
    val providerProcesses: Map<String,List<String>> = emptyMap(), val restore: Restore = Restore(listOf()),
    val inputs: List<FragmentInput> = emptyList(), val exportedInputs: List<String> = emptyList()) {
    val install = Restore(processes.map { it.id }, processes.associate { it.id to emptyList<String>() })
    fun validate() = also { require(networks.distinct() == networks && processes.all { networks.containsAll(it.networks) }) }
}
internal object GuestOwnerMail { fun available(fs: List<GraphFragment>) = fs.any { it.product == "mailserver" } }
fun main(args: Array<String>) {
    val mas = GraphFragment("matrix-authentication-service", "private-matrix-authentication-service", 3,
        listOf(Endpoint("mas",8080,listOf("mas-web")),Endpoint("mas-config-init",0,listOf("mas-web"),true)),
        listOf("mas-web"),listOf("synapse"),restore=Restore(listOf("mas")))
    val synapse = GraphFragment("synapse","private-synapse",1,listOf(Endpoint("synapse",8008,listOf("synapse-web"))),
        listOf("synapse-web"),restore=Restore(listOf("synapse")))
    val fs = listOf(mas,synapse,GraphFragment("caddy","private-caddy",3),GraphFragment("element","private-element",2),
        GraphFragment("mailserver","private-native-mailserver",1),GraphFragment("keycloak-auth-gateway","private-keycloak-auth-gateway",1))
    check(!GuestMasRoster.capable(fs))
    val wired = GuestMasPeer.wire(fs); val m = wired.first(); val net = GuestMasPeer.net
    check(wired.drop(1) == fs.drop(1) && m.processes.drop(1) == mas.processes.drop(1))
    check(m.processes.first().networks == listOf("mas-web",net) && m.providerNetworks == mapOf("synapse" to listOf(net)))
    // Use the actual compiler's validateClosure implementation for the indirect provider edge.
    fun endpoints(graph: List<GraphFragment>): Set<String> {
        val attach = validateClosure(graph)
        return graph.flatMap { it.processes }.filter { net in it.networks + attach[it.id].orEmpty() }.map { it.id }.toSet()
    }
    check(endpoints(fs).isEmpty() && endpoints(wired) == setOf("mas","synapse"))
    val attachments = validateClosure(wired)
    val rendered = wired.flatMap { it.processes }.associate { e ->
        e.id to RenderPeer.text(RuntimeProcess(e.id,"synthetic","synthetic",1000,networks=(e.networks + attachments[e.id].orEmpty()).distinct()))
    }
    val peer = "Network=p0v3-vm-net-$net.network"
    check(rendered.filterValues { peer in it.lines() }.keys == setOf("mas", "synapse"))
    check(rendered.all { (id,txt) -> "NetworkAlias=$id" in txt.lines() && "PublishPort=" !in txt })
    check(GuestMasRoster.capable(wired) && !GuestMasRoster.capable(wired.filterNot { it.product == "mailserver" }))
    check(runCatching { GuestMasPeer.wire(wired) }.isFailure)
    check(runCatching { GuestMasPeer.wire(fs.drop(1)+mas.copy(revision=2)) }.isFailure)
    val realm = """{"verifyEmail":true,"users":[{"id":"original"}],"clientScopes":[{"name":"profile"},{"name":"email"}],"clients":[{"clientId":"matrix-mas","serviceAccountsEnabled":false,"directAccessGrantsEnabled":false},{"clientId":"unrelated"}]}"""
    val seed = """[{"method":"x:Account/set","arguments":{"create":{"mailbox":{"permissions":{"enabledPermissions":{"imapExamine":true}}}}}}]"""
    val delivery = mapOf("identity-realm.json" to realm, "mail-users.json" to """{"sender":"s","mailbox":"m"}""",
        "mail-seed.json" to seed, "identity-runtime.env" to "unchanged")
    val base = Files.readString(Path.of(args.single())); val out = GuestMasRoster.templates(delivery,base)
    check(out.keys == delivery.keys+"mas.yaml" && out.getValue("identity-runtime.env") == "unchanged")
    val literals = "literals: ['{{p0:policy:mas-member-a}}', '{{p0:policy:mas-member-b}}']"
    val mapping = "template: '{{ \"{{p0:policy:mas-member-a}}\" if user.sub == \"{{p0:uuid:mas-member-a-sub}}\" else \"{{p0:policy:mas-member-b}}\" if user.sub == \"{{p0:uuid:mas-member-b-sub}}\" else \"mas_not_enrolled\" }}'"
    val conf = out.getValue("mas.yaml")
    check(literals in conf && mapping in conf && conf.replace(mapping,"template: '{{ user.preferred_username }}'").replace(literals,"literals: []") == base)
    val r = Json.parseToJsonElement(out.getValue("identity-realm.json")).jsonObject
    val users = r.getValue("users").jsonArray; check(users.size==4 && users.first().jsonObject.keys==setOf("id"))
    val clients=r.getValue("clients").jsonArray; check(clients.last().jsonObject.keys==setOf("clientId"))
    check(clients.first().jsonObject.getValue("optionalClientScopes").jsonArray.map { it.jsonPrimitive.content } == listOf("profile","email"))
    val mail = Json.parseToJsonElement(out.getValue("mail-users.json")).jsonObject
    for ((i,role) in listOf("member-a","member-b","nonmember").withIndex()) {
        val u=users[i+1].jsonObject; val field="mas-$role"; val name="{{p0:policy:$field}}"
        check(u["id"]==JsonPrimitive("{{p0:uuid:$field-sub}}") && u["username"]==JsonPrimitive(name) && u["emailVerified"]==JsonPrimitive(false))
        check(u.getValue("requiredActions").jsonArray.map { it.jsonPrimitive.content } == listOf("UPDATE_PASSWORD","CONFIGURE_TOTP"))
        check(u.getValue("groups").jsonArray.isEmpty() && "clientRoles" !in u && "realmRoles" !in u)
        val c=u.getValue("credentials").jsonArray.single().jsonObject
        check(c["temporary"]==JsonPrimitive(true) && c["value"]==JsonPrimitive("{{p0:hex:$field-issuer}}"))
        check(mail[field.replace("-", "")]==JsonPrimitive("{{p0:hex:$field-mailbox}}"))
    }
    check(runCatching { GuestMasRoster.templates(delivery,base.replace("literals: []","literals: [foreign]")) }.isFailure)
    println("OK: isolated peer projection, collision/revision refusal, five alternate templates, two permitted and one upstream-only")
}

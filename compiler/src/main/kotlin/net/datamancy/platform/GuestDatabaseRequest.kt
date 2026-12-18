package net.datamancy.platform

/** No application-provided SQL or administrator credential. The provider owns both. */
internal data class GuestDatabaseRequest(
    val db: String,
    val consumers: Set<String>,
    val environment: String? = null,
    val replaces: String? = null,
    val guard: GuardedCommand? = null,
    val bootstrapTemplates: Set<String> = emptySet(),
    val configure: GuestDatabaseFiles.(GraphFragment) -> Unit,
) {
    init {
        require(db.matches(Regex("[a-z][a-z0-9_]{0,30}")) && consumers.isNotEmpty())
        require(environment == null || environment == "$db-db.env")
        require(replaces == null || environment != null)
    }
}

internal data class GuardedCommand(val entrypoint: String, val command: List<String>, val guarded: List<String>)

/** Only owned runtime inputs and explicitly reviewed local bootstrap templates. */
internal class GuestDatabaseFiles(
    fragment: GraphFragment,
    request: GuestDatabaseRequest,
    private val files: MutableMap<String, String>,
    val password: String,
    val url: String,
    val trust: String,
    val connection: String,
) {
    private val owned = fragment.inputs.filter {
        it.owner == fragment.product && !it.name.endsWith(".pem") &&
            (it.purpose == FragmentInputPurpose.RUNTIME || it.name in request.bootstrapTemplates &&
                it.name !in setOf("${request.db}-db-admin.env", "${request.db}-db-setup.sql"))
    }.map { it.name }.toSet()

    fun read(name: String): String {
        require(name in owned) { "Not an owned database client input: $name" }
        return files.getValue(name)
    }

    fun add(name: String, value: String) {
        require(name in owned && name !in files) { "Undeclared or duplicate database client output $name" }
        files[name] = value
    }

    fun update(name: String, change: (String) -> String) { files[name] = change(read(name)) }
    fun append(name: String, suffix: String) = update(name) { it.trimEnd('\n') + "\n" + suffix }
    fun replace(name: String, old: String, new: String) = update(name) {
        require(it.split(old).size == 2) { "Unexpected database configuration in $name" }
        it.replace(old, new)
    }
}

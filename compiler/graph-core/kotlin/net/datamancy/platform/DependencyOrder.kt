package net.datamancy.platform

/** Deterministic offline ordering; every edge must resolve inside the supplied closure. */
internal object DependencyOrder {
    fun resolve(dependencies: Map<String, List<String>>): List<String> {
        val visiting = mutableSetOf<String>()
        val ordered = linkedSetOf<String>()
        fun visit(id: String) {
            if (id in ordered) return
            val edges = requireNotNull(dependencies[id]) { "Undeclared dependency: $id" }
            require(visiting.add(id)) { "Dependency cycle" }
            edges.sorted().forEach(::visit)
            visiting.remove(id)
            ordered.add(id)
        }
        dependencies.keys.sorted().forEach(::visit)
        return ordered.toList()
    }
}

package net.datamancy.platform

internal fun FragmentTemplates.render(fragment: PackagedGraphFragment, output: String, values: Map<String, String>): String {
    val spec = fragment.definition.templates.single { it.output == output }
    require(spec.format in setOf(FragmentTemplateFormat.INI, FragmentTemplateFormat.LITERAL))
    return render(spec, fragment.template(spec.resource), values)
}

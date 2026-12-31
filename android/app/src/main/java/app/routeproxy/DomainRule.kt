package app.routeproxy

/** TOML-safe rule text. Only the native Rust matcher evaluates user patterns. */
internal class DomainRule private constructor(val key: String, val expression: String, val sample: String) {
    fun append(text: String, exit: String): String {
        val escaped = expression.replace("\\", "\\\\").replace("\"", "\\\"")
        val name = if (exit == "deny") exit else Setup.name(exit)
        return text.trimEnd() + "\n\n[[rules]]\n$key = \"$escaped\"\nexit = \"$name\"\n"
    }

    companion object {
        fun create(input: String, example: String, regex: Boolean): DomainRule {
            require(input.none { it.isISOControl() }) { "Use one line per expression." }
            val pattern = input.trim()
            require(pattern.length in 1..512) { "Enter a pattern up to 512 characters." }
            if (regex) {
                require(example.isNotBlank()) { "Enter a hostname to test against this regex." }
                return DomainRule("regex", pattern, Setup.suffix(example))
            }
            if ('*' in pattern || '?' in pattern) {
                val glob = pattern.lowercase().removeSuffix(".")
                require(glob.matches(Regex("[a-z0-9.*?-]{1,253}")) && !glob.contains("..")) {
                    "Enter a hostname pattern like *.example.org without a scheme or path."
                }
                val probe = example.ifBlank { glob.replace("*", "x").replace('?', 'x') }
                return DomainRule("wildcard", glob, Setup.suffix(probe))
            }
            val suffix = Setup.suffix(pattern)
            return DomainRule("suffix", suffix, example.takeIf { it.isNotBlank() }?.let(Setup::suffix) ?: suffix)
        }
    }
}

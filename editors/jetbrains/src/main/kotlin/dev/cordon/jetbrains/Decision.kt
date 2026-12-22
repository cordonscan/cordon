package dev.cordon.jetbrains

import com.google.gson.JsonParser

/** What the scanner's decision function answered: the state, the reason codes and the one-line summary. */
data class Decision(
    val state: String,
    val reasonCodes: List<String>,
    val summary: String,
    /** Which policy decided an install check: question, bundle or config; empty for a question that named its own. */
    val policySource: String = "",
    /** What the policy that decided says the IDE point does when no decision can be had: closed or open; empty when not said. */
    val ideFailMode: String = "",
)

/** The scanner's `decide` command, asked from the IDE point. The question goes to its standard input
 * as JSON and the decision comes back on standard output. */
object DecisionParser {
    fun args(point: String = "ide"): List<String> = listOf("decide", "--point", point)

    fun parse(text: String): Decision {
        val root = JsonParser.parseString(text)
        if (!root.isJsonObject) throw IllegalArgumentException("the decision is not an object")
        val document = root.asJsonObject
        val state = document.get("state")?.takeIf { it.isJsonPrimitive }?.asString
        val codes = document.get("reason_codes")?.takeIf { it.isJsonArray }
        if (state == null || codes == null) throw IllegalArgumentException("the answer is not a decision")
        val summary = document.get("explanation")?.takeIf { it.isJsonObject }
            ?.asJsonObject?.get("summary")?.takeIf { it.isJsonPrimitive }?.asString ?: ""
        val source = document.get("policy_source")?.takeIf { it.isJsonPrimitive }?.asString ?: ""
        val failMode = document.get("ide_fail_mode")?.takeIf { it.isJsonPrimitive }?.asString ?: ""
        return Decision(state, codes.asJsonArray.map { it.asString }, summary, source, failMode)
    }
}

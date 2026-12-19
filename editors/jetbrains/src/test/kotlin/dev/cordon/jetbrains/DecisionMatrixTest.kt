package dev.cordon.jetbrains

import com.google.gson.JsonParser
import org.junit.Assert.assertEquals
import org.junit.Assume.assumeTrue
import org.junit.Test
import java.io.File

/**
 * The plugin's reading of the scanner's answers on the 1,000-case matrix (row BP-8-1, acceptance M5): each case's answer at
 * the IDE point, as the scanner printed it, read by [DecisionParser], is the decision the command line's point gives, and the
 * outcome and action [InstallCheck] takes follow from it. It runs
 * only when the cases are named (`tests/kits/ide_matrix_export.py` writes them): CORDON_DECIDE_MATRIX=<cases.jsonl>.
 */
class DecisionMatrixTest {
    private fun cases(): List<com.google.gson.JsonObject> {
        val path = System.getenv("CORDON_DECIDE_MATRIX")
        assumeTrue("no matrix named", path != null)
        return File(path!!).readLines().filter { it.isNotBlank() }.map { JsonParser.parseString(it).asJsonObject }
    }

    @Test
    fun theIdeAnswerIsTheCommandLinesOnEveryCaseOfTheMatrix() {
        val cases = cases()
        assertEquals(1000, cases.size)
        val differ = cases.filter { case ->
            val expected = case.getAsJsonObject("expected")
            val want = Decision(
                expected.get("state").asString,
                expected.getAsJsonArray("reason_codes").map { it.asString },
                expected.get("summary").asString,
            )
            val got = DecisionParser.parse(case.get("ide_output").asString)
            val outcome = InstallCheck.outcomeOf(got)
            val followed = mapOf(
                "ALLOW" to InstallCheck.Outcome.ALLOW,
                "ALLOW_WITH_CONDITIONS" to InstallCheck.Outcome.WARN,
                "REVIEW" to InstallCheck.Outcome.BLOCK,
                "BLOCK" to InstallCheck.Outcome.BLOCK,
            )
            val done = mapOf(
                InstallCheck.Outcome.ALLOW to InstallCheck.Action.NONE,
                InstallCheck.Outcome.WARN to InstallCheck.Action.WARN,
                InstallCheck.Outcome.BLOCK to InstallCheck.Action.DISABLE,
            )
            got.copy(policySource = "") != want ||
                outcome != followed[expected.get("state").asString] ||
                InstallCheck.actionFor(outcome, InstallCheck.Mode.BLOCK) != done[outcome]
        }.map { it.get("case").asInt }
        assertEquals(emptyList<Int>(), differ.take(10))
    }

    @Test
    fun aMatrixCaseThatIsNotADecisionIsRefused() {
        val refused = runCatching { DecisionParser.parse("{\"reason_codes\": []}") }.isFailure
        assertEquals(true, refused)
    }
}

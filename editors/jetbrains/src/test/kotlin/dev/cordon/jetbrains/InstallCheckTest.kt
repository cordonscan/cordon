package dev.cordon.jetbrains

import com.google.gson.JsonParser
import dev.cordon.jetbrains.InstallCheck.Action
import dev.cordon.jetbrains.InstallCheck.FailMode
import dev.cordon.jetbrains.InstallCheck.Mode
import dev.cordon.jetbrains.InstallCheck.Outcome
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class InstallCheckTest {
    private fun decision(state: String, summary: String = "") = Decision(state, emptyList(), summary, "bundle")

    @Test
    fun theQuestionNamesTheFolderAndThePluginAndKeepsWhatTheCallerHas() {
        val plain = JsonParser.parseString(InstallCheck.question("acme.two", "/p/two")).asJsonObject
        assertEquals("/p/two", plain.get("folder").asString)
        assertEquals("acme.two", plain.get("extension").asString)
        assertEquals("jetbrains", plain.get("marketplace").asString)
        assertEquals(3, plain.size())
        val extra = JsonParser.parseString("""{"clock": "2026-12-19T10:00:00Z", "policy": {"id": "p"}}""").asJsonObject
        val rich = JsonParser.parseString(InstallCheck.question("acme.two", "/p/two", extra)).asJsonObject
        assertEquals("2026-12-19T10:00:00Z", rich.get("clock").asString)
        assertEquals("p", rich.getAsJsonObject("policy").get("id").asString)
        assertEquals(5, rich.size())
    }

    @Test
    fun eachStateOfTheDecisionFunctionHasOneOutcomeAndAnythingElseIsUnchecked() {
        assertEquals(Outcome.ALLOW, InstallCheck.outcomeOf(decision("ALLOW")))
        assertEquals(Outcome.WARN, InstallCheck.outcomeOf(decision("ALLOW_WITH_CONDITIONS")))
        assertEquals(Outcome.BLOCK, InstallCheck.outcomeOf(decision("REVIEW")))
        assertEquals(Outcome.BLOCK, InstallCheck.outcomeOf(decision("BLOCK")))
        for (state in listOf("WARN", "allow", "")) assertEquals(Outcome.UNCHECKED, InstallCheck.outcomeOf(decision(state)))
        assertEquals(Outcome.UNCHECKED, InstallCheck.outcomeOf(null))
    }

    @Test
    fun whatIsDoneAboutEveryOutcomeUnderEveryModeAndFailMode() {
        for (outcome in Outcome.values()) {
            for (mode in Mode.values()) {
                for (failMode in FailMode.values()) {
                    val want = when {
                        mode == Mode.OFF || outcome == Outcome.ALLOW -> Action.NONE
                        outcome == Outcome.WARN -> Action.WARN
                        outcome == Outcome.UNCHECKED && failMode == FailMode.OPEN -> Action.WARN
                        mode == Mode.BLOCK -> Action.DISABLE
                        else -> Action.WARN
                    }
                    assertEquals("$outcome $mode $failMode", want, InstallCheck.actionFor(outcome, mode, failMode))
                }
            }
        }
        assertEquals(Action.DISABLE, InstallCheck.actionFor(Outcome.BLOCK, Mode.BLOCK))
        assertEquals(Action.WARN, InstallCheck.actionFor(Outcome.WARN, Mode.BLOCK))
        assertEquals(Action.DISABLE, InstallCheck.actionFor(Outcome.UNCHECKED, Mode.BLOCK))
        assertEquals(Action.WARN, InstallCheck.actionFor(Outcome.UNCHECKED, Mode.BLOCK, FailMode.OPEN))
        assertEquals(Action.NONE, InstallCheck.actionFor(Outcome.ALLOW, Mode.BLOCK))
        assertEquals(Action.NONE, InstallCheck.actionFor(Outcome.BLOCK, Mode.OFF))
    }

    @Test
    fun anUnknownSettingIsTheStrictOne() {
        assertEquals(Mode.BLOCK, InstallCheck.modeOf("block"))
        assertEquals(Mode.WARN, InstallCheck.modeOf("Warn"))
        assertEquals(Mode.OFF, InstallCheck.modeOf("off"))
        assertEquals(Mode.BLOCK, InstallCheck.modeOf("anything"))
    }

    @Test
    fun thePolicysFailModeDecidesAndTheSettingCanOnlyMakeItStricter() {
        val cases = listOf(
            Triple(null, "policy", FailMode.CLOSED),
            Triple("", "policy", FailMode.CLOSED),
            Triple("closed", "policy", FailMode.CLOSED),
            Triple("open", "policy", FailMode.OPEN),
            Triple("open", "Policy", FailMode.OPEN),
            Triple("open", "closed", FailMode.CLOSED),
            Triple("open", "Closed", FailMode.CLOSED),
            Triple("closed", "open", FailMode.CLOSED),
            Triple(null, "open", FailMode.CLOSED),
            Triple("open", "open", FailMode.OPEN),
            Triple("whatever", "policy", FailMode.CLOSED),
        )
        for ((policy, setting, want) in cases) assertEquals("$policy $setting", want, InstallCheck.failModeOf(policy, setting))
    }

    @Test
    fun theMessageNamesThePluginThePoliciesOwnReasonAndWhatWasDone() {
        val blocked = decision("BLOCK", "a known malicious package")
        val text = InstallCheck.message("acme.two", "2.0.0", blocked, Outcome.BLOCK, Action.DISABLE)
        assertTrue(text.startsWith("acme.two 2.0.0: Cordon's policy does not let it in (a known malicious package). Disable it now"))
        assertTrue(InstallCheck.message("acme.two", "2.0.0", decision("BLOCK"), Outcome.BLOCK, Action.WARN).contains("does not let it in. It is still enabled."))
        assertTrue(InstallCheck.message("acme.two", "2.0.0", decision("ALLOW_WITH_CONDITIONS", "needs review"), Outcome.WARN, Action.WARN).contains("with a condition (needs review)"))
        assertTrue(InstallCheck.message("acme.two", "2.0.0", null, Outcome.UNCHECKED, Action.WARN).contains("could not check it"))
    }
}

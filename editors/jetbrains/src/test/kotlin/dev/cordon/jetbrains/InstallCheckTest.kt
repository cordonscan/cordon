package dev.cordon.jetbrains

import dev.cordon.jetbrains.InstallCheck.Action
import dev.cordon.jetbrains.InstallCheck.Mode
import dev.cordon.jetbrains.InstallCheck.Outcome
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class InstallCheckTest {
    @Test
    fun theCheckIsTheScannersOwnOfflineScanOfTheFolder() {
        assertEquals(
            listOf("scan", "/p/one", "--format", "json", "--quiet", "--no-color", "--offline"),
            InstallCheck.args("/p/one"),
        )
    }

    @Test
    fun exitZeroPassesExitOneDoesNotAndAnythingElseIsUnchecked() {
        assertEquals(Outcome.PASS, InstallCheck.outcomeOf(0))
        assertEquals(Outcome.BLOCK, InstallCheck.outcomeOf(1))
        for (code in listOf(2, 3, 137, null)) assertEquals(Outcome.UNCHECKED, InstallCheck.outcomeOf(code))
    }

    @Test
    fun blockDisablesWhatDidNotPassOrCouldNotBeCheckedWarnOnlyWarnsOffDoesNothing() {
        assertEquals(Action.DISABLE, InstallCheck.actionFor(Outcome.BLOCK, Mode.BLOCK))
        assertEquals(Action.DISABLE, InstallCheck.actionFor(Outcome.UNCHECKED, Mode.BLOCK))
        assertEquals(Action.WARN, InstallCheck.actionFor(Outcome.BLOCK, Mode.WARN))
        assertEquals(Action.NONE, InstallCheck.actionFor(Outcome.PASS, Mode.BLOCK))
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
    fun theMessageNamesThePluginWhyAndWhatWasDone() {
        val text = InstallCheck.message("acme.two", "2.0.0", Outcome.BLOCK, Action.DISABLE)
        assertTrue(text.startsWith("acme.two 2.0.0: Cordon's check found something at or above your gate. Disable it now"))
        assertTrue(InstallCheck.message("acme.two", "2.0.0", Outcome.UNCHECKED, Action.WARN).contains("still enabled"))
    }
}

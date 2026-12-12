package dev.cordon.jetbrains

/** What the install check decides for one newly installed plugin: the scanner's answer, and what to do about it. */
object InstallCheck {
    /** The scanner passed it, did not, or could not check it. */
    enum class Outcome { PASS, BLOCK, UNCHECKED }

    /** What Settings | Tools | Cordon asks for: an error to disable it, a warning, or no check. */
    enum class Mode { BLOCK, WARN, OFF }

    enum class Action { NONE, WARN, DISABLE }

    /** The scanner's own offline scan of the plugin's folder, with the gate the command line uses. */
    fun args(folder: String): List<String> =
        listOf("scan", folder, "--format", "json", "--quiet", "--no-color", "--offline")

    /** 0 passed, 1 findings at or above the gate; anything else (missing, killed, timed out, failing) is unchecked,
     * and unchecked counts as not passing: stopping the check must not let a plugin through. */
    fun outcomeOf(exitCode: Int?): Outcome = when (exitCode) {
        0 -> Outcome.PASS
        1 -> Outcome.BLOCK
        else -> Outcome.UNCHECKED
    }

    fun actionFor(outcome: Outcome, mode: Mode): Action = when {
        mode == Mode.OFF || outcome == Outcome.PASS -> Action.NONE
        mode == Mode.BLOCK -> Action.DISABLE
        else -> Action.WARN
    }

    fun modeOf(setting: String): Mode = when (setting.lowercase()) {
        "warn" -> Mode.WARN
        "off" -> Mode.OFF
        else -> Mode.BLOCK
    }

    fun message(id: String, version: String, outcome: Outcome, action: Action): String {
        val why = if (outcome == Outcome.BLOCK) {
            "Cordon's check found something at or above your gate"
        } else {
            "Cordon could not check it, so it is treated as not passing"
        }
        val done = if (action == Action.DISABLE) "Disable it now: it is still enabled." else "It is still enabled."
        return "$id $version: $why. $done Scan its folder with Tools | Scan Project with Cordon for the findings."
    }
}

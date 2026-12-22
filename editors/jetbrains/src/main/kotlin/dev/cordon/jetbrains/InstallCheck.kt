package dev.cordon.jetbrains

import com.google.gson.JsonObject

/** What the install check decides for one newly installed plugin: the decision function's answer at the IDE point, and what
 * to do about it. There is no other path: nothing falls back to the scanner's exit code. */
object InstallCheck {
    /** The decision lets it in, lets it in with a condition, does not, or no answer came (the scanner could not run, ran out of
     * time or said something that is not a decision). */
    enum class Outcome { ALLOW, WARN, BLOCK, UNCHECKED }

    /** What Settings | Tools | Cordon asks for: an error to disable it, a warning, or no check. */
    enum class Mode { BLOCK, WARN, OFF }

    /** What the IDE point does when no answer came: closed treats the plugin as not passing, open only warns. */
    enum class FailMode { CLOSED, OPEN }

    enum class Action { NONE, WARN, DISABLE }

    /** The question asked of `cordon-scanner decide --point ide`: the folder the plugin was unpacked into and its name. The
     * scanner reads the folder offline for the evidence and takes the policy from the bundle this machine holds; whatever else
     * the caller already has (`extra`: a policy, evidence, a clock) is kept by the scanner. */
    fun question(id: String, folder: String, extra: JsonObject = JsonObject()): String {
        val document = JsonObject()
        document.addProperty("folder", folder)
        document.addProperty("extension", id)
        document.addProperty("marketplace", "jetbrains")
        for ((key, value) in extra.entrySet()) document.add(key, value)
        return document.toString()
    }

    /** The outcome of a decision. REVIEW is a decision that needs a person, so it does not pass, as at the build gate; an
     * answer that is none of the states the decision function has is unchecked. */
    fun outcomeOf(decision: Decision?): Outcome = when (decision?.state) {
        "ALLOW" -> Outcome.ALLOW
        "ALLOW_WITH_CONDITIONS" -> Outcome.WARN
        "REVIEW", "BLOCK" -> Outcome.BLOCK
        else -> Outcome.UNCHECKED
    }

    /** Block mode disables what may not come in; warn mode only says so; off does nothing; an allow is never acted on and one
     * with a condition is only said. With no answer the fail mode decides: closed acts as for a block (stopping the check must
     * not let a plugin through), open warns. */
    fun actionFor(outcome: Outcome, mode: Mode, failMode: FailMode = FailMode.CLOSED): Action = when {
        mode == Mode.OFF || outcome == Outcome.ALLOW -> Action.NONE
        outcome == Outcome.WARN -> Action.WARN
        outcome == Outcome.UNCHECKED && failMode == FailMode.OPEN -> Action.WARN
        mode == Mode.BLOCK -> Action.DISABLE
        else -> Action.WARN
    }

    fun modeOf(setting: String): Mode = when (setting.lowercase()) {
        "warn" -> Mode.WARN
        "off" -> Mode.OFF
        else -> Mode.BLOCK
    }

    /** The fail mode in force. The policy's own (the last one a decision reported, kept by the plugin) is the authority and is
     * closed when none was ever reported; the user's setting can only make it stricter ("closed"), so anything else gets the
     * policy's, never a way round it. */
    fun failModeOf(policy: String?, setting: String): FailMode =
        if (policy == "open" && setting.lowercase() != "closed") FailMode.OPEN else FailMode.CLOSED

    /** The sentence shown for an action: the plugin, why (the decision's own reason sentence) and what was done. */
    fun message(id: String, version: String, decision: Decision?, outcome: Outcome, action: Action, problem: String = ""): String {
        val reason = decision?.summary?.trim()?.takeIf { it.isNotEmpty() }?.let { " ($it)" } ?: ""
        val cause = problem.trim().takeIf { it.isNotEmpty() }?.let { " ($it)" } ?: ""
        val why = when (outcome) {
            Outcome.BLOCK -> "Cordon's policy does not let it in$reason"
            Outcome.WARN -> "Cordon's policy lets it in with a condition$reason"
            else -> "Cordon could not check it$cause, so it is treated as not passing"
        }
        val done = if (action == Action.DISABLE) "Disable it now: it is still enabled." else "It is still enabled."
        return "$id $version: $why. $done Scan its folder with Tools | Scan Project with Cordon for the findings."
    }
}

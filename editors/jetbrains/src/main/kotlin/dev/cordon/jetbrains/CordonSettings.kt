package dev.cordon.jetbrains

import com.intellij.openapi.application.ApplicationManager
import com.intellij.openapi.components.PersistentStateComponent
import com.intellij.openapi.components.Service
import com.intellij.openapi.components.State
import com.intellij.openapi.components.Storage

/** Application-level settings: the scanner a project cannot choose. A setting stored with a
 * project could name any executable, and opening the project would run it. */
@Service(Service.Level.APP)
@State(name = "CordonSettings", storages = [Storage("cordon.xml")])
class CordonSettings : PersistentStateComponent<CordonSettings.Values> {
    class Values {
        var executable: String = "cordon-scanner"
        var minimumSeverity: String = "low"
        var scanOnSave: Boolean = true

        /** block, warn or off: what happens to a plugin that does not pass the install check (`InstallCheck`). */
        var extensionInstalls: String = "block"

        /** policy or closed: what happens to a plugin whose decision could not be had (the scanner missing, timed out or failing).
         * policy follows the organisation policy's IDE fail mode (closed when none was reported); closed can only make it stricter. */
        var installFailMode: String = "policy"

        /** The IDE fail mode the last decision reported from the policy, kept for the day no decision comes. */
        var policyIdeFailMode: String = ""
    }

    private var values = Values()

    override fun getState(): Values = values

    override fun loadState(state: Values) {
        values = state
    }

    companion object {
        fun get(): Values = ApplicationManager.getApplication().getService(CordonSettings::class.java).state
    }
}

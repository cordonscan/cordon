package dev.cordon.jetbrains

import com.intellij.ide.plugins.IdeaPluginDescriptor
import com.intellij.ide.plugins.PluginInstaller
import com.intellij.ide.plugins.PluginStateListener
import com.intellij.notification.NotificationAction
import com.intellij.notification.NotificationGroupManager
import com.intellij.notification.NotificationType
import com.intellij.openapi.application.ApplicationManager
import com.intellij.openapi.options.ShowSettingsUtil
import java.util.concurrent.atomic.AtomicBoolean

/** Checks each plugin as it is installed: the scanner scans its folder offline, and one that does not pass the gate,
 * or cannot be checked, is reported. The platform gives a plugin no public way to disable another (every route is
 * internal API, refused by the Plugin Verifier), so block mode raises an error with one click to the Plugins page to
 * disable it; warn mode raises a warning. */
object PluginInstallWatch : PluginStateListener {
    private val registered = AtomicBoolean(false)

    /** Registers the watch once per IDE, however many projects open. */
    fun register() {
        if (registered.compareAndSet(false, true)) PluginInstaller.addStateListener(this)
    }

    override fun install(descriptor: IdeaPluginDescriptor) {
        val mode = InstallCheck.modeOf(CordonSettings.get().extensionInstalls)
        if (mode == InstallCheck.Mode.OFF) return
        ApplicationManager.getApplication().executeOnPooledThread { check(descriptor, mode) }
    }

    override fun uninstall(descriptor: IdeaPluginDescriptor) = Unit

    private fun check(descriptor: IdeaPluginDescriptor, mode: InstallCheck.Mode) {
        val folder = descriptor.pluginPath?.toString() ?: return
        val outcome = InstallCheck.outcomeOf(Scanner.check(CordonSettings.get().executable, folder))
        val action = InstallCheck.actionFor(outcome, mode)
        if (action == InstallCheck.Action.NONE) return
        val text = InstallCheck.message(descriptor.pluginId.idString, descriptor.version ?: "", outcome, action)
        val type = if (action == InstallCheck.Action.DISABLE) NotificationType.ERROR else NotificationType.WARNING
        NotificationGroupManager.getInstance().getNotificationGroup("Cordon")
            .createNotification("Cordon: $text", type)
            .addAction(
                NotificationAction.createSimpleExpiring("Open Plugins to disable it") {
                    ShowSettingsUtil.getInstance().showSettingsDialog(null, "Plugins")
                },
            )
            .notify(null)
    }
}

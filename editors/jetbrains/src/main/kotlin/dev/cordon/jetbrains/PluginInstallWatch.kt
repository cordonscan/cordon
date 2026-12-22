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

/** Checks each plugin as it is installed: the scanner's decision function is asked at the IDE point about its folder (read
 * offline) under the policy this machine holds, and one the policy does not let in, or that cannot be checked while the fail
 * mode is closed, is reported. The platform gives a plugin no public way to disable another (every route is
 * internal API, refused by the Plugin Verifier), so block mode raises an error with one click to the Plugins page to
 * disable it; warn mode raises a warning. */
object PluginInstallWatch : PluginStateListener {
    private val registered = AtomicBoolean(false)

    /** Registers the watch once per IDE, however many projects open. */
    fun register() {
        if (registered.compareAndSet(false, true)) {
            PluginInstaller.addStateListener(this)
            if (InstallCheck.modeOf(CordonSettings.get().extensionInstalls) != InstallCheck.Mode.OFF) {
                ApplicationManager.getApplication().executeOnPooledThread { warm() }
            }
        }
    }

    /** The scanner worker started and warmed before the first install, with one question about a small folder. */
    private fun warm() {
        val folder = java.nio.file.Files.createTempDirectory("cordon-warm-").toFile()
        try {
            java.io.File(folder, "index.js").writeText("// warm-up\n")
            Scanner.worker(CordonSettings.get().executable).warm(folder)
        } finally {
            folder.deleteRecursively()
        }
    }

    override fun install(descriptor: IdeaPluginDescriptor) {
        val mode = InstallCheck.modeOf(CordonSettings.get().extensionInstalls)
        if (mode == InstallCheck.Mode.OFF) return
        ApplicationManager.getApplication().executeOnPooledThread { check(descriptor, mode) }
    }

    override fun uninstall(descriptor: IdeaPluginDescriptor) = Unit

    private fun check(descriptor: IdeaPluginDescriptor, mode: InstallCheck.Mode) {
        val id = descriptor.pluginId.idString
        var problem = ""
        // Installing from disk names the archive the person picked: it is unpacked and read, never skipped.
        val decision = try {
            InstallFolder.of(descriptor.pluginPath)
        } catch (failure: Exception) {
            problem = "its archive could not be read: ${failure.message}"
            null
        }?.use { resolved ->
            Scanner.checkInstall(CordonSettings.get().executable, id, resolved.folder.toString()) { problem = it }
        } ?: run {
            if (problem.isEmpty()) problem = "no files were found for it"
            null
        }
        val outcome = InstallCheck.outcomeOf(decision)
        val settings = CordonSettings.get()
        // The policy's own fail mode is kept from the last answer that said it, for the day no answer comes.
        if (decision != null && decision.ideFailMode.isNotEmpty()) settings.policyIdeFailMode = decision.ideFailMode
        val action = InstallCheck.actionFor(outcome, mode, InstallCheck.failModeOf(settings.policyIdeFailMode, settings.installFailMode))
        if (action == InstallCheck.Action.NONE) return
        val text = InstallCheck.message(id, descriptor.version ?: "", decision, outcome, action, problem)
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

/** Starts the install watch when the IDE's first frame opens, so a plugin installed before any project is open is checked. */
class InstallWatchAtStart : com.intellij.ide.AppLifecycleListener {
    override fun appFrameCreated(commandLineArgs: MutableList<String>) {
        PluginInstallWatch.register()
    }
}

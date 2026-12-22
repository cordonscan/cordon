package dev.cordon.jetbrains

import org.junit.Assert.assertTrue
import org.junit.Test

class ManifestTest {
    private val manifest = java.io.File("src/main/resources/META-INF/plugin.xml").readText()

    @Test
    fun theInstallCheckStartsWithTheIdeBeforeAnyProjectOpens() {
        assertTrue(
            manifest.contains(
                """<listener class="dev.cordon.jetbrains.InstallWatchAtStart" topic="com.intellij.ide.AppLifecycleListener"/>""",
            ),
        )
        assertTrue(com.intellij.ide.AppLifecycleListener::class.java.isAssignableFrom(InstallWatchAtStart::class.java))
    }
}

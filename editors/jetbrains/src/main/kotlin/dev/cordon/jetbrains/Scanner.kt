package dev.cordon.jetbrains

import com.intellij.execution.configurations.GeneralCommandLine
import com.intellij.execution.process.CapturingProcessHandler
import com.intellij.openapi.progress.ProgressIndicator
import java.io.File
import java.nio.charset.StandardCharsets

/** Runs the cordon-scanner the user installed. Never a shell: every value is its own argument. Run
 * from the system temp directory, never the project, so a planted executable there is not found. */
object Scanner {
    private const val SCAN_TIMEOUT_MS = 5 * 60 * 1000
    private const val SHORT_TIMEOUT_MS = 30 * 1000
    private const val INSTALL_CHECK_TIMEOUT_MS = 60 * 1000

    class ScannerException(message: String) : Exception(message)

    private fun command(executable: String, vararg args: String): GeneralCommandLine =
        GeneralCommandLine(executable, *args)
            .withWorkDirectory(File(System.getProperty("java.io.tmpdir")))
            .withCharset(StandardCharsets.UTF_8)
            .withEnvironment("NO_COLOR", "1")

    /** `cordon-scanner --version`, or null when it cannot be run. */
    fun version(executable: String): String? = try {
        val out = CapturingProcessHandler(command(executable, "--version")).runProcess(SHORT_TIMEOUT_MS)
        if (out.exitCode == 0 && !out.isTimeout) out.stdout.trim().ifEmpty { null } else null
    } catch (_: Exception) {
        null
    }

    /** Scan a folder offline; exit 1 means findings at or above the gate, which is a result. */
    fun scan(executable: String, root: String, indicator: ProgressIndicator?): Report {
        val handler = CapturingProcessHandler(
            command(executable, "scan", root, "--format", "json", "--quiet", "--no-color", "--offline"),
        )
        val out = if (indicator != null) {
            handler.runProcessWithProgressIndicator(indicator, SCAN_TIMEOUT_MS)
        } else {
            handler.runProcess(SCAN_TIMEOUT_MS)
        }
        if (out.isCancelled) throw ScannerException("the scan was cancelled")
        if (out.isTimeout) throw ScannerException("the scan passed its five-minute deadline")
        if (out.exitCode != 0 && out.exitCode != 1 && out.exitCode != 4) {
            throw ScannerException(out.stderr.trim().ifEmpty { "cordon-scanner exited with ${out.exitCode}" })
        }
        return ReportParser.parse(out.stdout)
    }

    private var held: Pair<String, DecideWorker>? = null

    /** The one scanner worker of this IDE, for the executable now set: started on the first question and again if it dies. */
    @Synchronized
    fun worker(executable: String): DecideWorker {
        val current = held
        if (current != null && current.first == executable) return current.second
        current?.second?.stop()
        val fresh = DecideWorker { command(executable, *DecisionParser.args("ide").toTypedArray(), "--serve").createProcess() }
        held = executable to fresh
        return fresh
    }

    /** The install check of one plugin: the decision function asked at the IDE point about its folder, through the long-lived
     * worker, or null when no answer came (the scanner could not run, ran out of time or said something that is not a decision).
     * `extra` is anything else the caller already has for the question. */
    fun checkInstall(
        executable: String,
        id: String,
        folder: String,
        extra: com.google.gson.JsonObject = com.google.gson.JsonObject(),
        problem: (String) -> Unit = {},
    ): Decision? = checkInstall(worker(executable), id, folder, extra, problem)

    /** `problem` hears why no answer came, so the person is told the reason and not only that the check failed. */
    fun checkInstall(
        worker: DecideWorker,
        id: String,
        folder: String,
        extra: com.google.gson.JsonObject = com.google.gson.JsonObject(),
        problem: (String) -> Unit = {},
    ): Decision? = try {
        worker.ask(InstallCheck.question(id, folder, extra), INSTALL_CHECK_TIMEOUT_MS.toLong())
    } catch (failure: Exception) {
        problem(failure.message ?: failure.javaClass.simpleName)
        null
    }

    /** The MCP configuration for JetBrains AI Assistant, as the scanner prints it. */
    fun mcpConfig(executable: String): String {
        val out = CapturingProcessHandler(command(executable, "mcp", "config", "--client", "jetbrains"))
            .runProcess(SHORT_TIMEOUT_MS)
        if (out.exitCode != 0) throw ScannerException(out.stderr.trim().ifEmpty { "could not print the configuration" })
        return out.stdout.lines().filterNot { it.startsWith("#") }.joinToString("\n").trim()
    }

    /** Ask the scanner's decision function from the IDE point: the question (policy, artifact, evidence,
     * clock, context) goes to its standard input as JSON, the decision comes back on standard output. */
    fun decide(executable: String, question: String, point: String = "ide", timeoutMs: Int = SHORT_TIMEOUT_MS): Decision {
        val line = command(executable, *DecisionParser.args(point).toTypedArray())
        val process = line.createProcess()
        // A scanner that exits without reading the question closes the pipe: its exit code says why.
        try {
            process.outputStream.use { it.write(question.toByteArray(StandardCharsets.UTF_8)) }
        } catch (_: java.io.IOException) {
        }
        val out = CapturingProcessHandler(process, StandardCharsets.UTF_8, line.commandLineString).runProcess(timeoutMs)
        if (out.isTimeout) throw ScannerException("the decision passed its deadline")
        if (out.exitCode != 0) throw ScannerException(out.stderr.trim().ifEmpty { "cordon-scanner exited with ${out.exitCode}" })
        return DecisionParser.parse(out.stdout)
    }
}

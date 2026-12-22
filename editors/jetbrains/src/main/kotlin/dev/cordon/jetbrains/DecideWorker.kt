package dev.cordon.jetbrains

import com.google.gson.JsonParser
import java.io.BufferedReader
import java.io.IOException
import java.io.InputStreamReader
import java.nio.charset.StandardCharsets
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit

/** A `decide --serve` process kept for the IDE's life: started on the first question, asked one line at a time, and started again
 * if it dies or a question times out (a hung scan is killed, not waited on). Each answer is the one a fresh `decide` would give;
 * what the worker saves is the scanner's start-up. Questions are answered one at a time, in order. */
class DecideWorker(private val launch: () -> Process) {
    private class Running(val process: Process) {
        val lines = LinkedBlockingQueue<String>()
    }

    private var running: Running? = null

    /** How many worker processes have been started: tests read it to see that one served many questions. */
    @Volatile
    var started = 0
        private set

    @Synchronized
    fun ask(question: String, timeoutMs: Long): Decision {
        val worker = running ?: start()
        try {
            worker.process.outputStream.write((question.replace('\n', ' ') + "\n").toByteArray(StandardCharsets.UTF_8))
            worker.process.outputStream.flush()
        } catch (problem: IOException) {
            stop()
            throw Scanner.ScannerException("the scanner worker could not be asked: ${problem.message}")
        }
        val line = worker.lines.poll(timeoutMs, TimeUnit.MILLISECONDS)
        if (line == null) {
            stop()
            throw Scanner.ScannerException("the scanner did not answer in time")
        }
        if (line == ENDED) {
            stop()
            throw Scanner.ScannerException("the scanner worker exited")
        }
        val document = try {
            JsonParser.parseString(line)
        } catch (problem: Exception) {
            throw Scanner.ScannerException("the answer is not JSON")
        }
        val error = if (document.isJsonObject) document.asJsonObject.get("error") else null
        if (error != null && error.isJsonPrimitive) throw Scanner.ScannerException(error.asString)
        return DecisionParser.parse(line)
    }

    /** Starts the worker and pays the scanner's start-up now, with one question about a small folder, so the first real install
     * does not. Never throws: a worker that cannot start is found out by the first real question. */
    fun warm(folder: java.io.File) {
        try {
            ask(InstallCheck.question("cordon.warmup", folder.path), WARM_TIMEOUT_MS)
        } catch (_: Exception) {
        }
    }

    @Synchronized
    fun stop() {
        val worker = running ?: return
        running = null
        worker.process.destroyForcibly()
    }

    private fun start(): Running {
        val process = launch()
        val worker = Running(process)
        started += 1
        thread("cordon-decide-out") {
            try {
                BufferedReader(InputStreamReader(process.inputStream, StandardCharsets.UTF_8)).forEachLine { worker.lines.put(it) }
            } catch (_: IOException) {
            }
            worker.lines.put(ENDED)
        }
        thread("cordon-decide-err") {
            try {
                process.errorStream.copyTo(java.io.OutputStream.nullOutputStream())
            } catch (_: IOException) {
            }
        }
        running = worker
        return worker
    }

    private fun thread(name: String, body: () -> Unit) {
        Thread(body, name).apply { isDaemon = true }.start()
    }

    private companion object {
        const val ENDED = "\u0000ended"
        const val WARM_TIMEOUT_MS = 120_000L
    }
}

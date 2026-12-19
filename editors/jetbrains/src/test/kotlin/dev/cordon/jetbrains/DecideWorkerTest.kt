package dev.cordon.jetbrains

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Assume.assumeTrue
import org.junit.Test
import java.io.File

class DecideWorkerTest {
    /** A fake `decide --serve` (a shell script): one answer per line, naming the question's extension and its own pid; the words
     * die.now, hang.now, bad.line and err.line make it exit, say nothing, say what is not JSON, and say an error. */
    private fun fake(started: MutableList<Process> = mutableListOf()): DecideWorker {
        val script = File.createTempFile("cordon-fake-worker", ".sh")
        script.deleteOnExit()
        script.writeText(
            """
            #!/bin/sh
            n=0
            while IFS= read -r line; do
              n=${'$'}((n + 1))
              case "${'$'}line" in
                *die.now*) exit 3 ;;
                *hang.now*) ;;
                *bad.line*) echo "not json" ;;
                *err.line*) echo '{"error": "no such folder"}' ;;
                *) id=${'$'}(echo "${'$'}line" | sed 's/.*"extension":"\([^"]*\)".*/\1/'); echo "{\"state\": \"ALLOW\", \"reason_codes\": [], \"explanation\": {\"summary\": \"${'$'}id #${'$'}n pid ${'$'}${'$'}\"}, \"ide_fail_mode\": \"open\"}" ;;
              esac
            done
            """.trimIndent() + "\n",
        )
        script.setExecutable(true)
        assumeTrue(File("/bin/sh").exists())
        return DecideWorker { ProcessBuilder(script.path).redirectErrorStream(false).start().also { started.add(it) } }
    }

    private fun q(id: String) = InstallCheck.question(id, "/x")

    @Test
    fun oneWorkerAnswersManyQuestionsInOrderFromOneProcess() {
        val worker = fake()
        try {
            val answers = listOf("a.one", "b.two", "c.three").map { worker.ask(q(it), 10_000) }
            assertEquals(listOf("a.one", "b.two", "c.three"), answers.map { it.summary.split(" ")[0] })
            assertEquals(1, answers.map { it.summary.split(" ").last() }.toSet().size)
            assertEquals(1, worker.started)
            assertEquals("open", answers[0].ideFailMode)
        } finally {
            worker.stop()
        }
    }

    @Test
    fun theWorkerIsStartedAgainAfterItDiesAndTheQuestionItDiedOnIsRefused() {
        val worker = fake()
        try {
            worker.ask(q("a.one"), 10_000)
            try {
                worker.ask(q("die.now"), 10_000)
                fail("expected a refusal")
            } catch (problem: Scanner.ScannerException) {
                assertTrue(problem.message!!.contains("exited"))
            }
            val again = worker.ask(q("a.two"), 10_000)
            assertTrue(again.summary.startsWith("a.two #1 "))
            assertEquals(2, worker.started)
        } finally {
            worker.stop()
        }
    }

    @Test
    fun aQuestionNotAnsweredInTimeIsRefusedAndTheHungWorkerIsReplaced() {
        val worker = fake()
        try {
            try {
                worker.ask(q("hang.now"), 400)
                fail("expected a refusal")
            } catch (problem: Scanner.ScannerException) {
                assertTrue(problem.message!!.contains("in time"))
            }
            assertTrue(worker.ask(q("a.one"), 10_000).summary.startsWith("a.one #1 "))
            assertEquals(2, worker.started)
        } finally {
            worker.stop()
        }
    }

    @Test
    fun aHungWorkerIsKilledNotLeftRunningAndAStoppedWorkerIsKilledToo() {
        val processes = mutableListOf<Process>()
        val worker = fake(processes)
        try {
            try {
                worker.ask(q("hang.now"), 300)
                fail("expected a refusal")
            } catch (_: Scanner.ScannerException) {
            }
            assertTrue("the hung worker is still running", processes[0].waitFor(5, java.util.concurrent.TimeUnit.SECONDS))
            worker.ask(q("a.one"), 10_000)
            worker.stop()
            assertTrue("the stopped worker is still running", processes[1].waitFor(5, java.util.concurrent.TimeUnit.SECONDS))
        } finally {
            worker.stop()
            processes.forEach { it.destroyForcibly() }
        }
    }

    @Test
    fun anAnswerThatIsNotADecisionOrAnErrorLineRefusesItsOwnQuestionOnly() {
        val worker = fake()
        try {
            for (bad in listOf("bad.line", "err.line")) {
                try {
                    worker.ask(q(bad), 10_000)
                    fail("expected a refusal")
                } catch (_: Scanner.ScannerException) {
                }
            }
            assertTrue(worker.ask(q("a.one"), 10_000).summary.startsWith("a.one #3 "))
            assertEquals(1, worker.started)
        } finally {
            worker.stop()
        }
    }

    @Test
    fun aWorkerThatCannotBeStartedGivesNoAnswerToTheInstallCheck() {
        val worker = DecideWorker { throw java.io.IOException("no such scanner") }
        assertEquals(null, Scanner.checkInstall(worker, "a.one", "/x"))
        worker.stop()
    }

    @Test
    fun warmingStartsTheWorkerOnceAndNeverThrows() {
        val worker = fake()
        try {
            worker.warm(File(System.getProperty("java.io.tmpdir")))
            assertEquals(1, worker.started)
            assertTrue(worker.ask(q("a.one"), 10_000).summary.startsWith("a.one #2 "))
        } finally {
            worker.stop()
        }
        DecideWorker { throw java.io.IOException("no such scanner") }.warm(File("/nonexistent"))
    }
}

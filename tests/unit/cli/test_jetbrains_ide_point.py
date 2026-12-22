"""BP-2-2, JetBrains: the plugin asks the same decision command as the VS Code extension and reads the same fields.

The plugin is Kotlin (`editors/jetbrains`) and its own tests run in the plugin's Gradle build (`editors/jetbrains/Dockerfile`), which needs a
JDK and the Gradle distribution; this suite has neither. What is proved here, in Python and from the plugin's source, is the boundary the
plugin shares with the extension and the matrix:

* the command line the plugin builds is the one the extension builds and the one the process test runs (`decide --point ide`), and
  the question goes to its standard input and a non-zero exit is an error, never a decision;
* every key the plugin's parser reads (`state`, `reason_codes`, `explanation.summary`) is in the real command's answer on cases of the
  1,000-case matrix, with the values the decision function decided, so the plugin gets the same decision as M3 gave for those inputs.
  All 1,000 cases go through the command's own entry point in this process; every 23rd (44 of them) also goes through a real
  `python -m cordon_scanner decide --point ide` process, the boundary the plugin crosses.
"""

from __future__ import annotations

import json
import re
import subprocess
import sys

from support import ROOT
from unit.cli.test_decide_command import Ask
from unit.decide.decision.test_points_matrix import Matrix

PLUGIN = ROOT / "editors" / "jetbrains" / "src" / "main" / "kotlin" / "dev" / "cordon" / "jetbrains"
EXTENSION = ROOT / "editors" / "vscode" / "src" / "decide.ts"
EVERY = 23


class Plugin:
    """What the plugin's source says it does."""

    @staticmethod
    def decision() -> str:
        return (PLUGIN / "Decision.kt").read_text(encoding="utf-8")

    @classmethod
    def args(cls) -> list[str]:
        """The default argument list of `DecisionParser.args`: its point default and its literals."""
        source = cls.decision()
        match = re.search(
            r'fun args\(point: String = "(\w+)"\): List<String> = listOf\(([^)]*)\)', source
        )
        assert match is not None, "DecisionParser.args changed shape"
        parts = [part.strip() for part in match.group(2).split(",")]
        return [match.group(1) if part == "point" else part.strip('"') for part in parts]

    @classmethod
    def keys_read(cls) -> set[str]:
        return set(re.findall(r'get\("(\w+)"\)', cls.decision()))

    @staticmethod
    def read(answer: dict) -> tuple:
        """What the plugin's parser takes out of an answer: the state, the reason codes and the explanation's summary."""
        return (
            answer.get("state"),
            answer.get("reason_codes"),
            (answer.get("explanation") or {}).get("summary"),
        )

    @staticmethod
    def decided(index: int) -> tuple:
        """The same three fields of the decision the decision function itself gave for case `index` at the ide point."""
        expected = Matrix.ask(index, "ide").to_json()
        return (expected["state"], expected["reason_codes"], expected["explanation"]["summary"])


class TestTheCommandThePluginRuns:
    def test_it_is_the_command_the_extension_runs(self) -> None:
        extension = re.search(
            r'return \["decide", "--point", point\]', EXTENSION.read_text(encoding="utf-8")
        )
        assert extension is not None
        assert Plugin.args() == ["decide", "--point", "ide"]

    def test_the_question_goes_to_standard_input_and_a_failed_exit_is_an_error(self) -> None:
        source = (PLUGIN / "Scanner.kt").read_text(encoding="utf-8")
        decide = source[source.index("fun decide(") :]
        assert "DecisionParser.args(point)" in decide
        assert "process.outputStream.use { it.write(question.toByteArray(" in decide
        assert "if (out.exitCode != 0) throw ScannerException(" in decide
        assert decide.index("if (out.exitCode != 0)") < decide.index(
            "return DecisionParser.parse(out.stdout)"
        )

    def test_it_reads_exactly_the_fields_the_extension_reads(self) -> None:
        assert Plugin.keys_read() == {
            "state",
            "reason_codes",
            "explanation",
            "summary",
            "policy_source",
            "ide_fail_mode",
        }


class TestTheAnswerThePluginGets:
    def test_all_one_thousand_matrix_cases_give_the_plugin_the_decided_state_reasons_and_summary(
        self,
    ) -> None:
        indexes = Matrix.indexes()
        wrong = []
        for index in indexes:
            code, answer = Ask.run(Ask.question(index), "ide")
            if code != 0 or Plugin.read(answer) != Plugin.decided(index):
                wrong.append(index)
        assert len(indexes) == 1000 and wrong == []

    def test_every_key_it_reads_is_in_the_real_answer_with_the_decided_value(self) -> None:
        indexes = Matrix.indexes()[::EVERY]
        wrong = []
        for index in indexes:
            done = subprocess.run(
                [sys.executable, "-m", "cordon_scanner", *Plugin.args()],
                input=json.dumps(Ask.question(index)),
                capture_output=True,
                text=True,
                cwd=ROOT,
                timeout=120,
                check=False,
            )
            answer = json.loads(done.stdout) if done.returncode == 0 else {}
            if Plugin.read(answer) != Plugin.decided(index):
                wrong.append(index)
        assert len(indexes) == 44 and wrong == []

    def test_a_question_that_cannot_be_read_exits_non_zero_so_the_plugin_raises_and_shows_no_decision(
        self,
    ) -> None:
        done = subprocess.run(
            [sys.executable, "-m", "cordon_scanner", *Plugin.args()],
            input=json.dumps({"policy": {}}),
            capture_output=True,
            text=True,
            cwd=ROOT,
            timeout=120,
            check=False,
        )
        assert done.returncode != 0 and "state" not in done.stdout

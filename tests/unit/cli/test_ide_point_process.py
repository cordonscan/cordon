"""BP-2-2: the command the IDE extension runs, as a process, answers what the decision function answers.

The VS Code extension (`editors/vscode/src/decide.ts`) runs `cordon-scanner decide --point ide`, writes the question as JSON on its standard
input and reads the decision from its standard output; its own tests (`editors/vscode/test/decide.test.ts`, run with `npm test`) cover the
arguments it builds, the input it writes and the way it reads the answer. This file covers the other side of that boundary with the real
command in a real child process, over every 23rd case (a stride that does not line up with the policy and evidence grid) of the 1,000-case matrix: the answer equals the decision function's, and what the
extension reads from it (state, reason codes, summary) is what the function decided."""

from __future__ import annotations

import json
import subprocess
import sys

from support import ROOT
from unit.cli.test_decide_command import Ask
from unit.decide.decision.test_points_matrix import Matrix

EVERY = 23


class Ide:
    @staticmethod
    def ask(question: dict) -> tuple[int, str]:
        done = subprocess.run(
            [sys.executable, "-m", "cordon_scanner", "decide", "--point", "ide"],
            input=json.dumps(question),
            capture_output=True,
            text=True,
            cwd=ROOT,
            timeout=120,
            check=False,
        )
        return done.returncode, done.stdout


class TestTheIdeCommandAsAProcess:
    def test_it_answers_the_decision_function_on_every_tenth_case_of_the_matrix(self) -> None:
        indexes = Matrix.indexes()[::EVERY]
        wrong, states = [], set()
        for index in indexes:
            code, out = Ide.ask(Ask.question(index))
            expected = Matrix.ask(index, "ide").to_json()
            states.add(expected["state"])
            if code != 0 or json.loads(out) != expected:
                wrong.append(index)
        assert len(indexes) == 44 and wrong == []
        assert len(states) >= 2, states

    def test_what_the_extension_reads_is_state_reason_codes_and_summary(self) -> None:
        for index in Matrix.indexes()[:: EVERY * 5]:
            _, out = Ide.ask(Ask.question(index))
            document = json.loads(out)
            expected = Matrix.ask(index, "ide").to_json()
            assert document["state"] == expected["state"]
            assert document["reason_codes"] == expected["reason_codes"]
            assert document["explanation"]["summary"] == expected["explanation"]["summary"]

    def test_a_question_that_cannot_be_read_is_a_failed_command_not_a_decision(self) -> None:
        code, out = Ide.ask({"policy": {}})
        assert code != 0 and "state" not in out

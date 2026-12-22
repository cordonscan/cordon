import { strict as assert } from "node:assert";
import { chmodSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { test } from "node:test";
import type { Decision } from "../src/decide";
import {
  actionFor,
  checkExtension,
  effectiveFailMode,
  type FailMode,
  type Mode,
  messageFor,
  newlyInstalled,
  type Outcome,
  outcomeOf,
  installQuestion,
} from "../src/installCheck";

const A = { id: "acme.one", path: "/x/one", version: "1.0.0" };
const B = { id: "acme.two", path: "/x/two", version: "2.0.0" };

function decision(
  state: string,
  summary = "",
  policySource = "bundle",
): Decision {
  return { state, reasonCodes: [], summary, policySource, ideFailMode: "" };
}

test("only an extension that was not there before is new; an update keeps its id", () => {
  assert.deepEqual(newlyInstalled(new Set(["acme.one"]), [A, B]), [B]);
  assert.deepEqual(
    newlyInstalled(new Set(["acme.one", "acme.two"]), [
      A,
      { ...B, version: "2.1.0" },
    ]),
    [],
  );
});

test("the question names the folder and the extension, and keeps what the caller already has", () => {
  assert.deepEqual(installQuestion(B), {
    folder: "/x/two",
    extension: "acme.two",
    marketplace: "vscode",
  });
  assert.deepEqual(
    installQuestion(B, { policy: { id: "p" }, clock: "2026-12-19T10:00:00Z" }),
    {
      folder: "/x/two",
      extension: "acme.two",
      marketplace: "vscode",
      policy: { id: "p" },
      clock: "2026-12-19T10:00:00Z",
    },
  );
});

test("each state of the decision function has one outcome, and an answer that is none of them is unchecked", () => {
  assert.equal(outcomeOf(decision("ALLOW")), "allow");
  assert.equal(outcomeOf(decision("ALLOW_WITH_CONDITIONS")), "warn");
  assert.equal(outcomeOf(decision("REVIEW")), "block");
  assert.equal(outcomeOf(decision("BLOCK")), "block");
  assert.equal(outcomeOf(decision("WARN")), "unchecked");
  assert.equal(outcomeOf(decision("allow")), "unchecked");
  assert.equal(outcomeOf(decision("")), "unchecked");
  assert.equal(outcomeOf(null), "unchecked");
});

test("what is done about every outcome under every mode and fail mode", () => {
  const modes: Mode[] = ["block", "warn", "off"];
  const failModes: FailMode[] = ["closed", "open"];
  const want = (outcome: Outcome, mode: Mode, failMode: FailMode): string => {
    if (mode === "off" || outcome === "allow") return "none";
    if (outcome === "warn") return "warn";
    if (outcome === "unchecked" && failMode === "open") return "warn";
    return mode === "block" ? "uninstall" : "warn";
  };
  for (const outcome of ["allow", "warn", "block", "unchecked"] as Outcome[]) {
    for (const mode of modes) {
      for (const failMode of failModes) {
        assert.equal(
          actionFor(outcome, mode, failMode),
          want(outcome, mode, failMode),
          `${outcome} ${mode} ${failMode}`,
        );
      }
    }
  }
  // The anchors, written out: a block uninstalls, a condition only says so, a missing answer is closed by default.
  assert.equal(actionFor("block", "block"), "uninstall");
  assert.equal(actionFor("warn", "block"), "warn");
  assert.equal(actionFor("unchecked", "block"), "uninstall");
  assert.equal(actionFor("unchecked", "block", "open"), "warn");
  assert.equal(actionFor("unchecked", "warn", "closed"), "warn");
  assert.equal(actionFor("allow", "block"), "none");
  assert.equal(actionFor("block", "off"), "none");
});

test("the message names the extension, the policy's own reason, and what was done", () => {
  const text = messageFor(
    B,
    decision("BLOCK", "a known malicious package"),
    "block",
    "uninstall",
  );
  assert.match(
    text,
    /^acme\.two 2\.0\.0: Cordon's policy does not let it in \(a known malicious package\)\. It was uninstalled\./,
  );
  assert.match(
    messageFor(B, decision("BLOCK"), "block", "warn"),
    /does not let it in\. It is still installed\./,
  );
  assert.match(
    messageFor(
      B,
      decision("ALLOW_WITH_CONDITIONS", "needs review"),
      "warn",
      "warn",
    ),
    /with a condition \(needs review\)/,
  );
  assert.match(
    messageFor(B, null, "unchecked", "warn"),
    /could not check it.*still installed/,
  );
  assert.match(
    messageFor(B, null, "unchecked", "uninstall"),
    /could not check it.*uninstalled/,
  );
});

/** A scanner that records the question it was asked and answers with `answer` (a shell command that prints the reply). */
function fakeScanner(answer: string): {
  executable: string;
  asked: () => unknown;
} {
  const dir = mkdtempSync(path.join(os.tmpdir(), "cordon-fake-"));
  const file = path.join(dir, "cordon-scanner");
  writeFileSync(
    file,
    `#!/bin/sh\necho "$@" > "${dir}/args"\ncat > "${dir}/question"\n${answer}\n`,
  );
  chmodSync(file, 0o755);
  return {
    executable: file,
    asked: () => ({
      args: readFileSync(path.join(dir, "args"), "utf-8").trim(),
      question: JSON.parse(readFileSync(path.join(dir, "question"), "utf-8")),
    }),
  };
}

const BLOCKED = `echo '{"state":"BLOCK","reason_codes":["R400"],"explanation":{"summary":"a known malicious package"},"policy_source":"bundle"}'`;

test("the decision comes back, and the scanner was asked at the IDE point for the folder and the extension", async () => {
  if (process.platform === "win32") {
    return;
  }
  const scanner = fakeScanner(BLOCKED);
  const got = await checkExtension(scanner.executable, B, 5000);
  assert.deepEqual(got, {
    state: "BLOCK",
    reasonCodes: ["R400"],
    summary: "a known malicious package",
    policySource: "bundle",
    ideFailMode: "",
  });
  assert.deepEqual(scanner.asked(), {
    args: "decide --point ide",
    question: {
      folder: "/x/two",
      extension: "acme.two",
      marketplace: "vscode",
    },
  });
});

test("no answer is null: a scanner that is not there, that fails, that prints no decision, or that runs out of time", async () => {
  if (process.platform === "win32") {
    return;
  }
  assert.equal(
    await checkExtension(path.join(os.tmpdir(), "no-such-cordon"), B, 5000),
    null,
  );
  assert.equal(
    await checkExtension(fakeScanner("exit 1").executable, B, 5000),
    null,
  );
  assert.equal(
    await checkExtension(fakeScanner("exit 0").executable, B, 5000),
    null,
  );
  assert.equal(
    await checkExtension(fakeScanner("echo 'not json'").executable, B, 5000),
    null,
  );
  assert.equal(
    await checkExtension(fakeScanner("echo '{}'").executable, B, 5000),
    null,
  );
  assert.equal(
    await checkExtension(fakeScanner("sleep 5").executable, B, 300),
    null,
  );
});

test("an exit code never stands in for the decision: a scanner that exits 0 with no decision is unchecked, not a pass", async () => {
  if (process.platform === "win32") {
    return;
  }
  const decided = await checkExtension(
    fakeScanner("exit 0").executable,
    B,
    5000,
  );
  assert.equal(outcomeOf(decided), "unchecked");
  assert.equal(actionFor(outcomeOf(decided), "block"), "uninstall");
});

test("the policy's fail mode decides, and the setting can only make it stricter", () => {
  const cases: Array<[string | undefined, string | undefined, FailMode]> = [
    [undefined, undefined, "closed"],
    [undefined, "policy", "closed"],
    ["closed", "policy", "closed"],
    ["open", "policy", "open"],
    ["open", undefined, "open"],
    ["open", "closed", "closed"],
    ["closed", "closed", "closed"],
    ["closed", "open", "closed"],
    [undefined, "open", "closed"],
    ["open", "open", "open"],
    ["whatever", "policy", "closed"],
  ];
  for (const [policy, setting, want] of cases) {
    assert.equal(effectiveFailMode(policy, setting), want, `${policy} ${setting}`);
  }
});

test("a worker's answer is used when one is given, and its failure is no answer", async () => {
  const extension = { id: "a.one", path: "/x", version: "1" };
  const asked: object[] = [];
  const got = await checkExtension("/unused", extension, 1000, {}, async (q) => {
    asked.push(q);
    return { state: "BLOCK", reasonCodes: [], summary: "s", policySource: "bundle", ideFailMode: "" };
  });
  assert.equal(got?.state, "BLOCK");
  assert.equal(asked.length, 1);
  const none = await checkExtension("/unused", extension, 1000, {}, async () => {
    throw new Error("gone");
  });
  assert.equal(none, null);
});

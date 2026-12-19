import { strict as assert } from "node:assert";
import { chmodSync, existsSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { after, test } from "node:test";
import {
  askDecision,
  DecideWorker,
  decideArgs,
  parseDecision,
} from "../src/decide";

const DECISION = {
  state: "BLOCK",
  reason_codes: ["R400"],
  explanation: { summary: "a known malicious package", reasons: [] },
};

test("the IDE asks at its own point", () => {
  assert.deepEqual(decideArgs(), ["decide", "--point", "ide"]);
  assert.deepEqual(decideArgs("cli"), ["decide", "--point", "cli"]);
});

test("a decision is read as its state, reason codes and summary", () => {
  assert.deepEqual(parseDecision(JSON.stringify(DECISION)), {
    state: "BLOCK",
    reasonCodes: ["R400"],
    summary: "a known malicious package",
    policySource: "",
    ideFailMode: "",
  });
});

test("an answer that is not a decision is refused", () => {
  assert.throws(() => parseDecision("{}"), /not a decision/);
  assert.throws(() => parseDecision("[1]"), /not a decision|not an object/);
});

test("the question reaches the scanner on its input and the decision comes back", async () => {
  const dir = mkdtempSync(path.join(os.tmpdir(), "cordon-decide-"));
  const script = path.join(dir, "fake-scanner");
  // Echoes the arguments it was given and the question it read, inside the decision's summary.
  writeFileSync(
    script,
    `#!/usr/bin/env node
let input = "";
process.stdin.on("data", (chunk) => (input += chunk));
process.stdin.on("end", () => {
  const question = JSON.parse(input);
  process.stdout.write(JSON.stringify({ state: "ALLOW", reason_codes: ["R100"], explanation: { summary: process.argv.slice(2).join(" ") + " " + question.artifact } }));
});
`,
  );
  chmodSync(script, 0o755);
  const decision = await askDecision(script, { artifact: "pkg:npm/left-pad" });
  assert.equal(decision.state, "ALLOW");
  assert.equal(decision.summary, "decide --point ide pkg:npm/left-pad");
});

test("a scanner that fails is an error carrying what it said", async () => {
  const dir = mkdtempSync(path.join(os.tmpdir(), "cordon-decide-"));
  const script = path.join(dir, "failing-scanner");
  writeFileSync(
    script,
    "#!/bin/sh\necho 'the question is not readable' >&2\nexit 3\n",
  );
  chmodSync(script, 0o755);
  await assert.rejects(askDecision(script, {}), /not readable/);
});

test("the policy's fail mode is read from the answer that carries it", () => {
  const got = parseDecision(
    JSON.stringify({ ...DECISION, policy_source: "bundle", ide_fail_mode: "open" }),
  );
  assert.equal(got.ideFailMode, "open");
  assert.equal(got.policySource, "bundle");
});

/** Every fake worker records its pid here, so that whatever the code under test failed to stop is stopped when this file ends
 * (a worker left running would keep the test process, and so its report, from ever finishing). */
const ALL_PIDS = path.join(mkdtempSync(path.join(os.tmpdir(), "cordon-allpids-")), "pids");
process.env.FAKE_ALL_PIDS = ALL_PIDS;
after(() => {
  let pids: string[] = [];
  try {
    pids = readFileSync(ALL_PIDS, "utf8").split("\n").filter((line) => line !== "");
  } catch {
    return;
  }
  for (const pid of pids) {
    try {
      process.kill(Number(pid), "SIGKILL");
    } catch {
      // already gone, as it should be
    }
  }
});

/** A fake `decide --serve`: answers each line with a state named by the line, counts the questions it has had, and obeys a few words. */
function fakeWorker(): string {
  const dir = mkdtempSync(path.join(os.tmpdir(), "cordon-worker-"));
  const script = path.join(dir, "fake-worker");
  writeFileSync(
    script,
    `#!/usr/bin/env node
const readline = require("node:readline");
const fs = require("node:fs");
if (!process.argv.includes("--serve")) process.exit(4);
if (process.env.FAKE_PID) fs.appendFileSync(process.env.FAKE_PID, process.pid + "\\n");
if (process.env.FAKE_ALL_PIDS) fs.appendFileSync(process.env.FAKE_ALL_PIDS, process.pid + "\\n");
let count = 0;
readline.createInterface({ input: process.stdin }).on("line", (line) => {
  count += 1;
  const q = JSON.parse(line);
  if (q.folder && process.env.FAKE_SEEN) fs.appendFileSync(process.env.FAKE_SEEN, q.folder + " " + fs.existsSync(q.folder) + "\\n");
  if (q.extension === "die.now") process.exit(3);
  if (q.extension === "hang.now") return;
  if (q.extension === "bad.line") { console.log("not json"); return; }
  if (q.extension === "err.line") { console.log(JSON.stringify({ error: "no such folder" })); return; }
  console.log(JSON.stringify({ state: "ALLOW", reason_codes: [], explanation: { summary: q.extension + " #" + count + " pid " + process.pid } }));
});
`,
  );
  chmodSync(script, 0o755);
  return script;
}

test("one worker answers many questions, in order, from one process", async () => {
  const worker = new DecideWorker(fakeWorker());
  try {
    const answers = await Promise.all(
      ["a.one", "b.two", "c.three"].map((id) => worker.ask({ extension: id })),
    );
    assert.deepEqual(
      answers.map((a) => a.summary.split(" ")[0]),
      ["a.one", "b.two", "c.three"],
    );
    const pids = new Set(answers.map((a) => a.summary.split(" ").pop()));
    assert.equal(pids.size, 1);
    assert.equal(worker.started, 1);
  } finally {
    worker.dispose();
  }
});

test("the worker is started again after it dies, and the question it died on is refused", async () => {
  const worker = new DecideWorker(fakeWorker());
  try {
    await worker.ask({ extension: "a.one" });
    await assert.rejects(worker.ask({ extension: "die.now" }), /exited/);
    const again = await worker.ask({ extension: "a.two" });
    assert.match(again.summary, /^a\.two #1 /);
    assert.equal(worker.started, 2);
  } finally {
    worker.dispose();
  }
});

/** Settles with the question's outcome, or with "never settled" so a worker that ignores its timeout fails the test instead of hanging it. */
async function outcomeWithin(pending: Promise<unknown>, ms: number): Promise<string> {
  return Promise.race([
    pending.then(
      () => "answered",
      (problem: Error) => problem.message,
    ),
    new Promise<string>((resolve) => setTimeout(() => resolve("never settled"), ms)),
  ]);
}

test("a question that is not answered in time is refused and the hung worker is killed and replaced", async () => {
  const pidFile = path.join(mkdtempSync(path.join(os.tmpdir(), "cordon-pid-")), "pids");
  process.env.FAKE_PID = pidFile;
  const worker = new DecideWorker(fakeWorker());
  let hung = 0;
  try {
    const result = await outcomeWithin(worker.ask({ extension: "hang.now" }, 200), 3_000);
    assert.match(result, /in time/);
    await new Promise((resolve) => setTimeout(resolve, 300));
    hung = Number(readFileSync(pidFile, "utf8").trim().split("\n")[0]);
    assert.throws(() => process.kill(hung, 0), /ESRCH/);
    const again = await worker.ask({ extension: "a.one" }, 5_000);
    assert.match(again.summary, /^a\.one #1 /);
    assert.equal(worker.started, 2);
  } finally {
    delete process.env.FAKE_PID;
    worker.dispose();
    if (hung !== 0) {
      try {
        process.kill(hung, "SIGKILL"); // a worker the code under test failed to kill must not keep this process alive
      } catch {
        // already gone, as it should be
      }
    }
  }
});

test("an answer that is not a decision, or an error line, refuses its own question only", async () => {
  const worker = new DecideWorker(fakeWorker());
  try {
    await assert.rejects(worker.ask({ extension: "bad.line" }));
    await assert.rejects(worker.ask({ extension: "err.line" }), /no such folder/);
    const fine = await worker.ask({ extension: "a.one" });
    assert.match(fine.summary, /^a\.one #3 /);
    assert.equal(worker.started, 1);
  } finally {
    worker.dispose();
  }
});

test("a worker that cannot be started refuses the question", async () => {
  const worker = new DecideWorker("/nonexistent/cordon-scanner");
  await assert.rejects(worker.ask({ extension: "a.one" }));
  worker.dispose();
});

test("warming starts the worker once and asks it about a small folder that is then removed", async () => {
  const worker = new DecideWorker(fakeWorker());
  try {
    await worker.warm();
    assert.equal(worker.started, 1);
    const real = await worker.ask({ extension: "a.one" });
    assert.match(real.summary, /^a\.one #2 /);
    assert.equal(worker.started, 1);
  } finally {
    worker.dispose();
  }
});

test("warming leaves no folder behind, and the folder was there when the scanner was asked", async () => {
  const seen = path.join(mkdtempSync(path.join(os.tmpdir(), "cordon-seen-")), "seen");
  process.env.FAKE_SEEN = seen;
  const worker = new DecideWorker(fakeWorker());
  try {
    await worker.warm();
    const [folder, there] = readFileSync(seen, "utf8").trim().split(" ");
    assert.equal(there, "true");
    assert.equal(existsSync(folder), false);
  } finally {
    delete process.env.FAKE_SEEN;
    worker.dispose();
  }
});

test("stopping the worker refuses every question still waiting", async () => {
  const worker = new DecideWorker(fakeWorker());
  const outcome = worker.ask({ extension: "hang.now" }, 60_000).then(
    () => "answered",
    (problem: Error) => problem.message,
  );
  await new Promise((resolve) => setTimeout(resolve, 200));
  worker.dispose();
  const result = await Promise.race([
    outcome,
    new Promise<string>((resolve) => setTimeout(() => resolve("never settled"), 3000)),
  ]);
  assert.match(result, /stopped/);
});

test("warming a scanner that cannot start throws nothing", async () => {
  const worker = new DecideWorker("/nonexistent/cordon-scanner");
  await worker.warm();
  worker.dispose();
});

import { strict as assert } from "node:assert";
import { readFileSync, writeFileSync } from "node:fs";
import { test } from "node:test";
import { mkdtempSync } from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { DecideWorker } from "../src/decide";
import { actionFor, checkExtension, outcomeOf } from "../src/installCheck";

/**
 * The extension's install check on the 1,000-case matrix (row BP-8-1, acceptance M5): each case goes through
 * `checkExtension`, the function the install watcher calls, to the real scanner command, with the case's own policy, artifact,
 * evidence, clock and context riding on the question beside the folder (the scanner keeps what it is given and reads the folder
 * only for what is missing). The decision must be the one the command line's point gives, and the outcome and action the
 * extension takes must follow from it. The 95th percentile of the time one check takes must be under 500 ms.
 *
 * A second test times the whole check as a person meets it, with no evidence given: the scanner reads the folder, builds the
 * evidence, takes the policy and decides (CORDON_INSTALL_FOLDERS=<folder>:<folder>..., each checked CORDON_INSTALL_RUNS times).
 *
 * It needs the scanner and the cases, so it runs only when they are named (`tests/kits/ide_matrix_export.py` writes the
 * cases; the scanner is a wrapper script that runs `python -m cordon_scanner`):
 *   CORDON_DECIDE_BIN=<scanner executable> CORDON_DECIDE_MATRIX=<cases.jsonl> [CORDON_DECIDE_TIMINGS=<out.json>]
 */
const BIN = process.env.CORDON_DECIDE_BIN;
const CASES = process.env.CORDON_DECIDE_MATRIX;
const BUDGET_MS = 500;

interface Case {
  case: number;
  question: object;
  expected: { state: string; reason_codes: string[]; summary: string };
}

/** The value at the given share of the sorted times (nearest rank). */
export function percentile(sorted: readonly number[], share: number): number {
  return sorted[Math.max(0, Math.ceil(sorted.length * share) - 1)];
}

/** Whether the 95th percentile of the times is under the budget. */
export function withinBudget(
  times: readonly number[],
  budgetMs: number = BUDGET_MS,
): boolean {
  return (
    percentile(
      [...times].sort((a, b) => a - b),
      0.95,
    ) < budgetMs
  );
}

test("the budget is met when 95% of the answers are under 500 ms and missed when more than 5% are not", () => {
  const fast = (count: number) => Array.from({ length: count }, () => 80);
  const slow = (count: number) => Array.from({ length: count }, () => 900);
  assert.equal(withinBudget([...fast(951), ...slow(49)]), true);
  assert.equal(withinBudget([...fast(949), ...slow(51)]), false);
  assert.equal(withinBudget([...fast(900), ...slow(100)]), false);
  assert.equal(withinBudget([499, 499]), true);
  assert.equal(withinBudget([500, 500]), false);
});

test("the nearest-rank percentile of a hundred times", () => {
  const times = Array.from({ length: 100 }, (_, index) => index + 1);
  assert.equal(percentile(times, 0.95), 95);
  assert.equal(percentile(times, 0.5), 50);
  assert.equal(percentile([7], 0.95), 7);
});

test(
  "1,000 cases: the extension's answer is the command line's, and p95 is under 500 ms",
  { skip: !BIN || !CASES },
  async () => {
    const cases: Case[] = readFileSync(CASES as string, "utf-8")
      .split("\n")
      .filter((line) => line.trim() !== "")
      .map((line) => JSON.parse(line) as Case);
    assert.equal(cases.length, 1000);
    const differ: number[] = [];
    const times: number[] = [];
    const folder = mkdtempSync(path.join(os.tmpdir(), "cordon-matrix-"));
    const extension = { id: "acme.matrix", path: folder, version: "1.0.0" };
    const followed: Record<string, string> = {
      ALLOW: "allow",
      ALLOW_WITH_CONDITIONS: "warn",
      REVIEW: "block",
      BLOCK: "block",
    };
    const done: Record<string, string> = {
      allow: "none",
      warn: "warn",
      block: "uninstall",
    };
    for (const item of cases) {
      const started = performance.now();
      const got = await checkExtension(
        BIN as string,
        extension,
        60_000,
        item.question,
      );
      times.push(performance.now() - started);
      const outcome = outcomeOf(got);
      const same =
        got !== null &&
        got.state === item.expected.state &&
        JSON.stringify(got.reasonCodes) ===
          JSON.stringify(item.expected.reason_codes) &&
        got.summary === item.expected.summary &&
        outcome === followed[item.expected.state] &&
        actionFor(outcome, "block") === done[outcome];
      if (!same) {
        differ.push(item.case);
      }
    }
    const sorted = [...times].sort((a, b) => a - b);
    const summary = {
      cases: cases.length,
      differing: differ.length,
      p50_ms: Math.round(percentile(sorted, 0.5)),
      p95_ms: Math.round(percentile(sorted, 0.95)),
      p99_ms: Math.round(percentile(sorted, 0.99)),
      max_ms: Math.round(sorted[sorted.length - 1]),
    };
    if (process.env.CORDON_DECIDE_TIMINGS) {
      writeFileSync(
        process.env.CORDON_DECIDE_TIMINGS,
        JSON.stringify(summary) + "\n",
      );
    }
    console.log(`decide matrix: ${JSON.stringify(summary)}`);
    assert.deepEqual(differ.slice(0, 10), [], JSON.stringify(summary));
    assert.ok(withinBudget(times), JSON.stringify(summary));
  },
);

const FOLDERS = (process.env.CORDON_INSTALL_FOLDERS ?? "")
  .split(":")
  .filter((entry) => entry !== "");
const RUNS = Number(process.env.CORDON_INSTALL_RUNS ?? "40");

test(
  "the whole install check (scan, evidence, policy, decision), asked of one long-lived worker, is under 500 ms at p95",
  { skip: !BIN || FOLDERS.length === 0 },
  async () => {
    const times: number[] = [];
    const states = new Set<string>();
    // The first check of the worker pays the scanner's start-up and is counted: nothing is left out of the percentile.
    const worker = new DecideWorker(BIN as string);
    for (const [index, folder] of FOLDERS.entries()) {
      const extension = {
        id: `acme.folder${index}`,
        path: folder,
        version: "1.0.0",
      };
      for (let run = 0; run < RUNS; run++) {
        const started = performance.now();
        const got = await checkExtension(
          BIN as string,
          extension,
          60_000,
          {},
          worker.ask,
        );
        times.push(performance.now() - started);
        assert.notEqual(got, null, `${folder} gave no decision`);
        states.add((got as { state: string }).state);
      }
    }
    const sorted = [...times].sort((a, b) => a - b);
    const summary = {
      folders: FOLDERS.length,
      checks: times.length,
      states: [...states].sort(),
      p50_ms: Math.round(percentile(sorted, 0.5)),
      p95_ms: Math.round(percentile(sorted, 0.95)),
      p99_ms: Math.round(percentile(sorted, 0.99)),
      max_ms: Math.round(sorted[sorted.length - 1]),
    };
    worker.dispose();
    console.log(`install check: ${JSON.stringify(summary)}`);
    assert.ok(withinBudget(times), JSON.stringify(summary));
  },
);

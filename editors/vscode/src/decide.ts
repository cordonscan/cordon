import { execFile, spawn, type ChildProcess } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import * as os from "node:os";
import * as path from "node:path";

/** The arguments of the scanner's decision command, asked from the IDE point. */
export function decideArgs(point: string = "ide"): string[] {
  return ["decide", "--point", point];
}

export interface Decision {
  state: string;
  reasonCodes: string[];
  summary: string;
  /** Which policy decided an install check: `question`, `bundle` or `config`; empty for a question that named its own. */
  policySource: string;
  /** What the policy that decided says the IDE point does when no decision can be had: `closed` or `open`; empty when not said. */
  ideFailMode: string;
}

/** What the scanner's decision command printed: the state, the reason codes and the one-line summary. */
export function parseDecision(stdout: string): Decision {
  const document: unknown = JSON.parse(stdout);
  if (typeof document !== "object" || document === null) {
    throw new Error("the decision is not an object");
  }
  const record = document as Record<string, unknown>;
  const explanation = (record.explanation ?? {}) as Record<string, unknown>;
  if (typeof record.state !== "string" || !Array.isArray(record.reason_codes)) {
    throw new Error("the answer is not a decision");
  }
  return {
    state: record.state,
    reasonCodes: record.reason_codes.map(String),
    summary: typeof explanation.summary === "string" ? explanation.summary : "",
    policySource:
      typeof record.policy_source === "string" ? record.policy_source : "",
    ideFailMode:
      typeof record.ide_fail_mode === "string" ? record.ide_fail_mode : "",
  };
}

/**
 * Asks the scanner for a decision: the question (policy, artifact, evidence, clock, context) goes to its
 * standard input as JSON and the decision comes back on standard output. `execFile`, never a shell, and run
 * from the temp directory so a workspace cannot plant the executable.
 */
export function askDecision(
  executable: string,
  question: object,
  point: string = "ide",
  timeoutMs: number = 60_000,
): Promise<Decision> {
  return new Promise((resolve, reject) => {
    const child = execFile(
      executable,
      decideArgs(point),
      { cwd: os.tmpdir(), timeout: timeoutMs, maxBuffer: 16 * 1024 * 1024 },
      (error, stdout, stderr) => {
        if (error) {
          reject(new Error(stderr.trim() || error.message));
          return;
        }
        try {
          resolve(parseDecision(stdout));
        } catch (problem) {
          reject(
            problem instanceof Error ? problem : new Error(String(problem)),
          );
        }
      },
    );
    // A scanner that exits without reading the question closes the pipe: its exit code and message say why.
    child.stdin?.on("error", () => undefined);
    child.stdin?.end(JSON.stringify(question));
  });
}

/** Anything that answers a question with a decision: a fresh process each time, or the long-lived worker. */
export type Asker = (question: object, timeoutMs?: number) => Promise<Decision>;

interface Waiting {
  resolve: (decision: Decision) => void;
  reject: (problem: Error) => void;
  timer: NodeJS.Timeout;
}

/**
 * A `decide --serve` process kept for the editor's life: started on the first question, asked one line at a time, and started again
 * if it dies or a question times out (a hung scan is killed, not waited on). Answers come back in the order asked, so a queue of
 * waiters is enough. Each answer is the one a fresh `decide` would give; what the worker saves is the scanner's start-up.
 */
export class DecideWorker {
  private child: ChildProcess | null = null;
  private buffer = "";
  private waiting: Waiting[] = [];
  /** How many worker processes have been started: tests read it to see that one served many questions. */
  started = 0;

  constructor(
    private readonly executable: string,
    private readonly point: string = "ide",
  ) {}

  ask: Asker = (question, timeoutMs = 60_000) =>
    new Promise<Decision>((resolve, reject) => {
      let child: ChildProcess;
      try {
        child = this.ensure();
      } catch (problem) {
        reject(problem instanceof Error ? problem : new Error(String(problem)));
        return;
      }
      const entry: Waiting = {
        resolve,
        reject,
        timer: setTimeout(() => {
          this.fail(new Error("the scanner did not answer in time"));
        }, timeoutMs),
      };
      this.waiting.push(entry);
      child.stdin?.write(`${JSON.stringify(question)}\n`);
    });

  /**
   * Starts the worker and pays the scanner's start-up now, with one question about a small empty folder, so the first real
   * install does not. Never throws: a worker that cannot start is found out by the first real question.
   */
  async warm(): Promise<void> {
    let folder = "";
    try {
      folder = mkdtempSync(path.join(os.tmpdir(), "cordon-warm-"));
      writeFileSync(path.join(folder, "index.js"), "// warm-up\n");
      await this.ask({ folder, extension: "cordon.warmup" }, 120_000);
    } catch {
      // the first real question starts it again
    } finally {
      if (folder !== "") {
        rmSync(folder, { recursive: true, force: true });
      }
    }
  }

  /** Stops the worker; whoever is still waiting is told it was stopped. */
  dispose(): void {
    this.fail(new Error("the scanner worker was stopped"));
  }

  private ensure(): ChildProcess {
    if (this.child !== null) {
      return this.child;
    }
    const child = spawn(this.executable, [...decideArgs(this.point), "--serve"], {
      cwd: os.tmpdir(),
      stdio: ["pipe", "pipe", "pipe"],
    });
    this.started += 1;
    this.buffer = "";
    child.stdout?.setEncoding("utf8");
    child.stdout?.on("data", (chunk: string) => this.read(chunk));
    child.stderr?.on("data", () => undefined);
    child.stdin?.on("error", () => undefined);
    child.on("error", (problem) => this.fail(problem, child));
    child.on("exit", () =>
      this.fail(new Error("the scanner worker exited"), child),
    );
    this.child = child;
    return child;
  }

  private read(chunk: string): void {
    this.buffer += chunk;
    for (;;) {
      const end = this.buffer.indexOf("\n");
      if (end < 0) {
        return;
      }
      const line = this.buffer.slice(0, end);
      this.buffer = this.buffer.slice(end + 1);
      const entry = this.waiting.shift();
      if (entry === undefined) {
        continue;
      }
      clearTimeout(entry.timer);
      try {
        const document = JSON.parse(line) as Record<string, unknown>;
        if (typeof document.error === "string") {
          entry.reject(new Error(document.error));
        } else {
          entry.resolve(parseDecision(line));
        }
      } catch (problem) {
        entry.reject(
          problem instanceof Error ? problem : new Error(String(problem)),
        );
      }
    }
  }

  /** The worker is gone (or must be): everyone waiting is refused, and the next question starts a new one. */
  private fail(problem: Error, only?: ChildProcess): void {
    if (only !== undefined && only !== this.child) {
      return;
    }
    const child = this.child;
    this.child = null;
    const waiting = this.waiting;
    this.waiting = [];
    for (const entry of waiting) {
      clearTimeout(entry.timer);
      entry.reject(problem);
    }
    if (child !== null) {
      child.kill("SIGKILL");
    }
  }
}

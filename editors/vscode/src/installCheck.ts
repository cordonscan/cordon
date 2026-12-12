import { execFile } from "node:child_process";
import * as os from "node:os";

/** An installed editor extension: its id, the folder it was unpacked into and its version. */
export interface Installed {
  id: string;
  path: string;
  version: string;
}

/** What the scanner said about one newly installed extension: it passed the gate, it did not, or it could not be checked. */
export type Outcome = "pass" | "block" | "unchecked";

/** What the setting `cordon.extensionInstalls` asks for. */
export type Mode = "block" | "warn" | "off";

/** What the extension does about one outcome under one mode. */
export type Action = "none" | "warn" | "uninstall";

/** The extensions present now that were not present before: the ones just installed (an update keeps its id). */
export function newlyInstalled(before: ReadonlySet<string>, now: readonly Installed[]): Installed[] {
  return now.filter((extension) => !before.has(extension.id));
}

/** The scanner's own scan of the unpacked extension, offline, with the gate the command line uses. */
export function checkArgs(folder: string): string[] {
  return ["scan", folder, "--format", "json", "--quiet", "--no-color", "--offline"];
}

/**
 * The gate's answer from the scanner's exit code: 0 passed, 1 findings at or above the gate. Anything else (the scanner
 * missing, killed, timed out or failing) is unchecked, and an unchecked install is treated as one that did not pass:
 * an attacker who can stop the check must not get the extension through by doing so.
 */
export function outcomeOf(exitCode: number | null): Outcome {
  if (exitCode === 0) {
    return "pass";
  }
  return exitCode === 1 ? "block" : "unchecked";
}

/** Block mode uninstalls what did not pass; warn mode only says so; off does nothing. A pass is never acted on. */
export function actionFor(outcome: Outcome, mode: Mode): Action {
  if (mode === "off" || outcome === "pass") {
    return "none";
  }
  return mode === "block" ? "uninstall" : "warn";
}

/** The sentence shown for an action, naming the extension and why. */
export function messageFor(extension: Installed, outcome: Outcome, action: Action): string {
  const why =
    outcome === "block"
      ? "Cordon's check found something at or above your gate"
      : "Cordon could not check it, so it is treated as not passing";
  const done = action === "uninstall" ? "It was uninstalled." : "It is still installed.";
  return `${extension.id} ${extension.version}: ${why}. ${done} Run "Cordon: Scan workspace" on its folder for the findings.`;
}

/** Runs the scanner on one extension folder and returns its exit code (null when it could not run or ran out of time). */
export function checkExtension(executable: string, folder: string, timeoutMs: number): Promise<number | null> {
  return new Promise((resolve) => {
    // `execFile`, never a shell, from the temp directory, as every scan the extension runs.
    execFile(executable, checkArgs(folder), { cwd: os.tmpdir(), timeout: timeoutMs, maxBuffer: 64 * 1024 * 1024 }, (error) => {
      if (!error) {
        resolve(0);
        return;
      }
      const code: unknown = (error as { code?: unknown }).code;
      resolve(typeof code === "number" ? code : null);
    });
  });
}

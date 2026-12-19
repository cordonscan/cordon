import { askDecision, type Asker, type Decision } from "./decide";

/** An installed editor extension: its id, the folder it was unpacked into and its version. */
export interface Installed {
  id: string;
  path: string;
  version: string;
}

/**
 * What the decision function said about one newly installed extension: it may come in, it may with a condition, it may not,
 * or no answer came (the scanner could not run, ran out of time or said something that is not a decision).
 */
export type Outcome = "allow" | "warn" | "block" | "unchecked";

/** What the setting `cordon.extensionInstalls` asks for. */
export type Mode = "block" | "warn" | "off";

/** What the IDE point does when no answer came: closed treats the extension as not passing, open only warns. */
export type FailMode = "closed" | "open";

/**
 * The fail mode in force. The policy's own (the last one a decision reported, kept by the extension) is the authority and is
 * closed when none was ever reported; the user's setting `cordon.installFailMode` can only make it stricter ("closed"), so a
 * developer who sets it to anything else gets the policy's, never a way round it.
 */
export function effectiveFailMode(
  policy: string | undefined,
  setting: string | undefined,
): FailMode {
  return policy === "open" && setting !== "closed" ? "open" : "closed";
}

/** What the extension does about one outcome. */
export type Action = "none" | "warn" | "uninstall";

/** The extensions present now that were not present before: the ones just installed (an update keeps its id). */
export function newlyInstalled(
  before: ReadonlySet<string>,
  now: readonly Installed[],
): Installed[] {
  return now.filter((extension) => !before.has(extension.id));
}

/**
 * The question the extension asks `cordon-scanner decide --point ide`: the folder it was unpacked into and its name. The scanner
 * reads the folder offline for the evidence and takes the policy from the bundle this machine holds. `extra` is anything else
 * the caller already has (a policy fetched while online, evidence, a clock): the scanner keeps what it is given.
 */
export function installQuestion(
  extension: Installed,
  extra: object = {},
): object {
  return {
    folder: extension.path,
    extension: extension.id,
    marketplace: "vscode",
    ...extra,
  };
}

/**
 * The outcome of a decision. Only the states the decision function has are read, and an answer that is none of them is
 * unchecked: REVIEW is a decision that needs a person, so it does not pass, as at the build gate.
 */
export function outcomeOf(decision: Decision | null): Outcome {
  switch (decision?.state) {
    case "ALLOW":
      return "allow";
    case "ALLOW_WITH_CONDITIONS":
      return "warn";
    case "REVIEW":
    case "BLOCK":
      return "block";
    default:
      return "unchecked";
  }
}

/**
 * What is done about an outcome. Block mode uninstalls what may not come in; warn mode only says so; off does nothing; an
 * answer that allows is never acted on, and one with a condition is only said. With no answer, the fail mode decides: closed
 * acts as for a block (an attacker who can stop the check must not get the extension through by doing so), open warns. There
 * is no other path: nothing falls back to the scanner's exit code.
 */
export function actionFor(
  outcome: Outcome,
  mode: Mode,
  failMode: FailMode = "closed",
): Action {
  if (mode === "off" || outcome === "allow") {
    return "none";
  }
  if (outcome === "warn") {
    return "warn";
  }
  if (outcome === "unchecked" && failMode === "open") {
    return "warn";
  }
  return mode === "block" ? "uninstall" : "warn";
}

/** The sentence shown for an action, naming the extension, why (the decision's own reason sentence) and what was done. */
export function messageFor(
  extension: Installed,
  decision: Decision | null,
  outcome: Outcome,
  action: Action,
): string {
  const reason = decision?.summary.trim()
    ? ` (${decision.summary.trim()})`
    : "";
  const why =
    outcome === "block"
      ? `Cordon's policy does not let it in${reason}`
      : outcome === "warn"
        ? `Cordon's policy lets it in with a condition${reason}`
        : "Cordon could not check it, so it is treated as not passing";
  const done =
    action === "uninstall" ? "It was uninstalled." : "It is still installed.";
  return `${extension.id} ${extension.version}: ${why}. ${done} Run "Cordon: Scan workspace" on its folder for the findings.`;
}

/**
 * Asks the decision function about one installed extension; null when no answer came (it could not run or ran out of time).
 * `ask` is the long-lived worker's, or by default a fresh scanner process for the question.
 */
export async function checkExtension(
  executable: string,
  extension: Installed,
  timeoutMs: number,
  extra: object = {},
  ask?: Asker,
): Promise<Decision | null> {
  try {
    const question = installQuestion(extension, extra);
    return ask !== undefined
      ? await ask(question, timeoutMs)
      : await askDecision(executable, question, "ide", timeoutMs);
  } catch {
    return null;
  }
}

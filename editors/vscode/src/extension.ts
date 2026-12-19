import { execFile } from "node:child_process";
import * as os from "node:os";
import * as vscode from "vscode";
import { askDecision, DecideWorker } from "./decide";
import {
  actionFor,
  checkExtension,
  effectiveFailMode,
  type Installed,
  messageFor,
  type Mode,
  newlyInstalled,
  outcomeOf,
} from "./installCheck";
import {
  containedPath,
  parseReport,
  Severity,
  toDiagnostics,
} from "./findings";
import { registerMcpServer } from "./mcp";

const SEVERITY: Record<string, vscode.DiagnosticSeverity> = {
  error: vscode.DiagnosticSeverity.Error,
  warning: vscode.DiagnosticSeverity.Warning,
  information: vscode.DiagnosticSeverity.Information,
  hint: vscode.DiagnosticSeverity.Hint,
};
const SAVE_DELAY_MS = 1500;
const SCAN_TIMEOUT_MS = 5 * 60 * 1000;
/** How long one installed extension's check may take before it counts as unchecked. */
const INSTALL_CHECK_TIMEOUT_MS = 60 * 1000;
const INSTALL_COMMAND = "pipx install cordon-scanner";
const GUIDE = "https://github.com/cordonscan/cordon#install";

/** The scanner to run: read from the machine scope only, whatever a workspace's settings say. */
function executable(): string {
  return (
    vscode.workspace.getConfiguration("cordon").inspect<string>("path")
      ?.globalValue ?? "cordon-scanner"
  );
}

export function activate(context: vscode.ExtensionContext): void {
  const diagnostics = vscode.languages.createDiagnosticCollection("cordon");
  const output = vscode.window.createOutputChannel("Cordon");
  const status = vscode.window.createStatusBarItem(
    vscode.StatusBarAlignment.Left,
    50,
  );
  status.command = "cordon.scanWorkspace";
  context.subscriptions.push(diagnostics, output, status);
  watchInstalls(context, output);

  let pending: NodeJS.Timeout | undefined;
  let running = false;

  const scan = async (): Promise<void> => {
    // A scanner process over an untrusted folder waits for trust; see `untrustedWorkspaces`.
    if (!vscode.workspace.isTrusted || running) {
      return;
    }
    const folders = vscode.workspace.workspaceFolders ?? [];
    if (folders.length === 0) {
      return;
    }
    running = true;
    status.text = "$(sync~spin) Cordon";
    status.show();
    const settings = vscode.workspace.getConfiguration("cordon");
    const minimum = settings.get<Severity>("minimumSeverity", "low");
    diagnostics.clear();
    let total = 0;
    try {
      for (const folder of folders) {
        const root = folder.uri.fsPath;
        const stdout = await run(executable(), [
          "scan",
          root,
          "--format",
          "json",
          "--quiet",
          "--no-color",
          "--offline",
        ]);
        const report = parseReport(stdout);
        const { located, general } = toDiagnostics(report, minimum);
        const byFile = new Map<string, vscode.Diagnostic[]>();
        for (const item of located) {
          const range = new vscode.Range(
            item.line,
            item.column,
            item.line,
            Number.MAX_SAFE_INTEGER,
          );
          const diagnostic = new vscode.Diagnostic(
            range,
            item.message,
            SEVERITY[item.severity],
          );
          diagnostic.source = "Cordon";
          diagnostic.code = item.code;
          const file = containedPath(root, item.path);
          if (file === null) {
            output.appendLine(
              `[${item.severity}] ${item.code} ${item.path}: outside the workspace folder; not marked`,
            );
            continue;
          }
          byFile.set(file, [...(byFile.get(file) ?? []), diagnostic]);
        }
        for (const [file, list] of byFile) {
          diagnostics.set(vscode.Uri.file(file), list);
        }
        for (const finding of general) {
          output.appendLine(
            `[${finding.severity}] ${finding.rule_id} ${finding.location?.path ?? ""}: ${finding.message}`,
          );
        }
        if (report.complete === false) {
          output.appendLine(
            `${folder.name}: the scan was incomplete; see the operational findings above.`,
          );
        }
        total += located.length + general.length;
      }
      status.text = total ? `$(warning) Cordon: ${total}` : "$(shield) Cordon";
      status.tooltip = "Cordon findings in this workspace. Click to rescan.";
    } catch (error) {
      status.text = "$(error) Cordon";
      status.tooltip = String(error);
      output.appendLine(`scan failed: ${String(error)}`);
    } finally {
      running = false;
    }
  };

  context.subscriptions.push(
    vscode.commands.registerCommand("cordon.scanWorkspace", scan),
    vscode.commands.registerCommand("cordon.clear", () => diagnostics.clear()),
    vscode.workspace.onDidSaveTextDocument(() => {
      if (
        !vscode.workspace
          .getConfiguration("cordon")
          .get<boolean>("scanOnSave", true)
      ) {
        return;
      }
      if (pending) {
        clearTimeout(pending);
      }
      pending = setTimeout(() => void scan(), SAVE_DELAY_MS);
    }),
    vscode.workspace.onDidGrantWorkspaceTrust(() => void scan()),
    vscode.commands.registerCommand("cordon.showMcpConfig", () =>
      showMcpConfig(output),
    ),
    vscode.commands.registerCommand("cordon.decide", () =>
      decideFromFile(output),
    ),
  );

  void installed().then((version) => {
    if (version === null) {
      void offerInstall();
      return;
    }
    output.appendLine(`using ${version}`);
    const offered = registerMcpServer(context, () => {
      const settings = vscode.workspace.getConfiguration("cordon");
      return {
        executable: executable(),
        enabled: settings.get<boolean>("mcp.enabled", true),
        // Machine scope only, as the executable is: a repository cannot turn the network on.
        allowOnline:
          settings.inspect<boolean>("mcp.allowOnline")?.globalValue ?? false,
        version: version.split(" ").pop() ?? "",
      };
    });
    output.appendLine(
      offered
        ? "Cordon's MCP server is offered to this editor's AI agents (Copilot agent mode and others)."
        : "This editor has no MCP server API (VS Code 1.101+); run `Cordon: Show MCP configuration` to add it by hand.",
    );
    void scan();
  });
}

/** `cordon-scanner --version`, or null when the scanner cannot be run. */
function installed(): Promise<string | null> {
  return new Promise((resolve) => {
    execFile(
      executable(),
      ["--version"],
      { cwd: os.tmpdir(), timeout: 30_000 },
      (error, stdout) => {
        resolve(error ? null : stdout.trim() || null);
      },
    );
  });
}

/** Every extension now installed, as the install check reads it. */
function installedNow(): Installed[] {
  return vscode.extensions.all.map((extension) => ({
    id: extension.id,
    path: extension.extensionPath,
    version: String(
      (extension.packageJSON as { version?: unknown } | undefined)?.version ??
        "",
    ),
  }));
}

const POLICY_FAIL_MODE = "cordon.policyIdeFailMode";

/**
 * Checks each extension the moment it is installed: the scanner's decision function is asked at the IDE point about its
 * unpacked folder (read offline) under the policy this machine holds, and one the policy does not let in, or that cannot be
 * checked and the policy's IDE fail mode is closed, is uninstalled (`cordon.extensionInstalls`: block) or warned about (warn).
 */
function watchInstalls(
  context: vscode.ExtensionContext,
  output: vscode.OutputChannel,
): void {
  let known = new Set(installedNow().map((extension) => extension.id));
  // One scanner worker for the editor's life, started on the first install and started again if it dies.
  let held: { executable: string; worker: DecideWorker } | null = null;
  const worker = (): DecideWorker => {
    const path = executable();
    if (held === null || held.executable !== path) {
      held?.worker.dispose();
      held = { executable: path, worker: new DecideWorker(path) };
    }
    return held.worker;
  };
  context.subscriptions.push({ dispose: () => held?.worker.dispose() });
  if (
    vscode.workspace.isTrusted &&
    vscode.workspace
      .getConfiguration("cordon")
      .inspect<Mode>("extensionInstalls")?.globalValue !== "off"
  ) {
    void worker().warm();
  }
  context.subscriptions.push(
    vscode.extensions.onDidChange(async () => {
      const now = installedNow();
      const added = newlyInstalled(known, now);
      known = new Set(now.map((extension) => extension.id));
      const mode =
        vscode.workspace
          .getConfiguration("cordon")
          .inspect<Mode>("extensionInstalls")?.globalValue ?? "block";
      if (mode === "off") {
        return;
      }
      const setting = vscode.workspace
        .getConfiguration("cordon")
        .inspect<string>("installFailMode")?.globalValue;
      for (const extension of added) {
        const decision = await checkExtension(
          executable(),
          extension,
          INSTALL_CHECK_TIMEOUT_MS,
          {},
          worker().ask,
        );
        // The policy's own fail mode is kept from the last answer that said it, for the day no answer comes.
        if (decision?.ideFailMode) {
          void context.globalState.update(POLICY_FAIL_MODE, decision.ideFailMode);
        }
        const failMode = effectiveFailMode(
          context.globalState.get<string>(POLICY_FAIL_MODE),
          setting,
        );
        const outcome = outcomeOf(decision);
        const action = actionFor(outcome, mode, failMode);
        if (action === "none") {
          continue;
        }
        if (action === "uninstall") {
          try {
            await vscode.commands.executeCommand(
              "workbench.extensions.uninstallExtension",
              extension.id,
            );
          } catch (error) {
            output.appendLine(
              `could not uninstall ${extension.id}: ${String(error)}`,
            );
          }
        }
        const text = messageFor(extension, decision, outcome, action);
        output.appendLine(text);
        void vscode.window.showErrorMessage(`Cordon: ${text}`);
      }
    }),
  );
}

async function offerInstall(): Promise<void> {
  const choice = await vscode.window.showWarningMessage(
    `Cordon needs the cordon-scanner command. Install it with: ${INSTALL_COMMAND}`,
    "Copy command",
    "Open guide",
  );
  if (choice === "Copy command") {
    await vscode.env.clipboard.writeText(INSTALL_COMMAND);
  } else if (choice === "Open guide") {
    await vscode.env.openExternal(vscode.Uri.parse(GUIDE));
  }
}

/** Asks the scanner's decision function, from the IDE point, about a question file the person picks. */
async function decideFromFile(output: vscode.OutputChannel): Promise<void> {
  if (!vscode.workspace.isTrusted) {
    return;
  }
  const picked = await vscode.window.showOpenDialog({
    canSelectMany: false,
    filters: { JSON: ["json"] },
  });
  if (!picked || picked.length === 0) {
    return;
  }
  try {
    const bytes = await vscode.workspace.fs.readFile(picked[0]);
    const question: object = JSON.parse(Buffer.from(bytes).toString("utf8"));
    const decision = await askDecision(executable(), question);
    output.appendLine(
      `decision ${decision.state} ${decision.reasonCodes.join(" ")} ${decision.summary}`,
    );
    void vscode.window.showInformationMessage(
      `Cordon: ${decision.state} (${decision.reasonCodes.join(", ")})`,
    );
  } catch (error) {
    output.appendLine(`could not ask for a decision: ${String(error)}`);
  }
}

async function showMcpConfig(output: vscode.OutputChannel): Promise<void> {
  try {
    const text = await run(executable(), [
      "mcp",
      "config",
      "--client",
      "vscode",
    ]);
    const document = await vscode.workspace.openTextDocument({
      content: text,
      language: "jsonc",
    });
    await vscode.window.showTextDocument(document);
  } catch (error) {
    output.appendLine(
      `could not print the MCP configuration: ${String(error)}`,
    );
  }
}

function run(executable: string, args: string[]): Promise<string> {
  return new Promise((resolve, reject) => {
    // `execFile`, never a shell: the folder path is an argument, not part of a command line.
    // Run from the system temp directory, never the workspace: on Windows a bare command name is
    // looked up in the working directory first, so a workspace could plant `cordon-scanner.exe`.
    execFile(
      executable,
      args,
      {
        cwd: os.tmpdir(),
        timeout: SCAN_TIMEOUT_MS,
        maxBuffer: 256 * 1024 * 1024,
      },
      (error, stdout, stderr) => {
        // Exit 1 is "findings at or above the gate", which is a successful scan.
        const code: unknown = error
          ? (error as { code?: unknown }).code
          : undefined;
        if (error && code !== 1) {
          reject(new Error(stderr.trim() || error.message));
          return;
        }
        resolve(stdout);
      },
    );
  });
}

export function deactivate(): void {}

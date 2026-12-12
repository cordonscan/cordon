import { strict as assert } from "node:assert";
import { chmodSync, mkdtempSync, writeFileSync } from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { test } from "node:test";
import { actionFor, checkArgs, checkExtension, messageFor, newlyInstalled, outcomeOf } from "../src/installCheck";

const A = { id: "acme.one", path: "/x/one", version: "1.0.0" };
const B = { id: "acme.two", path: "/x/two", version: "2.0.0" };

test("only an extension that was not there before is new; an update keeps its id", () => {
  assert.deepEqual(newlyInstalled(new Set(["acme.one"]), [A, B]), [B]);
  assert.deepEqual(newlyInstalled(new Set(["acme.one", "acme.two"]), [A, { ...B, version: "2.1.0" }]), []);
});

test("the check is the scanner's own offline scan of the unpacked folder", () => {
  assert.deepEqual(checkArgs("/x/two"), ["scan", "/x/two", "--format", "json", "--quiet", "--no-color", "--offline"]);
});

test("exit 0 passes, exit 1 does not, and anything else is unchecked", () => {
  assert.equal(outcomeOf(0), "pass");
  assert.equal(outcomeOf(1), "block");
  for (const code of [2, 3, 137, null]) {
    assert.equal(outcomeOf(code), "unchecked");
  }
});

test("block mode uninstalls what did not pass or could not be checked; warn only warns; off and a pass do nothing", () => {
  assert.equal(actionFor("block", "block"), "uninstall");
  assert.equal(actionFor("unchecked", "block"), "uninstall");
  assert.equal(actionFor("block", "warn"), "warn");
  assert.equal(actionFor("unchecked", "warn"), "warn");
  assert.equal(actionFor("pass", "block"), "none");
  assert.equal(actionFor("block", "off"), "none");
});

test("the message names the extension, why, and what was done", () => {
  const text = messageFor(B, "block", "uninstall");
  assert.match(text, /^acme\.two 2\.0\.0: Cordon's check found something at or above your gate\. It was uninstalled\./);
  assert.match(messageFor(B, "unchecked", "warn"), /could not check it.*still installed/);
});

function fakeScanner(exitCode: number): string {
  const dir = mkdtempSync(path.join(os.tmpdir(), "cordon-fake-"));
  const file = path.join(dir, "cordon-scanner");
  writeFileSync(file, `#!/bin/sh\nexit ${exitCode}\n`);
  chmodSync(file, 0o755);
  return file;
}

test("the scanner's exit code comes back, and a scanner that is not there is null", async () => {
  if (process.platform === "win32") {
    return;
  }
  assert.equal(await checkExtension(fakeScanner(0), "/x", 5000), 0);
  assert.equal(await checkExtension(fakeScanner(1), "/x", 5000), 1);
  assert.equal(await checkExtension(path.join(os.tmpdir(), "no-such-cordon"), "/x", 5000), null);
});

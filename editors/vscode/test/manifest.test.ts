import { strict as assert } from "node:assert";
import { readFileSync } from "node:fs";
import * as path from "node:path";
import { test } from "node:test";

const manifest = JSON.parse(
  readFileSync(path.join(__dirname, "..", "..", "package.json"), "utf8"),
) as {
  activationEvents: string[];
  capabilities: { untrustedWorkspaces: { supported: boolean | string } };
  contributes: {
    configuration: { properties: Record<string, { scope?: string }> };
  };
};

test("the install check starts in every window, even one with no folder or an empty one", () => {
  assert.ok(manifest.activationEvents.includes("onStartupFinished"));
});

test("an untrusted folder does not switch the install check off: support is limited, not none", () => {
  assert.equal(manifest.capabilities.untrustedWorkspaces.supported, "limited");
});

test("what the install check runs and whether it runs are set by the machine only, never by a workspace", () => {
  const properties = manifest.contributes.configuration.properties;
  for (const key of [
    "cordon.path",
    "cordon.extensionInstalls",
    "cordon.installFailMode",
    "cordon.mcp.allowOnline",
  ]) {
    assert.equal(properties[key]?.scope, "machine", key);
  }
});

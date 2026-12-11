import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";

const root = dirname(dirname(fileURLToPath(import.meta.url)));
const bin = join(root, "bin", "promptshield.js");

function run(args) {
  try {
    const out = execFileSync("node", [bin, ...args], { encoding: "utf8" });
    return { code: 0, out };
  } catch (err) {
    return { code: err.status, out: `${err.stdout ?? ""}${err.stderr ?? ""}` };
  }
}

test("--version prints the package version", () => {
  const { code, out } = run(["--version"]);
  assert.equal(code, 0);
  assert.match(out, /promptshield|0\.1\.3/i);
});

test("--help lists subcommands", () => {
  const { out } = run(["--help"]);
  assert.match(out, /scan/i);
  assert.match(out, /check/i);
});

test("clean prompt passes check", () => {
  const { code } = run(["check", "Explain Raft consensus in simple terms"]);
  assert.equal(code, 0);
});

test("detects OpenAI-style API key in a prompt", () => {
  const { code, out } = run(["check", "my key is sk-abcdefghijklmnopqrstuvwxyz0123456789 and it broke"]);
  assert.notEqual(code, 0, "should exit non-zero when a secret is found");
  assert.match(out, /OpenAI|API Key/i);
});

test("detects GitHub token pattern", () => {
  const fake = "ghp_" + "A".repeat(40);
  const { code, out } = run(["check", `use this token ${fake} please`]);
  assert.notEqual(code, 0);
  assert.match(out, /GitHub/i);
});

test("detects a Luhn-valid credit card but not a random digit string", () => {
  const bad = run(["check", "call me at 4111-1111-1111-1112 about this"]);
  const good = run(["check", "the test card is 4111-1111-1111-1111 ok"]);
  assert.equal(bad.code, 0, "Luhn-invalid number must not be flagged as a card");
  assert.notEqual(good.code, 0, "Luhn-valid card-like number should be flagged");
});

test("scan on the bundled examples dir runs without crashing", () => {
  const { code } = run(["scan", join(root, "examples")]);
  assert.ok(code === 0 || code === 1);
});

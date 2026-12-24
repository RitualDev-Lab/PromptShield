import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";

const root = dirname(dirname(fileURLToPath(import.meta.url)));
const bin = join(root, "bin", "promptshield.js");

function run(args, opts = {}) {
  try {
    const out = execFileSync("node", [bin, ...args], { encoding: "utf8", ...opts });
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

test("redact --write, stream, hook-stdin, and protect actively enforce DLP", () => {
  const tmp = mkdtempSync(join(tmpdir(), "promptshield-comm-"));
  try {
    const envPath = join(tmp, ".env");
    const fake = "ghp_" + "B".repeat(40);
    writeFileSync(envPath, `GITHUB_TOKEN=${fake}\n`, "utf8");

    const redacted = run(["redact", envPath, "--write"]);
    assert.equal(redacted.code, 0);
    const clean = readFileSync(envPath, "utf8");
    assert.ok(!clean.includes(fake));
    assert.match(clean, /\[PROMPT_SHIELD:/);

    const streamed = run(["stream"], { input: `TOKEN=${fake}\n` });
    assert.equal(streamed.code, 0);
    assert.ok(!streamed.out.includes(fake));

    const blocked = run(["hook-stdin"], { input: JSON.stringify({ prompt: `Use ${fake}` }) });
    assert.equal(blocked.code, 2);

    const protectedRes = run(["protect"], { cwd: tmp });
    assert.equal(protectedRes.code, 0);
    const claudeCfg = JSON.parse(readFileSync(join(tmp, ".claude", "settings.json"), "utf8"));
    assert.ok(Array.isArray(claudeCfg.hooks.UserPromptSubmit));
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

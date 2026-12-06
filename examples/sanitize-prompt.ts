/**
 * TypeScript Example: Inspect outbound LLM prompts locally before sending to OpenAI,
 * Anthropic Claude, or Google Gemini using PromptShield CLI / DLP patterns.
 */

import { spawnSync } from "node:child_process";
import { resolve } from "node:path";
import { pathToFileURL } from "node:url";

export interface PromptCheckResult {
  promptPreview: string;
  allowed: boolean;
  exitCode: number;
  details: string;
}

export function inspectPromptLocally(prompt: string): PromptCheckResult {
  const cliPath = resolve(process.cwd(), "bin/promptshield.js");
  const proc = spawnSync(process.execPath, [cliPath, "check", prompt], {
    encoding: "utf8",
  });

  return {
    promptPreview: prompt.slice(0, 60),
    allowed: proc.status === 0,
    exitCode: proc.status ?? 1,
    details: (proc.stdout || proc.stderr || "").trim(),
  };
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const samples = [
    "Summarize the OWASP LLM Top 10 prompt injection controls.",
    "Connect using postgresql://demo_user:placeholder_secret@localhost:5432/demo_db",
  ];

  for (const sample of samples) {
    const result = inspectPromptLocally(sample);
    console.log(`${result.allowed ? "ALLOWED" : "BLOCKED"}: "${result.promptPreview}"`);
    console.log(`  ${result.details}`);
  }
}

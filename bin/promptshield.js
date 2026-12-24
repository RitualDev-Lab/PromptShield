#!/usr/bin/env node

/**
 * PromptShield Enterprise CLI
 * Local secret, API key, and PII detector for prompts, source code, and CI/CD pipelines.
 * Delegates to `@ritualdev-lab/promptshield` InBrowserDlpEngine when installed, with
 * contextual high-precision fallback rules (zero broad 40-char base64 false positives).
 */

import { existsSync, mkdirSync, readFileSync, readdirSync, statSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';

const VERSION = '0.1.3';

function validateLuhn(numberStr) {
  const digits = numberStr.replace(/\D/g, '');
  if (digits.length < 13 || digits.length > 19) return false;
  let sum = 0;
  let shouldDouble = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    let d = Number(digits[i]);
    if (shouldDouble) {
      d *= 2;
      if (d > 9) d -= 9;
    }
    sum += d;
    shouldDouble = !shouldDouble;
  }
  return sum % 10 === 0;
}

const FALLBACK_PATTERNS = [
  { name: 'AWS Access Key ID', regex: /\b(?:A3T[A-Z0-9]|AKIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ASIA)[0-9A-Z]{16}\b/ },
  {
    name: 'AWS Secret Access Key',
    regex: /(?:aws_secret_access_key|aws_secret_key|secret_access_key|aws_key)\s*[:=]\s*["']?([A-Za-z0-9/+=]{40})["']?/i
  },
  { name: 'OpenAI API Key', regex: /\b(?:sk-(?!ant-)[a-zA-Z0-9]{20,64}|sk-proj-[a-zA-Z0-9_-]{32,160})\b/ },
  { name: 'Anthropic Claude API Key', regex: /\bsk-ant-api[0-9]{2}-[a-zA-Z0-9_-]{80,105}\b/ },
  { name: 'Google Gemini / AI Studio Key', regex: /\bAIza[0-9A-Za-z_-]{35}\b/ },
  { name: 'GitHub Personal Access Token', regex: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{36,255}\b/ },
  { name: 'GitLab Personal Access Token', regex: /\bglpat-[0-9a-zA-Z_-]{20,}\b/ },
  { name: 'Slack Bot / User Token', regex: /\bxox[baprs]-[0-9]{10,13}-[0-9]{10,13}-[a-zA-Z0-9]{24,32}\b/ },
  { name: 'Generic Private Key', regex: /-----BEGIN (?:RSA|EC|DSA|OPENSSH|PGP|PRIVATE) KEY-----/ },
  { name: 'Database Connection String', regex: /\b(?:postgres|postgresql|mysql|mongodb(?:\+srv)?|redis|rediss):\/\/[^\s:@]+:[^\s:@]+@[^\s:@]+/i },
  { name: 'JWT Secret Token', regex: /\beyJ[A-Za-z0-9-_]+\.eyJ[A-Za-z0-9-_]+\.[A-Za-z0-9-_]+\b/ },
  { name: 'Stripe Secret Key', regex: /\b(?:sk|rk)_(?:live|test)_[0-9a-zA-Z]{16,99}\b/ },
  { name: 'US Social Security Number', regex: /\b(?!000|666|9\d{2})\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b/ },
  {
    name: 'Credit Card Number',
    regex: /\b(?:4[0-9]{12}(?:[0-9]{3})?|5[1-5][0-9]{14}|3[47][0-9]{13}|3(?:0[0-5]|[68][0-9])[0-9]{11}|6(?:011|5[0-9]{2})[0-9]{12})\b/,
    validator: validateLuhn
  },
  {
    // Formatted card numbers (spaces/dashes) — the contiguous regex above
    // misses these; the Luhn validator still guards false positives.
    name: 'Credit Card Number',
    regex: /\b(?:\d{4}[- ]){3}\d{4}\b/,
    validator: validateLuhn
  }
];

async function createEngine() {
  try {
    const pkg = await import('@ritualdev-lab/promptshield');
    if (pkg?.InBrowserDlpEngine) {
      const engine = new pkg.InBrowserDlpEngine();
      return {
        scan: (text) =>
          engine.scan(text, 'BLOCK', 'generic').violations.map((v) => ({
            name: v.ruleName,
            match: v.matchedText.slice(0, 8) + '...'
          })),
        redact: (text) => {
          const res = engine.scan(text, 'MASK', 'generic');
          return {
            maskedText: res.maskedText,
            count: res.violations.length,
            rules: res.violations.map((v) => v.ruleName)
          };
        }
      };
    }
  } catch {
    // Package not installed locally; use high-precision fallback rules
  }

  const fallbackScan = (text) => {
    const violations = [];
    for (const p of FALLBACK_PATTERNS) {
      const match = text.match(p.regex);
      if (match) {
        if (p.validator && !p.validator(match[0])) continue;
        violations.push({ name: p.name, match: match[0].substring(0, 8) + '...' });
      }
    }
    return violations;
  };

  const fallbackRedact = (text) => {
    let out = text;
    const rules = [];
    for (const p of FALLBACK_PATTERNS) {
      const globalRe = new RegExp(p.regex.source, p.regex.flags.includes('g') ? p.regex.flags : `${p.regex.flags}g`);
      out = out.replace(globalRe, (m) => {
        if (p.validator && !p.validator(m)) return m;
        rules.push(p.name);
        const tag = p.name.toUpperCase().replace(/[^A-Z0-9]+/g, '_');
        return `[PROMPT_SHIELD:${tag}]`;
      });
    }
    return { maskedText: out, count: rules.length, rules };
  };

  return { scan: fallbackScan, redact: fallbackRedact };
}

async function readStdinText() {
  if (process.stdin.isTTY) return '';
  const chunks = [];
  for await (const chunk of process.stdin) {
    chunks.push(typeof chunk === 'string' ? Buffer.from(chunk) : chunk);
  }
  return Buffer.concat(chunks).toString('utf8');
}

function scanPath(scanText, targetPath) {
  let count = 0;

  function scanFile(full) {
    try {
      const content = readFileSync(full, 'utf-8');
      const viols = scanText(content);
      if (viols.length > 0) {
        console.log(`[ALERT] ${full}:`);
        for (const v of viols) {
          console.log(`  - Leaked Secret: ${v.name} (${v.match})`);
          count++;
        }
      }
    } catch {}
  }

  function traverse(current) {
    const stat = statSync(current);
    if (stat.isFile()) {
      scanFile(current);
      return;
    }
    const entries = readdirSync(current);
    for (const entry of entries) {
      if (['.git', 'node_modules', 'dist', 'dist-sdk', 'release', 'build', '.venv', '__pycache__'].includes(entry)) continue;
      const full = join(current, entry);
      const entryStat = statSync(full);
      if (entryStat.isDirectory()) {
        traverse(full);
      } else if (/\.(env|py|js|ts|json|yml|yaml|txt|md|sql|sh)$/i.test(entry) || entry === '.env' || entry.startsWith('.env.')) {
        scanFile(full);
      }
    }
  }
  traverse(targetPath);
  return count;
}

const args = process.argv.slice(2);
if (args.includes('--version') || args.includes('-v')) {
  console.log(`PromptShield CLI v${VERSION} (Enterprise AI DLP & Secret Firewall)`);
  process.exit(0);
}
if (args.includes('--help') || args.includes('-h') || args.length === 0) {
  console.log(`PromptShield CLI v${VERSION}`);
  console.log(`Usage:`);
  console.log(`  promptshield scan <directory|file>              Scan files or repos for leaked credentials`);
  console.log(`  promptshield redact <directory|file> [--write]  Mask secrets/PII with surrogate tokens`);
  console.log(`  promptshield stream                             Redact piped stdin in real time`);
  console.log(`  promptshield protect [--mode block|mask]        Install Claude Code, Cursor & Git pre-commit hooks`);
  console.log(`  promptshield hook-stdin [--mode block|mask]     Evaluate Claude/Cursor prompt hook JSON`);
  console.log(`  promptshield check "<text>"                     Scan prompt or text string`);
  console.log(`  promptshield --version                          Show version`);
  console.log(`  promptshield --help                             Show help`);
  process.exit(0);
}

const { scan: scanText, redact: redactText } = await createEngine();
const cmd = args[0];
if (cmd === 'scan') {
  const target = args[1] || '.';
  console.log(`Scanning target: ${target}`);
  const violations = scanPath(scanText, resolve(target));
  if (violations > 0) {
    console.error(`\nFAILED: Found ${violations} security violation(s)!`);
    console.error(`Action: promptshield redact ${target} --write`);
    console.error(`Guard:  promptshield protect`);
    process.exit(1);
  } else {
    console.log(`\nPASSED: Zero secret or credential leaks detected.`);
    process.exit(0);
  }
} else if (cmd === 'redact') {
  const write = args.includes('--write');
  const positional = args.slice(1).filter((a) => !a.startsWith('--'));
  const target = positional[0];
  if (!target) {
    console.error('Usage: promptshield redact <directory|file> [--write]');
    process.exit(1);
  }
  const abs = resolve(target);
  const targets = [];
  if (statSync(abs).isFile()) {
    targets.push(abs);
  } else {
    const walk = (dir) => {
      for (const entry of readdirSync(dir)) {
        if (['.git', 'node_modules', 'dist', 'dist-sdk', 'release', 'build', '.venv', '__pycache__'].includes(entry)) continue;
        const full = join(dir, entry);
        if (statSync(full).isDirectory()) walk(full);
        else if (/\.(env|py|js|ts|json|yml|yaml|txt|md|sql|sh)$/i.test(entry) || entry === '.env' || entry.startsWith('.env.')) {
          targets.push(full);
        }
      }
    };
    walk(abs);
  }
  let modified = 0;
  let total = 0;
  for (const file of targets) {
    const raw = readFileSync(file, 'utf-8');
    const res = redactText(raw);
    if (res.count > 0 && res.maskedText !== raw) {
      total += res.count;
      if (write) {
        writeFileSync(file, res.maskedText, 'utf-8');
        modified++;
      } else if (targets.length === 1) {
        process.stdout.write(res.maskedText);
        process.exit(0);
      }
    }
  }
  console.log(`PromptShield Redact (${write ? 'APPLIED' : 'PREVIEW'}): ${total} secret/PII item(s) across ${modified || total} match(es).`);
  process.exit(0);
} else if (cmd === 'stream') {
  const raw = await readStdinText();
  const res = redactText(raw);
  process.stdout.write(res.maskedText);
  process.exit(0);
} else if (cmd === 'hook-stdin') {
  const mode = args.includes('--mode') && args[args.indexOf('--mode') + 1] === 'mask' ? 'mask' : 'block';
  const raw = await readStdinText();
  let payload = null;
  let prompt = raw;
  if (raw.trim().startsWith('{')) {
    try {
      payload = JSON.parse(raw);
      if (typeof payload.prompt === 'string') prompt = payload.prompt;
    } catch {}
  }
  const res = redactText(prompt);
  if (res.count === 0) {
    process.stdout.write(payload ? JSON.stringify(payload) : raw);
    process.exit(0);
  }
  if (mode === 'mask') {
    if (payload && typeof payload.prompt === 'string') payload.prompt = res.maskedText;
    process.stdout.write(payload ? JSON.stringify(payload) : res.maskedText);
    process.exit(0);
  }
  const reason = `Blocked by PromptShield: detected ${res.count} secret/PII item(s) [${[...new Set(res.rules)].join(', ')}]`;
  console.error(reason);
  process.stdout.write(JSON.stringify({ decision: 'block', reason }));
  process.exit(2);
} else if (cmd === 'protect') {
  const mode = args.includes('--mode') && args[args.indexOf('--mode') + 1] === 'mask' ? 'mask' : 'block';
  const cwd = process.cwd();
  const updated = [];
  const wireHook = (filePath, eventName) => {
    let cfg = {};
    if (existsSync(filePath)) {
      try { cfg = JSON.parse(readFileSync(filePath, 'utf8')); } catch {}
    }
    cfg.hooks = cfg.hooks && typeof cfg.hooks === 'object' ? cfg.hooks : {};
    const list = Array.isArray(cfg.hooks[eventName]) ? cfg.hooks[eventName] : [];
    if (!JSON.stringify(list).includes('promptshield hook-stdin')) {
      list.push({ matcher: '*', hooks: [{ type: 'command', command: `npx -y @ritualdev-lab/promptshield hook-stdin --mode ${mode}` }] });
      cfg.hooks[eventName] = list;
      mkdirSync(dirname(filePath), { recursive: true });
      writeFileSync(filePath, `${JSON.stringify(cfg, null, 2)}\n`, 'utf8');
      updated.push(filePath);
    }
  };
  wireHook(join(cwd, '.claude', 'settings.json'), 'UserPromptSubmit');
  wireHook(join(cwd, '.cursor', 'hooks.json'), 'beforeSubmitPrompt');
  console.log(`PromptShield Protect installed (${updated.length} file(s) updated, mode=${mode}).`);
  process.exit(0);
} else if (cmd === 'check') {
  const text = args.slice(1).join(' ');
  const viols = scanText(text);
  if (viols.length > 0) {
    console.error(`[BLOCKED] Prompt contains ${viols.length} leaked secret(s):`);
    for (const v of viols) {
      console.error(`  - ${v.name}`);
    }
    process.exit(1);
  } else {
    console.log(`[ALLOWED] Prompt is clean and safe for AI submission.`);
    process.exit(0);
  }
} else {
  console.error(`Unknown command: ${cmd}`);
  process.exit(1);
}

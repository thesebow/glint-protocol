import { readdir, readFile } from 'node:fs/promises';
import { join, relative } from 'node:path';

const ROOT = process.cwd();
const IGNORED_DIRS = new Set(['.git', 'node_modules', 'dist', 'coverage']);

const SECRET_PATTERNS = [
  { name: 'GitHub PAT', regex: /\bgh[pousr]_[A-Za-z0-9_]{36,}\b/g },
  { name: 'GitHub Fine-Grained PAT', regex: /\bgithub_pat_[A-Za-z0-9_]{22,}\b/g },
  { name: 'AWS Access Key ID', regex: /\bAKIA[0-9A-Z]{16}\b/g },
  {
    name: 'Private Key PEM Block',
    regex: /-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----/g,
  },
  { name: 'Slack Token', regex: /\bxox[baprs]-[0-9A-Za-z-]{10,}\b/g },
  { name: 'OpenAI/Anthropic API Key', regex: /\bsk-(?:ant-|proj-)?[A-Za-z0-9_-]{24,}\b/g },
  { name: 'Google API Key', regex: /\bAIza[0-9A-Za-z_-]{35}\b/g },
  { name: 'npm Token', regex: /\bnpm_[A-Za-z0-9]{36}\b/g },
  { name: 'Stripe Secret Key', regex: /\bsk_live_[0-9A-Za-z]{24,}\b/g },
];

async function walk(dir, out = []) {
  const entries = await readdir(dir, { withFileTypes: true });
  for (const entry of entries) {
    if (IGNORED_DIRS.has(entry.name)) {
      continue;
    }
    const full = join(dir, entry.name);
    if (entry.isDirectory()) {
      await walk(full, out);
    } else if (entry.isFile()) {
      out.push(full);
    }
  }
  return out;
}

async function main() {
  const files = await walk(ROOT);
  const findings = [];

  for (const file of files) {
    const rel = relative(ROOT, file).replace(/\\/g, '/');
    if (rel === 'scripts/check-secrets.mjs') {
      continue;
    }
    const content = await readFile(file, 'utf8');
    for (const pattern of SECRET_PATTERNS) {
      pattern.regex.lastIndex = 0;
      if (pattern.regex.test(content)) {
        findings.push({ file: rel, rule: pattern.name });
      }
    }
  }

  if (findings.length > 0) {
    console.error('Secret scan failed. Potential secrets found:');
    for (const f of findings) {
      console.error(`  - ${f.file}: ${f.rule}`);
    }
    process.exit(1);
  }

  console.log(`Secret scan clean (${files.length} files scanned).`);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});

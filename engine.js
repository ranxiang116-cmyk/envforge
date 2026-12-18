// EnvForge Core Engine — 100% client-side, zero dependencies
// Parses .env / JSON / docker-compose environment blocks, audits leaked secrets,
// diffs two env configs, and generates K8s Secret/ConfigMap, Docker Compose,
// GitHub Actions, Terraform, .env.example, and TypeScript+Zod schemas.

export const SENSITIVE_KEY_RE =
  /(secret|token|password|passwd|pwd|api[_-]?key|private[_-]?key|access[_-]?key|auth|credential|jwt|signing|webhook|dsn|database_url|db_url|redis_url|mongo|smtp_pass|stripe|openai|anthropic|client_secret)/i;

const SECRET_SIGNATURES = [
  { id: 'aws-access-key', severity: 'CRITICAL', label: 'AWS Access Key ID', re: /\b(AKIA|ASIA)[0-9A-Z]{16}\b/ },
  { id: 'github-token', severity: 'CRITICAL', label: 'GitHub Personal Access Token', re: /\b(ghp_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{20,}|gho_[A-Za-z0-9]{30,})\b/ },
  { id: 'stripe-live', severity: 'CRITICAL', label: 'Stripe Live Secret Key', re: /\bsk_live_[A-Za-z0-9]{16,}\b/ },
  { id: 'stripe-webhook', severity: 'WARN', label: 'Stripe Webhook Secret', re: /\bwhsec_[A-Za-z0-9]{16,}\b/ },
  { id: 'openai-key', severity: 'CRITICAL', label: 'OpenAI / AI Provider API Key', re: /\bsk-(proj-|ant-)?[A-Za-z0-9_-]{20,}\b/ },
  { id: 'slack-token', severity: 'CRITICAL', label: 'Slack Bot/User Token', re: /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/ },
  { id: 'google-api', severity: 'WARN', label: 'Google API Key', re: /\bAIza[0-9A-Za-z_-]{35}\b/ },
  { id: 'private-key', severity: 'CRITICAL', label: 'PEM Private Key Material', re: /-----BEGIN ([A-Z ]+ )?PRIVATE KEY-----/ },
  { id: 'jwt-token', severity: 'WARN', label: 'Hardcoded JWT Token', re: /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/ },
  { id: 'db-cred-uri', severity: 'CRITICAL', label: 'Database URI with Embedded Password', re: /\b(postgres|postgresql|mysql|mongodb(\+srv)?|redis|amqp):\/\/[^:\s/]+:[^@\s]+@/i },
];

export function detectFormat(raw) {
  const trimmed = String(raw || '').trim();
  if (!trimmed) return 'dotenv';
  if (trimmed.startsWith('{') && trimmed.endsWith('}')) {
    try {
      const parsed = JSON.parse(trimmed);
      if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) return 'json';
    } catch {}
  }
  if (/^\s*environment\s*:/m.test(trimmed) || /^\s*-\s+[A-Za-z_][A-Za-z0-9_]*=/m.test(trimmed)) {
    return 'compose';
  }
  return 'dotenv';
}

function unquote(val) {
  const s = val.trim();
  if (s.length >= 2 && s.startsWith('"') && s.endsWith('"')) {
    return s
      .slice(1, -1)
      .replace(/\\n/g, '\n')
      .replace(/\\r/g, '\r')
      .replace(/\\t/g, '\t')
      .replace(/\\"/g, '"')
      .replace(/\\\\/g, '\\');
  }
  if (s.length >= 2 && s.startsWith("'") && s.endsWith("'")) {
    return s.slice(1, -1);
  }
  // Strip inline comment only when unquoted and preceded by whitespace
  return s.replace(/\s+#.*$/, '').trim();
}

export function parseEnvInput(raw) {
  const format = detectFormat(raw);
  const entries = [];
  const warnings = [];
  const seenKeys = new Map();

  if (format === 'json') {
    const obj = JSON.parse(String(raw).trim());
    let lineNo = 1;
    for (const [k, v] of Object.entries(obj)) {
      const key = String(k).trim();
      const value = v === null || v === undefined ? '' : (typeof v === 'object' ? JSON.stringify(v) : String(v));
      entries.push({ key, value, comment: '', line: lineNo++, sensitive: isSensitiveEntry(key, value) });
    }
    return { format, entries, warnings };
  }

  const lines = String(raw || '').split(/\r?\n/);
  let pendingComment = [];

  for (let i = 0; i < lines.length; i++) {
    const lineNo = i + 1;
    const rawLine = lines[i];
    const trimmed = rawLine.trim();

    if (!trimmed) {
      pendingComment = [];
      continue;
    }
    if (trimmed.startsWith('#')) {
      pendingComment.push(trimmed.replace(/^#+\s?/, ''));
      continue;
    }
    if (format === 'compose' && /^environment\s*:\s*$/.test(trimmed)) {
      continue;
    }

    let key = '';
    let value = '';
    if (format === 'compose' && trimmed.startsWith('-')) {
      const item = trimmed.replace(/^-\s*/, '').trim();
      const eq = item.indexOf('=');
      if (eq > 0) {
        key = item.slice(0, eq).trim().replace(/^["']|["']$/g, '');
        value = unquote(item.slice(eq + 1));
      } else {
        continue;
      }
    } else if (format === 'compose' && !trimmed.includes('=') && trimmed.includes(':')) {
      const idx = trimmed.indexOf(':');
      key = trimmed.slice(0, idx).trim();
      value = unquote(trimmed.slice(idx + 1));
    } else {
      const cleaned = trimmed.replace(/^export\s+/, '');
      const eq = cleaned.indexOf('=');
      if (eq <= 0) {
        warnings.push({ line: lineNo, message: `Skipped unparseable line ${lineNo}: "${trimmed.slice(0, 40)}"` });
        pendingComment = [];
        continue;
      }
      key = cleaned.slice(0, eq).trim();
      value = unquote(cleaned.slice(eq + 1));
    }

    if (!/^[A-Za-z_][A-Za-z0-9_.-]*$/.test(key)) {
      warnings.push({ line: lineNo, message: `Invalid key identifier on line ${lineNo}: "${key}"` });
    }
    if (seenKeys.has(key)) {
      warnings.push({ line: lineNo, message: `Duplicate key "${key}" (first seen on line ${seenKeys.get(key)}, overridden on line ${lineNo})` });
      const prevIdx = entries.findIndex((e) => e.key === key);
      if (prevIdx >= 0) entries.splice(prevIdx, 1);
    }
    seenKeys.set(key, lineNo);

    entries.push({
      key,
      value,
      comment: pendingComment.join(' | '),
      line: lineNo,
      sensitive: isSensitiveEntry(key, value),
    });
    pendingComment = [];
  }

  return { format, entries, warnings };
}

export function isSensitiveEntry(key, value) {
  if (SENSITIVE_KEY_RE.test(key)) return true;
  for (const sig of SECRET_SIGNATURES) {
    if (sig.re.test(String(value || ''))) return true;
  }
  return false;
}

export function auditEntries(entries, parseWarnings = []) {
  const findings = [];
  for (const w of parseWarnings) {
    findings.push({ severity: 'INFO', key: '-', line: w.line, rule: 'syntax', message: w.message });
  }
  for (const e of entries) {
    for (const sig of SECRET_SIGNATURES) {
      if (sig.re.test(e.value)) {
        findings.push({
          severity: sig.severity,
          key: e.key,
          line: e.line,
          rule: sig.id,
          message: `${sig.label} detected in ${e.key}`,
        });
      }
    }
    if (e.key === 'NODE_TLS_REJECT_UNAUTHORIZED' && e.value === '0') {
      findings.push({
        severity: 'CRITICAL',
        key: e.key,
        line: e.line,
        rule: 'tls-disabled',
        message: 'TLS certificate verification is disabled (NODE_TLS_REJECT_UNAUTHORIZED=0)',
      });
    }
    if (/^(DEBUG|APP_DEBUG)$/i.test(e.key) && /^(true|1|yes)$/i.test(e.value)) {
      findings.push({
        severity: 'WARN',
        key: e.key,
        line: e.line,
        rule: 'debug-enabled',
        message: `${e.key}=${e.value} — ensure debug mode is disabled in production`,
      });
    }
    if (e.sensitive && e.value && /^(admin|123456|password|changeme|secret|test)$/i.test(e.value)) {
      findings.push({
        severity: 'WARN',
        key: e.key,
        line: e.line,
        rule: 'weak-secret',
        message: `Weak default secret value in ${e.key}`,
      });
    }
    if (e.value === '') {
      findings.push({
        severity: 'INFO',
        key: e.key,
        line: e.line,
        rule: 'empty-value',
        message: `${e.key} has an empty value`,
      });
    }
  }
  const order = { CRITICAL: 0, WARN: 1, INFO: 2 };
  findings.sort((a, b) => order[a.severity] - order[b.severity] || a.line - b.line);
  return findings;
}

function toBase64Utf8(str) {
  if (typeof Buffer !== 'undefined') {
    return Buffer.from(String(str), 'utf8').toString('base64');
  }
  const bytes = new TextEncoder().encode(String(str));
  let bin = '';
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin);
}

function yamlQuote(str) {
  const s = String(str ?? '');
  return '"' + s.replace(/\\/g, '\\\\').replace(/"/g, '\\"').replace(/\n/g, '\\n') + '"';
}

function dotenvQuote(str) {
  const s = String(str ?? '');
  if (s === '' || /[\s#"'\\$`\n]/.test(s)) {
    return '"' + s.replace(/\\/g, '\\\\').replace(/"/g, '\\"').replace(/\n/g, '\\n') + '"';
  }
  return s;
}

export function generateEnvExample(entries) {
  const lines = ['# Generated by EnvForge — safe to commit (.env.example)'];
  for (const e of entries) {
    if (e.comment) lines.push(`# ${e.comment}`);
    if (e.sensitive) {
      lines.push(`${e.key}=<YOUR_${e.key.toUpperCase().replace(/[^A-Z0-9]+/g, '_')}>`);
    } else {
      lines.push(`${e.key}=${dotenvQuote(e.value)}`);
    }
  }
  return lines.join('\n') + '\n';
}

export function generateK8sSecret(entries, opts = {}) {
  const name = opts.name || 'app-secrets';
  const namespace = opts.namespace || 'default';
  const onlySensitive = opts.onlySensitive === true;
  const list = onlySensitive ? entries.filter((e) => e.sensitive) : entries;
  const lines = [
    'apiVersion: v1',
    'kind: Secret',
    'metadata:',
    `  name: ${name}`,
    `  namespace: ${namespace}`,
    'type: Opaque',
    'data:',
  ];
  if (list.length === 0) {
    lines.push('  # (no matching keys)');
  } else {
    for (const e of list) {
      lines.push(`  ${e.key}: ${toBase64Utf8(e.value)}`);
    }
  }
  return lines.join('\n') + '\n';
}

export function generateK8sConfigMap(entries, opts = {}) {
  const name = opts.name || 'app-config';
  const namespace = opts.namespace || 'default';
  const excludeSensitive = opts.excludeSensitive !== false;
  const list = excludeSensitive ? entries.filter((e) => !e.sensitive) : entries;
  const lines = [
    'apiVersion: v1',
    'kind: ConfigMap',
    'metadata:',
    `  name: ${name}`,
    `  namespace: ${namespace}`,
    'data:',
  ];
  if (list.length === 0) {
    lines.push('  # (all keys were classified as sensitive — see K8s Secret tab)');
  } else {
    for (const e of list) {
      lines.push(`  ${e.key}: ${yamlQuote(e.value)}`);
    }
  }
  return lines.join('\n') + '\n';
}

export function generateDockerCompose(entries, opts = {}) {
  const service = opts.service || 'app';
  const lines = ['services:', `  ${service}:`, '    environment:'];
  for (const e of entries) {
    if (e.sensitive) {
      lines.push(`      ${e.key}: \${${e.key}:?missing ${e.key}}`);
    } else {
      lines.push(`      ${e.key}: ${yamlQuote(e.value)}`);
    }
  }
  return lines.join('\n') + '\n';
}

export function generateGithubActions(entries) {
  const envLines = ['# Workflow env: mapping (.github/workflows/deploy.yml)', 'env:'];
  const cliLines = ['', '# Bulk upload secrets via GitHub CLI (run locally, never commit):'];
  for (const e of entries) {
    if (e.sensitive) {
      envLines.push(`  ${e.key}: \${{ secrets.${e.key} }}`);
      cliLines.push(`gh secret set ${e.key} --body ${yamlQuote(e.value)}`);
    } else {
      envLines.push(`  ${e.key}: \${{ vars.${e.key} || ${yamlQuote(e.value)} }}`);
      cliLines.push(`gh variable set ${e.key} --body ${yamlQuote(e.value)}`);
    }
  }
  return [...envLines, ...cliLines].join('\n') + '\n';
}

export function generateTerraform(entries) {
  const vars = ['# variables.tf'];
  const tfvars = ['# terraform.tfvars (DO NOT commit if sensitive values are populated)'];
  for (const e of entries) {
    const tfName = e.key.toLowerCase().replace(/[^a-z0-9_]/g, '_');
    const isNum = /^-?\d+(\.\d+)?$/.test(e.value) && !/^0\d+/.test(e.value);
    const isBool = /^(true|false)$/i.test(e.value);
    const tfType = isBool ? 'bool' : isNum ? 'number' : 'string';
    vars.push(`variable "${tfName}" {`);
    vars.push(`  type        = ${tfType}`);
    if (e.sensitive) vars.push('  sensitive   = true');
    if (e.comment) vars.push(`  description = ${yamlQuote(e.comment)}`);
    vars.push('}', '');

    const val = isBool ? e.value.toLowerCase() : isNum ? e.value : yamlQuote(e.value);
    tfvars.push(`${tfName} = ${val}`);
  }
  return [...vars, ...tfvars].join('\n') + '\n';
}

function inferZodExpr(entry) {
  const v = entry.value;
  if (/^(true|false)$/i.test(v)) {
    return `z.enum(['true', 'false']).transform((v) => v === 'true')`;
  }
  if (/^\d+$/.test(v) && !/^0\d+/.test(v)) {
    return 'z.coerce.number().int()';
  }
  if (/^-?\d+\.\d+$/.test(v)) {
    return 'z.coerce.number()';
  }
  if (/^https?:\/\//i.test(v)) {
    return 'z.string().url()';
  }
  if (/^(postgres|postgresql|mysql|mongodb(\+srv)?|redis|amqp):\/\//i.test(v)) {
    return 'z.string().min(1) /* database/broker connection URI */';
  }
  if (entry.key === 'NODE_ENV') {
    return `z.enum(['development', 'test', 'production']).default('development')`;
  }
  return v === '' ? 'z.string().optional()' : 'z.string().min(1)';
}

export function generateZodAndTypes(entries) {
  const lines = [
    "import { z } from 'zod';",
    '',
    'export const envSchema = z.object({',
  ];
  for (const e of entries) {
    lines.push(`  ${e.key}: ${inferZodExpr(e)},`);
  }
  lines.push(
    '});',
    '',
    'export type Env = z.infer<typeof envSchema>;',
    'export const env: Env = envSchema.parse(process.env);',
    '',
    '// Global NodeJS ProcessEnv augmentation (env.d.ts)',
    'declare global {',
    '  namespace NodeJS {',
    '    interface ProcessEnv {',
  );
  for (const e of entries) {
    lines.push(`      ${e.key}: string;`);
  }
  lines.push('    }', '  }', '}', '');
  return lines.join('\n');
}

export function diffEnvInputs(leftRaw, rightRaw, opts = {}) {
  const left = parseEnvInput(leftRaw).entries;
  const right = parseEnvInput(rightRaw).entries;
  const mask = opts.maskSecrets !== false;
  const lMap = new Map(left.map((e) => [e.key, e]));
  const rMap = new Map(right.map((e) => [e.key, e]));
  const allKeys = [...new Set([...lMap.keys(), ...rMap.keys()])].sort();

  const fmtVal = (e) => {
    if (!e) return null;
    if (mask && e.sensitive && e.value) {
      return e.value.length <= 6 ? '••••••' : `${e.value.slice(0, 3)}••••${e.value.slice(-2)} (len ${e.value.length})`;
    }
    return e.value;
  };

  const added = [];
  const removed = [];
  const changed = [];
  const unchanged = [];

  for (const key of allKeys) {
    const a = lMap.get(key);
    const b = rMap.get(key);
    if (!a && b) added.push({ key, right: fmtVal(b), sensitive: b.sensitive });
    else if (a && !b) removed.push({ key, left: fmtVal(a), sensitive: a.sensitive });
    else if (a.value !== b.value) {
      changed.push({ key, left: fmtVal(a), right: fmtVal(b), sensitive: a.sensitive || b.sensitive });
    } else {
      unchanged.push({ key, value: fmtVal(a), sensitive: a.sensitive });
    }
  }
  return { added, removed, changed, unchanged, total: allKeys.length };
}

export function generateAll(raw, opts = {}) {
  const parsed = parseEnvInput(raw);
  const findings = auditEntries(parsed.entries, parsed.warnings);
  return {
    format: parsed.format,
    entries: parsed.entries,
    warnings: parsed.warnings,
    findings,
    outputs: {
      envExample: generateEnvExample(parsed.entries),
      k8sSecret: generateK8sSecret(parsed.entries, opts),
      k8sConfigMap: generateK8sConfigMap(parsed.entries, opts),
      dockerCompose: generateDockerCompose(parsed.entries, opts),
      githubActions: generateGithubActions(parsed.entries),
      terraform: generateTerraform(parsed.entries),
      zodTs: generateZodAndTypes(parsed.entries),
    },
  };
}

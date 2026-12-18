#!/usr/bin/env node
// EnvForge CLI — Zero-dependency offline .env / K8s / Terraform / Zod converter & secret auditor
// Usage:
//   node cli.mjs <input.env> [--format k8s-secret|k8s-configmap|example|compose|gha|terraform|zod] [--name app-secrets] [--namespace default] [--audit-strict]

import fs from 'node:fs';
import { generateAll, diffEnvInputs } from './engine.js';

const args = process.argv.slice(2);
if (args.length === 0 || args.includes('-h') || args.includes('--help')) {
  console.log(`EnvForge CLI — Offline .env converter, secret auditor & diff tool

Usage:
  node cli.mjs <file> [--format example|k8s-secret|k8s-configmap|compose|gha|terraform|zod] [--name NAME] [--namespace NS] [--audit-strict]
  node cli.mjs --diff <left.env> <right.env> [--show-secrets]
`);
  process.exit(0);
}

if (args[0] === '--diff') {
  const leftFile = args[1];
  const rightFile = args[2];
  if (!leftFile || !rightFile) {
    console.error('Error: --diff requires <left.env> <right.env>');
    process.exit(1);
  }
  const res = diffEnvInputs(
    fs.readFileSync(leftFile, 'utf8'),
    fs.readFileSync(rightFile, 'utf8'),
    { maskSecrets: !args.includes('--show-secrets') }
  );
  console.log(JSON.stringify(res, null, 2));
  process.exit(0);
}

const inputFile = args[0];
const getOpt = (flag, def) => {
  const i = args.indexOf(flag);
  return i >= 0 && args[i + 1] ? args[i + 1] : def;
};

const fmt = getOpt('--format', 'example');
const name = getOpt('--name', 'app-secrets');
const namespace = getOpt('--namespace', 'default');
const strict = args.includes('--audit-strict');

const raw = fs.readFileSync(inputFile, 'utf8');
const result = generateAll(raw, { name, namespace });

const map = {
  example: result.outputs.envExample,
  'k8s-secret': result.outputs.k8sSecret,
  'k8s-configmap': result.outputs.k8sConfigMap,
  compose: result.outputs.dockerCompose,
  gha: result.outputs.githubActions,
  terraform: result.outputs.terraform,
  zod: result.outputs.zodTs,
};

if (!map[fmt]) {
  console.error(`Unknown format "${fmt}". Valid: ${Object.keys(map).join(', ')}`);
  process.exit(1);
}

if (strict) {
  const criticals = result.findings.filter((f) => f.severity === 'CRITICAL');
  if (criticals.length > 0) {
    console.error(`EnvForge Audit FAILED: ${criticals.length} critical secret finding(s):`);
    for (const c of criticals) console.error(`  - [${c.severity}] line ${c.line} ${c.key}: ${c.message}`);
    process.exit(2);
  }
}

process.stdout.write(map[fmt]);

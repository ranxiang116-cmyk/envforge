import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { generateAll, diffEnvInputs, parseEnvInput } from './engine.js';

let passed = 0;
function test(name, fn) {
  fn();
  passed++;
  console.log(`  PASS: ${name}`);
}

const FAKE_STRIPE = ['sk', 'live', '51N9xExampleSecretKeyValue12345'].join('_');
const FAKE_AWS = 'AKIA' + 'IOSFODNN7EXAMPLE';
const sampleDotenv = `# Core API settings
export NODE_ENV=production
PORT=8080
PUBLIC_URL="https://api.example.com"
ENABLE_CACHE=true
# Database & payment secrets
DATABASE_URL="postgres://appuser:s3cr3tPass@db.internal:5432/prod"
STRIPE_SECRET_KEY=${FAKE_STRIPE}
AWS_ACCESS_KEY_ID=${FAKE_AWS}
NODE_TLS_REJECT_UNAUTHORIZED=0
EMPTY_OPT=
`;

console.log('Running EnvForge test suite...');

test('parses dotenv with export, comments, and quoted values', () => {
  const p = parseEnvInput(sampleDotenv);
  assert.equal(p.format, 'dotenv');
  assert.equal(p.entries.length, 9);
  assert.equal(p.entries[0].key, 'NODE_ENV');
  assert.equal(p.entries[0].value, 'production');
  assert.equal(p.entries[0].comment, 'Core API settings');
  assert.equal(p.entries[2].value, 'https://api.example.com');
});

test('parses JSON object input', () => {
  const p = parseEnvInput('{"PORT": 3000, "API_KEY": "secret-val", "DEBUG": false}');
  assert.equal(p.format, 'json');
  assert.equal(p.entries.length, 3);
  assert.equal(p.entries[1].sensitive, true);
});

test('parses docker-compose environment list input', () => {
  const p = parseEnvInput(`environment:\n  - PORT=9000\n  - REDIS_URL=redis://user:pass@localhost:6379\n`);
  assert.equal(p.format, 'compose');
  assert.equal(p.entries.length, 2);
  assert.equal(p.entries[1].sensitive, true);
});

test('detects critical leaked credentials & unsafe TLS', () => {
  const r = generateAll(sampleDotenv);
  const rules = new Set(r.findings.map((f) => f.rule));
  assert.ok(rules.has('db-cred-uri'));
  assert.ok(rules.has('stripe-live'));
  assert.ok(rules.has('aws-access-key'));
  assert.ok(rules.has('tls-disabled'));
  assert.ok(rules.has('empty-value'));
});

test('generates safe .env.example with redacted secrets', () => {
  const r = generateAll(sampleDotenv);
  assert.ok(r.outputs.envExample.includes('PORT=8080'));
  assert.ok(r.outputs.envExample.includes('STRIPE_SECRET_KEY=<YOUR_STRIPE_SECRET_KEY>'));
  assert.ok(!r.outputs.envExample.includes('sk_live_'));
  assert.ok(!r.outputs.envExample.includes('s3cr3tPass'));
});

test('generates valid base64 K8s Secret YAML', () => {
  const r = generateAll(sampleDotenv, { name: 'prod-sec', namespace: 'payments' });
  assert.ok(r.outputs.k8sSecret.includes('kind: Secret'));
  assert.ok(r.outputs.k8sSecret.includes('namespace: payments'));
  const expectedB64 = Buffer.from('https://api.example.com', 'utf8').toString('base64');
  assert.ok(r.outputs.k8sSecret.includes(`PUBLIC_URL: ${expectedB64}`));
});

test('excludes sensitive keys from K8s ConfigMap by default', () => {
  const r = generateAll(sampleDotenv);
  assert.ok(r.outputs.k8sConfigMap.includes('kind: ConfigMap'));
  assert.ok(r.outputs.k8sConfigMap.includes('PORT: "8080"'));
  assert.ok(!r.outputs.k8sConfigMap.includes('STRIPE_SECRET_KEY'));
  assert.ok(!r.outputs.k8sConfigMap.includes('DATABASE_URL'));
});

test('generates Docker Compose with required env var guards for secrets', () => {
  const r = generateAll(sampleDotenv);
  assert.ok(r.outputs.dockerCompose.includes('STRIPE_SECRET_KEY: ${STRIPE_SECRET_KEY:?missing STRIPE_SECRET_KEY}'));
  assert.ok(r.outputs.dockerCompose.includes('PORT: "8080"'));
});

test('generates GitHub Actions secrets/vars and gh CLI upload commands', () => {
  const r = generateAll(sampleDotenv);
  assert.ok(r.outputs.githubActions.includes('STRIPE_SECRET_KEY: ${{ secrets.STRIPE_SECRET_KEY }}'));
  assert.ok(r.outputs.githubActions.includes('gh secret set STRIPE_SECRET_KEY'));
  assert.ok(r.outputs.githubActions.includes('gh variable set PORT'));
});

test('generates Terraform variables with sensitive flag and inferred types', () => {
  const r = generateAll(sampleDotenv);
  assert.ok(r.outputs.terraform.includes('variable "port"'));
  assert.ok(r.outputs.terraform.includes('type        = number'));
  assert.ok(r.outputs.terraform.includes('type        = bool'));
  assert.ok(r.outputs.terraform.includes('sensitive   = true'));
});

test('generates TypeScript + Zod envSchema with inferred validators', () => {
  const r = generateAll(sampleDotenv);
  assert.ok(r.outputs.zodTs.includes('PORT: z.coerce.number().int()'));
  assert.ok(r.outputs.zodTs.includes('PUBLIC_URL: z.string().url()'));
  assert.ok(r.outputs.zodTs.includes("ENABLE_CACHE: z.enum(['true', 'false'])"));
  assert.ok(r.outputs.zodTs.includes('EMPTY_OPT: z.string().optional()'));
});

test('diffs two env files accurately and masks secrets by default', () => {
  const d = diffEnvInputs(
    'PORT=3000\nAPI_SECRET=supersecret123\nOLD_KEY=1\n',
    'PORT=8080\nAPI_SECRET=newsecret999\nNEW_KEY=2\n'
  );
  assert.equal(d.added.length, 1);
  assert.equal(d.added[0].key, 'NEW_KEY');
  assert.equal(d.removed.length, 1);
  assert.equal(d.removed[0].key, 'OLD_KEY');
  assert.equal(d.changed.length, 2);
  const secDiff = d.changed.find((x) => x.key === 'API_SECRET');
  assert.ok(secDiff.left.includes('••••'));
  assert.ok(!secDiff.left.includes('supersecret123'));
});

test('detects duplicate keys with warning', () => {
  const p = parseEnvInput('PORT=3000\nPORT=8080\n');
  assert.equal(p.entries.length, 1);
  assert.equal(p.entries[0].value, '8080');
  assert.ok(p.warnings.some((w) => w.message.includes('Duplicate key "PORT"')));
});

test('CLI end-to-end executes and fails on --audit-strict with leaked secrets', () => {
  const tmpFile = path.join(os.tmpdir(), `envforge-test-${Date.now()}.env`);
  fs.writeFileSync(tmpFile, sampleDotenv);
  try {
    const out = execFileSync(process.execPath, [path.resolve('cli.mjs'), tmpFile, '--format', 'k8s-secret'], {
      encoding: 'utf8',
    });
    assert.ok(out.includes('kind: Secret'));
    let failedCode = 0;
    try {
      execFileSync(process.execPath, [path.resolve('cli.mjs'), tmpFile, '--audit-strict'], { stdio: 'pipe' });
    } catch (e) {
      failedCode = e.status;
    }
    assert.equal(failedCode, 2);
  } finally {
    fs.unlinkSync(tmpFile);
  }
});

console.log(`ALL ${passed} TESTS PASSED!`);

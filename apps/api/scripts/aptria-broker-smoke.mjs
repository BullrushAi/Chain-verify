// C19 staging-equivalent smoke for the in-host Aptria broker: the BUILT dist/main.js on Node 24,
// against the PRIVATE loopback Postgres (migrated from empty), synthetic data and keys only,
// outbound network limited to loopback by aptria-broker-netguard.mjs.
//   APTRIA_BROKER_SMOKE_DATABASE_URL=postgresql://...@127.0.0.1:55605/<db> node scripts/aptria-broker-smoke.mjs
import { spawn } from 'node:child_process';
import { createHash, generateKeyPairSync, randomBytes } from 'node:crypto';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { request } from 'node:http';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

import { PrismaClient } from '@prisma/client';

const here = dirname(fileURLToPath(import.meta.url));
const apiRoot = join(here, '..');
const { signBindingRegistry } = await import(pathToFileURL(join(apiRoot, 'dist/modules/aptria-broker/binding-registry.js')).href);
const { signBrokerRequest } = await import(pathToFileURL(join(apiRoot, 'dist/modules/aptria-broker/core/identity.js')).href);

const dbUrl = process.env.APTRIA_BROKER_SMOKE_DATABASE_URL ?? '';
const parsed = new URL(dbUrl.replace(/^postgres(ql)?:/, 'http:'));
// Same allow-list as the specs (Kraken M1/L2): APTRIA_BROKER_TEST_DB_PORTS (comma list), default 55605,55607.
const allowedPorts = (process.env.APTRIA_BROKER_TEST_DB_PORTS ?? '').trim() === '' ? ['55605', '55607'] : process.env.APTRIA_BROKER_TEST_DB_PORTS.split(',').map((p) => p.trim());
if (allowedPorts.some((p) => !/^[0-9]{1,5}$/.test(p) || Number(p) < 1 || Number(p) > 65535)) {
  console.error('APTRIA_BROKER_TEST_DB_PORTS must be a comma-separated list of TCP ports');
  process.exit(2);
}
if (!['127.0.0.1', 'localhost', '[::1]'].includes(parsed.hostname) || !allowedPorts.includes(parsed.port === '' ? '5432' : parsed.port)) {
  console.error(`smoke refuses any database but a loopback Postgres on an allowed port (${allowedPorts.join(',')})`);
  process.exit(2);
}

const prisma = new PrismaClient({ datasources: { db: { url: dbUrl } } });
const sfx = randomBytes(4).toString('hex');
const orgA = `org_smoke_a_${sfx}`;
const orgB = `org_smoke_b_${sfx}`;
const apiA = `apiid_smoke_a_${sfx}`;
const apiB = `apiid_smoke_b_${sfx}`;
const tenant = `tnt_smoke_${sfx}`;
const install = { id: `inst_smoke_${sfx}`, keys: generateKeyPairSync('ed25519') };
const mismatch = { id: `inst_smoke_x_${sfx}`, keys: generateKeyPairSync('ed25519') };
const authority = generateKeyPairSync('ed25519');
const dir = mkdtempSync(join(tmpdir(), 'aptria-smoke-'));
const registryFile = join(dir, 'registry.json');
const pem = (k) => k.export({ type: 'spki', format: 'pem' }).toString();
const entry = (i, apiIdentityId, organizationId) => ({
  installId: i.id, tenantId: tenant, publicKey: pem(i.keys.publicKey), status: 'active', notAfter: new Date(Date.now() + 3_600_000).toISOString(),
  consent: { invoice_proof: true, verify_api: true, audit_proof: true }, apiIdentityId, organizationId,
});

await prisma.$executeRawUnsafe('TRUNCATE aptria_broker_nonce, aptria_broker_idempotency, aptria_broker_quota, aptria_broker_registry_state, aptria_broker_operator_audit, aptria_broker_identity_binding');
for (const [org, api] of [[orgA, apiA], [orgB, apiB]]) {
  await prisma.organization.create({ data: { id: org, name: `Smoke ${org}`, slug: org.replace(/_/g, '-') } });
  await prisma.apiIdentity.create({ data: { id: api, organizationId: org, label: `aptria-broker:${tenant}`, apiKeyHash: createHash('sha256').update(randomBytes(32)).digest('hex'), keyPrefix: null } });
  await prisma.$executeRawUnsafe('INSERT INTO aptria_broker_identity_binding (api_identity_id, organization_id, tenant_id, created_at_ms, created_by) VALUES ($1,$2,$3,$4,$5)', api, org, tenant, BigInt(Date.now()), 'smoke');
  await prisma.proofProductEntitlement.create({ data: { organizationId: org, product: 'AGENT_GATE', planSlug: 'smoke' } });
}
// The mismatch install is pinned to identity A but organization B (A-H1: must be refused).
writeFileSync(registryFile, JSON.stringify(signBindingRegistry({ serial: Date.now(), issuedAt: new Date().toISOString(), installs: [entry(install, apiA, orgA), entry(mismatch, apiA, orgB)] }, authority.privateKey)));

const baseEnv = { ...process.env, DATABASE_URL: dbUrl, CHAIN_VERIFY_API_PORT: '0', NODE_ENV: 'production' };
for (const k of ['ANTHROPIC_API_KEY', 'GEMINI_API_KEY', 'DIRECT_URL', 'CI']) delete baseEnv[k];

function http(port, method, path, headers, body) {
  return new Promise((resolve, reject) => {
    const req = request({ host: '127.0.0.1', port, method, path, headers: body ? { ...headers, 'content-length': String(body.length) } : headers }, (res) => {
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('end', () => {
        const text = Buffer.concat(chunks).toString('utf8');
        let json = null;
        try { json = JSON.parse(text); } catch { json = null; }
        resolve({ status: res.statusCode, code: json?.error?.code ?? null, outcome: json?.status ?? null });
      });
    });
    req.on('error', reject);
    req.setTimeout(120_000, () => req.destroy(new Error('smoke: request timed out')));
    if (body) req.write(body);
    req.end();
  });
}

async function startHost(extraEnv, port) {
  const child = spawn(process.execPath, ['--import', pathToFileURL(join(here, 'aptria-broker-netguard.mjs')).href, join(apiRoot, 'dist/main.js')], {
    env: { ...baseEnv, CHAIN_VERIFY_API_PORT: String(port), ...extraEnv }, stdio: ['ignore', 'pipe', 'pipe'],
  });
  const lines = [];
  child.stdout.on('data', (d) => lines.push(...String(d).split(/\r?\n/)));
  child.stderr.on('data', (d) => lines.push(...String(d).split(/\r?\n/)));
  // Cold require of the built host can take many minutes on a loaded Windows box (sync module
  // loads under AV scanning); the window is configurable, default 5 minutes.
  const startBudgetMs = Number(process.env.APTRIA_SMOKE_START_TIMEOUT_S ?? '300') * 1000;
  const t0 = Date.now();
  for (let i = 0; Date.now() - t0 < startBudgetMs; i += 1) {
    try {
      await http(port, 'GET', '/api/aptria/v1/health', {});
      process.stderr.write(`smoke: host up after ${Math.round((Date.now() - t0) / 1000)}s\n`);
      return { child, lines };
    } catch {
      await new Promise((r) => setTimeout(r, 500));
    }
  }
  child.kill();
  throw new Error('host did not start');
}

const results = [];
const check = (name, ok, detail) => { results.push({ name, ok, ...detail }); };
const path = '/api/aptria/v1/proof/verify';
const body = (op) => Buffer.from(JSON.stringify({ operationId: op, payload: { output: { event: 'invoice.approved', amount: 125 } } }));
const signed = (who, b) => ({ 'content-type': 'application/json', ...signBrokerRequest({ privateKey: who.keys.privateKey, installId: who.id, method: 'POST', path, body: b }) });
const port = 39000 + Math.floor(Math.random() * 500);
const brokerEnv = { APTRIA_BROKER_ENABLED: 'true', APTRIA_BROKER_ENROLLMENT_PUBLIC_KEY: pem(authority.publicKey), APTRIA_BROKER_REGISTRY_FILE: registryFile };

try {
  // 1. C3 boot fault: a broken enrollment key must not stop the host.
  const faulty = await startHost({ ...brokerEnv, APTRIA_BROKER_ENROLLMENT_PUBLIC_KEY: 'not-a-key' }, port);
  const usage = await http(port, 'GET', '/api/usage', {});
  const verifyNoKey = await http(port, 'POST', '/api/verify', { 'content-type': 'application/json' }, Buffer.from('{"source_type":"workflow_event","output":{"a":1}}'));
  const disabled = await http(port, 'POST', path, signed(install, body(`op-smoke-a-${sfx}`)), body(`op-smoke-a-${sfx}`));
  check('C3 boot fault: host up, /api/usage answers', usage.status < 500, { status: usage.status });
  check('C3 boot fault: /api/verify unchanged (401 without key)', verifyNoKey.status === 401, { status: verifyNoKey.status });
  check('C3 boot fault: broker 503 BROKER_DISABLED', disabled.status === 503 && disabled.code === 'BROKER_DISABLED', disabled);
  check('C3 boot fault: one fixed disabled log line', faulty.lines.filter((l) => l.includes('aptria.broker.disabled reason=ENROLLMENT_KEY_INVALID')).length === 1, {});
  faulty.child.kill();
  await new Promise((r) => faulty.child.once('exit', r));

  // 2. Healthy host.
  const host = await startHost(brokerEnv, port);
  const b1 = body(`op-smoke-1-${sfx}`);
  const noUa = await http(port, 'POST', path, signed(install, b1), b1);
  check('C18 no User-Agent, no Accept-Encoding: signed call authenticated and run in-process', noUa.status === 200 || (typeof noUa.code === 'string' && noUa.code.startsWith('UPSTREAM_')), noUa);
  const b2 = body(`op-smoke-2-${sfx}`);
  const orgMismatch = await http(port, 'POST', path, signed(mismatch, b2), b2);
  check('C5 org mismatch -> 403 IDENTITY_NOT_BOUND', orgMismatch.status === 403 && orgMismatch.code === 'IDENTITY_NOT_BOUND', orgMismatch);
  const b3 = body(`op-smoke-3-${sfx}`);
  const apiKey = await http(port, 'POST', path, { ...signed(install, b3), 'x-chain-verify-api-key': 'synthetic' }, b3);
  check('C7 x-chain-verify-api-key -> 400', apiKey.status === 400 && apiKey.code === 'CREDENTIAL_HEADER_REFUSED', apiKey);
  const b4 = body(`op-smoke-4-${sfx}`);
  const cookie = await http(port, 'POST', path, { ...signed(install, b4), cookie: 'cv_session=synthetic' }, b4);
  check('C7 Cookie -> 400', cookie.status === 400 && cookie.code === 'CREDENTIAL_HEADER_REFUSED', cookie);
  const b5 = body(`op-smoke-5-${sfx}`);
  const origin = await http(port, 'POST', path, { ...signed(install, b5), origin: 'https://evil.example' }, b5);
  check('C16 Origin -> 403 ORIGIN_REFUSED', origin.status === 403 && origin.code === 'ORIGIN_REFUSED', origin);
  const replay = await http(port, 'POST', path, signed(install, b1), b1);
  check('C9 fresh-nonce idempotent replay never re-runs', replay.status === noUa.status, replay);
  const big = Buffer.alloc(65_537, 0x20);
  const tooBig = await http(port, 'POST', path, { 'content-type': 'application/json' }, big);
  check('C10 65537-byte body -> 413 before parse', tooBig.status === 413 && tooBig.code === 'BODY_TOO_LARGE', tooBig);
  const leaked = host.lines.filter((l) => /x-aptria-signature|BEGIN PUBLIC KEY|invoice\.approved/.test(l));
  check('C15 host log has no signature, key or payload', leaked.length === 0, { leakedLines: leaked.length });
  check('netguard active in host', host.lines.some((l) => l.includes('netguard: loopback-only')), {});
  host.child.kill();
  await new Promise((r) => host.child.once('exit', r));
} finally {
  await prisma.$executeRawUnsafe('TRUNCATE aptria_broker_nonce, aptria_broker_idempotency, aptria_broker_quota, aptria_broker_registry_state, aptria_broker_operator_audit, aptria_broker_identity_binding');
  await prisma.$disconnect();
  rmSync(dir, { recursive: true, force: true });
}
for (const r of results) console.log(`${r.ok ? 'PASS' : 'FAIL'} ${r.name} ${JSON.stringify({ ...r, name: undefined, ok: undefined })}`);
const failed = results.filter((r) => !r.ok).length;
console.log(`SMOKE ${failed === 0 ? 'PASS' : 'FAIL'} ${results.length - failed}/${results.length} node ${process.version} openssl ${process.versions.openssl}`);
process.exit(failed === 0 ? 0 : 1);

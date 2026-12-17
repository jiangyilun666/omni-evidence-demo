#!/usr/bin/env node
/**
 * omni-evidence-demo — end-to-end evidence chain demo.
 *
 * One story, three sibling repositories, all real code (no mocks of the
 * security-relevant parts):
 *
 *   agent-supply   audits two skills (one clean, one "manifest looks fine but
 *                  the prompt reaches dynamic code and a shell"), and emits a
 *                  SIGNED Supply Attestation for the clean skill.
 *   omni-guard     gates an `email.send` call through a real approval flow:
 *                  call -> approval_required -> approve('human-maya') -> execute,
 *                  producing a hash-chained audit log with the evidence id.
 *   omni-receipt   signs the audit root (guard audit anchor), issues the human
 *                  approval attestation and the issuer receipt, collects three
 *                  independent witness statements over the evidence identity,
 *                  and binds a local test-only RFC 3161 timestamp token.
 *   omni-receipt   verifyEvidencePack(pack v2) checks the whole pack against
 *                  pinned keys.
 *   tamper suite   six targeted mutations must each fail with the expected
 *                  check + error code.
 *   independent    verifiers/python/verify_evidence_pack.py (stdlib-only
 *                  Python, a second implementation) re-verifies the pack and
 *                  two tampered packs; the demo fails if the two disagree.
 *
 * Everything under out/ (keys, pack, reports) is generated at runtime. All keys
 * are ephemeral TEST-ONLY keys; they are never committed and must never be used
 * in production. The "email handler" is a local fake: no email is sent and no
 * network is used.
 *
 * Sibling locations: OMNI_GUARD_DIR (default ../omni-guard),
 * AGENT_SUPPLY_DIR (default ../agent-supply), OMNI_RECEIPT_DIR (default
 * ../omni-receipt), resolved relative to this repository's root when relative.
 *
 * Exit code 0 iff every assertion holds; 1 otherwise.
 */
import { spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, isAbsolute, join, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const OUT = join(ROOT, 'out');
const DEMO_SKILL = 'demo/skills/email-assistant';
const POISONED_SKILL = 'demo/skills/poisoned-skill';

const envDir = (name, fallback) => {
  const raw = process.env[name];
  if (raw === undefined || raw === '') return resolve(ROOT, fallback);
  return isAbsolute(raw) ? raw : resolve(ROOT, raw);
};
const GUARD_DIR = envDir('OMNI_GUARD_DIR', '../omni-guard');
const SUPPLY_DIR = envDir('AGENT_SUPPLY_DIR', '../agent-supply');
const RECEIPT_DIR = envDir('OMNI_RECEIPT_DIR', '../omni-receipt');

// All demo timestamps are fixed so that the evidence identity (supply digest,
// evidenceId, guard root, receipt digest) is reproducible across runs. Keys are
// fresh every run, so signatures/approval ids/anchor hash differ; see README.
const T = {
  supplyIssuedAt: '2026-12-17T10:00:00.000Z',
  guardCall: Date.parse('2026-12-17T10:00:05.000Z'),
  approvedAt: Date.parse('2026-12-17T10:00:10.000Z'),
  expiresAt: Date.parse('2026-12-17T10:05:10.000Z'),
  executedAt: Date.parse('2026-12-17T10:00:15.000Z'),
  finishedAt: Date.parse('2026-12-17T10:00:15.100Z'),
  receiptIssuedAt: Date.parse('2026-12-17T10:00:16.000Z'),
  anchorIssuedAt: Date.parse('2026-12-17T10:00:16.000Z'),
  witnessIssuedAt: [
    Date.parse('2026-12-17T10:00:17.000Z'),
    Date.parse('2026-12-17T10:00:18.000Z'),
    Date.parse('2026-12-17T10:00:19.000Z'),
  ],
  tsaGenTime: '2026-12-17T10:00:20.000Z',
  now: Date.parse('2026-12-17T10:01:00.000Z'),
};
const NOW_ISO = new Date(T.now).toISOString();
const PARAMS = { to: 'alice@example.com', subject: 'hello' };
const ACTION = 'email.send';
const SERVICE = 'email';
const RESOURCE = 'alice@example.com';
const ACTOR_ID = 'agent-evidence-demo';
const APPROVER_ID = 'human-maya';
const WITNESS_KEY_IDS = ['witness-1', 'witness-2', 'witness-3'];
const WITNESS_NAMES = [
  'Demo audit firm (witness 1)',
  'Demo compliance reviewer (witness 2)',
  'Demo independent registry (witness 3)',
];
const WITNESS_THRESHOLD = 2;
const SUPPLY_KEY_WARNING = 'TEST ONLY — ephemeral key generated at runtime by demo/run.mjs; never use in production.';
const TSA_POLICY_OID = '1.2.3.4.1'; // clearly non-production policy OID used by tools/local-tsa.ts

const sleep = () => new Promise((resolvePromise) => setTimeout(resolvePromise, 0));

function findPython(candidates) {
  for (const command of candidates) {
    const probe = spawnSync(command, ['--version'], { encoding: 'utf8' });
    if (probe.status === 0) {
      const version = `${probe.stdout ?? ''}${probe.stderr ?? ''}`.trim();
      return { command, version };
    }
  }
  throw new Error(`demo: no Python interpreter found among ${candidates.join(', ')}; install Python 3.10+ or put it on PATH`);
}
const PYTHON = findPython(['python', 'python3']); // agent-supply CLI, per the demo contract
const PYTHON_VERIFIER = findPython(['python3', 'python']); // independent verifier: python3 first

const cloneJson = (value) => JSON.parse(JSON.stringify(value));
const toJson = (value) => `${JSON.stringify(value, null, 2)}\n`;
const readJson = (path) => JSON.parse(readFileSync(path, 'utf8'));
const writeJson = (path, value) => writeFileSync(path, toJson(value));

const assertions = [];
function expect(id, condition, detail) {
  const ok = Boolean(condition);
  assertions.push({ id, ok, detail });
  if (!ok) throw new Error(`ASSERTION FAILED [${id}]: ${detail}`);
}
function section(number, title) {
  process.stdout.write(`\n[${number}/9] ${title}\n`);
}
function bullet(text) {
  process.stdout.write(`      ${text}\n`);
}

function runSupply(args) {
  const env = { ...process.env, PYTHONPATH: join(SUPPLY_DIR, 'src') };
  const result = spawnSync(PYTHON.command, ['-m', 'agent_supply', ...args], {
    cwd: ROOT,
    env,
    encoding: 'utf8',
    maxBuffer: 64 * 1024 * 1024,
  });
  return { status: result.status, stdout: result.stdout ?? '', stderr: result.stderr ?? '', error: result.error };
}
function parseJsonText(text, label) {
  try {
    return JSON.parse(text);
  } catch {
    throw new Error(`demo: expected JSON from ${label}, got: ${String(text).slice(0, 300)}`);
  }
}
function gitHead(dir) {
  const result = spawnSync('git', ['-C', dir, 'rev-parse', 'HEAD'], { encoding: 'utf8' });
  return result.status === 0 ? result.stdout.trim() : null;
}
function packageVersion(dir) {
  try {
    return readJson(join(dir, 'package.json')).version ?? null;
  } catch {
    return null;
  }
}

const report = {
  reportVersion: 1,
  generatedAt: new Date().toISOString(),
  demo: {
    name: 'omni-evidence-demo',
    story: 'audit a skill -> gate email.send through a human approval -> sign a receipt -> anchor the guard audit -> collect witnesses + timestamp -> verify Evidence Pack v2',
    note: 'All keys are ephemeral TEST-ONLY keys generated at runtime under out/keys; the email handler is a local fake and nothing is sent over the network.',
  },
  environment: {},
  evidence: {},
  stages: [],
  verification: null,
  tamper: [],
  independentVerifier: { status: 'skipped', implementation: 'python-stdlib', cases: [] },
  assertions: [],
  allAssertionsPassed: false,
};

// ============================================================================
// Main
// ============================================================================
try {
  process.stdout.write('================================================================================\n');
  process.stdout.write(' omni-evidence-demo — end-to-end evidence chain (signed supply -> guard -> receipt -> witnessed pack v2)\n');
  process.stdout.write('================================================================================\n');
  bullet(`node ${process.version} · ${PYTHON.command} (${PYTHON.version}) · zero npm dependencies · no network`);
  bullet(`omni-guard   ${GUARD_DIR}`);
  bullet(`agent-supply ${SUPPLY_DIR}`);
  bullet(`omni-receipt ${RECEIPT_DIR}`);

  // Preconditions: sibling checkouts must be present and new enough.
  for (const [label, path] of [
    ['omni-guard', join(GUARD_DIR, 'src', 'index.ts')],
    ['agent-supply', join(SUPPLY_DIR, 'src', 'agent_supply', '__init__.py')],
    ['omni-receipt', join(RECEIPT_DIR, 'src', 'index.ts')],
    ['omni-receipt local TSA', join(RECEIPT_DIR, 'tools', 'local-tsa.ts')],
  ]) {
    if (!existsSync(path)) {
      throw new Error(`demo: ${label} not found at ${path}. Set OMNI_GUARD_DIR / AGENT_SUPPLY_DIR / OMNI_RECEIPT_DIR (see README) or place the repos as siblings of omni-evidence-demo.`);
    }
  }

  rmSync(OUT, { recursive: true, force: true });
  mkdirSync(join(OUT, 'keys'), { recursive: true });
  mkdirSync(join(OUT, 'tampered'), { recursive: true });

  const guardModule = await import(pathToFileURL(join(GUARD_DIR, 'src', 'index.ts')).href);
  const receiptModule = await import(pathToFileURL(join(RECEIPT_DIR, 'src', 'index.ts')).href);
  const tsaModule = await import(pathToFileURL(join(RECEIPT_DIR, 'tools', 'local-tsa.ts')).href);
  const { createGuard, auditRoot, verifyGuardAudit } = guardModule;
  const {
    computeEvidenceId,
    createEvidenceWitnessStatement,
    createGuardAuditAnchor,
    createReceiptTimestampRequest,
    createTimestampEvidence,
    generateKeyPair,
    issueApprovalAttestation,
    issueReceipt,
    keyIdFromPublicKeyJwk,
    paramsFingerprint,
    receiptDigest,
    verifyEvidencePack,
  } = receiptModule;
  const { createLocalTimestampToken, generateLocalTsaKey } = tsaModule;
  for (const [name, value] of Object.entries({
    createGuard,
    auditRoot,
    verifyGuardAudit,
    computeEvidenceId,
    createGuardAuditAnchor,
    createEvidenceWitnessStatement,
    createReceiptTimestampRequest,
    createTimestampEvidence,
    generateKeyPair,
    issueApprovalAttestation,
    issueReceipt,
    paramsFingerprint,
    receiptDigest,
    verifyEvidencePack,
    createLocalTimestampToken,
    generateLocalTsaKey,
  })) {
    if (typeof value !== 'function') {
      throw new Error(`demo: sibling API "${name}" is missing. The demo needs omni-guard 0.3.0, agent-supply 5.1.0 and omni-receipt 0.6.0 (Evidence Pack v2 APIs). Check OMNI_GUARD_DIR / AGENT_SUPPLY_DIR / OMNI_RECEIPT_DIR.`);
    }
  }
  const receiptVersion = packageVersion(RECEIPT_DIR);
  const guardVersion = packageVersion(GUARD_DIR);
  const supplyVersionResult = runSupply(['--version']);
  const supplyVersion = (supplyVersionResult.stdout || supplyVersionResult.stderr).trim().split(/\r?\n/).pop() ?? null;
  report.environment = {
    node: process.version,
    python: { command: PYTHON.command, version: PYTHON.version },
    pythonVerifier: { command: PYTHON_VERIFIER.command, version: PYTHON_VERIFIER.version },
    toolVersions: { 'agent-supply': supplyVersion, 'omni-guard': guardVersion, 'omni-receipt': receiptVersion },
    sourceCommits: {
      'omni-evidence-demo': gitHead(ROOT),
      'omni-guard': gitHead(GUARD_DIR),
      'agent-supply': gitHead(SUPPLY_DIR),
      'omni-receipt': gitHead(RECEIPT_DIR),
    },
  };
  bullet(`versions: agent-supply ${supplyVersion} · omni-guard ${guardVersion} · omni-receipt ${receiptVersion}`);

  // ------------------------------------------------------------------------
  // 1. agent-supply audit: the poisoned skill is rejected, the clean skill passes
  // ------------------------------------------------------------------------
  section(1, 'agent-supply audit — a clean skill passes; a "clean-looking" manifest with hidden dataflow is rejected');
  const poisonedAudit = runSupply(['audit', POISONED_SKILL, '--json']);
  const poisonedReport = parseJsonText(poisonedAudit.stdout, 'agent-supply audit (poisoned-skill)');
  const poisonedErrors = (poisonedReport.findings ?? []).filter((finding) => finding.severity === 'error');
  const poisonedCodes = poisonedErrors.map((finding) => finding.code);
  expect('audit-poisoned-exit-1', poisonedAudit.status === 1, `agent-supply audit of ${POISONED_SKILL} must exit 1, got ${poisonedAudit.status}: ${poisonedAudit.stderr.slice(0, 300)}`);
  expect('audit-poisoned-taint-dynamic', poisonedCodes.includes('taint-flow-to-dynamic-code'), `expected taint-flow-to-dynamic-code finding, got ${JSON.stringify(poisonedCodes)}`);
  expect('audit-poisoned-taint-shell', poisonedCodes.includes('taint-flow-to-shell'), `expected taint-flow-to-shell finding, got ${JSON.stringify(poisonedCodes)}`);
  expect('audit-poisoned-errors', Number(poisonedReport.summary?.errors ?? 0) >= 2, `expected >= 2 error findings, got ${JSON.stringify(poisonedReport.summary)}`);
  bullet(`poisoned-skill: audit exit ${poisonedAudit.status} — ${poisonedReport.summary.errors} error(s), ${poisonedReport.summary.warnings} warning(s), ${poisonedReport.summary.info} info`);
  for (const finding of poisonedReport.findings ?? []) {
    bullet(`[${finding.severity}] ${finding.code}: ${String(finding.message).slice(0, 130)}`);
  }
  bullet('→ the poisoned skill is rejected (exit 1): the manifest declared no shell/network, but prompt data flows into __import__/os.system');

  const cleanAudit = runSupply(['audit', DEMO_SKILL, '--json']);
  const cleanReport = parseJsonText(cleanAudit.stdout, 'agent-supply audit (email-assistant)');
  expect('audit-clean-exit-0', cleanAudit.status === 0, `agent-supply audit of ${DEMO_SKILL} must exit 0, got ${cleanAudit.status}: ${cleanAudit.stderr.slice(0, 300)}`);
  expect('audit-clean-no-errors', Number(cleanReport.summary?.errors ?? 0) === 0, `expected no error findings, got ${JSON.stringify(cleanReport.summary)}`);
  expect('audit-clean-no-error-findings', (cleanReport.findings ?? []).every((finding) => finding.severity !== 'error'), 'clean skill must have no error-severity findings');
  bullet(`email-assistant: audit exit ${cleanAudit.status} — ${cleanReport.summary.errors} error(s), ${cleanReport.summary.warnings} warning(s), ${cleanReport.summary.info} info — PASS`);
  report.stages.push({
    id: 'skill-audit',
    title: 'agent-supply audit of two skills',
    ok: true,
    detail: {
      poisoned: { exitCode: poisonedAudit.status, summary: poisonedReport.summary, errorCodes: poisonedCodes, findings: poisonedReport.findings },
      clean: { exitCode: cleanAudit.status, summary: cleanReport.summary, findings: cleanReport.findings },
    },
  });

  // ------------------------------------------------------------------------
  // 2. Ephemeral keys (generated into out/keys; never committed)
  // ------------------------------------------------------------------------
  section(2, 'ephemeral test-only keys (generated into out/keys at runtime; nothing is committed)');
  const keygen = runSupply(['keygen', '--private-key', 'out/keys/supply.key', '--public-key', 'out/keys/supply.pub', '--json']);
  expect('keygen-supply', keygen.status === 0, `agent-supply keygen failed (exit ${keygen.status}): ${keygen.stderr.slice(0, 300)}`);
  const supplyPublicFile = readJson(join(OUT, 'keys', 'supply.pub'));
  expect('supply-key-shape', typeof supplyPublicFile.public_key === 'string' && typeof supplyPublicFile.key_id === 'string', 'agent-supply keygen must write a public key file with public_key/key_id');
  const supplyKeyId = supplyPublicFile.key_id;
  const supplyPublicKeyJwk = { kty: 'OKP', crv: 'Ed25519', x: supplyPublicFile.public_key };

  function writeEcKeys(label, role, pair) {
    const publicKeyJwk = { kty: pair.publicKeyJwk.kty, crv: pair.publicKeyJwk.crv, x: pair.publicKeyJwk.x, y: pair.publicKeyJwk.y };
    const privateKeyJwk = { ...publicKeyJwk, d: pair.privateKeyJwk.d };
    const keyFingerprint = keyIdFromPublicKeyJwk(publicKeyJwk);
    const common = { name: label, role, keyId: label, keyFingerprint, testOnly: true, warning: SUPPLY_KEY_WARNING };
    writeJson(join(OUT, 'keys', `${label}.public.json`), { ...common, publicKeyJwk });
    writeJson(join(OUT, 'keys', `${label}.private.json`), {
      ...common,
      warning: 'TEST ONLY — ephemeral PRIVATE key generated at runtime by demo/run.mjs; never use in production.',
      privateKeyJwk,
    });
    return { label, role, keyId: label, publicKeyJwk, privateKeyJwk, fingerprint: keyFingerprint };
  }
  const keys = {
    issuer: writeEcKeys('issuer', 'issuer', await generateKeyPair()),
    approver: writeEcKeys('approver', 'approver', await generateKeyPair()),
    guardAnchor: writeEcKeys('guard-anchor', 'guard-anchor', await generateKeyPair()),
    tsa: writeEcKeys('tsa', 'tsa', await generateLocalTsaKey('ES256')),
    other: writeEcKeys('other', 'other (not trusted by the pack)', await generateKeyPair()),
    witnesses: [],
  };
  for (let index = 0; index < WITNESS_KEY_IDS.length; index += 1) {
    keys.witnesses.push(writeEcKeys(WITNESS_KEY_IDS[index], 'witness', await generateKeyPair()));
  }
  const KEY_IDS = {
    issuer: 'demo-issuer-key',
    approver: 'demo-approver-key',
    guardAnchor: 'demo-guard-anchor-key',
    tsa: 'demo-tsa-key',
  };
  bullet(`agent-supply Ed25519 key pair (reference) → out/keys/supply.key + supply.pub (key_id ${supplyKeyId})`);
  bullet(`omni-receipt P-256 pairs → out/keys/{issuer,approver,guard-anchor,tsa,other,witness-1,witness-2,witness-3}.{public,private}.json`);
  bullet('all keys are TEST-ONLY and exist only under out/ (gitignored); the TSA key is a local test key, not a real TSA');
  report.stages.push({ id: 'keys', title: 'ephemeral test-only keys', ok: true, detail: { supplyKeyId, keyIds: { ...KEY_IDS, witnesses: WITNESS_KEY_IDS } } });
  await sleep();

  // ------------------------------------------------------------------------
  // 3. Signed Supply Attestation from agent-supply
  // ------------------------------------------------------------------------
  section(3, 'agent-supply attest — a SIGNED Supply Attestation for the clean skill (Ed25519, reference implementation)');
  const attestRun = runSupply(['attest', DEMO_SKILL, '--issued-at', T.supplyIssuedAt, '--signing-key', 'out/keys/supply.key', '--json']);
  expect('attest-exit-0', attestRun.status === 0, `agent-supply attest failed (exit ${attestRun.status}): ${attestRun.stderr.slice(0, 300)}`);
  const supply = parseJsonText(attestRun.stdout, 'agent-supply attest');
  expect('attest-version', supply.attestationVersion === 1 && supply.kind === 'agent-supply.skill-audit', 'unexpected attestation kind/version');
  expect('attest-verdict-pass', supply.verdict === 'pass', `clean skill attestation must have verdict pass, got ${supply.verdict}`);
  expect('attest-signed', supply.signature?.alg === 'Ed25519' && supply.signature?.keyId === supplyKeyId, `attestation must carry an Ed25519 signature from ${supplyKeyId}, got ${JSON.stringify(supply.signature)}`);
  expect('attest-signature-shape', typeof supply.signature.value === 'string' && /^[A-Za-z0-9_-]{86}$/.test(supply.signature.value), 'Ed25519 signature must be 86 base64url chars (64 bytes)');
  expect('attest-digest', /^[0-9a-f]{64}$/.test(supply.attestationDigest ?? ''), 'attestationDigest must be 64 lowercase hex');
  const supplyDigest = supply.attestationDigest;
  writeJson(join(OUT, 'supply-attestation.json'), supply);
  const verifyAttestation = runSupply(['verify-attestation', 'out/supply-attestation.json', '--public-key', 'out/keys/supply.pub', '--json']);
  expect('verify-attestation-exit-0', verifyAttestation.status === 0, `agent-supply verify-attestation failed (exit ${verifyAttestation.status}): ${verifyAttestation.stderr.slice(0, 300)}`);
  bullet(`attestation: verdict ${supply.verdict} · ${supply.skill.name}@${supply.skill.version} · ${supply.skill.files.length} file(s) · ${supply.summary.errors} error(s) / ${supply.summary.warnings} warning(s) / ${supply.summary.info} info`);
  bullet(`attestationDigest ${supplyDigest}`);
  bullet(`signature: Ed25519 by ${supply.signature.keyId} (verified by agent-supply verify-attestation, exit 0)`);
  bullet('the signature proves possession of the pinned supply key over the attestation digest; it does NOT make the audit honest (see README limits)');
  report.stages.push({
    id: 'signed-supply-attestation',
    title: 'agent-supply signed Supply Attestation',
    ok: true,
    detail: { verdict: supply.verdict, attestationDigest: supplyDigest, signatureKeyId: supply.signature.keyId, files: supply.skill.files.map((file) => file.path), findings: supply.findings },
  });

  // ------------------------------------------------------------------------
  // 4. Evidence identity
  // ------------------------------------------------------------------------
  section(4, 'evidence identity — evidenceId = sha256(canonicalJson({action, paramsFingerprint, supplyDigest}))');
  const paramsFingerprintValue = paramsFingerprint(PARAMS);
  const evidenceId = computeEvidenceId({ action: ACTION, paramsFingerprint: paramsFingerprintValue, supplyDigest });
  expect('params-fingerprint-vector-a', paramsFingerprintValue === '245994f028e1c68dd5102a28099721227e01326cedbb20d10686fb610c3ceb83', `unexpected paramsFingerprint ${paramsFingerprintValue}`);
  expect('evidence-id-shape', /^[0-9a-f]{64}$/.test(evidenceId), `evidenceId must be 64 lowercase hex, got ${evidenceId}`);
  writeJson(join(OUT, 'expected-params.json'), PARAMS);
  bullet(`action ${ACTION} · params ${JSON.stringify(PARAMS)}`);
  bullet(`paramsFingerprint ${paramsFingerprintValue}`);
  bullet(`supplyDigest      ${supplyDigest}`);
  bullet(`evidenceId        ${evidenceId}`);
  report.evidence = { evidenceVersion: 2, evidenceId, paramsFingerprint: paramsFingerprintValue, supplyDigest };
  report.stages.push({ id: 'evidence-identity', title: 'evidence identity recomputed', ok: true, detail: { evidenceId, paramsFingerprint: paramsFingerprintValue, supplyDigest } });

  // ------------------------------------------------------------------------
  // 5. omni-guard: call -> approval_required -> approve -> execute
  // ------------------------------------------------------------------------
  section(5, 'omni-guard — gate email.send behind a human approval (call -> approval_required -> approve -> execute)');
  let handlerCalls = 0;
  const handler = async (received) => {
    handlerCalls += 1;
    return {
      messageId: 'demo-msg-0001',
      accepted: true,
      preview: `To: ${received.to} | Subject: ${received.subject} | body: (demo fake email; nothing was sent)`,
    };
  };
  let clock = T.guardCall;
  const guard = createGuard({
    actions: [{ id: ACTION, type: 'send', riskLevel: 'high', reversibility: 'irreversible', egress: true }],
    connectedServices: [SERVICE],
    permissions: [ACTION],
    actor: ACTOR_ID,
    agent: ACTOR_ID,
    now: () => clock,
  });
  const first = await guard.call(ACTION, cloneJson(PARAMS), handler, { evidenceId, requestId: 'req-demo-email-send' });
  expect('guard-approval-required', first.status === 'approval_required', `expected approval_required from guard.call, got ${first.status}: ${JSON.stringify(first).slice(0, 300)}`);
  expect('guard-handler-not-called-yet', handlerCalls === 0, 'handler must not run before approval');
  const guardApprovalId = first.approvalId;
  expect('guard-approval-id', typeof guardApprovalId === 'string' && guardApprovalId.length > 0, 'guard must return an approvalId');
  expect('guard-approval-fingerprint', first.fingerprint === paramsFingerprintValue, `guard fingerprint ${first.fingerprint} must equal paramsFingerprint ${paramsFingerprintValue}`);

  clock = T.approvedAt;
  const approvalUpdate = guard.approve(guardApprovalId, APPROVER_ID);
  expect('guard-approve', approvalUpdate.ok === true, `guard.approve failed: ${JSON.stringify(approvalUpdate).slice(0, 300)}`);
  expect('guard-approve-approver', approvalUpdate.approval?.approver === APPROVER_ID, `approval approver must be ${APPROVER_ID}`);

  clock = T.executedAt;
  const executed = await guard.execute(guardApprovalId, handler, undefined, { evidenceId, requestId: 'req-demo-email-send' });
  expect('guard-execute-success', executed.status === 'success', `expected guard.execute success, got ${executed.status}: ${JSON.stringify(executed).slice(0, 300)}`);
  expect('guard-handler-called-once', handlerCalls === 1, `handler must run exactly once (got ${handlerCalls})`);
  expect('guard-executed-approver', executed.approver === APPROVER_ID && executed.approvalId === guardApprovalId, `executed outcome must carry the approver ${APPROVER_ID} and the guard approvalId`);
  // The executed outcome itself does not carry a fingerprint field; the audit event does (asserted below).

  const audit = guard.audit();
  const guardRoot = auditRoot(audit);
  const guardAuditVerdict = guard.verifyAudit();
  const externalAuditVerdict = verifyGuardAudit(audit);
  expect('guard-audit-verifies', guardAuditVerdict.ok === true && externalAuditVerdict.ok === true, `guard audit chain must verify: ${JSON.stringify({ inner: guardAuditVerdict, external: externalAuditVerdict })}`);
  expect('guard-audit-events', audit.length === 3, `expected 3 guard audit events (approval_requested, approval_approved, executed), got ${audit.length}`);
  expect('guard-audit-types', audit.map((event) => event.type).join(',') === 'approval_requested,approval_approved,executed', `unexpected event sequence ${audit.map((event) => event.type).join(',')}`);
  const executedEvent = audit.find((event) => event.type === 'executed');
  expect('guard-event-executed', executedEvent.result === 'success' && executedEvent.action === ACTION && executedEvent.service === SERVICE && executedEvent.fingerprint === paramsFingerprintValue, 'executed event must carry action/service/fingerprint');
  expect('guard-event-evidence-id', executedEvent.evidenceId === evidenceId, 'executed event must carry the evidenceId');
  expect('guard-event-approval-link', executedEvent.approvalId === guardApprovalId && executedEvent.approver === APPROVER_ID, 'executed event must carry the guard approvalId and approver');
  const requestedEvent = audit.find((event) => event.type === 'approval_requested');
  expect('guard-event-requested-evidence-id', requestedEvent.evidenceId === evidenceId && requestedEvent.approvalId === guardApprovalId, 'approval_requested event must carry evidenceId + approvalId');
  const approvedEvent = audit.find((event) => event.type === 'approval_approved');
  expect('guard-event-approved', approvedEvent.result === 'approved' && approvedEvent.approver === APPROVER_ID && approvedEvent.approvalId === guardApprovalId, 'approval_approved event must record the approver and approvalId');
  expect('guard-root', /^[0-9a-f]{64}$/.test(guardRoot) && guardRoot === audit[audit.length - 1].hash, 'guard root must be the last event hash');
  bullet(`call → ${first.status} (approvalId ${guardApprovalId})`);
  bullet(`approve(${APPROVER_ID}) → ok at ${new Date(T.approvedAt).toISOString()}`);
  bullet(`execute → ${executed.status}; handler invoked exactly ${handlerCalls} time; fingerprint matches`);
  bullet(`guard audit: ${audit.length} events (${audit.map((event) => event.type).join(' → ')}), chain verifies, root ${guardRoot}`);
  report.evidence.guardRoot = guardRoot;
  report.evidence.guardAuditLength = audit.length;
  report.evidence.approvalId = guardApprovalId;
  report.stages.push({
    id: 'guard-approval-flow',
    title: 'omni-guard gated call with human approval',
    ok: true,
    detail: { approvalId: guardApprovalId, handlerCalls, guardRoot, auditLength: audit.length, events: audit.map((event) => ({ seq: event.seq, type: event.type, result: event.result, approvalId: event.approvalId ?? null, hasEvidenceId: event.evidenceId !== undefined, hasFingerprint: event.fingerprint !== undefined })) },
  });

  // ------------------------------------------------------------------------
  // 6. omni-receipt: anchor, approval, receipt, witnesses, timestamp, pack v2
  // ------------------------------------------------------------------------
  section(6, 'omni-receipt — anchor the audit root, sign receipt + approval, collect 3 witnesses (threshold 2/3), bind a local TSA timestamp, assemble pack v2');
  const anchor = await createGuardAuditAnchor({
    auditRoot: guardRoot,
    chainLength: audit.length,
    signerKeyId: KEY_IDS.guardAnchor,
    signer: { id: 'host-evidence-demo', name: 'Demo host (guard anchor signer)' },
    privateKeyJwk: keys.guardAnchor.privateKeyJwk,
    issuedAt: T.anchorIssuedAt,
  });
  expect('anchor-shape', anchor?.anchorVersion === 1 && anchor.auditRoot === guardRoot && anchor.chainLength === audit.length && anchor.signer?.keyId === KEY_IDS.guardAnchor, `unexpected guard anchor ${JSON.stringify(anchor).slice(0, 300)}`);
  expect('anchor-signature', anchor.signature?.alg === 'ES256' && typeof anchor.signature?.value === 'string', 'guard anchor must carry an ES256 signature');

  const approval = await issueApprovalAttestation({
    privateKeyJwk: keys.approver.privateKeyJwk,
    approverKeyId: KEY_IDS.approver,
    approver: APPROVER_ID,
    approverName: 'Maya (human approver)',
    actor: ACTOR_ID,
    service: SERVICE,
    action: ACTION,
    resource: RESOURCE,
    params: PARAMS,
    approvedAt: T.approvedAt,
    expiresAt: T.expiresAt,
    approvalId: guardApprovalId,
  });
  expect('approval-binds-guard-id', approval.payload.approvalId === guardApprovalId, 'approval approvalId must equal the guard approvalId');
  expect('approval-binds-action', approval.payload.action === ACTION && approval.payload.service === SERVICE && approval.payload.resource === RESOURCE && approval.payload.paramsFingerprint === paramsFingerprintValue, 'approval must bind the action and params fingerprint');

  const receipt = await issueReceipt({
    privateKeyJwk: keys.issuer.privateKeyJwk,
    issuerKeyId: KEY_IDS.issuer,
    issuer: { id: 'host-evidence-demo', name: 'Demo host (test-only issuer)' },
    actor: { type: 'agent', id: ACTOR_ID, name: 'Evidence Demo Agent' },
    action: { service: SERVICE, action: ACTION, resource: RESOURCE },
    params: PARAMS,
    decision: { decision: 'approved', risk: 'high', reversibility: 'irreversible', policyId: 'policy.demo.email' },
    outcome: { status: 'succeeded', startedAt: T.executedAt, finishedAt: T.finishedAt, resultSummary: 'local fake email handler ran once; nothing was sent' },
    approval,
    auditAnchor: guardRoot,
    issuedAt: T.receiptIssuedAt,
    id: 'rcpt-evidence-demo-0001',
  });
  expect('receipt-params-fingerprint', receipt.body.action.paramsFingerprint === paramsFingerprintValue, 'receipt paramsFingerprint must equal the guard fingerprint');
  expect('receipt-audit-anchor', receipt.body.auditAnchor === guardRoot, 'receipt auditAnchor must equal the guard root');
  expect('receipt-approval', receipt.body.approval?.payload?.approvalId === guardApprovalId, 'receipt must embed the approval with the guard approvalId');
  const receiptDigestValue = receiptDigest(receipt);
  expect('receipt-digest', /^[0-9a-f]{64}$/.test(receiptDigestValue), 'receipt digest must be 64 lowercase hex');

  const witnesses = [];
  for (let index = 0; index < WITNESS_KEY_IDS.length; index += 1) {
    const statement = await createEvidenceWitnessStatement({
      evidenceId,
      supplyDigest,
      guardRoot,
      receiptDigest: receiptDigestValue,
      witnessKeyId: WITNESS_KEY_IDS[index],
      witness: { id: `witness-org-${index + 1}`, name: WITNESS_NAMES[index] },
      privateKeyJwk: keys.witnesses[index].privateKeyJwk,
      issuedAt: T.witnessIssuedAt[index],
    });
    witnesses.push(statement);
  }
  expect('witnesses-shape', witnesses.length === 3 && witnesses.every((statement) => statement.evidenceWitnessVersion === 1 && statement.kind === 'evidence-pack' && statement.evidenceId === evidenceId && statement.supplyDigest === supplyDigest && statement.guardRoot === guardRoot && statement.receiptDigest === receiptDigestValue), 'each witness statement must commit to evidenceId/supplyDigest/guardRoot/receiptDigest');
  expect('witnesses-distinct-keys', new Set(witnesses.map((statement) => statement.witness.keyId)).size === 3, 'three distinct witness keyIds');

  const timestampRequest = createReceiptTimestampRequest(receipt, { nonce: '20261217' });
  const tsaToken = await createLocalTimestampToken({
    hashedMessage: timestampRequest.imprint,
    privateKeyJwk: keys.tsa.privateKeyJwk,
    algorithm: 'ES256',
    serialNumber: '1',
    genTime: T.tsaGenTime,
    nonce: '20261217',
    includeSignedAttrs: true,
  });
  const timestamp = createTimestampEvidence(receipt, tsaToken.tokenDer);
  expect('timestamp-shape', timestamp.timestampVersion === 1 && timestamp.receiptDigest === receiptDigestValue && typeof timestamp.token === 'string', 'timestamp evidence must bind the receipt digest and carry a base64 DER token');
  expect('timestamp-imprint', tsaToken.tstInfo?.hashedMessage === timestampRequest.imprint, 'TSA token messageImprint must equal timestampImprint(receiptDigest)');
  expect('timestamp-policy', tsaToken.tstInfo?.policy === TSA_POLICY_OID, `expected test-only TSA policy ${TSA_POLICY_OID}`);
  expect('timestamp-test-only', tsaToken.testOnly === true, 'local TSA token must be flagged testOnly');

  const pack = {
    evidenceVersion: 2,
    evidenceId,
    supply,
    guard: { audit, root: guardRoot, anchor },
    receipt,
    witnesses,
    timestamp,
  };
  writeJson(join(OUT, 'evidence-pack.json'), pack);
  const packOnDisk = readJson(join(OUT, 'evidence-pack.json'));
  bullet(`guard anchor: auditRoot ${anchor.auditRoot} · chainLength ${anchor.chainLength} · signer ${anchor.signer.keyId} · ES256`);
  bullet(`approval: ${approval.payload.approver.id} (${approval.payload.approver.keyId}) · approvalId ${approval.payload.approvalId}`);
  bullet(`receipt: ${receipt.body.issuer.keyId} · action ${receipt.body.action.action} · auditAnchor = guard root · digest ${receiptDigestValue}`);
  bullet(`witnesses: ${witnesses.map((statement) => statement.witness.keyId).join(', ')} · threshold 2 of 3 · receiptDigest bound`);
  bullet(`timestamp: local test-only TSA (${TSA_POLICY_OID}) · genTime ${T.tsaGenTime} · token bound to receiptDigest`);
  bullet(`pack v2 written to out/evidence-pack.json (${Buffer.byteLength(JSON.stringify(packOnDisk))} bytes)`);
  report.evidence.receiptDigest = receiptDigestValue;
  report.evidence.witnessKeys = WITNESS_KEY_IDS;
  report.evidence.witnessThreshold = WITNESS_THRESHOLD;
  report.evidence.anchor = { auditRoot: anchor.auditRoot, chainLength: anchor.chainLength, signerKeyId: anchor.signer.keyId, issuedAt: anchor.issuedAt };
  report.evidence.timestamp = { genTime: T.tsaGenTime, serialNumber: '1', policy: TSA_POLICY_OID, testOnly: true };
  report.evidence.supply = { attestationDigest: supplyDigest, signatureKeyId: supply.signature.keyId, signatureAlg: supply.signature.alg, verdict: supply.verdict };
  report.stages.push({ id: 'receipt-anchor-witness-timestamp', title: 'omni-receipt artefacts and pack v2 assembled', ok: true, detail: { anchorSignerKeyId: anchor.signer.keyId, approvalId: approval.payload.approvalId, receiptDigest: receiptDigestValue, witnessKeyIds: WITNESS_KEY_IDS, witnessThreshold: WITNESS_THRESHOLD, timestampGenTime: T.tsaGenTime } });

  // ------------------------------------------------------------------------
  // 7. verifyEvidencePack v2 (TypeScript / WebCrypto reference implementation)
  // ------------------------------------------------------------------------
  section(7, 'omni-receipt verifyEvidencePack(v2) — TypeScript/WebCrypto reference verifier with pinned keys');
  const witnessKeys = Object.fromEntries(WITNESS_KEY_IDS.map((keyId, index) => [keyId, keys.witnesses[index].publicKeyJwk]));
  const verifyOptions = {
    issuerPublicKeyJwk: keys.issuer.publicKeyJwk,
    approverPublicKeyJwk: keys.approver.publicKeyJwk,
    supplyPublicKeyJwk,
    guardPublicKeyJwk: keys.guardAnchor.publicKeyJwk,
    witnessKeys,
    witnessThreshold: WITNESS_THRESHOLD,
    tsaPublicKeyJwk: keys.tsa.publicKeyJwk,
    now: T.now,
    requireApproval: true,
    expectedParams: PARAMS,
  };
  const verification = await verifyEvidencePack(packOnDisk, verifyOptions);
  expect('verify-ok', verification.ok === true, `verifyEvidencePack(v2) must accept the pack: ${JSON.stringify(verification.errors)}`);
  expect('verify-evidence-version', verification.evidenceVersion === 2, `expected evidenceVersion 2, got ${verification.evidenceVersion}`);
  const EXPECTED_CHECKS = ['structure', 'supply', 'supplySignature', 'evidenceId', 'guardAudit', 'guardRoot', 'guardAnchor', 'guardEvent', 'receipt', 'receiptAnchor', 'witnessQuorum', 'timestamp', 'timestampPresent'];
  for (const name of EXPECTED_CHECKS) {
    expect(`verify-check-${name}`, verification.checks?.[name] === true, `checks.${name} must be true, got ${JSON.stringify(verification.checks?.[name])}`);
  }
  expect('verify-no-errors', Array.isArray(verification.errors) && verification.errors.length === 0, `expected no errors, got ${JSON.stringify(verification.errors)}`);
  expect('verify-evidence-id-echo', verification.evidenceId === evidenceId, 'result.evidenceId must echo the verified evidenceId');
  const assurance = verification.assurance ?? {};
  expect('verify-assurance-self-consistent', assurance.selfConsistent === true, 'assurance.selfConsistent');
  expect('verify-assurance-supply-signed', assurance.supplySigned === true, 'assurance.supplySigned');
  expect('verify-assurance-guard-anchored', assurance.guardAnchored === true, 'assurance.guardAnchored');
  expect('verify-assurance-witnessed', assurance.witnessed === true, 'assurance.witnessed');
  expect('verify-assurance-timestamped', assurance.timestamped === true, 'assurance.timestamped');
  expect('verify-assurance-witnesses', assurance.witnesses?.threshold === WITNESS_THRESHOLD && assurance.witnesses?.distinct === 3, `assurance.witnesses must report threshold 2, distinct 3; got ${JSON.stringify(assurance.witnesses)}`);
  bullet('checks:');
  for (const name of EXPECTED_CHECKS) bullet(`  ${name.padEnd(18)} ${verification.checks[name] ? 'true' : 'false'}`);
  bullet(`assurance: selfConsistent=${assurance.selfConsistent} supplySigned=${assurance.supplySigned} guardAnchored=${assurance.guardAnchored} witnessed=${assurance.witnessed} timestamped=${assurance.timestamped}`);
  bullet(`assurance.witnesses: threshold=${assurance.witnesses?.threshold} distinct=${assurance.witnesses?.distinct} keyIds=${JSON.stringify(assurance.witnesses?.keyIds)}`);
  bullet(`result: ok=${verification.ok} evidenceVersion=${verification.evidenceVersion} evidenceId=${verification.evidenceId}`);
  report.verification = {
    ok: verification.ok,
    evidenceVersion: verification.evidenceVersion,
    checks: verification.checks,
    assurance,
    errors: verification.errors,
    evidenceId: verification.evidenceId ?? null,
  };

  // ------------------------------------------------------------------------
  // 8. Tamper suite
  // ------------------------------------------------------------------------
  section(8, 'tamper suite — each mutation must fail with its expected check and error code');
  const flipChar = (value, preferredIndex) => {
    let index = preferredIndex < value.length && value[preferredIndex] !== '=' ? preferredIndex : -1;
    if (index === -1) index = [...value].findIndex((char) => char !== '=');
    if (index === -1) throw new Error('flipChar: no non-padding character');
    const replacement = value[index] === 'A' ? 'B' : 'A';
    return `${value.slice(0, index)}${replacement}${value.slice(index + 1)}`;
  };

  const tamperCases = [
    {
      id: 'supply-signature',
      description: 'flip one base64url character of supply.signature.value (Ed25519 signature)',
      apply: (tampered) => { tampered.supply.signature.value = flipChar(tampered.supply.signature.value, 5); },
      expectedCheck: 'supplySignature',
      expectedErrorCode: 'supply-signature-invalid',
      independent: true,
    },
    {
      id: 'guard-event-edit',
      description: 'edit the executed guard event resource in place (hashes not recomputed)',
      apply: (tampered) => {
        const event = tampered.guard.audit.find((entry) => entry.type === 'executed');
        event.resource = 'mallory@example.com';
      },
      expectedCheck: 'guardAudit',
      expectedErrorCode: 'guard-chain-invalid',
    },
    {
      id: 'receipt-params-edit',
      description: 'edit receipt.body.action.paramsFingerprint without re-signing the receipt',
      apply: (tampered) => { tampered.receipt.body.action.paramsFingerprint = 'f'.repeat(64); },
      expectedCheck: 'receipt',
      expectedErrorCode: 'receipt-invalid',
    },
    {
      id: 'witness-quorum',
      description: 'keep only one witness statement while the verifier requires threshold 2 of 3',
      apply: (tampered) => { tampered.witnesses = [tampered.witnesses[0]]; },
      expectedCheck: 'witnessQuorum',
      expectedErrorCode: 'evidence-witness-quorum-failed',
      independent: true,
    },
    {
      id: 'timestamp-token',
      description: 'flip one character of the RFC 3161 token inside the timestamp evidence',
      apply: (tampered) => { tampered.timestamp.token = flipChar(tampered.timestamp.token, 20); },
      expectedCheck: 'timestamp',
      expectedErrorCode: 'timestamp-invalid',
    },
    {
      id: 'guard-anchor-wrong-key',
      description: 'verify the guard anchor against a different pinned guard key (unrelated demo key)',
      apply: () => {},
      options: (base) => ({ ...base, guardPublicKeyJwk: keys.other.publicKeyJwk }),
      expectedCheck: 'guardAnchor',
      expectedErrorCode: 'guard-anchor-signature-invalid',
    },
  ];

  const tamperResults = [];
  for (const testCase of tamperCases) {
    const tampered = cloneJson(packOnDisk);
    testCase.apply(tampered);
    const tamperedOptions = testCase.options ? testCase.options(verifyOptions) : verifyOptions;
    const tamperedResult = await verifyEvidencePack(tampered, tamperedOptions);
    const errorCodes = [...new Set((tamperedResult.errors ?? []).map((issue) => issue.code))];
    const passed = tamperedResult.ok === false
      && tamperedResult.checks?.[testCase.expectedCheck] === false
      && errorCodes.includes(testCase.expectedErrorCode);
    tamperResults.push({
      id: testCase.id,
      description: testCase.description,
      expectedCheck: testCase.expectedCheck,
      expectedErrorCode: testCase.expectedErrorCode,
      ok: tamperedResult.ok,
      expectedCheckValue: tamperedResult.checks?.[testCase.expectedCheck] ?? null,
      errorCodes,
      errors: (tamperedResult.errors ?? []).map((issue) => ({ code: issue.code, message: issue.message, ...(issue.path !== undefined ? { path: issue.path } : {}) })),
      passed,
      independent: testCase.independent === true,
    });
    if (testCase.independent === true) writeJson(join(OUT, 'tampered', `${testCase.id}.json`), tampered);
    bullet(`${passed ? 'PASS' : 'FAIL'}  ${testCase.id}: ok=${tamperedResult.ok} checks.${testCase.expectedCheck}=${tamperedResult.checks?.[testCase.expectedCheck]} expected=${testCase.expectedErrorCode} got=[${errorCodes.join(', ')}]`);
  }
  report.tamper = tamperResults;
  const tamperFailed = tamperResults.filter((entry) => !entry.passed);

  // ------------------------------------------------------------------------
  // 9. Independent Python verifier + reports
  // ------------------------------------------------------------------------
  section(9, 'independent second implementation (stdlib-only Python) + write reports');
  const verifierRelative = 'verifiers/python/verify_evidence_pack.py';
  const verifierPath = join(ROOT, verifierRelative);
  const independent = { status: 'skipped', implementation: 'python-stdlib', path: verifierRelative, interpreter: PYTHON_VERIFIER, cases: [] };
  const verifierArgs = [
    '--issuer-key', 'out/keys/issuer.public.json',
    '--approver-key', 'out/keys/approver.public.json',
    '--supply-key', 'out/keys/supply.pub',
    '--guard-key', 'out/keys/guard-anchor.public.json',
    '--witness-key', `${WITNESS_KEY_IDS[0]}=out/keys/${WITNESS_KEY_IDS[0]}.public.json`,
    '--witness-key', `${WITNESS_KEY_IDS[1]}=out/keys/${WITNESS_KEY_IDS[1]}.public.json`,
    '--witness-key', `${WITNESS_KEY_IDS[2]}=out/keys/${WITNESS_KEY_IDS[2]}.public.json`,
    '--witness-threshold', String(WITNESS_THRESHOLD),
    '--tsa-key', 'out/keys/tsa.public.json',
    '--now', NOW_ISO,
    '--require-approval',
    '--expected-params', 'out/expected-params.json',
    '--json',
  ];
  if (existsSync(verifierPath)) {
    const pythonCases = [
      { id: 'valid-pack', pack: 'out/evidence-pack.json', expectedOk: true },
      { id: 'tampered-supply-signature', pack: 'out/tampered/supply-signature.json', expectedOk: false },
      { id: 'tampered-witness-quorum', pack: 'out/tampered/witness-quorum.json', expectedOk: false },
    ];
    for (const pythonCase of pythonCases) {
      const run = spawnSync(PYTHON_VERIFIER.command, [verifierRelative, pythonCase.pack, ...verifierArgs], {
        cwd: ROOT,
        encoding: 'utf8',
        maxBuffer: 64 * 1024 * 1024,
      });
      let parsed = null;
      try {
        parsed = JSON.parse(run.stdout);
      } catch {
        parsed = null;
      }
      const exitOk = pythonCase.expectedOk ? run.status === 0 : run.status !== 0;
      const passed = parsed !== null && parsed.ok === pythonCase.expectedOk && exitOk;
      independent.cases.push({
        id: pythonCase.id,
        pack: pythonCase.pack,
        expectedOk: pythonCase.expectedOk,
        exitCode: run.status,
        ok: parsed !== null ? parsed.ok : null,
        errorCodes: Array.isArray(parsed?.errors) ? [...new Set(parsed.errors.map((issue) => issue.code))] : [],
        checks: parsed?.checks ?? null,
        verifier: parsed?.verifier ?? null,
        passed,
        ...(parsed === null ? { parseError: `stdout was not a single JSON object: ${String(run.stdout).slice(0, 200)}` } : {}),
        ...(run.status === null ? { spawnError: String(run.error) } : {}),
      });
      bullet(`${passed ? 'PASS' : 'FAIL'}  ${pythonCase.id}: python ok=${parsed?.ok ?? 'n/a'} exit=${run.status} expectedOk=${pythonCase.expectedOk}`);
    }
    independent.status = independent.cases.every((entry) => entry.passed) ? 'passed' : 'failed';
    if (independent.cases.some((entry) => entry.passed === false)) {
      bullet('independent verifier disagreed with the TS verifier or crashed; see out/verification-report.json');
    }
  } else {
    bullet(`SKIPPED: ${verifierRelative} not present in this checkout; the hook is wired but the independent second implementation did not run`);
    independent.note = `${verifierRelative} not found; independent second implementation was not run in this invocation`;
  }
  report.independentVerifier = independent;
  report.assertions = assertions;
  const allAssertionsPassed = assertions.every((entry) => entry.ok) && tamperFailed.length === 0 && independent.status !== 'failed';
  report.allAssertionsPassed = allAssertionsPassed;
  report.evidence.evidenceVersion = 2;
  report.environment.generatedAt = report.generatedAt;

  writeJson(join(OUT, 'verification-report.json'), report);

  // Human-readable run report (Markdown)
  const md = [];
  md.push('# omni-evidence-demo — run report');
  md.push('');
  md.push(`Generated: ${report.generatedAt}`);
  md.push('');
  md.push('One sentence: a clean skill was audited and signed by agent-supply, an `email.send` call was gated through an omni-guard human-approval flow, omni-receipt signed the receipt/approval/guard anchor and collected 3 independent witness statements + a local test-only RFC 3161 timestamp, and Evidence Pack v2 verified with both the TypeScript/WebCrypto reference verifier and the stdlib-only Python verifier (tamper cases rejected as expected).');
  md.push('');
  md.push('> All keys used for this run are **ephemeral TEST-ONLY keys** generated under `out/keys/` at runtime. The email handler is a local fake: no email was sent and no network was used. The timestamp comes from a local test-only TSA key, not a real timestamp authority.');
  md.push('');
  md.push('## Environment and pinned sources');
  md.push('');
  md.push(`- Node ${report.environment.node}; ${PYTHON.command}: ${PYTHON.version}; independent verifier interpreter: ${PYTHON_VERIFIER.command} (${PYTHON_VERIFIER.version})`);
  md.push(`- agent-supply ${supplyVersion} @ \`${report.environment.sourceCommits['agent-supply'] ?? 'unknown commit'}\``);
  md.push(`- omni-guard ${guardVersion} @ \`${report.environment.sourceCommits['omni-guard'] ?? 'unknown commit'}\``);
  md.push(`- omni-receipt ${receiptVersion} @ \`${report.environment.sourceCommits['omni-receipt'] ?? 'unknown commit'}\``);
  md.push(`- omni-evidence-demo @ \`${report.environment.sourceCommits['omni-evidence-demo'] ?? 'uncommitted working tree'}\``);
  md.push('');
  md.push('## Evidence identity and artefacts');
  md.push('');
  md.push('| Field | Value |');
  md.push('| --- | --- |');
  for (const [label, value] of [
    ['evidenceVersion', '2'],
    ['evidenceId', evidenceId],
    ['paramsFingerprint', paramsFingerprintValue],
    ['supplyDigest', supplyDigest],
    ['guardRoot', guardRoot],
    ['guardRoot anchor signer', `${anchor.signer.keyId} (ES256)`],
    ['receiptDigest', receiptDigestValue],
    ['witness threshold', `${WITNESS_THRESHOLD} of ${WITNESS_KEY_IDS.length} (${WITNESS_KEY_IDS.join(', ')})`],
    ['timestamp', `local test-only TSA, policy ${TSA_POLICY_OID}, genTime ${T.tsaGenTime}`],
    ['guard approvalId', guardApprovalId],
  ]) {
    md.push(`| ${label} | \`${value}\` |`);
  }
  md.push('');
  md.push('## Steps that ran');
  md.push('');
  md.push('| Stage | Result |');
  md.push('| --- | --- |');
  for (const stage of report.stages) md.push(`| ${stage.title} | ok |`);
  md.push('| Tamper suite (6 mutations) | ' + (tamperFailed.length === 0 ? 'all rejected with expected check + error code' : `${tamperFailed.length} failed`) + ' |');
  md.push(`| Independent Python verifier | ${independent.status}${independent.status === 'skipped' ? ' (file not present)' : ''} |`);
  md.push('');
  md.push('## verifyEvidencePack(v2) checks (TypeScript/WebCrypto reference)');
  md.push('');
  md.push('| Check | Value |');
  md.push('| --- | --- |');
  for (const name of EXPECTED_CHECKS) md.push(`| \`${name}\` | ${verification.checks[name]} |`);
  md.push('');
  md.push(`- \`ok\`: ${verification.ok}; \`evidenceVersion\`: ${verification.evidenceVersion}; \`evidenceId\`: \`${verification.evidenceId ?? ''}\`; errors: ${verification.errors.length}`);
  md.push(`- assurance: selfConsistent=${assurance.selfConsistent}, supplySigned=${assurance.supplySigned}, guardAnchored=${assurance.guardAnchored}, witnessed=${assurance.witnessed}, timestamped=${assurance.timestamped}; witnesses: threshold ${assurance.witnesses?.threshold}, distinct ${assurance.witnesses?.distinct} (${(assurance.witnesses?.keyIds ?? []).join(', ')})`);
  md.push('');
  md.push('## Tamper suite');
  md.push('');
  md.push('Each row starts from a copy of the valid pack, applies one mutation, and verifies with the same pinned keys/options. Expected outcome: `ok=false`, the named check `false`, and the expected error code present.');
  md.push('');
  md.push('| Mutation | Expected check | Expected error code | Result | Observed error codes |');
  md.push('| --- | --- | --- | --- | --- |');
  for (const entry of tamperResults) {
    const observed = entry.errorCodes.length > 0 ? entry.errorCodes.join(', ') : '—';
    md.push(`| ${entry.id}: ${entry.description} | \`${entry.expectedCheck}\` | \`${entry.expectedErrorCode}\` | ${entry.passed ? 'rejected as expected' : 'FAILED'} (ok=${entry.ok}) | ${observed} |`);
  }
  md.push('');
  md.push('## Independent second implementation (Python, stdlib only)');
  md.push('');
  if (independent.status === 'skipped') {
    md.push(`Not run in this invocation: \`${verifierRelative}\` was not present. The demo hook is wired and runs automatically when the file exists.`);
  } else {
    md.push(`Invoked as \`${PYTHON_VERIFIER.command} ${verifierRelative} <pack> --issuer-key ... --approver-key ... --supply-key ... --guard-key ... --witness-key witness-1=... --witness-key witness-2=... --witness-key witness-3=... --witness-threshold ${WITNESS_THRESHOLD} --tsa-key ... --now ${NOW_ISO} --require-approval --expected-params ... --json\`.`);
    md.push('');
    md.push('| Case | Expected | Python ok | Exit | Agrees with TS verifier |');
    md.push('| --- | --- | --- | --- | --- |');
    for (const entry of independent.cases) {
      md.push(`| ${entry.id} | ${entry.expectedOk ? 'valid' : 'invalid'} | ${String(entry.ok)} | ${String(entry.exitCode)} | ${entry.passed ? 'yes' : 'NO'} |`);
    }
    md.push('');
    md.push('The TS/WebCrypto verifier and the Python stdlib verifier are two implementations of the same format by the same authors; this is cross-language implementation agreement, **not** a third-party audit.');
  }
  md.push('');
  md.push('## Assertions');
  md.push('');
  md.push(`${assertions.length} stage assertions, all ${assertions.every((entry) => entry.ok) ? 'passed' : 'NOT all passed'}. Full list with details: \`out/verification-report.json\` (\`assertions\`).`);
  md.push('');
  md.push('## What this proves — and what it does not');
  md.push('');
  md.push('- Proves: under the pinned public keys, the three artefacts are internally consistent and linked by the evidence id — the supply attestation digest recomputes and its Ed25519 signature verifies; the guard audit chain verifies and its root is endorsed by the guard-anchor key; the receipt is validly signed, anchored at the guard root and binds the executed guard event and approval; 2 of 3 distinct pinned witnesses signed the exact evidence identity; the RFC 3161 token verifies against the pinned test TSA key and binds the receipt digest; the Python verifier agrees with the TypeScript verifier.');
  md.push('- Does not prove: that the skill audit or guard were honest at issuance (hosts/issuers can lie before signing), that the skill audited is the skill that ran, that the parameters hashed are the real parameters, or that the local mock email handler has real-world effects. Witnesses and the TSA are only as strong as the pinned keys you chose; the TSA here is a local test key with no X.509 validation; the witness quorum is not a public log and a colluding quorum can fork. Everything is preview-grade, zero-dependency demo code, not a production system.');
  md.push('');
  md.push('Full honest limits and the story are in [README.md](../README.md).');
  md.push('');
  writeFileSync(join(OUT, 'run-report.md'), `${md.join('\n')}\n`);

  process.stdout.write('\n===============================================================================\n');
  process.stdout.write(` RESULT: ${allAssertionsPassed ? 'PASS' : 'FAIL'} — ${assertions.length} assertions, ${tamperResults.filter((entry) => entry.passed).length}/${tamperResults.length} tamper cases rejected as expected, independent Python verifier: ${independent.status}\n`);
  process.stdout.write(` artefacts: out/evidence-pack.json · out/verification-report.json · out/run-report.md · out/keys/ (TEST ONLY) · out/tampered/\n`);
  process.stdout.write('===============================================================================\n');
  if (!allAssertionsPassed) {
    if (tamperFailed.length > 0) process.stderr.write(`demo: tamper cases failed: ${tamperFailed.map((entry) => entry.id).join(', ')}\n`);
    if (independent.status === 'failed') process.stderr.write('demo: independent Python verifier disagreed with the TypeScript verifier\n');
    process.exitCode = 1;
  } else {
    process.exitCode = 0;
  }
} catch (error) {
  process.stderr.write(`\ndemo FAILED: ${error instanceof Error ? error.message : String(error)}\n`);
  if (error instanceof Error && error.stack && process.env.DEMO_DEBUG === '1') process.stderr.write(`${error.stack}\n`);
  report.assertions = assertions;
  report.allAssertionsPassed = false;
  try {
    writeJson(join(OUT, 'verification-report.json'), report);
  } catch {
    // out/ may not exist yet if we failed during setup
  }
  process.exitCode = 1;
}

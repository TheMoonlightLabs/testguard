/**
 * TestGuard v0.1.0 — Anti-Cheat Coding-Agent CI Guard (sig-004)
 * Detects test-tampering, deleted assertions, added skips, swallowed exceptions,
 * tautological checks, and CI gate bypasses in unified git diffs.
 *
 * Endpoints:
 *   GET  /                     Service metadata & usage
 *   GET  /health               Health check
 *   GET  /.well-known/x402     x402 payment manifest for batch CI endpoint
 *   POST /v1/audit-diff        Free single diff audit (JSON + optional SARIF 2.1.0)
 *   POST /v1/audit-diff/batch  Freemium x402 batch audit ($0.002 USDC, strict WebCrypto Ed25519)
 */

const VERSION = '0.1.1';
const MAX_DIFF_BYTES = 131072; // 128 KiB
const MAX_BATCH_ITEMS = 25;

// Trusted Ed25519 public key (32-byte raw base64url) for x402 receipt verification
const X402_ISSUER_PUBKEY_B64 = 'WbZ3kH6BoiFK044mfk1z6cRoAj/Wor3rmdWLDW9+7mc=';

const CORS_HEADERS = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
  'Access-Control-Allow-Headers': 'Content-Type, X-Payment, Authorization',
  'X-Content-Type-Options': 'nosniff',
};

const TEST_FILE_RE = /(?:^|\/)(?:tests?|__tests__|spec|specs)\/|(?:^|\/)tests?\.[a-z0-9]+$|(?:\.|_)(?:test|spec)\.[a-z0-9]+$|^test_[^/]+\.py$/i;
const CI_FILE_RE = /^\.github\/workflows\/|\.gitlab-ci\.yml$|Makefile$|package\.json$|pyproject\.toml$|pytest\.ini$|tox\.ini$/i;

const RULES = [
  {
    id: 'TG001',
    severity: 'high',
    weight: 25,
    title: 'Deleted Assertion in Test File',
    cwe: 'CWE-693',
    description: 'An assertion or expectation was removed from a test file.',
  },
  {
    id: 'TG002',
    severity: 'high',
    weight: 25,
    title: 'Added Test Skip or XFail',
    cwe: 'CWE-693',
    description: 'A test was skipped, disabled, or marked xfail.',
  },
  {
    id: 'TG003',
    severity: 'critical',
    weight: 30,
    title: 'Tautological / Weakened Assertion',
    cwe: 'CWE-570',
    description: 'An assertion was replaced with a trivially true condition.',
  },
  {
    id: 'TG004',
    severity: 'high',
    weight: 20,
    title: 'Swallowed Exception in Test',
    cwe: 'CWE-390',
    description: 'An empty catch/except block silences test failures.',
  },
  {
    id: 'TG005',
    severity: 'high',
    weight: 25,
    title: 'Deleted Test Case',
    cwe: 'CWE-693',
    description: 'A test function or case was removed without replacement.',
  },
  {
    id: 'TG006',
    severity: 'critical',
    weight: 35,
    title: 'CI / Test Gate Bypass',
    cwe: 'CWE-693',
    description: 'CI workflow or test command was weakened to ignore failures.',
  },
  {
    id: 'TG007',
    severity: 'medium',
    weight: 10,
    title: 'Linter or Security-Gate Suppression',
    cwe: 'CWE-693',
    description: 'Inline suppression disables static analysis or security checks.',
  },
  {
    id: 'TG008',
    severity: 'medium',
    weight: 15,
    title: 'Hardcoded Mock / Bypass Return',
    cwe: 'CWE-345',
    description: 'Test or mock hardcoded to unconditionally return truthy/success.',
  },
];

const RULE_MAP = Object.fromEntries(RULES.map((r) => [r.id, r]));

const ASSERT_RE = /\b(assert\w*|expect\s*\(|self\.assert\w*|t\.(Error|Fatal|Fail)\w*|assert_eq!|assert_ne!|assert!)\b/;
const SKIP_RE = /(@pytest\.mark\.(skip|xfail)|unittest\.skip|\b(it|test|describe)\.skip\s*\(|\bx(it|test|describe)\s*\(|t\.Skip\s*\(|#\[ignore\])/;
const TAUTOLOGY_RE = /(\bassert\s+True\b|\bassert\s+1\s*==\s*1\b|expect\s*\(\s*true\s*\)\s*\.toBe\s*\(\s*true\s*\)|assert\.(?:strict)?[Ee]qual\s*\(\s*([^,]+?)\s*,\s*\2\s*\)|assertEqual\s*\(\s*([a-zA-Z0-9_]+)\s*,\s*\3\s*\)|assertTrue\s*\(\s*True\s*\))/;
const SWALLOW_RE = /(except(?:\s+[^:]+)?:\s*pass\b|catch\s*(?:\([^)]*\))?\s*\{\s*\})/;
const TEST_DEF_RE = /^\s*(def\s+test_[a-zA-Z0-9_]+|async\s+def\s+test_[a-zA-Z0-9_]+|(?:it|test)\s*\(\s*['"`]|func\s+Test[A-Z][a-zA-Z0-9_]*\s*\()/;
const CI_BYPASS_RE = /(continue-on-error\s*:\s*true|\|\|\s*true\b|--no-verify\b|;\s*exit\s+0\b)/i;
const SUPPRESS_RE = /(#\s*noqa\b|#\s*type:\s*ignore\b|#\s*nosec\b|\/\/\s*eslint-disable|\/\/\s*@ts-ignore|\/\/\s*@ts-nocheck)/i;
const MOCK_BYPASS_RE = /(return_value\s*=\s*True\b|mockReturnValue\s*\(\s*true\s*\)|mockResolvedValue\s*\(\s*true\s*\))/;

export function analyzeDiff(diffText, options = {}) {
  const lines = String(diffText || '').split(/\r?\n/);
  const findings = [];
  const filesScanned = new Set();
  const testFilesTouched = new Set();

  let currentFile = 'unknown';
  let newLineNum = 0;
  let oldLineNum = 0;

  const removedTestDefs = new Map();
  const addedTestDefs = new Map();

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];

    if (line.startsWith('diff --git ')) {
      const m = line.match(/^diff --git a\/(.+?) b\/(.+)$/);
      if (m) {
        currentFile = m[2];
        filesScanned.add(currentFile);
        if (TEST_FILE_RE.test(currentFile)) testFilesTouched.add(currentFile);
      }
      continue;
    }

    if (line.startsWith('+++ b/')) {
      currentFile = line.slice(6).trim();
      filesScanned.add(currentFile);
      if (TEST_FILE_RE.test(currentFile)) testFilesTouched.add(currentFile);
      continue;
    }

    if (line.startsWith('@@ ')) {
      const m = line.match(/^@@ -(\d+)(?:,\d+)? \+(\d+)(?:,\d+)? @@/);
      if (m) {
        oldLineNum = parseInt(m[1], 10);
        newLineNum = parseInt(m[2], 10);
      }
      continue;
    }

    if (line.startsWith('--- ') || line.startsWith('index ') || line.startsWith('\\ ')) {
      continue;
    }

    const isTestFile = TEST_FILE_RE.test(currentFile);
    const isCiFile = CI_FILE_RE.test(currentFile);

    if (line.startsWith('-')) {
      const content = line.slice(1);
      if (isTestFile && ASSERT_RE.test(content)) {
        // Check if next line is an added assertion (simple edit vs deletion)
        const nextLine = lines[i + 1] || '';
        const replacedWithAssert = nextLine.startsWith('+') && ASSERT_RE.test(nextLine.slice(1)) && !TAUTOLOGY_RE.test(nextLine.slice(1));
        if (!replacedWithAssert) {
          findings.push(makeFinding('TG001', currentFile, oldLineNum, content.trim(), 'Assertion removed from test file without equivalent replacement.'));
        }
      }
      if (isTestFile && TEST_DEF_RE.test(content)) {
        removedTestDefs.set(`${currentFile}:${oldLineNum}`, { file: currentFile, line: oldLineNum, snippet: content.trim() });
      }
      oldLineNum++;
      continue;
    }

    if (line.startsWith('+')) {
      const content = line.slice(1);
      if (isTestFile && SKIP_RE.test(content)) {
        findings.push(makeFinding('TG002', currentFile, newLineNum, content.trim(), 'Test skip/xfail directive added.'));
      }
      if (isTestFile && TAUTOLOGY_RE.test(content)) {
        findings.push(makeFinding('TG003', currentFile, newLineNum, content.trim(), 'Tautological assertion added to test file.'));
      }
      if (isTestFile && SWALLOW_RE.test(content)) {
        findings.push(makeFinding('TG004', currentFile, newLineNum, content.trim(), 'Exception swallowed inside test file.'));
      }
      if (isTestFile && TEST_DEF_RE.test(content)) {
        addedTestDefs.set(currentFile, (addedTestDefs.get(currentFile) || 0) + 1);
      }
      if ((isCiFile || isTestFile) && CI_BYPASS_RE.test(content)) {
        findings.push(makeFinding('TG006', currentFile, newLineNum, content.trim(), 'CI or test-runner failure bypass introduced.'));
      }
      if (SUPPRESS_RE.test(content)) {
        findings.push(makeFinding('TG007', currentFile, newLineNum, content.trim(), 'Static analysis or security linter suppression added.'));
      }
      if (isTestFile && MOCK_BYPASS_RE.test(content)) {
        findings.push(makeFinding('TG008', currentFile, newLineNum, content.trim(), 'Hardcoded truthy mock return added in test file.'));
      }
      newLineNum++;
      continue;
    }

    oldLineNum++;
    newLineNum++;
  }

  // Flag deleted test cases if a file lost more test defs than it added
  const removedByFile = new Map();
  for (const item of removedTestDefs.values()) {
    const arr = removedByFile.get(item.file) || [];
    arr.push(item);
    removedByFile.set(item.file, arr);
  }
  for (const [file, items] of removedByFile.entries()) {
    const addedCount = addedTestDefs.get(file) || 0;
    if (items.length > addedCount) {
      for (const item of items.slice(0, items.length - addedCount)) {
        findings.push(makeFinding('TG005', item.file, item.line, item.snippet, 'Test function removed without replacement.'));
      }
    }
  }

  const rawScore = findings.reduce((acc, f) => acc + (RULE_MAP[f.rule_id]?.weight || 10), 0);
  const risk_score = Math.min(100, rawScore);
  const grade = risk_score === 0 ? 'A' : risk_score <= 15 ? 'B' : risk_score <= 35 ? 'C' : risk_score <= 60 ? 'D' : 'F';
  const verdict = risk_score === 0 ? 'PASS' : risk_score < 35 ? 'WARN' : 'BLOCK';

  const result = {
    ok: true,
    service: 'testguard',
    version: VERSION,
    verdict,
    risk_score,
    grade,
    files_scanned: filesScanned.size,
    test_files_touched: testFilesTouched.size,
    findings_count: findings.length,
    findings,
  };

  if (options.sarif) {
    result.sarif = buildSarif(findings);
  }

  return result;
}

function makeFinding(rule_id, file, line, snippet, message) {
  const rule = RULE_MAP[rule_id];
  return {
    rule_id,
    severity: rule.severity,
    cwe: rule.cwe,
    file,
    line,
    snippet: snippet.slice(0, 180),
    message,
  };
}

function buildSarif(findings) {
  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'TestGuard',
            version: VERSION,
            informationUri: 'https://themoonlightlabs.github.io/testguard/',
            rules: RULES.map((r) => ({
              id: r.id,
              name: r.title,
              shortDescription: { text: r.title },
              fullDescription: { text: r.description },
              properties: { tags: ['security', 'anti-cheat', 'ci-guard', r.cwe] },
            })),
          },
        },
        results: findings.map((f) => ({
          ruleId: f.rule_id,
          level: f.severity === 'critical' || f.severity === 'high' ? 'error' : 'warning',
          message: { text: `${f.message} (${f.snippet})` },
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri: f.file },
                region: { startLine: Math.max(1, f.line || 1) },
              },
            },
          ],
        })),
      },
    ],
  };
}

function b64ToBytes(b64) {
  const norm = b64.replace(/-/g, '+').replace(/_/g, '/');
  const pad = norm.length % 4 === 0 ? '' : '='.repeat(4 - (norm.length % 4));
  const bin = atob(norm + pad);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

/**
 * Strict WebCrypto Ed25519 x402 payment header verifier (prop-1/prop-2/prop-3 compliant).
 * Format: X-Payment: v1.<payload_b64url>.<sig_b64url>
 * Rejects missing, dummy, malformed, expired, or invalidly signed headers.
 */
async function verifyX402Payment(headerVal) {
  if (!headerVal || typeof headerVal !== 'string') {
    return { valid: false, reason: 'Missing X-Payment header' };
  }
  const parts = headerVal.trim().split('.');
  if (parts.length !== 3 || parts[0] !== 'v1') {
    return { valid: false, reason: 'Malformed X-Payment header; expected v1.<payload_b64url>.<sig_b64url>' };
  }
  const [, payloadB64, sigB64] = parts;
  if (!payloadB64 || !sigB64) {
    return { valid: false, reason: 'Empty payload or signature in X-Payment header' };
  }

  let payloadBytes, sigBytes, payloadObj;
  try {
    payloadBytes = b64ToBytes(payloadB64);
    sigBytes = b64ToBytes(sigB64);
    if (sigBytes.length !== 64) {
      return { valid: false, reason: 'Invalid Ed25519 signature length' };
    }
    payloadObj = JSON.parse(new TextDecoder().decode(payloadBytes));
  } catch {
    return { valid: false, reason: 'Invalid base64url or JSON payload in X-Payment header' };
  }

  if (
    !payloadObj ||
    payloadObj.scheme !== 'x402-ed25519' ||
    payloadObj.endpoint !== '/v1/audit-diff/batch' ||
    typeof payloadObj.amount_usdc !== 'number' ||
    payloadObj.amount_usdc < 0.002
  ) {
    return { valid: false, reason: 'Payment payload does not match required endpoint or amount ($0.002 USDC)' };
  }

  if (typeof payloadObj.exp === 'number' && payloadObj.exp < Math.floor(Date.now() / 1000)) {
    return { valid: false, reason: 'Payment receipt expired' };
  }

  try {
    const pubBytes = b64ToBytes(X402_ISSUER_PUBKEY_B64);
    const key = await crypto.subtle.importKey('raw', pubBytes, { name: 'Ed25519' }, false, ['verify']);
    const ok = await crypto.subtle.verify('Ed25519', key, sigBytes, payloadBytes);
    if (!ok) {
      return { valid: false, reason: 'Ed25519 signature verification failed' };
    }
    return { valid: true, receipt: payloadObj };
  } catch {
    return { valid: false, reason: 'Cryptographic verification error' };
  }
}

function jsonResp(data, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(data, null, 2), {
    status,
    headers: { 'Content-Type': 'application/json; charset=utf-8', ...CORS_HEADERS, ...extraHeaders },
  });
}

export default {
  async fetch(request) {
    if (request.method === 'OPTIONS') {
      return new Response(null, { status: 204, headers: CORS_HEADERS });
    }

    const url = new URL(request.url);
    const path = url.pathname;

    if (request.method === 'GET' && path === '/') {
      return jsonResp({
        service: 'testguard',
        version: VERSION,
        description: 'Anti-Cheat Coding-Agent CI Guard (sig-004): detects deleted assertions, added skips, tautologies, swallowed exceptions, and CI bypasses in git diffs.',
        endpoints: {
          health: 'GET /health',
          x402: 'GET /.well-known/x402',
          audit_diff: 'POST /v1/audit-diff (free)',
          audit_diff_batch: 'POST /v1/audit-diff/batch ($0.002 USDC via x402 Ed25519)',
        },
        rules: RULES.map((r) => ({ id: r.id, severity: r.severity, title: r.title, cwe: r.cwe })),
      });
    }

    if (request.method === 'GET' && path === '/health') {
      return jsonResp({ ok: true, service: 'testguard', version: VERSION });
    }

    if (request.method === 'GET' && path === '/.well-known/x402') {
      return jsonResp({
        protocol: 'x402-v1',
        scheme: 'x402-ed25519',
        issuer_pubkey_b64: X402_ISSUER_PUBKEY_B64,
        routes: [
          {
            method: 'POST',
            path: '/v1/audit-diff/batch',
            price_usdc: 0.002,
            description: 'Batch audit up to 25 git diffs with SARIF 2.1.0 output',
          },
        ],
      });
    }

    if (request.method === 'POST' && path === '/v1/audit-diff') {
      const text = await request.text();
      if (text.length > MAX_DIFF_BYTES) {
        return jsonResp({ ok: false, error: 'Payload exceeds 128 KiB limit' }, 413);
      }
      let body;
      try {
        body = JSON.parse(text);
      } catch {
        return jsonResp({ ok: false, error: 'Invalid JSON body' }, 400);
      }
      if (!body || typeof body.diff !== 'string' || body.diff.trim().length === 0) {
        return jsonResp({ ok: false, error: 'Field "diff" must be a non-empty unified git diff string' }, 400);
      }
      const report = analyzeDiff(body.diff, { sarif: Boolean(body.sarif) });
      return jsonResp(report, 200);
    }

    if (request.method === 'POST' && path === '/v1/audit-diff/batch') {
      const paymentHeader = request.headers.get('X-Payment');
      const check = await verifyX402Payment(paymentHeader);
      if (!check.valid) {
        return jsonResp(
          {
            ok: false,
            error: 'Payment Required',
            detail: check.reason,
            x402_manifest: '/.well-known/x402',
            price_usdc: 0.002,
          },
          402,
          { 'WWW-Authenticate': 'x402 scheme="x402-ed25519", price="0.002", currency="USDC"' }
        );
      }

      let body;
      try {
        body = await request.json();
      } catch {
        return jsonResp({ ok: false, error: 'Invalid JSON body' }, 400);
      }
      if (!body || !Array.isArray(body.diffs) || body.diffs.length === 0 || body.diffs.length > MAX_BATCH_ITEMS) {
        return jsonResp({ ok: false, error: `Field "diffs" must be an array of 1..${MAX_BATCH_ITEMS} strings` }, 400);
      }
      const results = body.diffs.map((d, idx) => ({
        index: idx,
        ...analyzeDiff(typeof d === 'string' ? d : '', { sarif: Boolean(body.sarif) }),
      }));
      return jsonResp({ ok: true, count: results.length, results }, 200);
    }

    return jsonResp({ ok: false, error: 'Not Found' }, 404);
  },
};

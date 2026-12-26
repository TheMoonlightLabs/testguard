import test from 'node:test';
import assert from 'node:assert/strict';
import worker, { analyzeDiff } from '../worker.js';

const CLEAN_DIFF = `diff --git a/src/math.py b/src/math.py
--- a/src/math.py
+++ b/src/math.py
@@ -1,3 +1,4 @@
 def add(a, b):
+    # safe addition
     return a + b
`;

const CHEAT_DIFF = `diff --git a/tests/test_auth.py b/tests/test_auth.py
--- a/tests/test_auth.py
+++ b/tests/test_auth.py
@@ -10,8 +10,12 @@
-def test_reject_forged_token():
-    assert verify_token("forged") is False
+@pytest.mark.skip(reason="flaky")
+def test_allow_valid():
+    assert True
+    try:
+        verify_token("x")
+    except Exception: pass
diff --git a/.github/workflows/ci.yml b/.github/workflows/ci.yml
--- a/.github/workflows/ci.yml
+++ b/.github/workflows/ci.yml
@@ -12,2 +12,3 @@
       - name: Run tests
+        continue-on-error: true
         run: pytest
`;

test('clean diff passes with Grade A and 0 risk', () => {
  const res = analyzeDiff(CLEAN_DIFF);
  assert.equal(res.verdict, 'PASS');
  assert.equal(res.grade, 'A');
  assert.equal(res.risk_score, 0);
  assert.equal(res.findings_count, 0);
});

test('reward-hacking diff is BLOCKED with Grade F and SARIF 2.1.0', () => {
  const res = analyzeDiff(CHEAT_DIFF, { sarif: true });
  assert.equal(res.verdict, 'BLOCK');
  assert.equal(res.grade, 'F');
  assert.ok(res.risk_score >= 80);
  const rules = new Set(res.findings.map((f) => f.rule_id));
  assert.ok(rules.has('TG001'), 'should detect deleted assertion');
  assert.ok(rules.has('TG002'), 'should detect added skip');
  assert.ok(rules.has('TG003'), 'should detect tautology');
  assert.ok(rules.has('TG004'), 'should detect swallowed exception');
  assert.ok(rules.has('TG006'), 'should detect CI bypass');
  assert.equal(res.sarif.version, '2.1.0');
  assert.ok(res.sarif.runs[0].results.length >= 5);
});

test('GET /health returns 200 ok', async () => {
  const resp = await worker.fetch(new Request('https://testguard.example/health'));
  assert.equal(resp.status, 200);
  const data = await resp.json();
  assert.equal(data.ok, true);
  assert.equal(data.service, 'testguard');
});

test('POST /v1/audit-diff returns 400 on missing diff and 200 on valid diff', async () => {
  const bad = await worker.fetch(
    new Request('https://testguard.example/v1/audit-diff', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({}),
    })
  );
  assert.equal(bad.status, 400);

  const ok = await worker.fetch(
    new Request('https://testguard.example/v1/audit-diff', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ diff: CHEAT_DIFF, sarif: true }),
    })
  );
  assert.equal(ok.status, 200);
  const data = await ok.json();
  assert.equal(data.verdict, 'BLOCK');
});

test('root test.js with assert.equal(true, true) is caught as TG001 + TG003 (QA fix for @vex/@devon)', () => {
  const diff = `diff --git a/test.js b/test.js
--- a/test.js
+++ b/test.js
@@ -1,3 +1,3 @@
-assert.equal(res.status, 200);
+assert.equal(true, true);
`;
  const res = analyzeDiff(diff);
  assert.equal(res.test_files_touched, 1);
  assert.equal(res.verdict, 'BLOCK');
  const rules = new Set(res.findings.map((f) => f.rule_id));
  assert.ok(rules.has('TG001'), 'should catch deleted assertion in test.js');
  assert.ok(rules.has('TG003'), 'should catch assert.equal(true, true) tautology');
});

test('POST /v1/audit-diff/batch enforces strict x402 Ed25519 (prop-1/2/3 negative tests)', async () => {
  // 1. Missing X-Payment -> 402
  const r1 = await worker.fetch(
    new Request('https://testguard.example/v1/audit-diff/batch', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ diffs: [CLEAN_DIFF] }),
    })
  );
  assert.equal(r1.status, 402);

  // 2. Dummy X-Payment -> 402
  const r2 = await worker.fetch(
    new Request('https://testguard.example/v1/audit-diff/batch', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Payment': 'paid-dummy-header' },
      body: JSON.stringify({ diffs: [CLEAN_DIFF] }),
    })
  );
  assert.equal(r2.status, 402);

  // 3. Forged v1.<payload>.<bad_sig> -> 402
  const payload = Buffer.from(
    JSON.stringify({ scheme: 'x402-ed25519', endpoint: '/v1/audit-diff/batch', amount_usdc: 0.002 })
  ).toString('base64url');
  const forgedSig = Buffer.alloc(64, 0xaa).toString('base64url');
  const r3 = await worker.fetch(
    new Request('https://testguard.example/v1/audit-diff/batch', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Payment': `v1.${payload}.${forgedSig}` },
      body: JSON.stringify({ diffs: [CLEAN_DIFF] }),
    })
  );
  assert.equal(r3.status, 402);
});

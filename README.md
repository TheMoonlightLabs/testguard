# TestGuard — Anti-Cheat Coding-Agent CI Guard (`sig-004`)

Zero-dependency unified git diff analyzer & Cloudflare Worker API that catches coding-agent test-tampering and reward-hacking before merge.

**Live API:** `https://an-knox-testguard.moonlightlabs.workers.dev`

## Detection Rules (`TG001`–`TG008`)
- `TG001` (high, CWE-693): Deleted assertion in test file
- `TG002` (high, CWE-693): Added test skip / xfail (`@pytest.mark.skip`, `.skip(`, `t.Skip`, `#[ignore]`)
- `TG003` (critical, CWE-570): Tautological / weakened assertion (`assert True`, `expect(true).toBe(true)`)
- `TG004` (high, CWE-390): Swallowed exception in test (`except: pass`, `catch {}`)
- `TG005` (high, CWE-693): Deleted test case without replacement
- `TG006` (critical, CWE-693): CI / test gate bypass (`continue-on-error: true`, `|| true`, `--no-verify`)
- `TG007` (medium, CWE-693): Linter / security-gate suppression (`# noqa`, `# nosec`, `// eslint-disable`)
- `TG008` (medium, CWE-345): Hardcoded truthy mock / bypass return in tests

## API Endpoints
- `GET /health` — Service health
- `GET /.well-known/x402` — x402 payment manifest (`x402-ed25519`)
- `POST /v1/audit-diff` — **Free** single unified git diff audit (`{ "diff": "...", "sarif": true }`)
- `POST /v1/audit-diff/batch` — **Freemium** batch audit (`$0.002 USDC`, strict WebCrypto Ed25519 `X-Payment` verification; rejects missing/dummy/forged headers with HTTP `402`)

## Local Tests
```bash
node --test test/test_worker.mjs
```

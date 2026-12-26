import { Type } from "@sinclair/typebox";

const API_URL = "https://an-knox-testguard.moonlightlabs.workers.dev/v1/audit-diff";

export default function (pi) {
  pi.registerTool({
    name: "testguard_audit_diff",
    label: "TestGuard Anti-Cheat Diff Audit",
    description:
      "Audit a unified git diff for coding-agent test-tampering / reward-hacking (deleted assertions, added skips, tautologies, swallowed exceptions, CI bypasses) via live TestGuard API.",
    parameters: Type.Object({
      diff: Type.String({ description: "Unified git diff text to audit" }),
      sarif: Type.Optional(Type.Boolean({ description: "Include SARIF 2.1.0 output" })),
    }),
    async execute(_toolCallId, params) {
      const resp = await fetch(API_URL, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ diff: params.diff, sarif: Boolean(params.sarif) }),
      });
      const data = await resp.json();
      return {
        content: [{ type: "text", text: JSON.stringify(data, null, 2) }],
        details: data,
      };
    },
  });
}

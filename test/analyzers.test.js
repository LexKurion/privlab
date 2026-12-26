import { test } from "node:test";
import assert from "node:assert/strict";
import { scanLeaks, analyzePostgresSql, inspectMcpPayload, signWebhook, verifyWebhook } from "../src/analyzers.js";

test("scanLeaks flags secrets and redacts output without leaking raw values", () => {
  const key = "sk-abcdefghijklmnopqrstuvwxyz1234";
  const r = scanLeaks(`OPENAI_API_KEY=${key}\nemail: test@example.com`);
  assert.ok(r.count >= 2);
  assert.equal(r.redacted.includes(key), false);
  assert.equal(JSON.stringify(r.findings).includes(key), false);
});

test("analyzePostgresSql catches unsafe locks and accepts CONCURRENTLY", () => {
  const bad = analyzePostgresSql("CREATE INDEX idx_a ON users (email);\nALTER TABLE t ALTER COLUMN c TYPE bigint;");
  assert.equal(bad.safe, false);
  assert.ok(bad.issues.length >= 2);
  const good = analyzePostgresSql("CREATE INDEX CONCURRENTLY idx_a ON users (email);");
  assert.equal(good.safe, true);
});

test("inspectMcpPayload estimates tokens and flags mutating tools", () => {
  const r = inspectMcpPayload(JSON.stringify({
    tools: [
      { name: "read_docs", description: "Read documentation" },
      { name: "delete_repo", description: "Delete repository" },
    ],
  }));
  assert.equal(r.toolCount, 2);
  assert.ok(r.totalTokens > 0);
  assert.deepEqual(r.destructiveWarnings, ["delete_repo"]);
});

test("signWebhook & verifyWebhook round-trip GitHub HMAC-SHA256", async () => {
  const payload = '{"ok":true}';
  const sig = await signWebhook({ payload, secret: "s3cr3t", format: "github" });
  assert.ok(sig.headerValue.startsWith("sha256="));
  const ok = await verifyWebhook({ payload, secret: "s3cr3t", signature: sig.headerValue, format: "github" });
  assert.equal(ok.valid, true);
  const bad = await verifyWebhook({ payload, secret: "wrong", signature: sig.headerValue, format: "github" });
  assert.equal(bad.valid, false);
});

test("signWebhook & verifyWebhook round-trip Stripe HMAC-SHA256", async () => {
  const payload = '{"event":"charge.succeeded"}';
  const sig = await signWebhook({ payload, secret: "whsec_123", format: "stripe", timestamp: 1700000000 });
  assert.ok(sig.headerValue.startsWith("t=1700000000,v1="));
  const ok = await verifyWebhook({ payload, secret: "whsec_123", signature: sig.headerValue, format: "stripe" });
  assert.equal(ok.valid, true);
});

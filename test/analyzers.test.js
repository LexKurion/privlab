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

test("redacted copy drops whole key blocks, fine-grained tokens, and quoted passwords", () => {
  const pem = "-----BEGIN PRIVATE KEY-----\nMIIFAKEKEYBODY0000\n-----END PRIVATE KEY-----";
  const pat = `github_pat_${"A".repeat(40)}`;
  const r = scanLeaks(`${pem}\n${pat}\nDB_PASSWORD="correct horse battery"\nkeep me`);
  for (const secret of ["MIIFAKE", "END PRIVATE", pat, "horse", "battery"]) assert.equal(r.redacted.includes(secret), false, secret);
  assert.ok(r.redacted.includes("keep me"));
  assert.deepEqual(r.findings.map(f => f.rule), ["private-key", "github-token", "env-secret-assignment"]);
  assert.equal(scanLeaks("-----BEGIN RSA PRIVATE KEY-----\nMIIFAKEKEYBODY0000").redacted.includes("MIIFAKE"), false);
});

test("ordinary text and placeholders stay clean", () => {
  const text = 'token count = 1200\nAPI_KEY=${API_KEY}\nTOKEN="${TOKEN}"\nPASSWORD=$DB_PASSWORD';
  assert.equal(scanLeaks(text).count, 0);
  const prose = "Look for -----BEGIN PRIVATE KEY----- in the logs.\nkeep me";
  assert.ok(scanLeaks(prose).redacted.includes("keep me"));
});

test("analyzePostgresSql reads statements that span lines", () => {
  const r = analyzePostgresSql("-- header; comment\nALTER TABLE invoices\n  ALTER COLUMN amount TYPE bigint;\n/* DROP TABLE no; */\nDROP\nTABLE x;");
  assert.deepEqual(r.issues.map(i => [i.line, i.title]), [[2, "ALTER COLUMN TYPE rewrites table"], [5, "DROP TABLE is destructive"]]);
  assert.equal(analyzePostgresSql("CREATE INDEX\n  CONCURRENTLY idx ON t (a);").safe, true);
  assert.equal(analyzePostgresSql("SELECT 'a--b'; DROP TABLE x;").issues.length, 1);
});

test("stays fast on large blank and dotted input", () => {
  for (const text of ["\n".repeat(200_000), "a.".repeat(100_000)]) {
    const start = performance.now();
    scanLeaks(text);
    analyzePostgresSql(text);
    assert.ok(performance.now() - start < 1500);
  }
});

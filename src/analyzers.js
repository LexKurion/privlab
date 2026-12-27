// Shared 100% client-side analyzers (zero network requests, works in browsers & Node 22+).

const LEAK_RULES = [
  { name: "private-key", severity: "critical", rx: /-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----(?:[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----|(?=(?:\\[rn]|\s)*(?:(?:Proc-Type|Version|Comment):|[A-Za-z0-9+\/=]{16}))[\s\S]*)?/g },
  { name: "aws-access-key", severity: "critical", rx: /\bAKIA[0-9A-Z]{16}\b/g },
  { name: "openai-style-key", severity: "critical", rx: /\bsk-[A-Za-z0-9_-]{18,}\b/g },
  { name: "github-token", severity: "critical", rx: /\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{30,})\b/g },
  { name: "google-api-key", severity: "high", rx: /\bAIza[0-9A-Za-z_-]{20,}\b/g },
  { name: "slack-token", severity: "high", rx: /\bxox[baprs]-[A-Za-z0-9-]{12,}\b/g },
  { name: "jwt-token", severity: "high", rx: /\beyJ[A-Za-z0-9_-]{12,}\.[A-Za-z0-9_-]{12,}\.[A-Za-z0-9_-]{8,}\b/g },
  { name: "env-secret-assignment", severity: "medium", rx: /\b[A-Z0-9_]*(SECRET|TOKEN|PASSWORD|API_KEY)\s*=\s*(?!["']?\$\{?[A-Za-z_])(?:"[^"\n]{6,}"|'[^'\n]{6,}'|["']?[^\s"']{6,}["']?)/gi },
  { name: "email-address", severity: "low", rx: /\b[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,}\b/g },
];

export function scanLeaks(text) {
  const findings = [];
  let redacted = text;
  const lines = text.split(/\r?\n/);
  for (let idx = 0; idx < lines.length; idx++) {
    const line = lines[idx];
    for (const rule of LEAK_RULES) {
      const rx = new RegExp(rule.rx.source, rule.rx.flags);
      for (const m of line.matchAll(rx)) {
        findings.push({
          line: idx + 1,
          column: (m.index ?? 0) + 1,
          rule: rule.name,
          severity: rule.severity,
          preview: "[REDACTED]",
        });
      }
    }
  }
  for (const rule of LEAK_RULES) {
    redacted = redacted.replace(new RegExp(rule.rx.source, rule.rx.flags), `[REDACTED:${rule.name}]`);
  }
  return { count: findings.length, findings, redacted };
}

// Splits on ";" outside quotes and comments, so a statement may span lines.
function sqlStatements(sql) {
  const code = sql.replace(/('[^']*'|"[^"]*")|--[^\n]*|\/\*[\s\S]*?\*\//g, (match, quoted) => quoted ?? match.replace(/[^\n]/g, " "));
  const statements = [];
  let line = 1;
  let seen = 0;
  for (const match of code.matchAll(/(?:'[^']*'|"[^"]*"|[^;'"]+|['"])+/g)) {
    const start = match.index + match[0].length - match[0].trimStart().length;
    line += code.slice(seen, start).split("\n").length - 1;
    seen = start;
    statements.push({ line, text: match[0].replace(/\s+/g, " ").trim() });
  }
  return statements;
}

export function analyzePostgresSql(sql) {
  const issues = [];
  const rules = [
    {
      rx: /\bCREATE\s+(?:UNIQUE\s+)?INDEX\b(?!.*\bCONCURRENTLY\b)/i,
      severity: "high",
      title: "CREATE INDEX without CONCURRENTLY",
      detail: "Blocks concurrent writes on the target table until the index build finishes.",
      fix: "Use CREATE INDEX CONCURRENTLY (outside an explicit transaction block).",
    },
    {
      rx: /\bALTER\s+TABLE\b.*\bADD\s+COLUMN\b.*\bNOT\s+NULL\b(?!.*\bDEFAULT\b)/i,
      severity: "high",
      title: "ADD COLUMN NOT NULL without DEFAULT",
      detail: "Fails on non-empty tables or forces heavy lock checks.",
      fix: "Add the column nullable, backfill in batches, then add NOT NULL via CHECK ... NOT VALID + VALIDATE.",
    },
    {
      rx: /\bALTER\s+TABLE\b.*\bALTER\s+COLUMN\b.*\bTYPE\b/i,
      severity: "critical",
      title: "ALTER COLUMN TYPE rewrites table",
      detail: "Takes an ACCESS EXCLUSIVE lock blocking reads and writes during table rewrite.",
      fix: "Expand-and-contract: add a new column, dual-write, backfill, swap reads, then drop old column.",
    },
    {
      rx: /\bALTER\s+TABLE\b.*\bSET\s+NOT\s+NULL\b/i,
      severity: "medium",
      title: "SET NOT NULL full table scan",
      detail: "Scans the table under ACCESS EXCLUSIVE unless backed by a validated CHECK constraint.",
      fix: "Add CHECK (col IS NOT NULL) NOT VALID, run VALIDATE CONSTRAINT, then SET NOT NULL.",
    },
    {
      rx: /\bDROP\s+TABLE\b/i,
      severity: "critical",
      title: "DROP TABLE is destructive",
      detail: "Immediately drops data and breaks active application queries referencing the table.",
      fix: "Stop reading/writing the table in code first and archive a snapshot before dropping.",
    },
    {
      rx: /\bTRUNCATE\b/i,
      severity: "critical",
      title: "TRUNCATE takes ACCESS EXCLUSIVE lock",
      detail: "Deletes all rows immediately and blocks all concurrent access.",
      fix: "Prefer batched DELETE or verify maintenance window isolation.",
    },
    {
      rx: /\bLOCK\s+TABLE\b/i,
      severity: "high",
      title: "Explicit LOCK TABLE",
      detail: "Manual table locking risks production pile-ups and timeouts.",
      fix: "Set lock_timeout and remove explicit broad locks where possible.",
    },
  ];

  for (const { line, text } of sqlStatements(sql)) {
    for (const rule of rules) {
      if (rule.rx.test(text)) {
        issues.push({ line, severity: rule.severity, title: rule.title, detail: rule.detail, fix: rule.fix });
      }
    }
  }
  const score = Math.min(100, issues.reduce((s, x) => s + (x.severity === "critical" ? 35 : x.severity === "high" ? 25 : 15), 0));
  return { safe: issues.length === 0, riskScore: score, issues };
}

const MUTATING_TOOL_RE = /(delete|drop|remove|destroy|write|update|insert|exec|run_cmd|shell|send|transfer|refund|truncate|chmod|rm_)/i;

export function inspectMcpPayload(jsonText) {
  const parsed = JSON.parse(jsonText);
  const tools = Array.isArray(parsed?.result?.tools)
    ? parsed.result.tools
    : Array.isArray(parsed?.tools)
      ? parsed.tools
      : Array.isArray(parsed)
        ? parsed
        : [];
  const toolStats = tools.map(t => {
    const tokens = Math.max(1, Math.ceil(JSON.stringify(t).length / 4));
    const name = String(t?.name ?? "unnamed");
    const readOnlyHint = t?.annotations?.readOnlyHint === true;
    const destructiveWarning = MUTATING_TOOL_RE.test(name) && !readOnlyHint;
    return { name, tokens, readOnlyHint, destructiveWarning };
  }).sort((a, b) => b.tokens - a.tokens);

  const totalTokens = toolStats.reduce((sum, t) => sum + t.tokens, 0) || Math.max(1, Math.ceil(jsonText.length / 4));
  const leakCheck = scanLeaks(jsonText);
  return {
    toolCount: toolStats.length,
    totalTokens,
    tools: toolStats,
    destructiveWarnings: toolStats.filter(t => t.destructiveWarning).map(t => t.name),
    secretFindings: leakCheck.count,
  };
}

async function hmacSha256Hex(secret, message) {
  const enc = new TextEncoder();
  const key = await globalThis.crypto.subtle.importKey(
    "raw",
    enc.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const sig = await globalThis.crypto.subtle.sign("HMAC", key, enc.encode(message));
  return [...new Uint8Array(sig)].map(b => b.toString(16).padStart(2, "0")).join("");
}

function timingSafeEqualHex(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

export async function signWebhook({ payload, secret, format = "github", timestamp = Math.floor(Date.now() / 1000) }) {
  if (format === "stripe") {
    const hex = await hmacSha256Hex(secret, `${timestamp}.${payload}`);
    return { headerName: "Stripe-Signature", headerValue: `t=${timestamp},v1=${hex}`, hex };
  }
  const hex = await hmacSha256Hex(secret, payload);
  return {
    headerName: format === "github" ? "X-Hub-Signature-256" : "X-Signature-256",
    headerValue: format === "github" ? `sha256=${hex}` : hex,
    hex,
  };
}

export async function verifyWebhook({ payload, secret, signature, format = "github" }) {
  const clean = signature.trim();
  if (format === "stripe") {
    const parts = Object.fromEntries(clean.split(",").map(kv => kv.split("=", 2)));
    if (!parts.t || !parts.v1) return { valid: false, reason: "Expected Stripe format: t=<unix>,v1=<hex>" };
    const expected = await hmacSha256Hex(secret, `${parts.t}.${payload}`);
    const valid = timingSafeEqualHex(expected.toLowerCase(), parts.v1.toLowerCase());
    return { valid, expected: `t=${parts.t},v1=${expected}` };
  }
  const provided = clean.startsWith("sha256=") ? clean.slice(7) : clean;
  const expected = await hmacSha256Hex(secret, payload);
  const valid = timingSafeEqualHex(expected.toLowerCase(), provided.toLowerCase());
  return { valid, expected: format === "github" ? `sha256=${expected}` : expected };
}

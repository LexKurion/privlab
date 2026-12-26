import { scanLeaks, analyzePostgresSql, inspectMcpPayload, signWebhook, verifyWebhook } from "./src/analyzers.js";

const panel = document.getElementById("panel");
const tabs = document.getElementById("tabs");
let current = "leaks";

const SAMPLES = {
  leaks: "OPENAI_API_KEY=sk-examplekey1234567890abcd\nContact: founder@example.com\nAWS: AKIAIOSFODNN7EXAMPLE",
  sql: "CREATE INDEX idx_users_email ON users (email);\nALTER TABLE invoices ALTER COLUMN amount TYPE bigint;",
  mcp: JSON.stringify({ tools: [{ name: "db_select", description: "Read rows" }, { name: "delete_file", description: "Remove file from disk" }] }, null, 2),
};

function esc(s) { return String(s).replace(/[&<>"]/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c])); }

function render() {
  if (current === "leaks") {
    panel.innerHTML = `<div class="card"><h2>Prompt &amp; Log Leak Scanner</h2><textarea id="in" placeholder="Paste prompt, .env, or transcript…">${SAMPLES.leaks}</textarea><div class="row"><button class="btn" id="run">Scan locally</button></div><div id="out"></div></div>`;
    document.getElementById("run").onclick = () => {
      const r = scanLeaks(document.getElementById("in").value);
      document.getElementById("out").innerHTML = `<p class="${r.count ? "bad" : "ok"}">${r.count} finding(s) detected — zero bytes left your browser.</p><pre>${esc(JSON.stringify(r.findings, null, 2))}</pre><h3>Redacted copy</h3><pre>${esc(r.redacted)}</pre>`;
    };
  } else if (current === "sql") {
    panel.innerHTML = `<div class="card"><h2>PostgreSQL Migration Lock Analyzer</h2><textarea id="in">${SAMPLES.sql}</textarea><div class="row"><button class="btn" id="run">Analyze SQL</button></div><div id="out"></div></div>`;
    document.getElementById("run").onclick = () => {
      const r = analyzePostgresSql(document.getElementById("in").value);
      document.getElementById("out").innerHTML = `<p class="${r.safe ? "ok" : "bad"}">Risk score: ${r.riskScore}/100 · ${r.issues.length} issue(s)</p><pre>${esc(JSON.stringify(r.issues, null, 2))}</pre>`;
    };
  } else if (current === "mcp") {
    panel.innerHTML = `<div class="card"><h2>MCP Token &amp; Policy Inspector</h2><textarea id="in">${SAMPLES.mcp}</textarea><div class="row"><button class="btn" id="run">Inspect payload</button></div><div id="out"></div></div>`;
    document.getElementById("run").onclick = () => {
      try {
        const r = inspectMcpPayload(document.getElementById("in").value);
        document.getElementById("out").innerHTML = `<p class="ok">${r.toolCount} tool(s) · ~${r.totalTokens} tokens</p><pre>${esc(JSON.stringify(r, null, 2))}</pre>`;
      } catch (e) {
        document.getElementById("out").innerHTML = `<p class="bad">Invalid JSON: ${esc(e.message)}</p>`;
      }
    };
  } else {
    panel.innerHTML = `<div class="card"><h2>Webhook HMAC-SHA256 Signer &amp; Verifier</h2><select id="fmt"><option value="github">GitHub (sha256=...)</option><option value="stripe">Stripe (t=...,v1=...)</option><option value="raw">Raw Hex</option></select><input id="sec" value="whsec_demo_secret" placeholder="Signing secret" /><textarea id="in">{"event":"invoice.paid","id":"inv_123"}</textarea><input id="sig" placeholder="Signature header to verify (auto-filled when you click Sign)" /><div class="row"><button class="btn" id="sign">Sign locally</button><button class="btn alt" id="verify">Verify</button></div><div id="out"></div></div>`;
    document.getElementById("sign").onclick = async () => {
      const r = await signWebhook({ payload: document.getElementById("in").value, secret: document.getElementById("sec").value, format: document.getElementById("fmt").value });
      document.getElementById("sig").value = r.headerValue;
      document.getElementById("out").innerHTML = `<p class="ok">${r.headerName}:</p><pre>${esc(r.headerValue)}</pre>`;
    };
    document.getElementById("verify").onclick = async () => {
      const r = await verifyWebhook({ payload: document.getElementById("in").value, secret: document.getElementById("sec").value, signature: document.getElementById("sig").value, format: document.getElementById("fmt").value });
      document.getElementById("out").innerHTML = `<p class="${r.valid ? "ok" : "bad"}">${r.valid ? "VALID signature (constant-time match)" : "INVALID signature"}</p>`;
    };
  }
}

tabs.addEventListener("click", e => {
  const btn = e.target.closest("button[data-tab]");
  if (!btn) return;
  current = btn.dataset.tab;
  for (const b of tabs.querySelectorAll("button")) b.classList.toggle("active", b === btn);
  render();
});
render();

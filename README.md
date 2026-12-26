<p align="center">
  <img src="https://raw.githubusercontent.com/LexKurion/.github/main/assets/icons/privlab.svg" width="76" height="76" alt="PrivLab icon" />
</p>

<h1 align="center">PrivLab</h1>

<p align="center">100% client-side, zero-server DevTools workbench — run security, SQL, MCP & webhook checks with zero network requests.</p>

<p align="center">
  <a href="https://github.com/LexKurion/privlab/actions/workflows/ci.yml"><img src="https://github.com/LexKurion/privlab/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href="https://www.npmjs.com/package/@lexkurion/privlab"><img src="https://img.shields.io/npm/v/@lexkurion/privlab?style=flat-square&color=0ea5e9" alt="npm" /></a>
  <a href="./LICENSE"><img src="https://img.shields.io/badge/License-MIT-10b981?style=flat-square" alt="MIT License" /></a>
  <img src="https://img.shields.io/badge/Node-%3E%3D22.18-1d4ed8?style=flat-square&logo=node.js&logoColor=white" alt="Node >=22.18" />
  <img src="https://img.shields.io/badge/Dependencies-0%20runtime-0f172a?style=flat-square" alt="Zero Dependencies" />
  <a href="https://lexkurion.com/lab.html"><img src="https://img.shields.io/badge/Live-lexkurion.com%2Flab-6d28d9?style=flat-square" alt="Live Demo" /></a>
  <a href="https://github.com/sponsors/lexkurion"><img src="https://img.shields.io/badge/Sponsor-LexKurion-ea4aaa?style=flat-square&logo=githubsponsors&logoColor=white" alt="Sponsor LexKurion" /></a>
</p>

---

<p align="center">
  <img src="./assets/demo.svg" width="820" alt="PrivLab 8 zero-server browser DevTools" />
</p>

### 8 Live Zero-Server Tools on `lexkurion.com`

- [Prompt Leak Scanner](https://www.lexkurion.com/prompt-leak-scanner.html)
- [Postgres Lock Analyzer](https://www.lexkurion.com/postgres-lock-analyzer.html)
- [MCP Token Inspector](https://www.lexkurion.com/mcp-token-inspector.html)
- [Webhook HMAC Verifier](https://www.lexkurion.com/webhook-hmac-verifier.html)
- [MCP Config Converter](https://www.lexkurion.com/mcp-config-converter.html)
- [JWT Inspector](https://www.lexkurion.com/jwt-inspector.html)
- [.env Redactor & Diff](https://www.lexkurion.com/env-redactor-diff.html)
- [LLM & MCP Cost Calculator](https://www.lexkurion.com/llm-token-cost-calculator.html)

### Run instantly with `npx`

```bash
npx -y @lexkurion/privlab --port 4173
```

**Live right now in your browser:** **[lexkurion.com/lab.html](https://lexkurion.com/lab.html)**

## Included Tools

1. **Prompt & Log Leak Scanner** — Detects API keys, private keys, JWTs, `.env` secret assignments & emails; outputs redacted copies without sending bytes anywhere.
2. **PostgreSQL Migration Lock Analyzer** — Flags `CREATE INDEX` without `CONCURRENTLY`, `ALTER COLUMN TYPE`, `SET NOT NULL`, `DROP TABLE`, and `TRUNCATE` with safe zero-downtime rewrites.
3. **MCP Token & Policy Inspector** — Estimates exact startup token cost per MCP tool and flags destructive tool names missing `readOnlyHint: true`.
4. **Webhook HMAC-SHA256 Signer & Verifier** — Uses the native Web Crypto API (`crypto.subtle`) for GitHub (`sha256=...`), Stripe (`t=...,v1=...`), and raw hex signatures.

## Run Locally

```bash
node bin/privlab.js --port 4173
# Open http://127.0.0.1:4173
```

## Run Tests

```bash
npm test
```

---

## Part of the LexKurion Open-Source Suite

Built by **[LexKurion Technology](https://lexkurion.com)** — zero-dependency, MIT-licensed production infrastructure.

- Browse all 18 tools: **[github.com/LexKurion](https://github.com/LexKurion)** · **[lexkurion.com/open-source.html](https://lexkurion.com/open-source.html)**
- Live zero-server workbench: **[lexkurion.com/lab.html](https://lexkurion.com/lab.html)**
- Back ongoing maintenance: **[GitHub Sponsors](https://github.com/sponsors/lexkurion)**

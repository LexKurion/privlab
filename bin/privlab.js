#!/usr/bin/env node
import { createServer } from "node:http";
import { readFileSync } from "node:fs";
import { dirname, extname, join } from "node:path";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const portArg = process.argv.indexOf("--port");
const port = portArg !== -1 ? Number(process.argv[portArg + 1]) : 4173;
const mime = { ".html": "text/html; charset=utf-8", ".js": "text/javascript; charset=utf-8", ".css": "text/css; charset=utf-8", ".svg": "image/svg+xml" };

createServer((req, res) => {
  const path = (req.url || "/").split("?")[0];
  const file = path === "/" ? "index.html" : path.replace(/^\/+/, "");
  if (file.includes("..")) { res.writeHead(400); res.end("Bad path"); return; }
  try {
    const body = readFileSync(join(root, file));
    res.writeHead(200, { "content-type": mime[extname(file)] || "application/octet-stream" });
    res.end(body);
  } catch {
    res.writeHead(404); res.end("Not found");
  }
}).listen(port, "127.0.0.1", () => {
  process.stdout.write(`PrivLab running 100% locally at http://127.0.0.1:${port}\n`);
});

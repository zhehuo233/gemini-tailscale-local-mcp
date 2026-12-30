import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawn } from "node:child_process";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const TEST_PORT = 18798;
const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "gemini-mcp-smoke-"));
const tmpWorkspace = path.join(tmpDir, "workspace");
const tmpConfig = path.join(tmpDir, "config.json");

fs.mkdirSync(tmpWorkspace, { recursive: true });
fs.writeFileSync(
  tmpConfig,
  JSON.stringify(
    {
      host: "127.0.0.1",
      port: TEST_PORT,
      secretPathToken: "",
      allowedRoots: [tmpWorkspace],
      allowRunCommand: true,
    },
    null,
    2
  ),
  "utf8"
);

const child = spawn(process.execPath, ["server.mjs"], {
  cwd: __dirname,
  env: { ...process.env, MCP_PORT: String(TEST_PORT), MCP_CONFIG_PATH: tmpConfig },
  stdio: ["ignore", "pipe", "pipe"],
});

let startupErr = "";
child.stderr.on("data", (d) => {
  startupErr += d.toString();
});

async function waitHealth() {
  for (let i = 0; i < 30; i++) {
    try {
      const r = await fetch(`http://127.0.0.1:${TEST_PORT}/health`);
      if (r.ok) return await r.json();
    } catch {}
    await new Promise((r) => setTimeout(r, 150));
  }
  throw new Error(`Server failed to start: ${startupErr}`);
}

async function rpc(url, body) {
  const res = await fetch(url, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Accept: "application/json, text/event-stream",
    },
    body: JSON.stringify(body),
  });
  const text = await res.text();
  return { status: res.status, json: text ? JSON.parse(text) : null };
}

try {
  const health = await waitHealth();
  assert.equal(health.ok, true);

  const cfg = JSON.parse(fs.readFileSync(tmpConfig, "utf8"));
  assert.ok(cfg.secretPathToken && cfg.secretPathToken.length === 64, "Auto-generated 64-hex token expected");

  const baseUrl = `http://127.0.0.1:${TEST_PORT}`;
  const validUrl = `${baseUrl}/mcp/${cfg.secretPathToken}`;

  // 1. Auth checks
  const unauth1 = await rpc(`${baseUrl}/mcp`, { jsonrpc: "2.0", id: 1, method: "tools/list" });
  assert.equal(unauth1.status, 404, "Plain /mcp must be rejected");
  const unauth2 = await rpc(`${baseUrl}/mcp/wrong-token`, { jsonrpc: "2.0", id: 1, method: "tools/list" });
  assert.equal(unauth2.status, 404, "Wrong token must be rejected");

  // 2. GET must return 405 per stateless Streamable HTTP spec
  const getRes = await fetch(validUrl, { method: "GET" });
  assert.equal(getRes.status, 405);

  // 3. MCP initialize + notifications/initialized + tools/list
  const initRes = await rpc(validUrl, {
    jsonrpc: "2.0",
    id: 1,
    method: "initialize",
    params: {
      protocolVersion: "2025-03-26",
      capabilities: {},
      clientInfo: { name: "smoke-test", version: "1.0.0" },
    },
  });
  assert.equal(initRes.status, 200);
  assert.equal(initRes.json.result.protocolVersion, "2025-03-26");

  const notifRes = await rpc(validUrl, { jsonrpc: "2.0", method: "notifications/initialized" });
  assert.equal(notifRes.status, 202);

  const toolsRes = await rpc(validUrl, { jsonrpc: "2.0", id: 2, method: "tools/list" });
  assert.equal(toolsRes.status, 200);
  const toolNames = toolsRes.json.result.tools.map((t) => t.name);
  assert.equal(toolNames.length, 10);

  // 4. Functional file lifecycle
  const probeRel = "hello.txt";
  const wRes = await rpc(validUrl, {
    jsonrpc: "2.0",
    id: 3,
    method: "tools/call",
    params: { name: "write_file", arguments: { path: probeRel, content: "hello\nworld\n" } },
  });
  assert.equal(wRes.json.result.isError, false);

  const eRes = await rpc(validUrl, {
    jsonrpc: "2.0",
    id: 4,
    method: "tools/call",
    params: { name: "edit_file", arguments: { path: probeRel, old_text: "world", new_text: "gemini" } },
  });
  assert.equal(eRes.json.result.isError, false);

  const rRes = await rpc(validUrl, {
    jsonrpc: "2.0",
    id: 5,
    method: "tools/call",
    params: { name: "read_file", arguments: { path: probeRel } },
  });
  assert.equal(rRes.json.result.isError, false);
  assert.match(rRes.json.result.content[0].text, /2: gemini/);

  const dRes = await rpc(validUrl, {
    jsonrpc: "2.0",
    id: 6,
    method: "tools/call",
    params: { name: "delete_file", arguments: { path: probeRel } },
  });
  assert.equal(dRes.json.result.isError, false);

  // 5. Controlled run_command
  const cmdOk = await rpc(validUrl, {
    jsonrpc: "2.0",
    id: 7,
    method: "tools/call",
    params: { name: "run_command", arguments: { command: "node -v" } },
  });
  assert.equal(cmdOk.json.result.isError, false);
  assert.match(cmdOk.json.result.content[0].text, /exitCode: 0/);

  // 6. Security boundary checks
  const secTraversal = await rpc(validUrl, {
    jsonrpc: "2.0",
    id: 8,
    method: "tools/call",
    params: { name: "read_file", arguments: { path: "../config.json" } },
  });
  assert.equal(secTraversal.json.result.isError, true, "Path traversal must fail");

  const secEnv = await rpc(validUrl, {
    jsonrpc: "2.0",
    id: 9,
    method: "tools/call",
    params: { name: "write_file", arguments: { path: ".env", content: "SECRET=1" } },
  });
  assert.equal(secEnv.json.result.isError, true, ".env write must fail");

  const secDangerousCmd = await rpc(validUrl, {
    jsonrpc: "2.0",
    id: 10,
    method: "tools/call",
    params: { name: "run_command", arguments: { command: "shutdown /s /t 0" } },
  });
  assert.equal(secDangerousCmd.json.result.isError, true, "Dangerous command must be blocked");

  console.log(`ALL SMOKE & SECURITY TESTS PASSED (${toolNames.length} tools verified)`);
} finally {
  child.kill();
  fs.rmSync(tmpDir, { recursive: true, force: true });
}

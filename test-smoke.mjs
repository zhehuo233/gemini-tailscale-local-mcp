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
  assert.ok(initRes.json.result.capabilities.resources, "resources capability must be declared");

  const notifRes = await rpc(validUrl, { jsonrpc: "2.0", method: "notifications/initialized" });
  assert.equal(notifRes.status, 202);

  const toolsRes = await rpc(validUrl, { jsonrpc: "2.0", id: 2, method: "tools/list" });
  assert.equal(toolsRes.status, 200);
  const toolsList = toolsRes.json.result.tools;
  const toolNames = toolsList.map((t) => t.name);
  assert.equal(toolNames.length, 12);
  assert.ok(toolNames.includes("read_image"), "read_image tool must be registered");
  const readImageTool = toolsList.find((t) => t.name === "read_image");
  assert.equal(readImageTool._meta?.ui?.resourceUri, "ui://gemini-local-mcp/image-viewer.html");
  const getImageTool = toolsList.find((t) => t.name === "get_image_data");
  assert.deepEqual(getImageTool?._meta?.ui?.visibility, ["app"]);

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

  // 4b. read_image returns inline MCP image content
  const PNG_1X1_B64 =
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8DwHwAFBQIAX8jx0gAAAABJRU5ErkJggg==";
  fs.writeFileSync(path.join(tmpWorkspace, "dot.png"), Buffer.from(PNG_1X1_B64, "base64"));
  const imgRes = await rpc(validUrl, {
    jsonrpc: "2.0",
    id: 51,
    method: "tools/call",
    params: { name: "read_image", arguments: { path: "dot.png" } },
  });
  assert.equal(imgRes.json.result.isError, false);
  const imgBlock = imgRes.json.result.content.find((c) => c.type === "image");
  assert.ok(imgBlock, "image content block expected");
  assert.equal(imgBlock.mimeType, "image/png");
  assert.equal(imgBlock.data, PNG_1X1_B64, "native PNG must be returned byte-for-byte");

  const sc = imgRes.json.result.structuredContent;
  assert.ok(sc, "structuredContent expected for read_image");
  assert.equal(sc.imageId.length, 32, "imageId must be 32 base64url chars");
  assert.equal(sc.width, 1);
  assert.equal(sc.height, 1);
  assert.match(sc.previewUrl, /^http:\/\/127\.0\.0\.1:18798\/img\/[A-Za-z0-9_-]{32}\.png$/);

  const previewRes = await fetch(sc.previewUrl);
  assert.equal(previewRes.status, 200, "preview URL must serve the cached image");
  assert.equal(previewRes.headers.get("content-type"), "image/png");
  const previewBuf = Buffer.from(await previewRes.arrayBuffer());
  assert.equal(previewBuf.toString("base64"), PNG_1X1_B64);

  const badPreviewRes = await fetch(`${baseUrl}/img/${"A".repeat(32)}`);
  assert.equal(badPreviewRes.status, 404, "unknown preview ID must return 404");

  const getImgRes = await rpc(validUrl, {
    jsonrpc: "2.0",
    id: 511,
    method: "tools/call",
    params: { name: "get_image_data", arguments: { image_id: sc.imageId } },
  });
  assert.equal(getImgRes.json.result.isError, false);
  assert.equal(getImgRes.json.result.structuredContent.data, PNG_1X1_B64);

  const resList = await rpc(validUrl, { jsonrpc: "2.0", id: 512, method: "resources/list" });
  assert.ok(
    resList.json.result.resources.some((r) => r.uri === "ui://gemini-local-mcp/image-viewer.html"),
    "resources/list must include image viewer URI"
  );

  const resRead = await rpc(validUrl, {
    jsonrpc: "2.0",
    id: 513,
    method: "resources/read",
    params: { uri: "ui://gemini-local-mcp/image-viewer.html" },
  });
  assert.equal(resRead.json.result.contents[0].mimeType, "text/html;profile=mcp-app");
  assert.match(resRead.json.result.contents[0].text, /ui\/initialize/);

  const resMissing = await rpc(validUrl, {
    jsonrpc: "2.0",
    id: 514,
    method: "resources/read",
    params: { uri: "ui://gemini-local-mcp/does-not-exist.html" },
  });
  assert.ok(resMissing.json.error, "unknown resource URI must return JSON-RPC error");

  const binTextRes = await rpc(validUrl, {
    jsonrpc: "2.0",
    id: 52,
    method: "tools/call",
    params: { name: "read_file", arguments: { path: "dot.png" } },
  });
  assert.equal(binTextRes.json.result.isError, true);
  assert.match(binTextRes.json.result.content[0].text, /read_image/);

  fs.writeFileSync(path.join(tmpWorkspace, "fake.png"), "not really an image");
  const fakeRes = await rpc(validUrl, {
    jsonrpc: "2.0",
    id: 53,
    method: "tools/call",
    params: { name: "read_image", arguments: { path: "fake.png" } },
  });
  assert.equal(fakeRes.json.result.isError, true, "Non-image must be rejected");

  if (process.platform === "win32" || process.platform === "darwin") {
    // 2x2 24-bit BMP -> should be transcoded to PNG
    const bmp = Buffer.alloc(54 + 16);
    bmp.write("BM", 0, "latin1");
    bmp.writeUInt32LE(bmp.length, 2);
    bmp.writeUInt32LE(54, 10);
    bmp.writeUInt32LE(40, 14);
    bmp.writeInt32LE(2, 18);
    bmp.writeInt32LE(2, 22);
    bmp.writeUInt16LE(1, 26);
    bmp.writeUInt16LE(24, 28);
    bmp.writeUInt32LE(16, 34);
    for (let i = 54; i < bmp.length; i++) bmp[i] = 0x80;
    fs.writeFileSync(path.join(tmpWorkspace, "tiny.bmp"), bmp);
    const bmpRes = await rpc(validUrl, {
      jsonrpc: "2.0",
      id: 54,
      method: "tools/call",
      params: { name: "read_image", arguments: { path: "tiny.bmp" } },
    });
    assert.equal(bmpRes.json.result.isError, false, JSON.stringify(bmpRes.json.result.content));
    const bmpBlock = bmpRes.json.result.content.find((c) => c.type === "image");
    assert.equal(bmpBlock.mimeType, "image/png", "BMP should be re-encoded to PNG");
    assert.equal(Buffer.from(bmpBlock.data, "base64").subarray(1, 4).toString("latin1"), "PNG");
  }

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

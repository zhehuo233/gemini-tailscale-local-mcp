import http from "node:http";
import fs from "node:fs/promises";
import fsSync from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { spawn } from "node:child_process";
import { fileURLToPath } from "node:url";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const CONFIG_PATH = process.env.MCP_CONFIG_PATH
  ? path.resolve(process.env.MCP_CONFIG_PATH)
  : path.join(__dirname, "config.json");
const AUDIT_LOG_PATH = path.join(path.dirname(CONFIG_PATH), "audit.log");
const MAX_BODY_BYTES = 2 * 1024 * 1024; // 2 MB
const MAX_READ_BYTES = 64 * 1024;
const MAX_READ_LINES = 500;
const MAX_CMD_OUTPUT_BYTES = 32 * 1024;
const SUPPORTED_PROTOCOL_VERSIONS = new Set([
  "2025-06-18",
  "2025-03-26",
  "2024-11-05",
]);

const DEFAULT_CONFIG = {
  host: "127.0.0.1",
  port: 18787,
  secretPathToken: "",
  allowedRoots: ["./workspace"],
  allowRunCommand: true,
  commandTimeoutSec: 30,
  maxCommandTimeoutSec: 120,
  blockedFileNames: [
    ".env",
    "credentials.json",
    "secrets.json",
    "id_rsa",
    "id_ed25519",
  ],
  blockedExtensions: [".pem", ".key", ".p12", ".pfx"],
  ignoredDirs: [
    ".git",
    "node_modules",
    ".next",
    ".nuxt",
    "dist",
    "build",
    "__pycache__",
    ".venv",
    "venv",
    "target",
  ],
};

// Patterns blocked in run_command to reduce accidental system damage or credential theft
const DANGEROUS_COMMAND_PATTERNS = [
  /\bformat(?:\.com)?\s+[a-z]:/i,
  /\bdiskpart\b/i,
  /\bbcdedit\b/i,
  /\bvssadmin\b/i,
  /\bshutdown\b/i,
  /\brestart-computer\b/i,
  /\bstop-computer\b/i,
  /\breg\s+(?:delete|add)\b/i,
  /\bcipher\s+\/w/i,
  /\brm\s+-[a-z]*r[a-z]*f[a-z]*\s+(?:\/|~|\$home|c:\\)/i,
  /\b(?:del|erase|rmdir|rd)\s+.*(?:c:\\|windows\\|system32)/i,
  /\bremove-item\b.*(?:c:\\|windows\\|system32|\$env:userprofile)/i,
  /\b(?:invoke-expression|iex)\s*\(/i,
  /powershell(?:\.exe)?\s+.*-(?:e|en|enc|encodedcommand)\b/i,
  /(?:[\\/]|~)\.(?:ssh|aws|gnupg)\b/i,
  /AppData[\\/]Local[\\/]Google[\\/](?:Chrome|Gemini)[\\/]/i,
];

function resolveRootPath(rawRoot) {
  return path.isAbsolute(rawRoot)
    ? path.resolve(rawRoot)
    : path.resolve(path.dirname(CONFIG_PATH), rawRoot);
}

function loadOrInitConfig() {
  let cfg = { ...DEFAULT_CONFIG };
  let dirty = false;
  if (fsSync.existsSync(CONFIG_PATH)) {
    const raw = fsSync.readFileSync(CONFIG_PATH, "utf8");
    const parsed = JSON.parse(raw);
    cfg = { ...cfg, ...parsed };
  } else {
    dirty = true;
  }
  if (!cfg.secretPathToken || typeof cfg.secretPathToken !== "string" || cfg.secretPathToken.length < 32) {
    cfg.secretPathToken = crypto.randomBytes(32).toString("hex");
    dirty = true;
  }
  if (!Array.isArray(cfg.allowedRoots) || cfg.allowedRoots.length === 0) {
    throw new Error("config.json must specify at least one allowedRoots directory.");
  }
  cfg.allowedRoots = cfg.allowedRoots.map((r) => resolveRootPath(r));
  for (const root of cfg.allowedRoots) {
    if (!fsSync.existsSync(root)) {
      fsSync.mkdirSync(root, { recursive: true });
    }
  }
  if (dirty) {
    fsSync.writeFileSync(CONFIG_PATH, JSON.stringify(cfg, null, 2) + "\n", "utf8");
  }
  return cfg;
}

const config = loadOrInitConfig();
const RESOLVED_ROOTS = config.allowedRoots.map((r) => fsSync.realpathSync(r));
const IGNORED_DIRS = new Set((config.ignoredDirs || []).map((d) => d.toLowerCase()));
const BLOCKED_FILES = new Set((config.blockedFileNames || []).map((f) => f.toLowerCase()));
const BLOCKED_EXTS = new Set((config.blockedExtensions || []).map((e) => e.toLowerCase()));

function normForCompare(p) {
  const resolved = path.resolve(p);
  return process.platform === "win32" ? resolved.toLowerCase() : resolved;
}

function isInsideRoot(targetPath, rootPath) {
  const t = normForCompare(targetPath);
  const r = normForCompare(rootPath);
  if (t === r) return true;
  const prefix = r.endsWith(path.sep) ? r : r + path.sep;
  return t.startsWith(prefix);
}

function assertAllowedPathSync(inputPath, { allowRootItself = true, checkBlockedFile = true } = {}) {
  if (!inputPath || typeof inputPath !== "string") {
    throw new Error("Path must be a non-empty string.");
  }
  const candidate = path.isAbsolute(inputPath)
    ? path.resolve(inputPath)
    : path.resolve(RESOLVED_ROOTS[0], inputPath);

  // Resolve realpath on the target or nearest existing ancestor to block symlink escapes
  let probe = candidate;
  const trailingParts = [];
  while (!fsSync.existsSync(probe)) {
    const parent = path.dirname(probe);
    if (parent === probe) break;
    trailingParts.unshift(path.basename(probe));
    probe = parent;
  }
  const realBase = fsSync.existsSync(probe) ? fsSync.realpathSync(probe) : probe;
  const finalReal = trailingParts.length > 0 ? path.join(realBase, ...trailingParts) : realBase;

  const matchedRoot = RESOLVED_ROOTS.find((r) => isInsideRoot(finalReal, r));
  if (!matchedRoot) {
    throw new Error(
      `Access denied: path "${inputPath}" resolves outside allowed workspace roots (${RESOLVED_ROOTS.join(", ")}).`
    );
  }
  if (!allowRootItself && normForCompare(finalReal) === normForCompare(matchedRoot)) {
    throw new Error("Operation is not permitted on the workspace root directory itself.");
  }

  if (checkBlockedFile) {
    const base = path.basename(finalReal).toLowerCase();
    const ext = path.extname(finalReal).toLowerCase();
    if (
      BLOCKED_FILES.has(base) ||
      base.startsWith(".env.") ||
      BLOCKED_EXTS.has(ext) ||
      /[\\/]\.git[\\/]config$/i.test(finalReal)
    ) {
      throw new Error(`Access denied: "${path.basename(finalReal)}" is protected as a sensitive file.`);
    }
  }
  return finalReal;
}

function timingSafeTokenEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string") return false;
  const ba = Buffer.from(a, "utf8");
  const bb = Buffer.from(b, "utf8");
  if (ba.length !== bb.length) return false;
  return crypto.timingSafeEqual(ba, bb);
}

async function appendAudit(entry) {
  const line = JSON.stringify({ ts: new Date().toISOString(), ...entry }) + "\n";
  try {
    await fs.appendFile(AUDIT_LOG_PATH, line, "utf8");
  } catch {
    // Non-fatal audit write failure
  }
}

function sanitizeEnv() {
  const env = {};
  for (const [k, v] of Object.entries(process.env)) {
    if (v === undefined) continue;
    if (/TOKEN|SECRET|PASSWORD|API_KEY|PRIVATE_KEY|COOKIE|AUTH/i.test(k)) continue;
    env[k] = v;
  }
  return env;
}

function runSubprocess(exe, args, cwd, timeoutMs) {
  return new Promise((resolve) => {
    const child = spawn(exe, args, {
      cwd,
      env: sanitizeEnv(),
      windowsHide: true,
    });
    let stdout = "";
    let stderr = "";
    let truncated = false;
    let timedOut = false;

    const append = (chunk, isErr) => {
      const text = chunk.toString("utf8");
      if (isErr) {
        if (stderr.length < MAX_CMD_OUTPUT_BYTES) {
          stderr += text.slice(0, MAX_CMD_OUTPUT_BYTES - stderr.length);
        } else {
          truncated = true;
        }
      } else {
        if (stdout.length < MAX_CMD_OUTPUT_BYTES) {
          stdout += text.slice(0, MAX_CMD_OUTPUT_BYTES - stdout.length);
        } else {
          truncated = true;
        }
      }
    };

    child.stdout.on("data", (d) => append(d, false));
    child.stderr.on("data", (d) => append(d, true));

    const timer = setTimeout(() => {
      timedOut = true;
      try {
        child.kill("SIGKILL");
      } catch {
        // ignore
      }
    }, timeoutMs);

    child.on("error", (err) => {
      clearTimeout(timer);
      resolve({
        exitCode: -1,
        stdout,
        stderr: stderr + (stderr ? "\n" : "") + err.message,
        timedOut,
        truncated,
      });
    });

    child.on("close", (code) => {
      clearTimeout(timer);
      resolve({
        exitCode: code ?? -1,
        stdout,
        stderr,
        timedOut,
        truncated,
      });
    });
  });
}

// ============================================================================
// MCP Tool Definitions
// ============================================================================

const TOOLS = [
  {
    name: "list_workspace_roots",
    description:
      "List the local workspace root directories accessible through this MCP server and its current permissions. Call this first if you don't know the workspace path.",
    inputSchema: {
      type: "object",
      properties: {},
    },
  },
  {
    name: "list_directory",
    description:
      "List files and subdirectories inside a whitelisted workspace path. Relative paths resolve against the default workspace root.",
    inputSchema: {
      type: "object",
      properties: {
        path: {
          type: "string",
          description: "Directory path (absolute inside workspace or relative to workspace root). Defaults to workspace root.",
        },
        depth: {
          type: "integer",
          description: "Maximum recursion depth (1 to 4). Default is 2.",
        },
        include_hidden: {
          type: "boolean",
          description: "Whether to include dot-prefixed entries (still excludes .git and sensitive files). Default false.",
        },
      },
    },
  },
  {
    name: "read_file",
    description:
      "Read a UTF-8 text file inside the allowed workspace with 1-based line numbers. Supports line ranges (up to 500 lines / 64KB per call).",
    inputSchema: {
      type: "object",
      properties: {
        path: {
          type: "string",
          description: "File path (absolute inside workspace or relative to workspace root).",
        },
        start_line: {
          type: "integer",
          description: "1-based inclusive starting line number. Default 1.",
        },
        end_line: {
          type: "integer",
          description: "1-based inclusive ending line number. Default start_line + 299.",
        },
      },
      required: ["path"],
    },
  },
  {
    name: "write_file",
    description:
      "Create a new text file or overwrite an existing text file inside the allowed workspace. Automatically creates missing parent directories.",
    inputSchema: {
      type: "object",
      properties: {
        path: {
          type: "string",
          description: "Target file path inside workspace.",
        },
        content: {
          type: "string",
          description: "Full UTF-8 file contents to write.",
        },
        overwrite: {
          type: "boolean",
          description: "Must be true to overwrite an existing file. Default true.",
        },
      },
      required: ["path", "content"],
    },
  },
  {
    name: "edit_file",
    description:
      "Apply an exact search-and-replace edit to an existing text file. Safer than rewriting the whole file. Fails if old_text is missing or matches multiple places (unless replace_all is true).",
    inputSchema: {
      type: "object",
      properties: {
        path: {
          type: "string",
          description: "Target file path inside workspace.",
        },
        old_text: {
          type: "string",
          description: "Exact existing text to find (including whitespace/newlines).",
        },
        new_text: {
          type: "string",
          description: "Replacement text.",
        },
        replace_all: {
          type: "boolean",
          description: "If true, replace all occurrences. Default false (requires unique match).",
        },
      },
      required: ["path", "old_text", "new_text"],
    },
  },
  {
    name: "create_directory",
    description: "Create a directory (including nested parent directories) inside the allowed workspace.",
    inputSchema: {
      type: "object",
      properties: {
        path: {
          type: "string",
          description: "Directory path to create inside workspace.",
        },
      },
      required: ["path"],
    },
  },
  {
    name: "delete_file",
    description: "Delete a single file inside the allowed workspace. Cannot delete directories or workspace roots.",
    inputSchema: {
      type: "object",
      properties: {
        path: {
          type: "string",
          description: "File path to delete inside workspace.",
        },
      },
      required: ["path"],
    },
  },
  {
    name: "search_files",
    description:
      "Search for files by name substring or search text/regex content across files inside a workspace directory.",
    inputSchema: {
      type: "object",
      properties: {
        query: {
          type: "string",
          description: "Text or regex pattern to search for (or filename substring when mode='filename').",
        },
        path: {
          type: "string",
          description: "Directory to search in. Defaults to workspace root.",
        },
        mode: {
          type: "string",
          enum: ["content", "regex", "filename"],
          description: "Search mode: 'content' (literal text, default), 'regex', or 'filename'.",
        },
        case_sensitive: {
          type: "boolean",
          description: "Case-sensitive search. Default false.",
        },
        max_results: {
          type: "integer",
          description: "Maximum results to return (1 to 100). Default 40.",
        },
      },
      required: ["query"],
    },
  },
  {
    name: "git_status_diff",
    description:
      "Inspect Git state inside a whitelisted workspace directory (read-only: status, diff, log, or branch).",
    inputSchema: {
      type: "object",
      properties: {
        path: {
          type: "string",
          description: "Repository directory inside workspace. Defaults to workspace root.",
        },
        action: {
          type: "string",
          enum: ["status", "diff", "diff_staged", "log", "branch"],
          description: "Git inspection action. Default 'status'.",
        },
        max_commits: {
          type: "integer",
          description: "For action='log', number of recent commits (1 to 30). Default 10.",
        },
      },
    },
  },
];

if (config.allowRunCommand) {
  TOOLS.push({
    name: "run_command",
    description:
      "Run a shell command inside a whitelisted workspace directory (PowerShell on Windows, /bin/sh on macOS/Linux) for git, node, python, builds, and tests. Dangerous system commands are blocked; timeout is enforced.",
    inputSchema: {
      type: "object",
      properties: {
        command: {
          type: "string",
          description: "Command line to execute inside the workspace directory.",
        },
        cwd: {
          type: "string",
          description: "Working directory inside workspace. Defaults to workspace root.",
        },
        timeout_sec: {
          type: "integer",
          description: "Timeout in seconds (1 to 120). Default 30.",
        },
      },
      required: ["command"],
    },
  });
}

// ============================================================================
// Tool Handlers
// ============================================================================

async function listDirRecursive(dir, currentDepth, maxDepth, includeHidden, out, limit = 300) {
  if (out.length >= limit) return;
  const entries = await fs.readdir(dir, { withFileTypes: true });
  entries.sort((a, b) => {
    if (a.isDirectory() !== b.isDirectory()) return a.isDirectory() ? -1 : 1;
    return a.name.localeCompare(b.name);
  });
  for (const entry of entries) {
    if (out.length >= limit) break;
    const lower = entry.name.toLowerCase();
    if (entry.isDirectory() && IGNORED_DIRS.has(lower)) continue;
    if (!includeHidden && entry.name.startsWith(".")) continue;
    if (BLOCKED_FILES.has(lower) || lower.startsWith(".env.")) continue;

    const fullPath = path.join(dir, entry.name);
    const rel = path.relative(RESOLVED_ROOTS[0], fullPath) || entry.name;
    if (entry.isDirectory()) {
      out.push(`${rel}/`);
      if (currentDepth < maxDepth) {
        await listDirRecursive(fullPath, currentDepth + 1, maxDepth, includeHidden, out, limit);
      }
    } else if (entry.isFile()) {
      let sizeStr = "";
      try {
        const st = await fs.stat(fullPath);
        sizeStr = ` (${st.size} B)`;
      } catch {
        // ignore
      }
      out.push(`${rel}${sizeStr}`);
    }
  }
}

async function walkFiles(dir, out, maxFiles = 1500) {
  if (out.length >= maxFiles) return;
  let entries;
  try {
    entries = await fs.readdir(dir, { withFileTypes: true });
  } catch {
    return;
  }
  for (const entry of entries) {
    if (out.length >= maxFiles) break;
    const lower = entry.name.toLowerCase();
    if (entry.isDirectory()) {
      if (IGNORED_DIRS.has(lower)) continue;
      await walkFiles(path.join(dir, entry.name), out, maxFiles);
    } else if (entry.isFile()) {
      const ext = path.extname(lower);
      if (BLOCKED_FILES.has(lower) || lower.startsWith(".env.") || BLOCKED_EXTS.has(ext)) continue;
      out.push(path.join(dir, entry.name));
    }
  }
}

async function executeTool(name, args = {}) {
  switch (name) {
    case "list_workspace_roots": {
      return JSON.stringify(
        {
          defaultRoot: RESOLVED_ROOTS[0],
          allowedRoots: RESOLVED_ROOTS,
          allowRunCommand: Boolean(config.allowRunCommand),
          platform: process.platform,
          notes:
            "Relative paths resolve against defaultRoot. Sensitive files (.env, *.key, *.pem, credentials) are blocked.",
        },
        null,
        2
      );
    }

    case "list_directory": {
      const target = assertAllowedPathSync(args.path || RESOLVED_ROOTS[0], {
        allowRootItself: true,
        checkBlockedFile: false,
      });
      const st = await fs.stat(target);
      if (!st.isDirectory()) {
        throw new Error(`Not a directory: ${target}`);
      }
      const depth = Math.max(1, Math.min(4, Number(args.depth ?? 2) || 2));
      const items = [];
      await listDirRecursive(target, 1, depth, Boolean(args.include_hidden), items, 300);
      if (items.length === 0) {
        return `(empty directory: ${target})`;
      }
      const suffix = items.length >= 300 ? "\n... (truncated at 300 entries)" : "";
      return `Directory: ${target}\n` + items.join("\n") + suffix;
    }

    case "read_file": {
      const target = assertAllowedPathSync(args.path, { allowRootItself: false });
      const st = await fs.stat(target);
      if (!st.isFile()) throw new Error(`Not a file: ${target}`);
      if (st.size > 5 * 1024 * 1024) {
        throw new Error(`File too large (${st.size} bytes > 5 MB limit).`);
      }
      const buf = await fs.readFile(target);
      const sample = buf.subarray(0, Math.min(buf.length, 4096));
      if (sample.includes(0)) {
        throw new Error(`File appears to be binary (${st.size} bytes): ${target}`);
      }
      const lines = buf.toString("utf8").split(/\r?\n/);
      const start = Math.max(1, Number(args.start_line ?? 1) || 1);
      const requestedEnd = args.end_line ? Number(args.end_line) : start + 299;
      const end = Math.min(lines.length, start + MAX_READ_LINES - 1, Math.max(start, requestedEnd));
      const out = [];
      let totalBytes = 0;
      let truncatedByBytes = false;
      for (let i = start; i <= end; i++) {
        const lineStr = `${i}: ${lines[i - 1]}`;
        if (totalBytes + Buffer.byteLength(lineStr, "utf8") > MAX_READ_BYTES) {
          truncatedByBytes = true;
          break;
        }
        out.push(lineStr);
        totalBytes += Buffer.byteLength(lineStr, "utf8") + 1;
      }
      const header = `File: ${target} (lines ${start}-${start + out.length - 1} of ${lines.length}${
        truncatedByBytes ? ", truncated at 64KB" : ""
      })`;
      return header + "\n" + out.join("\n");
    }

    case "write_file": {
      const target = assertAllowedPathSync(args.path, { allowRootItself: false });
      if (typeof args.content !== "string") {
        throw new Error("content must be a string.");
      }
      const overwrite = args.overwrite !== false;
      if (!overwrite && fsSync.existsSync(target)) {
        throw new Error(`File already exists and overwrite=false: ${target}`);
      }
      await fs.mkdir(path.dirname(target), { recursive: true });
      await fs.writeFile(target, args.content, "utf8");
      const lineCount = args.content.split(/\r?\n/).length;
      return `Wrote ${Buffer.byteLength(args.content, "utf8")} bytes (${lineCount} lines) to ${target}`;
    }

    case "edit_file": {
      const target = assertAllowedPathSync(args.path, { allowRootItself: false });
      if (typeof args.old_text !== "string" || args.old_text.length === 0) {
        throw new Error("old_text must be a non-empty string.");
      }
      if (typeof args.new_text !== "string") {
        throw new Error("new_text must be a string.");
      }
      const original = await fs.readFile(target, "utf8");
      const parts = original.split(args.old_text);
      const count = parts.length - 1;
      if (count === 0) {
        throw new Error(`old_text not found in ${target}. Make sure whitespace and line endings match.`);
      }
      if (count > 1 && !args.replace_all) {
        throw new Error(
          `old_text matched ${count} times in ${target}. Provide more surrounding context or set replace_all=true.`
        );
      }
      const updated = args.replace_all
        ? parts.join(args.new_text)
        : original.replace(args.old_text, () => args.new_text);
      await fs.writeFile(target, updated, "utf8");
      return `Edited ${target}: replaced ${args.replace_all ? count : 1} occurrence(s).`;
    }

    case "create_directory": {
      const target = assertAllowedPathSync(args.path, {
        allowRootItself: true,
        checkBlockedFile: false,
      });
      await fs.mkdir(target, { recursive: true });
      return `Directory ready: ${target}`;
    }

    case "delete_file": {
      const target = assertAllowedPathSync(args.path, { allowRootItself: false });
      const st = await fs.stat(target);
      if (!st.isFile()) {
        throw new Error(`Refusing to delete non-file path: ${target}`);
      }
      await fs.unlink(target);
      return `Deleted file: ${target}`;
    }

    case "search_files": {
      const target = assertAllowedPathSync(args.path || RESOLVED_ROOTS[0], {
        allowRootItself: true,
        checkBlockedFile: false,
      });
      const query = String(args.query || "");
      if (!query) throw new Error("query must be non-empty.");
      const mode = args.mode || "content";
      const caseSensitive = Boolean(args.case_sensitive);
      const maxResults = Math.max(1, Math.min(100, Number(args.max_results ?? 40) || 40));

      const files = [];
      await walkFiles(target, files, 1500);
      const results = [];

      if (mode === "filename") {
        const needle = caseSensitive ? query : query.toLowerCase();
        for (const f of files) {
          const rel = path.relative(target, f);
          const hay = caseSensitive ? rel : rel.toLowerCase();
          if (hay.includes(needle)) {
            results.push(rel);
            if (results.length >= maxResults) break;
          }
        }
        return results.length > 0 ? results.join("\n") : `No filenames matching "${query}" in ${target}`;
      }

      const regex = mode === "regex" ? new RegExp(query, caseSensitive ? "" : "i") : null;
      const needle = caseSensitive ? query : query.toLowerCase();

      for (const f of files) {
        if (results.length >= maxResults) break;
        let st;
        try {
          st = await fs.stat(f);
          if (st.size > 1024 * 1024) continue;
        } catch {
          continue;
        }
        let buf;
        try {
          buf = await fs.readFile(f);
        } catch {
          continue;
        }
        if (buf.subarray(0, Math.min(buf.length, 2048)).includes(0)) continue;
        const lines = buf.toString("utf8").split(/\r?\n/);
        const rel = path.relative(target, f);
        for (let i = 0; i < lines.length; i++) {
          const line = lines[i];
          const hit = regex
            ? regex.test(line)
            : (caseSensitive ? line : line.toLowerCase()).includes(needle);
          if (hit) {
            const snippet = line.length > 220 ? line.slice(0, 220) + "..." : line;
            results.push(`${rel}:${i + 1}: ${snippet}`);
            if (results.length >= maxResults) break;
          }
        }
      }
      return results.length > 0
        ? results.join("\n")
        : `No matches for "${query}" (${mode}) in ${target}`;
    }

    case "git_status_diff": {
      const cwd = assertAllowedPathSync(args.path || RESOLVED_ROOTS[0], {
        allowRootItself: true,
        checkBlockedFile: false,
      });
      const action = args.action || "status";
      let gitArgs;
      if (action === "status") gitArgs = ["status", "-sb"];
      else if (action === "diff") gitArgs = ["diff", "--stat", "-p"];
      else if (action === "diff_staged") gitArgs = ["diff", "--cached", "--stat", "-p"];
      else if (action === "branch") gitArgs = ["branch", "-vv"];
      else if (action === "log") {
        const n = Math.max(1, Math.min(30, Number(args.max_commits ?? 10) || 10));
        gitArgs = ["log", `--max-count=${n}`, "--oneline", "--decorate"];
      } else {
        throw new Error(`Unsupported git action: ${action}`);
      }
      const res = await runSubprocess("git", gitArgs, cwd, 15000);
      return [
        `cwd: ${cwd}`,
        `exitCode: ${res.exitCode}`,
        res.stdout ? `stdout:\n${res.stdout}` : "",
        res.stderr ? `stderr:\n${res.stderr}` : "",
        res.truncated ? "(output truncated at 32KB)" : "",
      ]
        .filter(Boolean)
        .join("\n");
    }

    case "run_command": {
      if (!config.allowRunCommand) {
        throw new Error("run_command is disabled in config.json.");
      }
      const cmd = String(args.command || "").trim();
      if (!cmd) throw new Error("command must be non-empty.");
      for (const pat of DANGEROUS_COMMAND_PATTERNS) {
        if (pat.test(cmd)) {
          throw new Error(`Blocked by safety policy: command matched restricted pattern (${pat}).`);
        }
      }
      const cwd = assertAllowedPathSync(args.cwd || RESOLVED_ROOTS[0], {
        allowRootItself: true,
        checkBlockedFile: false,
      });
      const maxSec = Math.max(5, Number(config.maxCommandTimeoutSec || 120));
      const timeoutSec = Math.max(
        1,
        Math.min(maxSec, Number(args.timeout_sec ?? config.commandTimeoutSec ?? 30) || 30)
      );
      const isWin = process.platform === "win32";
      const shellExe = isWin ? "powershell.exe" : "/bin/sh";
      const shellArgs = isWin
        ? ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", cmd]
        : ["-lc", cmd];
      const res = await runSubprocess(shellExe, shellArgs, cwd, timeoutSec * 1000);
      return [
        `cwd: ${cwd}`,
        `exitCode: ${res.exitCode}${res.timedOut ? " (TIMED OUT)" : ""}`,
        res.stdout ? `stdout:\n${res.stdout}` : "stdout: (empty)",
        res.stderr ? `stderr:\n${res.stderr}` : "",
        res.truncated ? "(output truncated at 32KB)" : "",
      ]
        .filter(Boolean)
        .join("\n");
    }

    default:
      throw new Error(`Unknown tool: ${name}`);
  }
}

// ============================================================================
// MCP JSON-RPC 2.0 Dispatcher (Stateless Streamable HTTP)
// ============================================================================

async function handleJsonRpcMessage(msg) {
  if (!msg || typeof msg !== "object" || msg.jsonrpc !== "2.0" || typeof msg.method !== "string") {
    return {
      jsonrpc: "2.0",
      id: msg && "id" in msg ? msg.id : null,
      error: { code: -32600, message: "Invalid JSON-RPC 2.0 request" },
    };
  }

  const isNotification = !("id" in msg) || msg.id === undefined;
  const { id, method, params = {} } = msg;

  try {
    switch (method) {
      case "initialize": {
        const requested = typeof params?.protocolVersion === "string" ? params.protocolVersion : "2025-03-26";
        const negotiated = SUPPORTED_PROTOCOL_VERSIONS.has(requested) ? requested : "2025-03-26";
        await appendAudit({
          event: "initialize",
          client: params?.clientInfo?.name || "unknown",
          protocolVersion: negotiated,
        });
        return {
          jsonrpc: "2.0",
          id,
          result: {
            protocolVersion: negotiated,
            capabilities: {
              tools: { listChanged: false },
            },
            serverInfo: {
              name: "gemini-tailscale-local-mcp",
              version: "1.0.0",
            },
            instructions: `Local coding workspace MCP. Allowed roots: ${RESOLVED_ROOTS.join(
              ", "
            )}. Always stay within allowed roots.`,
          },
        };
      }

      case "notifications/initialized":
      case "notifications/cancelled":
      case "notifications/roots/list_changed":
        return null;

      case "ping":
        return isNotification ? null : { jsonrpc: "2.0", id, result: {} };

      case "tools/list":
        return {
          jsonrpc: "2.0",
          id,
          result: { tools: TOOLS },
        };

      case "resources/list":
        return { jsonrpc: "2.0", id, result: { resources: [] } };

      case "prompts/list":
        return { jsonrpc: "2.0", id, result: { prompts: [] } };

      case "tools/call": {
        const toolName = params?.name;
        const toolArgs = params?.arguments && typeof params.arguments === "object" ? params.arguments : {};
        try {
          const text = await executeTool(toolName, toolArgs);
          await appendAudit({ event: "tool_call", tool: toolName, ok: true, path: toolArgs.path || toolArgs.cwd });
          return {
            jsonrpc: "2.0",
            id,
            result: {
              content: [{ type: "text", text }],
              isError: false,
            },
          };
        } catch (err) {
          const errMsg = err instanceof Error ? err.message : String(err);
          await appendAudit({ event: "tool_call", tool: toolName, ok: false, error: errMsg });
          return {
            jsonrpc: "2.0",
            id,
            result: {
              content: [{ type: "text", text: `Error: ${errMsg}` }],
              isError: true,
            },
          };
        }
      }

      default:
        if (isNotification) return null;
        return {
          jsonrpc: "2.0",
          id,
          error: { code: -32601, message: `Method not found: ${method}` },
        };
    }
  } catch (err) {
    if (isNotification) return null;
    return {
      jsonrpc: "2.0",
      id,
      error: {
        code: -32603,
        message: err instanceof Error ? err.message : String(err),
      },
    };
  }
}

// ============================================================================
// HTTP Server
// ============================================================================

function setCorsHeaders(res) {
  res.setHeader("Access-Control-Allow-Origin", "*");
  res.setHeader("Access-Control-Allow-Methods", "POST, GET, DELETE, OPTIONS");
  res.setHeader(
    "Access-Control-Allow-Headers",
    "Content-Type, Accept, Authorization, Mcp-Session-Id, MCP-Protocol-Version"
  );
  res.setHeader("Access-Control-Expose-Headers", "Mcp-Session-Id, MCP-Protocol-Version");
}

function isAuthorizedMcpRequest(req, pathname) {
  const prefix = "/mcp/";
  if (pathname.startsWith(prefix)) {
    const candidate = pathname.slice(prefix.length).replace(/\/+$/, "");
    if (timingSafeTokenEqual(candidate, config.secretPathToken)) {
      return true;
    }
  }
  if (pathname === "/mcp" || pathname === "/mcp/") {
    const auth = req.headers.authorization || "";
    if (auth.startsWith("Bearer ")) {
      const token = auth.slice("Bearer ".length).trim();
      if (timingSafeTokenEqual(token, config.secretPathToken)) {
        return true;
      }
    }
  }
  return false;
}

function readRequestBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    req.on("data", (chunk) => {
      total += chunk.length;
      if (total > MAX_BODY_BYTES) {
        reject(new Error("Request body too large"));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
    req.on("error", reject);
  });
}

const server = http.createServer(async (req, res) => {
  setCorsHeaders(res);

  const url = new URL(req.url || "/", `http://${req.headers.host || "127.0.0.1"}`);
  const pathname = url.pathname;

  if (req.method === "OPTIONS") {
    res.writeHead(204);
    res.end();
    return;
  }

  // Local-only health check (hidden when proxied through Tailscale Funnel / reverse proxies)
  if (
    pathname === "/health" &&
    req.method === "GET" &&
    !req.headers["x-forwarded-for"] &&
    !req.headers["cf-connecting-ip"] &&
    !req.headers["tailscale-user-login"]
  ) {
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ ok: true, tools: TOOLS.length, allowedRoots: RESOLVED_ROOTS }));
    return;
  }

  if (!isAuthorizedMcpRequest(req, pathname)) {
    res.writeHead(404, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ error: "Not found" }));
    return;
  }

  if (req.method === "GET") {
    res.writeHead(405, { Allow: "POST, DELETE, OPTIONS", "Content-Type": "application/json" });
    res.end(JSON.stringify({ error: "Method Not Allowed (use POST for Streamable HTTP JSON-RPC)" }));
    return;
  }

  if (req.method === "DELETE") {
    res.writeHead(204);
    res.end();
    return;
  }

  if (req.method !== "POST") {
    res.writeHead(405, { Allow: "POST, DELETE, OPTIONS" });
    res.end();
    return;
  }

  let payload;
  try {
    const raw = await readRequestBody(req);
    payload = JSON.parse(raw);
  } catch (err) {
    res.writeHead(400, { "Content-Type": "application/json" });
    res.end(
      JSON.stringify({
        jsonrpc: "2.0",
        id: null,
        error: { code: -32700, message: `Parse error: ${err instanceof Error ? err.message : String(err)}` },
      })
    );
    return;
  }

  if (Array.isArray(payload)) {
    if (payload.length === 0) {
      res.writeHead(400, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ jsonrpc: "2.0", id: null, error: { code: -32600, message: "Empty batch" } }));
      return;
    }
    const responses = [];
    for (const item of payload) {
      const r = await handleJsonRpcMessage(item);
      if (r !== null) responses.push(r);
    }
    if (responses.length === 0) {
      res.writeHead(202);
      res.end();
      return;
    }
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end(JSON.stringify(responses));
    return;
  }

  const response = await handleJsonRpcMessage(payload);
  if (response === null) {
    res.writeHead(202);
    res.end();
    return;
  }

  res.writeHead(200, { "Content-Type": "application/json" });
  res.end(JSON.stringify(response));
});

const port = Number(process.env.MCP_PORT || config.port || 18787);
const host = config.host || "127.0.0.1";

server.listen(port, host, () => {
  console.log(`[gemini-tailscale-local-mcp] Listening on http://${host}:${port}`);
  console.log(`[gemini-tailscale-local-mcp] Allowed roots: ${RESOLVED_ROOTS.join(", ")}`);
  console.log(`[gemini-tailscale-local-mcp] Tools loaded: ${TOOLS.length} (run_command=${config.allowRunCommand})`);
});

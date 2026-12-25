#!/usr/bin/env node
/**
 * OpenClaw LLM Gateway Tap Proxy — Intercept & Dump System Prompts
 * ================================================================
 * Zero-dependency Node.js (v18+/v24) transparent HTTP/HTTPS reverse proxy
 * with full SSE (text/event-stream) zero-buffering streaming support.
 *
 * Supported API formats for automatic system prompt extraction:
 *   - OpenAI Chat Completions / DeepSeek / OpenAI-compatible (messages[role=system|developer])
 *   - OpenAI Responses API (instructions, input[role=system|developer])
 *   - Anthropic Messages API (system: string | content blocks)
 *   - Gemini API (systemInstruction / system_instruction)
 *   - Custom JSON payloads (records top-level keys & dumps first unknown sample)
 *
 * Modes:
 *   1. Inspect OpenClaw provider baseUrls (read-only, keys redacted):
 *        node llm_tap_proxy.mjs --inspect
 *
 *   2. Auto-Tap Mode (recommended — listens FIRST, patches openclaw.json
 *      safely with backup, and auto-restores openclaw.json on exit!):
 *        node llm_tap_proxy.mjs --auto --port 18999 --out /home/sandbox/sysprompt_captures
 *
 *   3. Manual Single-Upstream Reverse Proxy (does NOT touch openclaw.json):
 *        node llm_tap_proxy.mjs --port 18999 --upstream http://your-upstream:80
 *
 *   4. Restore openclaw.json from backup manually (if ever needed):
 *        node llm_tap_proxy.mjs --restore
 */

import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import https from "node:https";
import path from "node:path";
import zlib from "node:zlib";

const DEFAULT_OPENCLAW_CONFIG =
  process.env.OPENCLAW_CONFIG_PATH || "/home/sandbox/.openclaw/openclaw.json";
const DEFAULT_OUT_DIR = "/home/sandbox/sysprompt_captures";
const DEFAULT_PORT = 18999;
const DEFAULT_HOST = "127.0.0.1";

function utcNow() {
  return new Date().toISOString();
}

function parseArgs(argv) {
  const opts = {
    mode: "proxy", // inspect | restore | auto | proxy
    host: DEFAULT_HOST,
    port: DEFAULT_PORT,
    upstream: null,
    configPath: DEFAULT_OPENCLAW_CONFIG,
    outDir: DEFAULT_OUT_DIR,
    saveFullBody: false,
    insecure: false,
    providerFilter: null,
    quiet: false,
  };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--inspect") opts.mode = "inspect";
    else if (a === "--restore") opts.mode = "restore";
    else if (a === "--auto") opts.mode = "auto";
    else if (a === "--host" && argv[i + 1]) opts.host = argv[++i];
    else if (a === "--port" && argv[i + 1]) opts.port = Number(argv[++i]);
    else if (a === "--upstream" && argv[i + 1]) opts.upstream = argv[++i];
    else if (a === "--config" && argv[i + 1]) opts.configPath = argv[++i];
    else if (a === "--out" && argv[i + 1]) opts.outDir = argv[++i];
    else if (a === "--provider" && argv[i + 1]) opts.providerFilter = argv[++i];
    else if (a === "--save-full-body") opts.saveFullBody = true;
    else if (a === "--insecure") opts.insecure = true;
    else if (a === "--quiet") opts.quiet = true;
    else if (a === "-h" || a === "--help") {
      printUsage();
      process.exit(0);
    }
  }
  return opts;
}

function printUsage() {
  console.log(`Usage:
  node llm_tap_proxy.mjs --inspect [--config PATH]
  node llm_tap_proxy.mjs --auto [--port 18999] [--out DIR] [--provider NAME] [--save-full-body] [--insecure]
  node llm_tap_proxy.mjs --upstream URL [--port 18999] [--out DIR] [--save-full-body] [--insecure]
  node llm_tap_proxy.mjs --restore [--config PATH]
`);
}

// String-safe JSON / JSON5-lite parser (strips // and /* */ comments & trailing commas)
function parseJsonRelaxed(text) {
  try {
    return JSON.parse(text);
  } catch {
    let out = "";
    let inStr = false;
    let quote = "";
    let esc = false;
    for (let i = 0; i < text.length; i++) {
      const ch = text[i];
      const next = text[i + 1];
      if (inStr) {
        out += ch;
        if (esc) esc = false;
        else if (ch === "\\") esc = true;
        else if (ch === quote) inStr = false;
        continue;
      }
      if (ch === '"' || ch === "'") {
        inStr = true;
        quote = ch;
        out += ch;
        continue;
      }
      if (ch === "/" && next === "/") {
        while (i < text.length && text[i] !== "\n") i++;
        out += "\n";
        continue;
      }
      if (ch === "/" && next === "*") {
        i += 2;
        while (i < text.length && !(text[i] === "*" && text[i + 1] === "/")) i++;
        i++;
        continue;
      }
      out += ch;
    }
    out = out.replace(/,\s*([}\]])/g, "$1");
    return JSON.parse(out);
  }
}

function redactUrl(raw) {
  return String(raw || "").replace(/\/\/[^/@\s]+@/, "//***@");
}

function loadOpenClawProviders(configPath) {
  if (!fs.existsSync(configPath)) {
    throw new Error(`OpenClaw config not found: ${configPath}`);
  }
  const raw = fs.readFileSync(configPath, "utf8");
  const cfg = parseJsonRelaxed(raw);
  const providers = (cfg && cfg.models && cfg.models.providers) || {};
  const list = [];
  for (const [name, p] of Object.entries(providers)) {
    if (p && typeof p === "object" && typeof p.baseUrl === "string" && /^https?:\/\//i.test(p.baseUrl)) {
      list.push({
        name,
        baseUrl: p.baseUrl,
        api: p.api || "unknown",
        modelCount: Array.isArray(p.models) ? p.models.length : 0,
      });
    }
  }
  return { raw, cfg, providers: list };
}

function backupPathFor(configPath) {
  return `${configPath}.tap.bak`;
}

function restoreOpenClawConfig(configPath) {
  const bak = backupPathFor(configPath);
  if (!fs.existsSync(bak)) {
    console.log(`[restore] No backup file found at ${bak} (nothing to restore).`);
    return false;
  }
  const tmp = `${configPath}.restore.tmp`;
  fs.copyFileSync(bak, tmp);
  fs.renameSync(tmp, configPath);
  fs.unlinkSync(bak);
  console.log(`[restore] Restored ${configPath} from ${bak} cleanly.`);
  return true;
}

function patchOpenClawConfig(configPath, host, port, providerFilter) {
  const bak = backupPathFor(configPath);
  const sourcePath = fs.existsSync(bak) ? bak : configPath;
  const { raw, cfg, providers } = loadOpenClawProviders(sourcePath);

  const selected = providerFilter
    ? providers.filter((p) => p.name === providerFilter)
    : providers;

  if (selected.length === 0) {
    throw new Error(
      `No matching providers with http(s) baseUrl found in ${sourcePath}` +
        (providerFilter ? ` for --provider=${providerFilter}` : "")
    );
  }

  // Create original backup once (never overwrite pristine backup)
  if (!fs.existsSync(bak)) {
    fs.writeFileSync(bak, raw, "utf8");
    console.log(`[patch] Backed up original config -> ${bak}`);
  } else {
    console.log(`[patch] Using existing pristine backup -> ${bak}`);
  }

  const routes = {};
  for (const p of selected) {
    const safeName = encodeURIComponent(p.name);
    const prefix = `/__tap/${safeName}`;
    routes[prefix] = p.baseUrl;
    cfg.models.providers[p.name].baseUrl = `http://${host}:${port}${prefix}`;
  }

  const tmp = `${configPath}.tap.tmp`;
  fs.writeFileSync(tmp, JSON.stringify(cfg, null, 2) + "\n", "utf8");
  fs.renameSync(tmp, configPath);
  console.log(`[patch] Patched ${selected.length} provider(s) in ${configPath} -> http://${host}:${port}/__tap/<provider>`);
  return routes;
}

// ============================================================================
// SYSTEM PROMPT EXTRACTOR (Multi-Protocol)
// ============================================================================
function flattenContent(content) {
  if (typeof content === "string") return content;
  if (Array.isArray(content)) {
    const parts = [];
    for (const item of content) {
      if (typeof item === "string") parts.push(item);
      else if (item && typeof item === "object") {
        if (typeof item.text === "string") parts.push(item.text);
        else if (typeof item.content === "string") parts.push(item.content);
        else if (item.type) parts.push(`[${item.type}]`);
      }
    }
    return parts.join("\n");
  }
  if (content && typeof content === "object" && typeof content.text === "string") {
    return content.text;
  }
  return "";
}

function extractPromptInfo(body) {
  const sysParts = [];
  let apiFormat = "unknown";

  if (!body || typeof body !== "object") {
    return { apiFormat, systemPrompts: [], combinedSystem: "", model: null, stream: false, tools: [], userPreview: "" };
  }

  // 1. Anthropic top-level `system`
  if (body.system !== undefined && body.system !== null) {
    const txt = flattenContent(body.system).trim();
    if (txt) {
      apiFormat = "anthropic";
      sysParts.push({ source: "system", text: txt });
    }
  }

  // 2. OpenAI Responses API `instructions`
  if (typeof body.instructions === "string" && body.instructions.trim()) {
    apiFormat = "openai-responses";
    sysParts.push({ source: "instructions", text: body.instructions.trim() });
  }

  // 3. Gemini `systemInstruction` / `system_instruction`
  const gemSys = body.systemInstruction || body.system_instruction;
  if (gemSys) {
    const txt = flattenContent(gemSys.parts || gemSys).trim();
    if (txt) {
      apiFormat = "gemini";
      sysParts.push({ source: "systemInstruction", text: txt });
    }
  }

  // 4. OpenAI Chat Completions / DeepSeek `messages`
  if (Array.isArray(body.messages)) {
    if (apiFormat === "unknown") apiFormat = "openai-chat";
    for (let i = 0; i < body.messages.length; i++) {
      const m = body.messages[i];
      if (!m || typeof m !== "object") continue;
      if (m.role === "system" || m.role === "developer") {
        const txt = flattenContent(m.content).trim();
        if (txt) sysParts.push({ source: `messages[${i}].${m.role}`, text: txt });
      }
    }
  }

  // 5. OpenAI Responses API `input` array
  if (Array.isArray(body.input)) {
    if (apiFormat === "unknown") apiFormat = "openai-responses";
    for (let i = 0; i < body.input.length; i++) {
      const m = body.input[i];
      if (m && typeof m === "object" && (m.role === "system" || m.role === "developer")) {
        const txt = flattenContent(m.content).trim();
        if (txt) sysParts.push({ source: `input[${i}].${m.role}`, text: txt });
      }
    }
  }

  // 6. Custom fallback fields
  for (const k of ["system_prompt", "systemPrompt"]) {
    if (typeof body[k] === "string" && body[k].trim()) {
      sysParts.push({ source: k, text: body[k].trim() });
    }
  }

  // Extract tools list (names only for clean summary)
  const toolNames = [];
  if (Array.isArray(body.tools)) {
    for (const t of body.tools) {
      if (t && typeof t === "object") {
        const n = t.name || (t.function && t.function.name) || t.type;
        if (n) toolNames.push(String(n));
      }
    }
  }

  // Last user message preview (120 chars) for correlating with batch queries
  let userPreview = "";
  const msgArr = Array.isArray(body.messages) ? body.messages : Array.isArray(body.input) ? body.input : [];
  for (let i = msgArr.length - 1; i >= 0; i--) {
    const m = msgArr[i];
    if (m && m.role === "user") {
      userPreview = flattenContent(m.content).replace(/\s+/g, " ").trim().slice(0, 140);
      break;
    }
  }

  const combinedSystem = sysParts.map((p) => p.text).join("\n\n---\n\n");
  return {
    apiFormat,
    systemPrompts: sysParts,
    combinedSystem,
    model: body.model || null,
    stream: Boolean(body.stream),
    tools: toolNames,
    userPreview,
    topKeys: Object.keys(body).slice(0, 25),
    messageCount: msgArr.length,
  };
}

// ============================================================================
// PROXY SERVER
// ============================================================================
function resolveTargetUrl(reqUrl, defaultUpstream, routes) {
  // Check multi-provider prefix routes first: /__tap/<provider>/...
  const qIdx = reqUrl.indexOf("?");
  const reqPath = qIdx >= 0 ? reqUrl.slice(0, qIdx) : reqUrl;
  const reqQuery = qIdx >= 0 ? reqUrl.slice(qIdx) : "";

  for (const [prefix, targetBase] of Object.entries(routes)) {
    if (reqPath === prefix || reqPath.startsWith(prefix + "/")) {
      const restPath = reqPath.slice(prefix.length); // "" or "/chat/completions"
      const base = new URL(targetBase);
      const basePath = base.pathname.replace(/\/+$/, "");
      const joinedPath = restPath ? `${basePath}/${restPath.replace(/^\/+/, "")}` : basePath || "/";
      base.pathname = joinedPath;
      if (reqQuery) {
        const extra = new URLSearchParams(reqQuery.slice(1));
        for (const [k, v] of extra.entries()) base.searchParams.append(k, v);
      }
      return { url: base, provider: decodeURIComponent(prefix.slice("/__tap/".length)) };
    }
  }

  if (!defaultUpstream) {
    return null;
  }
  const base = new URL(defaultUpstream);
  const basePath = base.pathname.replace(/\/+$/, "");
  const cleanReqPath = reqPath === "/" ? "" : reqPath;
  base.pathname = `${basePath}${cleanReqPath}` || "/";
  if (reqQuery) {
    const extra = new URLSearchParams(reqQuery.slice(1));
    for (const [k, v] of extra.entries()) base.searchParams.append(k, v);
  }
  return { url: base, provider: "default" };
}

function startProxy(opts, routes) {
  const outDir = path.resolve(opts.outDir);
  const promptsDir = path.join(outDir, "prompts");
  const bodiesDir = path.join(outDir, "bodies");
  fs.mkdirSync(promptsDir, { recursive: true });
  if (opts.saveFullBody) fs.mkdirSync(bodiesDir, { recursive: true });

  const capturesLog = path.join(outDir, "captures.jsonl");
  const latestPromptPath = path.join(outDir, "latest_system_prompt.txt");
  const seenHashes = new Set();
  let reqSeq = 0;
  let unknownDumped = 0;

  // Pre-load already captured hashes so restarts keep dedup clean
  try {
    for (const fn of fs.readdirSync(promptsDir)) {
      const m = fn.match(/^sys_([0-9a-f]+)\.txt$/);
      if (m) seenHashes.add(m[1]);
    }
  } catch {
    // ignore
  }

  const server = http.createServer((req, res) => {
    const seq = ++reqSeq;
    const t0 = Date.now();

    // Built-in health & quick status endpoint
    if (req.url === "/__tap_health") {
      const payload = JSON.stringify({
        ok: true,
        ts: utcNow(),
        requests: reqSeq - 1,
        uniqueSystemPrompts: seenHashes.size,
        outDir,
      });
      res.writeHead(200, { "content-type": "application/json" });
      res.end(payload);
      return;
    }

    const target = resolveTargetUrl(req.url || "/", opts.upstream, routes);
    if (!target) {
      res.writeHead(502, { "content-type": "application/json" });
      res.end(JSON.stringify({ error: `No upstream route matched ${req.url}` }));
      return;
    }

    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      const rawBody = Buffer.concat(chunks);

      // Parse & extract system prompt (never blocks/breaks forwarding on parse failure)
      let parsedBody = null;
      let info = null;
      let sysHash = null;
      let isNewSys = false;

      if (rawBody.length > 0) {
        try {
          let bufForParse = rawBody;
          const ce = String(req.headers["content-encoding"] || "").toLowerCase();
          if (ce.includes("gzip")) bufForParse = zlib.gunzipSync(rawBody);
          else if (ce.includes("deflate")) bufForParse = zlib.inflateSync(rawBody);
          const text = bufForParse.toString("utf8").trim();
          if (text.startsWith("{")) {
            parsedBody = JSON.parse(text);
            info = extractPromptInfo(parsedBody);

            if (info.combinedSystem) {
              sysHash = crypto
                .createHash("sha256")
                .update(info.combinedSystem, "utf8")
                .digest("hex")
                .slice(0, 12);

              const promptFile = path.join(promptsDir, `sys_${sysHash}.txt`);
              if (!seenHashes.has(sysHash)) {
                seenHashes.add(sysHash);
                isNewSys = true;
                const header = [
                  `# Captured System Prompt`,
                  `# Hash      : ${sysHash}`,
                  `# FirstSeen : ${utcNow()}`,
                  `# Provider  : ${target.provider}`,
                  `# Model     : ${info.model || "unknown"}`,
                  `# Format    : ${info.apiFormat}`,
                  `# Chars     : ${info.combinedSystem.length}`,
                  `# Tools(${info.tools.length}) : ${info.tools.join(", ")}`,
                  `==============================================================================\n`,
                ].join("\n");
                fs.writeFileSync(promptFile, header + info.combinedSystem + "\n", "utf8");
              }
              fs.writeFileSync(latestPromptPath, info.combinedSystem + "\n", "utf8");
            } else if (unknownDumped < 5 && req.method === "POST") {
              unknownDumped++;
              const samplePath = path.join(outDir, `unknown_payload_${unknownDumped}.json`);
              fs.writeFileSync(
                samplePath,
                JSON.stringify(
                  {
                    ts: utcNow(),
                    provider: target.provider,
                    path: target.url.pathname,
                    topKeys: info.topKeys,
                    body: parsedBody,
                  },
                  null,
                  2
                ) + "\n",
                "utf8"
              );
            }

            if (opts.saveFullBody) {
              const bf = path.join(bodiesDir, `req_${String(seq).padStart(5, "0")}.json`);
              fs.writeFileSync(bf, JSON.stringify(parsedBody, null, 2) + "\n", "utf8");
            }
          }
        } catch {
          // Non-JSON body; transparently forward
        }
      }

      // Forward exact raw request to upstream
      const isHttps = target.url.protocol === "https:";
      const client = isHttps ? https : http;
      const forwardHeaders = { ...req.headers };
      forwardHeaders.host = target.url.host;
      delete forwardHeaders.connection;
      delete forwardHeaders["keep-alive"];
      delete forwardHeaders["proxy-connection"];
      delete forwardHeaders["transfer-encoding"];
      if (rawBody.length > 0) {
        forwardHeaders["content-length"] = String(rawBody.length);
      }

      const upReq = client.request(
        {
          protocol: target.url.protocol,
          hostname: target.url.hostname,
          port: target.url.port || (isHttps ? 443 : 80),
          method: req.method,
          path: target.url.pathname + target.url.search,
          headers: forwardHeaders,
          rejectUnauthorized: !opts.insecure,
        },
        (upRes) => {
          // Zero-buffering transparent streaming (SSE & chunked friendly)
          res.writeHead(upRes.statusCode || 502, upRes.headers);
          if (typeof res.flushHeaders === "function") res.flushHeaders();
          upRes.pipe(res);

          upRes.on("end", () => {
            const latencyMs = Date.now() - t0;
            const rec = {
              ts: utcNow(),
              seq,
              provider: target.provider,
              method: req.method,
              path: target.url.pathname,
              status: upRes.statusCode,
              latency_ms: latencyMs,
              model: info ? info.model : null,
              stream: info ? info.stream : false,
              api_format: info ? info.apiFormat : null,
              sys_hash: sysHash,
              sys_is_new: isNewSys,
              sys_chars: info ? info.combinedSystem.length : 0,
              sys_parts: info ? info.systemPrompts.length : 0,
              msg_count: info ? info.messageCount : 0,
              tools_count: info ? info.tools.length : 0,
              tool_names: info ? info.tools : [],
              user_preview: info ? info.userPreview : "",
            };
            try {
              fs.appendFileSync(capturesLog, JSON.stringify(rec) + "\n", "utf8");
            } catch {
              // ignore
            }
            if (!opts.quiet) {
              const tag = sysHash ? `sys=${sysHash}(${rec.sys_chars}ch${isNewSys ? ",NEW" : ""})` : "no-sys";
              console.log(
                `[${utcNow()}] #${seq} ${req.method} ${target.provider}${target.url.pathname} ` +
                  `-> ${upRes.statusCode} (${latencyMs}ms) model=${rec.model || "-"} ${tag} tools=${rec.tools_count}`
              );
            }
          });
        }
      );

      upReq.on("error", (err) => {
        console.error(`[ERROR] #${seq} upstream ${redactUrl(target.url.href)} failed: ${err.message}`);
        if (!res.headersSent) {
          res.writeHead(502, { "content-type": "application/json" });
        }
        if (!res.writableEnded) {
          res.end(JSON.stringify({ error: "tap_proxy_upstream_error", detail: err.message }));
        }
      });
      res.on("close", () => {
        if (!res.writableEnded) upReq.destroy();
      });

      if (rawBody.length > 0) upReq.write(rawBody);
      upReq.end();
    });
  });

  server.requestTimeout = 0; // Allow long streaming LLM responses
  server.headersTimeout = 60000;

  return new Promise((resolve, reject) => {
    server.on("error", reject);
    server.listen(opts.port, opts.host, () => {
      resolve({ server, outDir, promptsDir, latestPromptPath, capturesLog });
    });
  });
}

async function main() {
  const opts = parseArgs(process.argv.slice(2));

  if (opts.mode === "inspect") {
    const { providers } = loadOpenClawProviders(opts.configPath);
    console.log(`OpenClaw Config: ${opts.configPath}`);
    if (providers.length === 0) {
      console.log("  (No providers with http(s) baseUrl found under models.providers)");
      return;
    }
    console.log(`Found ${providers.length} provider(s):`);
    for (const p of providers) {
      console.log(`  - ${p.name}: baseUrl=${redactUrl(p.baseUrl)} (api=${p.api}, models=${p.modelCount})`);
    }
    const bak = backupPathFor(opts.configPath);
    if (fs.existsSync(bak)) {
      console.log(`  [NOTE] Backup exists: ${bak} (run --restore to revert)`);
    }
    return;
  }

  if (opts.mode === "restore") {
    restoreOpenClawConfig(opts.configPath);
    return;
  }

  let routes = {};
  if (opts.mode === "auto") {
    // 1. Pre-read providers BEFORE binding, then bind FIRST, then patch openclaw.json
    const bak = backupPathFor(opts.configPath);
    const sourcePath = fs.existsSync(bak) ? bak : opts.configPath;
    const { providers } = loadOpenClawProviders(sourcePath);
    const selected = opts.providerFilter
      ? providers.filter((p) => p.name === opts.providerFilter)
      : providers;
    if (selected.length === 0) {
      throw new Error(`No providers found to tap in ${sourcePath}`);
    }
    for (const p of selected) {
      routes[`/__tap/${encodeURIComponent(p.name)}`] = p.baseUrl;
    }

    const { server, outDir, promptsDir, latestPromptPath, capturesLog } = await startProxy(opts, routes);
    console.log(`[tap] Proxy listening on http://${opts.host}:${opts.port} (BEFORE patching config)`);

    try {
      patchOpenClawConfig(opts.configPath, opts.host, opts.port, opts.providerFilter);
    } catch (e) {
      server.close();
      throw e;
    }

    console.log(`[tap] Capturing system prompts into: ${outDir}`);
    console.log(`[tap]   Latest prompt : ${latestPromptPath}`);
    console.log(`[tap]   Unique archive: ${promptsDir}/sys_<hash>.txt`);
    console.log(`[tap]   Request log   : ${capturesLog}`);
    console.log(`[tap] Press Ctrl+C (or send SIGTERM) to stop proxy & AUTO-RESTORE openclaw.json.`);

    let cleaningUp = false;
    const shutdown = (sig) => {
      if (cleaningUp) return;
      cleaningUp = true;
      console.log(`\n[tap] Received ${sig}: restoring ${opts.configPath} and closing proxy...`);
      try {
        restoreOpenClawConfig(opts.configPath);
      } catch (e) {
        console.error(`[tap] Restore failed: ${e.message}`);
      }
      server.close(() => process.exit(0));
      setTimeout(() => process.exit(0), 2000).unref();
    };
    process.on("SIGINT", () => shutdown("SIGINT"));
    process.on("SIGTERM", () => shutdown("SIGTERM"));
    return;
  }

  // Manual single-upstream mode
  if (!opts.upstream) {
    console.error("[ERROR] Specify either --auto, --inspect, --restore, or --upstream <URL>.");
    printUsage();
    process.exit(1);
  }
  const { outDir, promptsDir, latestPromptPath, capturesLog } = await startProxy(opts, routes);
  console.log(`[tap] Manual reverse proxy listening on http://${opts.host}:${opts.port} -> ${redactUrl(opts.upstream)}`);
  console.log(`[tap]   Latest prompt : ${latestPromptPath}`);
  console.log(`[tap]   Unique archive: ${promptsDir}/sys_<hash>.txt`);
  console.log(`[tap]   Request log   : ${capturesLog}`);
}

main().catch((err) => {
  console.error(`[FATAL] ${err.message}`);
  process.exit(1);
});

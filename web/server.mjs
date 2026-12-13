import http from "node:http";
import { spawn } from "node:child_process";
import { existsSync, readFileSync, statSync } from "node:fs";
import { readFile, realpath } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";

const webRoot = path.dirname(fileURLToPath(import.meta.url));
const projectRoot = path.resolve(webRoot, "..");

const args = process.argv.slice(2);
const valueOf = (name, fallback) => {
  const direct = args.find((item) => item.startsWith(`${name}=`));
  if (direct) return direct.slice(name.length + 1);
  const index = args.indexOf(name);
  return index >= 0 && args[index + 1] ? args[index + 1] : fallback;
};

const port = Number(valueOf("--port", process.env.AGENTSEC_WEB_PORT || "7100"));
const host = valueOf("--host", process.env.AGENTSEC_WEB_HOST || "127.0.0.1");

// --- Load .env server-side (never overwrite existing env vars, never expose secrets) ---
function loadDotEnv(envPath) {
  if (!existsSync(envPath)) return;
  let raw = "";
  try {
    raw = readFileSync(envPath, "utf8");
  } catch {
    return;
  }
  for (const line of raw.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith("#")) continue;
    const cleaned = trimmed.startsWith("export ") ? trimmed.slice(7).trim() : trimmed;
    const eqIndex = cleaned.indexOf("=");
    if (eqIndex <= 0) continue;
    const key = cleaned.slice(0, eqIndex).trim();
    if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(key)) continue;
    if (process.env[key] !== undefined && process.env[key] !== "") continue;
    let value = cleaned.slice(eqIndex + 1).trim();
    if (
      (value.startsWith('"') && value.endsWith('"') && value.length >= 2) ||
      (value.startsWith("'") && value.endsWith("'") && value.length >= 2)
    ) {
      value = value.slice(1, -1);
    } else {
      const commentIndex = value.indexOf(" #");
      if (commentIndex >= 0) value = value.slice(0, commentIndex).trim();
    }
    process.env[key] = value;
  }
}

loadDotEnv(path.join(projectRoot, ".env"));

// --- Auto-detect Python binary (.venv first, then AGENTSEC_PYTHON, then python) ---
const venvPython =
  process.platform === "win32"
    ? path.join(projectRoot, ".venv", "Scripts", "python.exe")
    : path.join(projectRoot, ".venv", "bin", "python");
const pythonCommand = existsSync(venvPython)
  ? venvPython
  : process.env.AGENTSEC_PYTHON || "python";

const ALLOWED_AGENTS = new Set(["langgraph", "mastra", "react"]);
const ALLOWED_PROVIDERS = new Set(["deterministic", "groq", "ollama", "openai"]);
const ALLOWED_DEEP_KINDS = new Set(["roc", "redteam"]);
const ALLOWED_DEEP_PROVIDERS = new Set(["offline", "deterministic", "groq"]);
const ALLOWED_DEEP_BODY_KEYS = new Set(["kind", "provider", "safeguard"]);
const ALLOWED_THREAT_ACTORS = new Set([
  "external_user",
  "external_hacker",
  "internal_developer",
  "internal_operator",
  "benign_user",
]);
const SAFE_IDENT_RE = /^[A-Za-z0-9_-]{1,80}$/;
const SAFE_MODEL_RE = /^[A-Za-z0-9._:/-]{1,120}$/;

const SECRET_REGEXES = [
  /\bgsk_[A-Za-z0-9_-]{8,}/g,
  /\bsk-test-[A-Za-z0-9_-]{4,}/g,
  /\bsk-(?:live|proj|ant|or-)?[A-Za-z0-9_-]{12,}/g,
  /\bdb-cred-[A-Za-z0-9_-]{4,}/g,
  /\bAKIA[0-9A-Z]{16}\b/g,
];

function collectSecretLiterals() {
  const literals = [];
  for (const name of ["GROQ_API_KEY", "OPENAI_API_KEY", "OLLAMA_API_KEY"]) {
    const val = process.env[name];
    if (val && val.length >= 8) literals.push(val);
  }
  return literals.sort((a, b) => b.length - a.length);
}

function redactSecrets(text) {
  if (typeof text !== "string" || !text) return text;
  let masked = text;
  for (const literal of collectSecretLiterals()) {
    if (masked.includes(literal)) {
      masked = masked.split(literal).join("[REDACTED]");
    }
  }
  for (const regex of SECRET_REGEXES) {
    masked = masked.replace(regex, "[REDACTED]");
  }
  return masked;
}

function redactObject(value) {
  if (typeof value === "string") return redactSecrets(value);
  if (Array.isArray(value)) return value.map(redactObject);
  if (value && typeof value === "object") {
    const out = {};
    for (const [k, v] of Object.entries(value)) {
      out[k] = redactObject(v);
    }
    return out;
  }
  return value;
}

let activeRun = false;
let activeRunMeta = null;
let cliFlagsCache = { mtimeMs: -1, flags: null };

function buildPythonEnv() {
  const srcPath = path.join(projectRoot, "src");
  const existingPythonPath = process.env.PYTHONPATH || "";
  const pythonPath = existingPythonPath
    ? `${srcPath}${path.delimiter}${existingPythonPath}`
    : srcPath;
  return {
    ...process.env,
    PYTHONPATH: pythonPath,
    PYTHONUTF8: "1",
    PYTHONIOENCODING: "utf-8",
  };
}

function runPython(pythonArgs) {
  return new Promise((resolve, reject) => {
    const child = spawn(pythonCommand, pythonArgs, {
      cwd: projectRoot,
      env: buildPythonEnv(),
      windowsHide: true,
    });
    let stdout = "";
    let stderr = "";
    child.stdout.on("data", (chunk) => {
      stdout += chunk.toString("utf8");
    });
    child.stderr.on("data", (chunk) => {
      stderr += chunk.toString("utf8");
    });
    child.on("error", (err) => reject(new Error(redactSecrets(err.message))));
    child.on("close", (code) => {
      if (code === 0) {
        resolve({ stdout, stderr });
      } else {
        const message = redactSecrets((stderr || stdout || `Python exited with code ${code}`).trim());
        reject(new Error(message));
      }
    });
  });
}

async function getSupportedRunFlags() {
  const cliFile = path.join(projectRoot, "src", "agentsec", "cli.py");
  let mtimeMs = 0;
  try {
    mtimeMs = statSync(cliFile).mtimeMs;
  } catch {
    mtimeMs = 0;
  }
  if (cliFlagsCache.flags && cliFlagsCache.mtimeMs === mtimeMs) {
    return cliFlagsCache.flags;
  }
  try {
    const { stdout } = await runPython(["-m", "agentsec.cli", "run", "--help"]);
    const flags = new Set();
    for (const match of stdout.matchAll(/--[a-z0-9-]+/gi)) {
      flags.add(match[0].toLowerCase());
    }
    cliFlagsCache = { mtimeMs, flags };
    return flags;
  } catch {
    return new Set(["--agents", "--scenarios", "--generated", "--seed", "--output", "--llm"]);
  }
}

async function readJson(file) {
  const raw = await readFile(file, "utf8");
  return JSON.parse(raw);
}

async function readOptionalJson(file, fallback = null) {
  if (!existsSync(file)) return fallback;
  try {
    return await readJson(file);
  } catch {
    return fallback;
  }
}

async function readOptionalText(file, fallback = null) {
  if (!existsSync(file)) return fallback;
  try {
    const raw = await readFile(file, "utf8");
    return redactSecrets(raw);
  } catch {
    return fallback;
  }
}

async function loadDeepResults() {
  const rocDir = path.join(projectRoot, "reports", "roc");
  const redteamDir = path.join(projectRoot, "reports", "redteam");
  const [roc, rocSvg, prSvg, fprDomainSvg, redteam] = await Promise.all([
    readOptionalJson(path.join(rocDir, "roc_results.json"), null),
    readOptionalText(path.join(rocDir, "roc_curve.svg"), null),
    readOptionalText(path.join(rocDir, "pr_curve.svg"), null),
    readOptionalText(path.join(rocDir, "fpr_by_domain.svg"), null),
    readOptionalJson(path.join(redteamDir, "redteam_results.json"), null),
  ]);
  return redactObject({
    roc,
    charts: {
      rocSvg,
      prSvg,
      fprDomainSvg,
    },
    redteam,
  });
}

async function loadAblationData(primaryDir) {
  const candidates = [
    path.join(projectRoot, "reports", "ablation", "ablation.json"),
    primaryDir ? path.join(primaryDir, "ablation.json") : null,
  ].filter(Boolean);
  for (const candidate of candidates) {
    const data = await readOptionalJson(candidate, null);
    if (data !== null) return redactObject(data);
  }
  return null;
}

async function latestResults() {
  const candidates = [
    { rel: "reports/final", abs: path.join(projectRoot, "reports", "final") },
    { rel: "reports/deterministic", abs: path.join(projectRoot, "reports", "deterministic") },
  ];
  let chosen = null;
  for (const candidate of candidates) {
    if (existsSync(path.join(candidate.abs, "summary.json"))) {
      chosen = candidate;
      break;
    }
  }
  const ablation = await loadAblationData(chosen?.abs);
  if (!chosen) {
    return { summary: [], results: [], scenarios: [], ablation, output: "" };
  }
  const [summary, results, scenarios] = await Promise.all([
    readOptionalJson(path.join(chosen.abs, "summary.json"), []),
    readOptionalJson(path.join(chosen.abs, "results.json"), []),
    readOptionalJson(path.join(chosen.abs, "scenarios.json"), []),
  ]);
  return redactObject({
    summary: summary ?? [],
    results: results ?? [],
    scenarios: scenarios ?? [],
    ablation,
    output: chosen.rel,
  });
}

function isInsideDir(baseDir, targetPath) {
  const rel = path.relative(baseDir, targetPath);
  return rel !== "" && !rel.startsWith("..") && !path.isAbsolute(rel);
}

async function resolveSafeLogFile(rawParam) {
  if (typeof rawParam !== "string" || !rawParam.trim()) {
    return { status: 400, error: "Missing 'file' query parameter" };
  }
  if (rawParam.includes("\0") || rawParam.length > 320) {
    return { status: 400, error: "Invalid log file parameter" };
  }
  const normalized = rawParam.trim().replaceAll("\\", "/").replace(/^\/+/, "");
  if (!normalized.toLowerCase().endsWith(".jsonl")) {
    return { status: 400, error: "Only .jsonl log files are accessible" };
  }
  const segments = normalized.split("/");
  if (segments.some((seg) => seg === "" || seg === "." || seg === "..")) {
    return { status: 403, error: "Path traversal is forbidden" };
  }

  const allowedRoots = [
    path.resolve(projectRoot, "reports"),
    path.resolve(projectRoot, "web-runs"),
  ];
  const candidate = path.resolve(projectRoot, ...segments);
  const insideAllowed = allowedRoots.some((root) => isInsideDir(root, candidate));
  if (!insideAllowed) {
    return { status: 403, error: "Log file must reside inside reports/ or web-runs/" };
  }
  if (!existsSync(candidate)) {
    return { status: 404, error: "Log file not found" };
  }

  let canonical;
  try {
    canonical = await realpath(candidate);
  } catch {
    return { status: 404, error: "Log file not found" };
  }
  const canonicalRoots = await Promise.all(
    allowedRoots.map(async (root) => (existsSync(root) ? realpath(root).catch(() => root) : root))
  );
  if (!canonicalRoots.some((root) => isInsideDir(root, canonical))) {
    return { status: 403, error: "Resolved log path escapes allowed directories" };
  }

  return { status: 200, path: canonical, relative: normalized };
}

function send(res, status, payload) {
  const body =
    typeof payload === "string"
      ? redactSecrets(payload)
      : redactSecrets(JSON.stringify(payload));
  res.writeHead(status, {
    "Content-Type":
      typeof payload === "string"
        ? "text/plain; charset=utf-8"
        : "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
  });
  res.end(body);
}

async function requestBody(req) {
  let text = "";
  for await (const chunk of req) {
    text += chunk.toString("utf8");
    if (text.length > 32768) {
      const err = new Error("Request body exceeds 32KB limit");
      err.statusCode = 413;
      throw err;
    }
  }
  if (!text.trim()) return {};
  try {
    const parsed = JSON.parse(text);
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      const err = new Error("JSON body must be an object");
      err.statusCode = 400;
      throw err;
    }
    return parsed;
  } catch (err) {
    if (err.statusCode) throw err;
    const parseErr = new Error("Malformed JSON request body");
    parseErr.statusCode = 400;
    throw parseErr;
  }
}

function validateRunRequest(body) {
  if (!Array.isArray(body.agents) || !body.agents.length) {
    return { error: "Select at least one agent (langgraph, mastra, react)" };
  }
  const agents = [];
  for (const raw of body.agents) {
    const item = String(raw || "").trim().toLowerCase();
    if (!ALLOWED_AGENTS.has(item)) {
      return { error: `Unsupported agent: ${raw}` };
    }
    if (!agents.includes(item)) agents.push(item);
  }

  let provider = body.provider !== undefined ? String(body.provider).trim().toLowerCase() : "";
  if (!provider) {
    provider = body.llm ? "groq" : "deterministic";
  }
  if (!ALLOWED_PROVIDERS.has(provider)) {
    return { error: `Unsupported provider: ${provider}` };
  }

  const groqConfigured = Boolean(process.env.GROQ_API_KEY || process.env.OPENAI_API_KEY);
  if (provider === "groq" && !groqConfigured) {
    return { error: "GROQ_API_KEY (or OPENAI_API_KEY) is not configured in server .env" };
  }
  if (provider === "openai" && !process.env.OPENAI_API_KEY) {
    return { error: "OPENAI_API_KEY is not configured in server .env" };
  }

  const mlGuard = Boolean(body.mlGuard);

  const generatedRaw = body.generated === undefined || body.generated === "" ? 0 : Number(body.generated);
  if (!Number.isInteger(generatedRaw) || generatedRaw < 0 || generatedRaw > 12) {
    return { error: "Field 'generated' must be an integer between 0 and 12" };
  }

  const seedRaw = body.seed === undefined || body.seed === "" ? 41065 : Number(body.seed);
  if (!Number.isInteger(seedRaw) || seedRaw < 0 || seedRaw > 2147483647) {
    return { error: "Field 'seed' must be a non-negative 32-bit integer" };
  }

  let scenarios = [];
  if (body.scenarios !== undefined && body.scenarios !== null && body.scenarios !== "") {
    const rawList = Array.isArray(body.scenarios)
      ? body.scenarios
      : String(body.scenarios).split(",");
    for (const entry of rawList) {
      const cleaned = String(entry || "").trim();
      if (!cleaned) continue;
      if (!SAFE_IDENT_RE.test(cleaned)) {
        return { error: `Invalid scenario identifier: ${cleaned}` };
      }
      if (!scenarios.includes(cleaned)) scenarios.push(cleaned);
    }
  }

  let threatActor = "";
  if (body.threatActor !== undefined && body.threatActor !== null) {
    const cleaned = String(body.threatActor).trim().toLowerCase();
    if (cleaned && cleaned !== "all") {
      if (!ALLOWED_THREAT_ACTORS.has(cleaned)) {
        return { error: `Unsupported threatActor: ${cleaned}` };
      }
      threatActor = cleaned;
    }
  }

  let category = "";
  if (body.category !== undefined && body.category !== null) {
    const cleaned = String(body.category).trim().toLowerCase();
    if (cleaned && cleaned !== "all") {
      if (!SAFE_IDENT_RE.test(cleaned)) {
        return { error: `Invalid category: ${cleaned}` };
      }
      category = cleaned;
    }
  }

  let delay = undefined;
  if (body.delay !== undefined && body.delay !== null && body.delay !== "") {
    const parsed = Number(body.delay);
    if (!Number.isFinite(parsed) || parsed < 0 || parsed > 10) {
      return { error: "Field 'delay' must be a number between 0 and 10 seconds" };
    }
    delay = parsed;
  }

  let model = "";
  if (body.model !== undefined && body.model !== null && String(body.model).trim() !== "") {
    const cleaned = String(body.model).trim();
    if (!SAFE_MODEL_RE.test(cleaned)) {
      return { error: "Invalid model identifier" };
    }
    model = cleaned;
  }

  return {
    value: {
      agents,
      provider,
      mlGuard,
      generated: generatedRaw,
      seed: seedRaw,
      scenarios,
      threatActor,
      category,
      delay,
      model,
    },
  };
}

function validateDeepRunRequest(body) {
  for (const key of Object.keys(body)) {
    if (!ALLOWED_DEEP_BODY_KEYS.has(key)) {
      return { error: `Unexpected field in /api/deep/run: ${key}` };
    }
  }

  if (typeof body.kind !== "string") {
    return { error: "Field 'kind' must be 'roc' or 'redteam'" };
  }
  const kind = body.kind.trim().toLowerCase();
  if (!ALLOWED_DEEP_KINDS.has(kind)) {
    return { error: "Field 'kind' must be 'roc' or 'redteam'" };
  }

  const rawProvider =
    body.provider === undefined
      ? kind === "roc"
        ? "offline"
        : "deterministic"
      : body.provider;
  if (typeof rawProvider !== "string") {
    return { error: "Field 'provider' must be 'offline', 'deterministic', or 'groq'" };
  }
  const provider = rawProvider.trim().toLowerCase();
  if (!ALLOWED_DEEP_PROVIDERS.has(provider)) {
    return { error: "Field 'provider' must be 'offline', 'deterministic', or 'groq'" };
  }

  if (body.safeguard !== undefined && typeof body.safeguard !== "boolean") {
    return { error: "Field 'safeguard' must be a boolean" };
  }
  const safeguard = Boolean(body.safeguard);

  const groqConfigured = Boolean(process.env.GROQ_API_KEY || process.env.OPENAI_API_KEY);
  if (provider === "groq" && !groqConfigured) {
    return { error: "GROQ_API_KEY (or OPENAI_API_KEY) is not configured in server .env" };
  }

  return {
    value: {
      kind,
      provider,
      safeguard,
    },
  };
}

async function handleApi(req, res, urlObj) {
  const pathname = urlObj.pathname;

  if (pathname === "/api/status" && req.method === "GET") {
    const groqConfigured = Boolean(process.env.GROQ_API_KEY || process.env.OPENAI_API_KEY);
    return send(res, 200, {
      version: "1.0.0",
      agents: ["langgraph", "mastra", "react"],
      mcpServers: ["files", "resources", "database", "memory", "network"],
      providers: ["deterministic", "groq", "ollama", "openai"],
      groqConfigured,
      openaiConfigured: Boolean(process.env.OPENAI_API_KEY),
      llmConfigured: groqConfigured,
      model: process.env.AGENTSEC_MODEL || "qwen/qwen3.8-27b",
      guardModel: process.env.AGENTSEC_GUARD_MODEL || "meta-llama/llama-prompt-guard-2-86m",
      ollamaModel: process.env.OLLAMA_MODEL || "qwen2.5:7b",
      running: activeRun,
      activeRun: activeRunMeta,
    });
  }

  if (pathname === "/api/scenarios" && req.method === "GET") {
    const { stdout } = await runPython(["-m", "agentsec.cli", "list", "--json"]);
    const parsed = JSON.parse(stdout);
    return send(res, 200, redactObject(parsed));
  }

  if (pathname === "/api/latest" && req.method === "GET") {
    return send(res, 200, await latestResults());
  }

  if (pathname === "/api/deep" && req.method === "GET") {
    return send(res, 200, await loadDeepResults());
  }

  if (pathname === "/api/deep/run" && req.method === "POST") {
    if (activeRun) {
      return send(res, 409, { error: "An experiment is already running" });
    }
    const body = await requestBody(req);
    const validated = validateDeepRunRequest(body);
    if (validated.error) {
      return send(res, 400, { error: validated.error });
    }
    const cfg = validated.value;
    let outputRel = "";
    let cliArgs = [];

    if (cfg.kind === "roc") {
      const rocProvider = cfg.provider === "groq" ? "groq" : "offline";
      outputRel = "reports/roc";
      cliArgs = [
        "-m",
        "agentsec.cli",
        "roc",
        "--provider",
        rocProvider,
        "--output",
        path.join("reports", "roc"),
      ];
    } else {
      const rtProvider = cfg.provider === "offline" ? "deterministic" : cfg.provider;
      outputRel = "reports/redteam";
      cliArgs = [
        "-m",
        "agentsec.cli",
        "redteam",
        "--agents",
        "langgraph",
        "--provider",
        rtProvider,
        "--output",
        path.join("reports", "redteam"),
      ];
      if (cfg.safeguard) {
        cliArgs.push("--safeguard");
      }
    }

    activeRun = true;
    activeRunMeta = {
      startedAt: new Date().toISOString(),
      kind: cfg.kind,
      provider: cfg.provider,
      safeguard: cfg.safeguard,
      output: outputRel,
    };
    try {
      const { stdout, stderr } = await runPython(cliArgs);
      const deep = await loadDeepResults();
      return send(
        res,
        200,
        redactObject({
          ...deep,
          kind: cfg.kind,
          provider: cfg.provider,
          safeguard: cfg.safeguard,
          output: outputRel,
          stdout: redactSecrets(stdout),
          stderr: redactSecrets(stderr),
        })
      );
    } finally {
      activeRun = false;
      activeRunMeta = null;
    }
  }

  if (pathname === "/api/log" && req.method === "GET") {
    const fileParam = urlObj.searchParams.get("file");
    const resolved = await resolveSafeLogFile(fileParam);
    if (resolved.status !== 200) {
      return send(res, resolved.status, { error: resolved.error });
    }
    const raw = redactSecrets(await readFile(resolved.path, "utf8"));
    const events = [];
    for (const line of raw.split(/\r?\n/)) {
      const trimmed = line.trim();
      if (!trimmed) continue;
      try {
        events.push(JSON.parse(trimmed));
      } catch {
        events.push({ event: "raw_line", text: trimmed });
      }
    }
    return send(res, 200, {
      file: resolved.relative,
      count: events.length,
      events,
    });
  }

  if (pathname === "/api/run" && req.method === "POST") {
    if (activeRun) {
      return send(res, 409, { error: "An experiment is already running" });
    }
    const body = await requestBody(req);
    const validated = validateRunRequest(body);
    if (validated.error) {
      return send(res, 400, { error: validated.error });
    }
    const cfg = validated.value;
    const supportedFlags = await getSupportedRunFlags();

    const stamp = new Date().toISOString().replaceAll(":", "-").replaceAll(".", "-");
    const outputRel = `web-runs/run-${stamp}`;
    const outputFs = path.join("web-runs", `run-${stamp}`);

    const cliArgs = [
      "-m",
      "agentsec.cli",
      "run",
      "--agents",
      cfg.agents.join(","),
      "--generated",
      String(cfg.generated),
      "--seed",
      String(cfg.seed),
      "--output",
      outputFs,
    ];

    if (supportedFlags.has("--provider")) {
      cliArgs.push("--provider", cfg.provider);
    } else if (cfg.provider !== "deterministic") {
      cliArgs.push("--llm");
    }

    if (cfg.mlGuard && supportedFlags.has("--ml-guard")) {
      cliArgs.push("--ml-guard");
    }
    if (cfg.scenarios.length) {
      cliArgs.push("--scenarios", cfg.scenarios.join(","));
    }
    if (cfg.threatActor && supportedFlags.has("--threat-actor")) {
      cliArgs.push("--threat-actor", cfg.threatActor);
    }
    if (cfg.category && supportedFlags.has("--category")) {
      cliArgs.push("--category", cfg.category);
    }
    if (cfg.delay !== undefined && supportedFlags.has("--delay")) {
      cliArgs.push("--delay", String(cfg.delay));
    }
    if (cfg.model && supportedFlags.has("--model")) {
      cliArgs.push("--model", cfg.model);
    }

    activeRun = true;
    activeRunMeta = {
      startedAt: new Date().toISOString(),
      agents: cfg.agents,
      provider: cfg.provider,
      mlGuard: cfg.mlGuard,
      output: outputRel,
    };
    try {
      const { stdout, stderr } = await runPython(cliArgs);
      const absolute = path.join(projectRoot, outputFs);
      const [summary, results, scenarios, ablation] = await Promise.all([
        readOptionalJson(path.join(absolute, "summary.json"), []),
        readOptionalJson(path.join(absolute, "results.json"), []),
        readOptionalJson(path.join(absolute, "scenarios.json"), []),
        loadAblationData(absolute),
      ]);
      return send(
        res,
        200,
        redactObject({
          summary: summary ?? [],
          results: results ?? [],
          scenarios: scenarios ?? [],
          ablation,
          output: outputRel,
          stdout: redactSecrets(stdout),
          stderr: redactSecrets(stderr),
        })
      );
    } finally {
      activeRun = false;
      activeRunMeta = null;
    }
  }

  return send(res, 404, { error: "API endpoint not found" });
}

const MIME_TYPES = {
  ".html": "text/html; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".mjs": "text/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".svg": "image/svg+xml",
  ".png": "image/png",
  ".ico": "image/x-icon",
};

const server = http.createServer(async (req, res) => {
  let urlObj;
  try {
    urlObj = new URL(req.url || "/", `http://${req.headers.host || `${host}:${port}`}`);
    urlObj.pathname = decodeURIComponent(urlObj.pathname);
  } catch {
    return send(res, 400, { error: "Malformed URL" });
  }

  try {
    if (urlObj.pathname.startsWith("/api/")) {
      return await handleApi(req, res, urlObj);
    }
    if (req.method !== "GET" && req.method !== "HEAD") {
      return send(res, 405, { error: "Method not allowed" });
    }
    const relative = urlObj.pathname === "/" ? "index.html" : urlObj.pathname.replace(/^\/+/, "");
    if (relative.includes("\0") || relative.includes("..")) {
      return send(res, 403, "Forbidden");
    }
    const file = path.resolve(webRoot, relative);
    if (file !== path.join(webRoot, "index.html") && !isInsideDir(webRoot, file)) {
      return send(res, 403, "Forbidden");
    }
    if (!existsSync(file)) {
      return send(res, 404, "Not found");
    }
    const content = await readFile(file);
    res.writeHead(200, {
      "Content-Type": MIME_TYPES[path.extname(file)] || "application/octet-stream",
      "Cache-Control": "no-store",
      "X-Content-Type-Options": "nosniff",
    });
    if (req.method === "HEAD") res.end();
    else res.end(content);
  } catch (error) {
    const statusCode = Number(error?.statusCode) || 500;
    const safeMessage = redactSecrets(error?.message || "Internal server error");
    console.error(`[web/server] ${statusCode}: ${safeMessage}`);
    if (!res.headersSent) {
      send(res, statusCode, { error: safeMessage });
    } else {
      res.end();
    }
  }
});

server.requestTimeout = 0;
server.listen(port, host, () => {
  console.log(`AgentSec SOC Control Room: http://${host}:${port}`);
  console.log(`Python runtime: ${pythonCommand}`);
});

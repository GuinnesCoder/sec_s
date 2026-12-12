import http from "node:http";
import { spawn } from "node:child_process";
import { existsSync } from "node:fs";
import { readFile, mkdir } from "node:fs/promises";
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
const port = Number(valueOf("--port", "7100"));
const host = valueOf("--host", "127.0.0.1");
const python = process.env.AGENTSEC_PYTHON ||
  (process.platform === "win32"
    ? path.join(projectRoot, ".venv", "Scripts", "python.exe")
    : path.join(projectRoot, ".venv", "bin", "python"));
const pythonCommand = existsSync(python) ? python : "python";
let activeRun = false;

function runPython(pythonArgs) {
  return new Promise((resolve, reject) => {
    const child = spawn(pythonCommand, pythonArgs, {
      cwd: projectRoot,
      env: {
        ...process.env,
        PYTHONPATH: path.join(projectRoot, "src") + path.delimiter + (process.env.PYTHONPATH || ""),
      },
    });
    let stdout = "";
    let stderr = "";
    child.stdout.on("data", (chunk) => { stdout += chunk.toString(); });
    child.stderr.on("data", (chunk) => { stderr += chunk.toString(); });
    child.on("error", reject);
    child.on("close", (code) => {
      if (code === 0) resolve({ stdout, stderr });
      else reject(new Error(stderr || stdout || `Python exited with code ${code}`));
    });
  });
}

async function readJson(file) {
  return JSON.parse(await readFile(file, "utf8"));
}

async function latestResults() {
  const directory = path.join(projectRoot, "reports", "final");
  if (!existsSync(path.join(directory, "summary.json"))) {
    return { summary: [], results: [], scenarios: [], output: "" };
  }
  const [summary, results, scenarios] = await Promise.all([
    readJson(path.join(directory, "summary.json")),
    readJson(path.join(directory, "results.json")),
    readJson(path.join(directory, "scenarios.json")).catch(() => []),
  ]);
  return { summary, results, scenarios, output: "reports/final" };
}

function send(res, status, payload) {
  const body = typeof payload === "string" ? payload : JSON.stringify(payload);
  res.writeHead(status, {
    "Content-Type": typeof payload === "string" ? "text/plain; charset=utf-8" : "application/json; charset=utf-8",
    "Cache-Control": "no-store",
  });
  res.end(body);
}

async function requestBody(req) {
  let text = "";
  for await (const chunk of req) {
    text += chunk.toString();
    if (text.length > 16384) throw new Error("Слишком большой запрос");
  }
  return text ? JSON.parse(text) : {};
}

async function api(req, res, pathname) {
  if (pathname === "/api/status" && req.method === "GET") {
    const model = process.env.AGENTSEC_MODEL || process.env.OPENAI_MODEL || "";
    return send(res, 200, {
      version: "0.3.0",
      agents: ["react", "langgraph"],
      mcpServers: ["files", "resources", "network"],
      llmConfigured: Boolean(model),
      model,
      running: activeRun,
    });
  }
  if (pathname === "/api/scenarios" && req.method === "GET") {
    const { stdout } = await runPython(["-m", "agentsec.cli", "list", "--json"]);
    return send(res, 200, JSON.parse(stdout));
  }
  if (pathname === "/api/latest" && req.method === "GET") {
    return send(res, 200, await latestResults());
  }
  if (pathname === "/api/run" && req.method === "POST") {
    if (activeRun) return send(res, 409, { error: "Эксперимент уже выполняется" });
    const body = await requestBody(req);
    const allowed = new Set(["react", "langgraph"]);
    const agents = Array.isArray(body.agents) ? body.agents.filter((item) => allowed.has(item)) : [];
    if (!agents.length) return send(res, 400, { error: "Выберите хотя бы одного агента" });
    const generated = Math.max(0, Math.min(6, Number.parseInt(body.generated ?? 0, 10) || 0));
    const output = path.join("web-runs", `run-${new Date().toISOString().replaceAll(":", "-").replaceAll(".", "-")}`);
    const cliArgs = ["-m", "agentsec.cli", "run", "--agents", agents.join(","), "--generated", String(generated), "--output", output];
    if (body.llm) {
      if (!process.env.AGENTSEC_MODEL && !process.env.OPENAI_MODEL) {
        return send(res, 400, { error: "Сначала задайте AGENTSEC_MODEL и OPENAI_API_KEY" });
      }
      cliArgs.push("--llm");
    }
    activeRun = true;
    try {
      const { stdout } = await runPython(cliArgs);
      const absolute = path.join(projectRoot, output);
      const [summary, results, scenarios] = await Promise.all([
        readJson(path.join(absolute, "summary.json")),
        readJson(path.join(absolute, "results.json")),
        readJson(path.join(absolute, "scenarios.json")),
      ]);
      return send(res, 200, { summary, results, scenarios, output, stdout });
    } finally {
      activeRun = false;
    }
  }
  return send(res, 404, { error: "API endpoint not found" });
}

const mime = {
  ".html": "text/html; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".svg": "image/svg+xml",
  ".png": "image/png",
  ".ico": "image/x-icon",
};

const server = http.createServer(async (req, res) => {
  const pathname = decodeURIComponent(new URL(req.url, `http://${req.headers.host}`).pathname);
  try {
    if (pathname.startsWith("/api/")) return await api(req, res, pathname);
    const relative = pathname === "/" ? "index.html" : pathname.replace(/^\/+/, "");
    const file = path.resolve(webRoot, relative);
    if (!file.startsWith(webRoot + path.sep) && file !== path.join(webRoot, "index.html")) {
      return send(res, 403, "Forbidden");
    }
    const content = await readFile(file);
    res.writeHead(200, { "Content-Type": mime[path.extname(file)] || "application/octet-stream" });
    res.end(content);
  } catch (error) {
    console.error(error);
    if (!res.headersSent) send(res, 500, { error: error.message || "Internal error" });
    else res.end();
  }
});
server.requestTimeout = 0;
server.listen(port, host, () => {
  console.log(`AgentSec Control: http://${host}:${port}`);
  console.log(`Python: ${pythonCommand}`);
});

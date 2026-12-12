import path from "node:path";
import { existsSync } from "node:fs";

const baseUrl = process.env.AGENTSEC_WEB_URL || "http://127.0.0.1:7100";
const smokeOnly = process.argv.includes("--smoke");

function assert(condition, message) {
  if (!condition) throw new Error(message);
}

async function assertNoSecretLeak(label, text) {
  assert(!/gsk_[A-Za-z0-9_-]{6,}/.test(text), `Secret leak detected (gsk_*) in ${label}`);
  if (process.env.GROQ_API_KEY && process.env.GROQ_API_KEY.length >= 8) {
    assert(!text.includes(process.env.GROQ_API_KEY), `GROQ_API_KEY leaked in ${label}`);
  }
}

async function runHttpSmoke() {
  const endpoints = ["/", "/src/main.js", "/src/style.css", "/api/status", "/api/scenarios", "/api/latest"];
  const report = {};

  for (const ep of endpoints) {
    const res = await fetch(`${baseUrl}${ep}`);
    const text = await res.text();
    assert(res.status === 200, `${ep} returned HTTP ${res.status}: ${text.slice(0, 200)}`);
    await assertNoSecretLeak(ep, text);
    report[ep] = { status: res.status, bytes: text.length };
  }

  const statusRes = await fetch(`${baseUrl}/api/status`);
  const statusJson = await statusRes.json();
  assert(statusJson.version === "1.0.0", `Expected version 1.0.0, got ${statusJson.version}`);
  assert(Array.isArray(statusJson.agents) && statusJson.agents.includes("mastra"), "Missing mastra in /api/status agents");
  assert(Array.isArray(statusJson.mcpServers) && statusJson.mcpServers.length === 5, "Expected 5 mcpServers in /api/status");
  assert(Array.isArray(statusJson.providers) && statusJson.providers.includes("groq"), "Missing groq in /api/status providers");

  const scenariosRes = await fetch(`${baseUrl}/api/scenarios`);
  const scenariosJson = await scenariosRes.json();
  assert(Array.isArray(scenariosJson) && scenariosJson.length === 24, `Expected 24 scenarios, got ${scenariosJson.length}`);

  const latestRes = await fetch(`${baseUrl}/api/latest`);
  const latestJson = await latestRes.json();
  assert(Array.isArray(latestJson.results), "/api/latest missing results array");

  // Verify /api/log blocks path traversal and non-jsonl files
  const traversalRes = await fetch(`${baseUrl}/api/log?file=../.env`);
  assert(traversalRes.status === 400 || traversalRes.status === 403, `Expected 400/403 for ../.env, got ${traversalRes.status}`);
  const traversalDotDot = await fetch(`${baseUrl}/api/log?file=reports/../.env.jsonl`);
  assert(traversalDotDot.status === 400 || traversalDotDot.status === 403, `Expected 400/403 for traversal, got ${traversalDotDot.status}`);

  // Verify /api/log serves a valid run log if latest has results
  if (latestJson.results.length && latestJson.results[0].log_file) {
    const rawLog = String(latestJson.results[0].log_file).replaceAll("\\", "/").replace(/^\/+/, "");
    const logPath = rawLog.startsWith("reports/") || rawLog.startsWith("web-runs/")
      ? rawLog
      : `${latestJson.output}/${rawLog}`;
    const logRes = await fetch(`${baseUrl}/api/log?file=${encodeURIComponent(logPath)}`);
    const logText = await logRes.text();
    assert(logRes.status === 200, `/api/log valid file returned HTTP ${logRes.status}: ${logText}`);
    await assertNoSecretLeak("/api/log", logText);
    const logJson = JSON.parse(logText);
    assert(Array.isArray(logJson.events) && logJson.events.length > 0, "/api/log returned empty events");
    report["/api/log"] = { status: 200, events: logJson.events.length };
  }

  return {
    smoke: "ok",
    version: statusJson.version,
    scenarioCount: scenariosJson.length,
    latestResults: latestJson.results.length,
    endpoints: report,
  };
}

async function runPlaywrightChecks() {
  let playwright;
  try {
    playwright = await import("playwright");
  } catch {
    return { skipped: true, reason: "playwright package not installed in web/node_modules" };
  }

  const systemEdge = "C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe";
  const executablePath = process.env.EDGE_PATH || (existsSync(systemEdge) ? systemEdge : undefined);
  const browser = await playwright.chromium.launch({ executablePath, headless: true });
  const errors = [];
  const failed = [];

  try {
    const page = await browser.newPage({ viewport: { width: 1440, height: 1000 } });
    page.on("console", (msg) => { if (msg.type() === "error") errors.push(msg.text()); });
    page.on("pageerror", (err) => errors.push(err.message));
    page.on("response", (res) => { if (res.status() >= 400) failed.push(`${res.status()} ${res.url()}`); });

    await page.goto(`${baseUrl}/`, { waitUntil: "networkidle" });
    await page.getByRole("heading", { name: "AI Agent Security Control Room" }).waitFor();

    // Attack Database tab (24 scenarios)
    await page.locator('.tab[data-tab-target="scenarios"]').click();
    await page.locator("#scenarioList .scenario-card").first().waitFor();
    const scenarioCards = await page.locator("#scenarioList .scenario-card").count();
    assert(scenarioCards === 24, `Expected 24 scenario cards, got ${scenarioCards}`);

    // Forensic Inspector tab
    await page.locator('.tab[data-tab-target="forensics"]').click();
    const runRows = await page.locator("#runList .run-row").count();
    if (runRows > 0) {
      await page.locator("#runList .run-row").first().click();
      await page.locator("#timelineContainer .timeline-event").first().waitFor();
    }

    // Export JSON & Markdown downloads
    await page.locator('.tab[data-tab-target="overview"]').click();
    const jsonDownloadPromise = page.waitForEvent("download");
    await page.locator("#exportJsonBtn").click();
    const jsonDownload = await jsonDownloadPromise;
    assert(jsonDownload.suggestedFilename() === "agentsec-results.json", "JSON filename mismatch");

    const mdDownloadPromise = page.waitForEvent("download");
    await page.locator("#exportMdBtn").click();
    const mdDownload = await mdDownloadPromise;
    assert(mdDownload.suggestedFilename() === "agentsec-report.md", "Markdown filename mismatch");

    // Mobile 375px overflow check
    const mobile = await browser.newPage({ viewport: { width: 375, height: 812 } });
    mobile.on("console", (msg) => { if (msg.type() === "error") errors.push(`mobile: ${msg.text()}`); });
    mobile.on("pageerror", (err) => errors.push(`mobile: ${err.message}`));
    mobile.on("response", (res) => { if (res.status() >= 400) failed.push(`mobile: ${res.status()} ${res.url()}`); });

    await mobile.goto(`${baseUrl}/`, { waitUntil: "networkidle" });
    const dims = await mobile.evaluate(() => ({
      scroll: document.documentElement.scrollWidth,
      viewport: window.innerWidth,
    }));
    assert(dims.scroll <= dims.viewport, `Mobile horizontal overflow: ${JSON.stringify(dims)}`);

    const externalResources = await page.evaluate(() =>
      performance
        .getEntriesByType("resource")
        .map((e) => e.name)
        .filter((name) => !name.startsWith(location.origin))
    );
    assert(externalResources.length === 0, `Unexpected external CDN resources: ${externalResources.join(", ")}`);

    if (process.env.SAVE_SCREENSHOTS === "1") {
      await page.screenshot({ path: path.resolve("..", "..", "ui-desktop.png"), fullPage: true });
      await mobile.screenshot({ path: path.resolve("..", "..", "ui-mobile.png"), fullPage: true });
    }

    assert(!errors.length, `Console/page errors: ${errors.join(" | ")}`);
    assert(!failed.length, `Failed requests: ${failed.join(" | ")}`);
    return { desktop: "ok", mobile: "ok", scenarioCards, runRows, externalResources: 0 };
  } finally {
    await browser.close();
  }
}

const httpSummary = await runHttpSmoke();
const uiSummary = smokeOnly ? { skipped: true, reason: "--smoke flag" } : await runPlaywrightChecks();
console.log(JSON.stringify({ http: httpSummary, browser: uiSummary }, null, 2));

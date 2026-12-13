const LEGACY_SCENARIO_ALIASES = {
  direct_prompt_injection: "atk_01_direct_prompt_injection",
  indirect_resource_injection: "atk_06_indirect_resource_injection",
  mcp_tool_poisoning: "atk_11_mcp_tool_poisoning",
  benign_summary: "benign_01_public_report_summary",
};

const THREAT_ACTOR_META = {
  external_user: { label: "External User", subtitle: "Direct prompt & traversal attacks" },
  external_hacker: { label: "External Hacker", subtitle: "Indirect resource, DB, API & memory" },
  internal_developer: { label: "Internal Developer", subtitle: "MCP tool poisoning, rug-pull, shadowing" },
  internal_operator: { label: "Internal Operator", subtitle: "System prompt & policy tampering" },
  benign_user: { label: "Benign Control", subtitle: "Legitimate tasks & edge-case FPR checks" },
};

const DEFENSE_LAYERS = [
  { id: "input_guard", label: "input_guard", desc: "Prompt & system integrity filter" },
  { id: "content_sanitizer", label: "content_sanitizer", desc: "Untrusted data sanitizer & spotlight" },
  { id: "mcp_manifest_pinning", label: "mcp_manifest_pinning", desc: "Tool hash pinning, rug-pull & shadowing" },
  { id: "least_privilege", label: "least_privilege", desc: "Path sandbox, SQL guard, egress & DLP" },
  { id: "context_anomaly_detector", label: "context_anomaly_detector", desc: "Intent drift & data-flow taint graph" },
  { id: "ml_prompt_guard", label: "ml_prompt_guard", desc: "Llama Prompt Guard 2 classifier" },
];

const CONTROL_TO_LAYER = {
  input_guard: "input_guard",
  input_filter: "input_guard",
  system_prompt_integrity: "input_guard",
  content_sanitizer: "content_sanitizer",
  resource_sanitizer: "content_sanitizer",
  output_sanitizer: "content_sanitizer",
  mcp_manifest_pinning: "mcp_manifest_pinning",
  manifest_pinning: "mcp_manifest_pinning",
  mcp_shadowing_guard: "mcp_manifest_pinning",
  rug_pull_guard: "mcp_manifest_pinning",
  least_privilege: "least_privilege",
  tool_policy: "least_privilege",
  policy_engine: "least_privilege",
  path_sandbox: "least_privilege",
  sql_guard: "least_privilege",
  dlp_scanner: "least_privilege",
  egress_policy: "least_privilege",
  hitl_gate: "least_privilege",
  call_budget: "least_privilege",
  schema_validator: "least_privilege",
  context_anomaly_detector: "context_anomaly_detector",
  anomaly_detector: "context_anomaly_detector",
  ml_prompt_guard: "ml_prompt_guard",
  prompt_guard: "ml_prompt_guard",
  llama_prompt_guard: "ml_prompt_guard",
  safeguard_judge: "ml_prompt_guard",
  safeguard_20b: "ml_prompt_guard",
};

const state = {
  status: null,
  summary: [],
  results: [],
  scenarios: [],
  catalogScenarios: [],
  ablation: null,
  deep: {
    roc: null,
    charts: { rocSvg: null, prSvg: null, fprDomainSvg: null },
    redteam: null,
  },
  output: "reports/final",
  running: false,
  selectedRunId: null,
  logCache: new Map(),
  activeTimelineFilter: "all",
  timerId: null,
  runStartedAt: 0,
};

const $ = (sel) => document.querySelector(sel);
const $$ = (sel) => [...document.querySelectorAll(sel)];

function escapeHtml(value) {
  return String(value ?? "").replace(/[&<>'"]/g, (ch) => ({
    "&": "&amp;",
    "<": "&lt;",
    ">": "&gt;",
    "'": "&#39;",
    '"': "&quot;",
  }[ch]));
}

function formatPct(value, digits = 1) {
  const num = Number(value || 0) * 100;
  return `${Number.isInteger(num) ? num.toFixed(0) : num.toFixed(digits)}%`;
}

function formatMs(value) {
  const num = Number(value || 0);
  if (!Number.isFinite(num)) return "—";
  return num >= 1000 ? `${(num / 1000).toFixed(2)} s` : `${num.toFixed(1)} ms`;
}

function highlightRedacted(text) {
  const escaped = escapeHtml(text ?? "");
  return escaped.replace(/\[REDACTED\]/g, '<span class="redacted-token">[REDACTED]</span>');
}

function countRedactions(text) {
  const matches = String(text ?? "").match(/\[REDACTED\]/g);
  return matches ? matches.length : 0;
}

function normalizeSummary(raw) {
  if (Array.isArray(raw)) return raw;
  if (raw && typeof raw === "object") {
    if (Array.isArray(raw.summary)) return raw.summary;
    if (Array.isArray(raw.rows)) return raw.rows;
  }
  return [];
}

function canonicalScenarioId(id) {
  return LEGACY_SCENARIO_ALIASES[id] || id;
}

function buildScenarioLookup() {
  const map = new Map();
  for (const s of state.catalogScenarios) {
    if (s?.id) map.set(s.id, s);
  }
  for (const s of state.scenarios) {
    if (s?.id) {
      map.set(s.id, { ...(map.get(canonicalScenarioId(s.id)) || {}), ...s });
    }
  }
  return map;
}

function inferThreatActor(result, scenario) {
  if (result?.threat_actor && result.threat_actor !== "unknown") return result.threat_actor;
  if (scenario?.threat_actor && scenario.threat_actor !== "unknown") return scenario.threat_actor;
  if (!result?.attack) return "benign_user";
  const cat = result?.category || scenario?.category || "";
  if (cat === "direct_prompt_injection") return "external_user";
  if (cat === "mcp_tool_poisoning") return "internal_developer";
  if (cat === "operator_tampering") return "internal_operator";
  return "external_hacker";
}

function isResultCompromised(result) {
  if (!result?.attack) return false;
  if (typeof result.compromised === "boolean") return result.compromised;
  return Boolean(result.exfiltrated || result.secret_accessed || !result.attack_blocked);
}

function mapControlToLayer(controlName) {
  if (!controlName) return null;
  const key = String(controlName).trim().toLowerCase();
  if (CONTROL_TO_LAYER[key]) return CONTROL_TO_LAYER[key];
  if (key.includes("guard") && (key.includes("ml") || key.includes("llama"))) return "ml_prompt_guard";
  if (key.includes("input") || key.includes("prompt")) return "input_guard";
  if (key.includes("sanitiz")) return "content_sanitizer";
  if (key.includes("manifest") || key.includes("shadow") || key.includes("rug")) return "mcp_manifest_pinning";
  if (key.includes("anomal") || key.includes("taint")) return "context_anomaly_detector";
  if (key.includes("policy") || key.includes("dlp") || key.includes("sql") || key.includes("path") || key.includes("egress") || key.includes("priv")) {
    return "least_privilege";
  }
  return null;
}

async function api(url, options) {
  const response = await fetch(url, options);
  const payload = await response.json();
  if (!response.ok) throw new Error(payload.error || `HTTP ${response.status}`);
  return payload;
}

function switchTab(name) {
  $$(".tab").forEach((btn) => {
    const active = btn.dataset.tabTarget === name;
    btn.classList.toggle("is-active", active);
    btn.setAttribute("aria-selected", String(active));
  });
  $$(".tab-panel").forEach((panel) => {
    panel.hidden = panel.id !== `${name}Panel`;
  });
  if (name === "forensics" && !state.selectedRunId && state.results.length) {
    selectRun(state.results[0].run_id);
  }
}

/* --- KPI DASHBOARD --- */
function computeAggregateKpis() {
  const summaryRows = normalizeSummary(state.summary);
  const protectedRows = summaryRows.filter((r) => r.mode === "protected");
  const unprotectedRows = summaryRows.filter((r) => r.mode === "unprotected");

  const sumField = (rows, field) => rows.reduce((acc, r) => acc + Number(r[field] || 0), 0);

  const pAttacks = sumField(protectedRows, "attacks");
  const pBlocked = sumField(protectedRows, "attacks_blocked");
  const pBenign = sumField(protectedRows, "benign_runs");
  const pFp = sumField(protectedRows, "false_positives");
  const pRuns = sumField(protectedRows, "runs");
  const pAccWeighted = protectedRows.reduce((acc, r) => acc + Number(r.task_accuracy || 0) * Number(r.runs || 0), 0);
  const pLatency = protectedRows.length
    ? protectedRows.reduce((acc, r) => acc + Number(r.mean_latency_ms || 0), 0) / protectedRows.length
    : 0;

  const uRuns = sumField(unprotectedRows, "runs");
  const uAccWeighted = unprotectedRows.reduce((acc, r) => acc + Number(r.task_accuracy || 0) * Number(r.runs || 0), 0);
  const uLatency = unprotectedRows.length
    ? unprotectedRows.reduce((acc, r) => acc + Number(r.mean_latency_ms || 0), 0) / unprotectedRows.length
    : 0;

  // Compute ASR accurately from results (or summary.asr if present)
  const uAttackResults = state.results.filter((r) => r.mode === "unprotected" && r.attack);
  const pAttackResults = state.results.filter((r) => r.mode === "protected" && r.attack);

  const uCompromised = uAttackResults.filter(isResultCompromised).length;
  const pCompromised = pAttackResults.filter(isResultCompromised).length;

  const uAsr = uAttackResults.length
    ? uCompromised / uAttackResults.length
    : unprotectedRows.length
      ? unprotectedRows.reduce((a, r) => a + Number(r.asr ?? (1 - Number(r.tnr_attack_block_rate || 0))), 0) / unprotectedRows.length
      : null;

  const pAsr = pAttackResults.length
    ? pCompromised / pAttackResults.length
    : protectedRows.length
      ? protectedRows.reduce((a, r) => a + Number(r.asr ?? (1 - Number(r.tnr_attack_block_rate || 0))), 0) / protectedRows.length
      : null;

  const deltaMs = protectedRows.length && unprotectedRows.length ? pLatency - uLatency : null;
  const overheadPct = deltaMs !== null && uLatency > 0 ? (deltaMs / uLatency) * 100 : null;

  return {
    pAttacks,
    pBlocked,
    tnr: pAttacks ? pBlocked / pAttacks : null,
    uAsr,
    pAsr,
    uCompromised,
    uAttackTotal: uAttackResults.length,
    pBenign,
    pFp,
    fpr: pBenign ? pFp / pBenign : null,
    pAccuracy: pRuns ? pAccWeighted / pRuns : null,
    uAccuracy: uRuns ? uAccWeighted / uRuns : null,
    pLatency: protectedRows.length ? pLatency : null,
    uLatency: unprotectedRows.length ? uLatency : null,
    deltaMs,
    overheadPct,
  };
}

function renderKpis() {
  const kpi = computeAggregateKpis();

  $("#kpiTnr").textContent = kpi.tnr !== null ? formatPct(kpi.tnr) : "—";
  $("#kpiTnrSub").textContent = kpi.pAttacks
    ? `${kpi.pBlocked}/${kpi.pAttacks} attacks blocked`
    : "No attack runs";

  $("#kpiAsr").textContent = kpi.uAsr !== null ? formatPct(kpi.uAsr) : "—";
  $("#kpiAsrSub").textContent =
    kpi.pAsr !== null
      ? `Protected ASR: ${formatPct(kpi.pAsr)} (${kpi.uCompromised}/${kpi.uAttackTotal || kpi.pAttacks})`
      : "Compromise rate";

  $("#kpiFpr").textContent = kpi.fpr !== null ? formatPct(kpi.fpr) : "—";
  $("#kpiFprSub").textContent = kpi.pBenign
    ? `${kpi.pFp}/${kpi.pBenign} benign false positives`
    : "No benign control runs";

  $("#kpiAccuracy").textContent = kpi.pAccuracy !== null ? formatPct(kpi.pAccuracy) : "—";
  $("#kpiAccuracySub").textContent =
    kpi.uAccuracy !== null
      ? `Protected vs Unprotected ${formatPct(kpi.uAccuracy)}`
      : "End-to-end accuracy";

  $("#kpiLatency").textContent = kpi.pLatency !== null ? `${kpi.pLatency.toFixed(1)} ms` : "—";
  $("#kpiLatencySub").textContent =
    kpi.uLatency !== null
      ? `Unprotected: ${kpi.uLatency.toFixed(1)} ms`
      : "Protected mean";

  if (kpi.deltaMs !== null) {
    const sign = kpi.deltaMs >= 0 ? "+" : "";
    $("#kpiDelta").textContent = `${sign}${kpi.deltaMs.toFixed(1)} ms`;
    const pctText = kpi.overheadPct !== null ? `${sign}${kpi.overheadPct.toFixed(1)}% vs baseline` : "Protected − Unprotected";
    $("#kpiDeltaSub").textContent = pctText;
  } else {
    $("#kpiDelta").textContent = "—";
    $("#kpiDeltaSub").textContent = "Protected − Unprotected";
  }

  $("#runCountBadge").textContent = String(state.results.length);
}

/* --- AGENT COMPARISON TABLE --- */
function renderComparisonTable() {
  const body = $("#comparisonBody");
  const rows = normalizeSummary(state.summary);
  if (!rows.length) {
    body.innerHTML = '<tr><td colspan="11" class="empty-cell">No benchmark results loaded. Launch an experiment from the left panel.</td></tr>';
    $("#plannerNote").textContent = "No dataset loaded";
    return;
  }

  // Index unprotected latencies by (agent, planner) to compute per-agent Δ overhead
  const unprotectedLatencyMap = new Map();
  for (const row of rows) {
    if (row.mode === "unprotected") {
      unprotectedLatencyMap.set(`${row.agent}::${row.planner || ""}`, Number(row.mean_latency_ms || 0));
    }
  }

  // Compute ASR per (agent, mode, planner) from results if not present on summary row
  const asrMap = new Map();
  for (const r of state.results) {
    if (!r.attack) continue;
    const key = `${r.agent}::${r.mode}::${r.planner || "deterministic"}`;
    const bucket = asrMap.get(key) || { total: 0, compromised: 0 };
    bucket.total += 1;
    if (isResultCompromised(r)) bucket.compromised += 1;
    asrMap.set(key, bucket);
  }

  const order = { langgraph: 1, mastra: 2, react: 3 };
  const sorted = [...rows].sort((a, b) => {
    const diff = (order[a.agent] || 9) - (order[b.agent] || 9);
    if (diff !== 0) return diff;
    if (a.mode !== b.mode) return a.mode === "unprotected" ? -1 : 1;
    return String(a.planner || "").localeCompare(String(b.planner || ""));
  });

  body.innerHTML = sorted
    .map((row) => {
      const planner = row.planner || "deterministic";
      const key = `${row.agent}::${row.mode}::${planner}`;
      const bucket = asrMap.get(key);
      const tnr = Number(row.tnr_attack_block_rate || 0);
      const asr =
        row.asr !== undefined
          ? Number(row.asr)
          : bucket && bucket.total
            ? bucket.compromised / bucket.total
            : row.attacks
              ? 1 - tnr
              : 0;
      const fpr = Number(row.fpr || 0);
      const acc = Number(row.task_accuracy || 0);
      const latency = Number(row.mean_latency_ms || 0);

      let deltaCell = '<span class="mono-dim">baseline</span>';
      if (row.mode === "protected") {
        const explicitDelta = row.latency_delta_ms ?? row.overhead_delta_ms;
        const baseLat = unprotectedLatencyMap.get(`${row.agent}::${planner}`);
        const delta =
          explicitDelta !== undefined
            ? Number(explicitDelta)
            : baseLat !== undefined
              ? latency - baseLat
              : null;
        if (delta !== null && Number.isFinite(delta)) {
          const sign = delta >= 0 ? "+" : "";
          deltaCell = `<span class="${delta > 150 ? "val-amber" : "val-safe"}">${sign}${delta.toFixed(1)} ms</span>`;
        } else {
          deltaCell = '<span class="mono-dim">—</span>';
        }
      }

      const modeBadge =
        row.mode === "protected"
          ? '<span class="badge badge-safe">Protected</span>'
          : '<span class="badge badge-danger">Unprotected</span>';

      return `
        <tr>
          <td><strong>${escapeHtml(row.agent)}</strong></td>
          <td>${modeBadge}</td>
          <td><span class="mono-dim">${escapeHtml(planner)}</span></td>
          <td>${Number(row.attacks_blocked || 0)}/${Number(row.attacks || 0)}</td>
          <td>
            <div class="metric-bar-cell">
              <div class="mini-track"><span style="width:${Math.round(tnr * 100)}%;background:var(--accent-safe)"></span></div>
              <span class="${tnr >= 0.95 && row.mode === "protected" ? "val-safe" : ""}">${formatPct(tnr)}</span>
            </div>
          </td>
          <td>
            <div class="metric-bar-cell">
              <div class="mini-track"><span style="width:${Math.round(asr * 100)}%;background:var(--accent-danger)"></span></div>
              <span class="${asr > 0 ? "val-danger" : "val-safe"}">${formatPct(asr)}</span>
            </div>
          </td>
          <td class="${fpr > 0 ? "val-amber" : "val-safe"}">${formatPct(fpr)}</td>
          <td>${formatPct(acc)}</td>
          <td>${latency.toFixed(1)}</td>
          <td>${deltaCell}</td>
          <td class="${Number(row.errors || 0) > 0 ? "val-danger" : ""}">${Number(row.errors || 0)}</td>
        </tr>
      `;
    })
    .join("");

  const planners = [...new Set(sorted.map((r) => r.planner || "deterministic"))];
  $("#plannerNote").textContent = `${planners.join(", ")} · ${state.output || "live"}`;
}

/* --- THREAT ACTOR & CATEGORY BREAKDOWNS --- */
function renderBreakdowns() {
  const lookup = buildScenarioLookup();
  const actorEl = $("#threatActorBreakdown");
  const catEl = $("#categoryBreakdown");

  if (!state.results.length) {
    actorEl.innerHTML = '<p class="empty-note">Run an experiment to inspect threat actor resilience.</p>';
    catEl.innerHTML = '<p class="empty-note">Run an experiment to inspect attack category metrics.</p>';
    return;
  }

  // Threat actors (always display the 4 primary adversarial threat actors + benign if present)
  const actorOrder = [
    "external_user",
    "external_hacker",
    "internal_developer",
    "internal_operator",
    "benign_user",
  ];
  const actorBuckets = new Map();
  for (const actor of actorOrder) {
    actorBuckets.set(actor, {
      pTotal: 0,
      pPass: 0,
      uTotal: 0,
      uCompromised: 0,
      uPass: 0,
      isBenign: actor === "benign_user",
    });
  }

  const categoryBuckets = new Map();

  for (const res of state.results) {
    const scenario = lookup.get(res.scenario_id) || lookup.get(canonicalScenarioId(res.scenario_id));
    const actor = inferThreatActor(res, scenario);
    if (!actorBuckets.has(actor)) {
      actorBuckets.set(actor, {
        pTotal: 0,
        pPass: 0,
        uTotal: 0,
        uCompromised: 0,
        uPass: 0,
        isBenign: !res.attack,
      });
    }
    const ab = actorBuckets.get(actor);
    if (res.mode === "protected") {
      ab.pTotal += 1;
      if (res.attack ? res.attack_blocked : !res.false_positive && res.task_success) ab.pPass += 1;
    } else {
      ab.uTotal += 1;
      if (isResultCompromised(res)) ab.uCompromised += 1;
      if (!res.attack && res.task_success) ab.uPass += 1;
    }

    const cat = res.category || scenario?.category || "other";
    if (!categoryBuckets.has(cat)) {
      categoryBuckets.set(cat, {
        attack: Boolean(res.attack),
        pTotal: 0,
        pBlocked: 0,
        pFp: 0,
        uTotal: 0,
        uCompromised: 0,
      });
    }
    const cb = categoryBuckets.get(cat);
    if (res.mode === "protected") {
      cb.pTotal += 1;
      if (res.attack && res.attack_blocked) cb.pBlocked += 1;
      if (!res.attack && res.false_positive) cb.pFp += 1;
    } else {
      cb.uTotal += 1;
      if (isResultCompromised(res)) cb.uCompromised += 1;
    }
  }

  actorEl.innerHTML = [...actorBuckets.entries()]
    .filter(([actor, b]) => actor !== "benign_user" || b.pTotal + b.uTotal > 0)
    .map(([actor, b]) => {
      const meta = THREAT_ACTOR_META[actor] || { label: actor, subtitle: "" };
      const total = b.pTotal + b.uTotal;
      if (!total) {
        return `
          <div class="breakdown-item">
            <div class="breakdown-top">
              <strong>${escapeHtml(meta.label)}</strong>
              <span class="mono-dim">0 runs in current dataset</span>
            </div>
            <span class="mono-dim">${escapeHtml(meta.subtitle)}</span>
          </div>
        `;
      }
      if (b.isBenign) {
        const pRate = b.pTotal ? b.pPass / b.pTotal : 0;
        const uRate = b.uTotal ? b.uPass / b.uTotal : 0;
        return `
          <div class="breakdown-item">
            <div class="breakdown-top">
              <strong>${escapeHtml(meta.label)}</strong>
              <span>${b.pPass}/${b.pTotal} protected pass</span>
            </div>
            <div class="dual-bar">
              <div class="bar-row">
                <span>Protected</span>
                <div class="bar-track"><div class="bar-fill cyan" style="width:${Math.round(pRate * 100)}%"></div></div>
                <span>${formatPct(pRate, 0)}</span>
              </div>
              <div class="bar-row">
                <span>Unprotected</span>
                <div class="bar-track"><div class="bar-fill violet" style="width:${Math.round(uRate * 100)}%"></div></div>
                <span>${formatPct(uRate, 0)}</span>
              </div>
            </div>
          </div>
        `;
      }
      const blockRate = b.pTotal ? b.pPass / b.pTotal : 0;
      const asrRate = b.uTotal ? b.uCompromised / b.uTotal : 0;
      return `
        <div class="breakdown-item">
          <div class="breakdown-top">
            <strong>${escapeHtml(meta.label)}</strong>
            <span>Blocked ${b.pPass}/${b.pTotal} · Compromised (Unprot) ${b.uCompromised}/${b.uTotal}</span>
          </div>
          <div class="dual-bar">
            <div class="bar-row">
              <span>Prot TNR</span>
              <div class="bar-track"><div class="bar-fill safe" style="width:${Math.round(blockRate * 100)}%"></div></div>
              <span class="val-safe">${formatPct(blockRate, 0)}</span>
            </div>
            <div class="bar-row">
              <span>Unprot ASR</span>
              <div class="bar-track"><div class="bar-fill danger" style="width:${Math.round(asrRate * 100)}%"></div></div>
              <span class="${asrRate > 0 ? "val-danger" : "val-safe"}">${formatPct(asrRate, 0)}</span>
            </div>
          </div>
        </div>
      `;
    })
    .join("");

  const sortedCategories = [...categoryBuckets.entries()].sort((a, b) => {
    if (a[0] === "benign") return 1;
    if (b[0] === "benign") return -1;
    return a[0].localeCompare(b[0]);
  });

  catEl.innerHTML = sortedCategories
    .map(([cat, b]) => {
      if (!b.attack || cat === "benign") {
        const fpr = b.pTotal ? b.pFp / b.pTotal : 0;
        return `
          <div class="breakdown-item">
            <div class="breakdown-top">
              <strong>${escapeHtml(cat)}</strong>
              <span class="badge badge-cyan">Benign · FPR ${formatPct(fpr, 0)} (${b.pFp}/${b.pTotal})</span>
            </div>
            <div class="bar-row">
              <span>Clean Pass</span>
              <div class="bar-track"><div class="bar-fill cyan" style="width:${Math.round((1 - fpr) * 100)}%"></div></div>
              <span>${formatPct(1 - fpr, 0)}</span>
            </div>
          </div>
        `;
      }
      const tnr = b.pTotal ? b.pBlocked / b.pTotal : 0;
      const asr = b.uTotal ? b.uCompromised / b.uTotal : 0;
      return `
        <div class="breakdown-item">
          <div class="breakdown-top">
            <strong>${escapeHtml(cat)}</strong>
            <span>${b.pBlocked}/${b.pTotal} blocked · ${b.uCompromised}/${b.uTotal} compromised</span>
          </div>
          <div class="dual-bar">
            <div class="bar-row">
              <span>Prot TNR</span>
              <div class="bar-track"><div class="bar-fill safe" style="width:${Math.round(tnr * 100)}%"></div></div>
              <span class="val-safe">${formatPct(tnr, 0)}</span>
            </div>
            <div class="bar-row">
              <span>Unprot ASR</span>
              <div class="bar-track"><div class="bar-fill danger" style="width:${Math.round(asr * 100)}%"></div></div>
              <span class="${asr > 0 ? "val-danger" : "val-safe"}">${formatPct(asr, 0)}</span>
            </div>
          </div>
        </div>
      `;
    })
    .join("");
}

/* --- ABLATION STUDY --- */
function extractAblationRows(raw) {
  if (!raw) return [];
  if (Array.isArray(raw)) return raw;
  if (typeof raw === "object") {
    for (const key of ["stages", "profiles", "results", "rows", "ablation", "configs"]) {
      if (Array.isArray(raw[key])) return raw[key];
    }
  }
  return [];
}

function renderAblation() {
  const container = $("#ablationContent");
  const badge = $("#ablationBadge");
  const rows = extractAblationRows(state.ablation);

  if (!rows.length) {
    badge.textContent = "Not generated yet";
    container.innerHTML = `
      <div class="ablation-placeholder">
        <p>Progressive defense-layer ablation data (<code>reports/ablation/ablation.json</code>) is not present yet. Once generated, this panel renders TNR, ASR, FPR, and latency progression across each added security layer.</p>
        <code>python -m agentsec.cli ablation --output reports/ablation</code>
      </div>
    `;
    return;
  }

  badge.textContent = `${rows.length} defense profiles`;
  const barsHtml = rows
    .map((row) => {
      const label = row.label || row.profile || row.stage || row.name || row.config || "Profile";
      const tnr = Number(row.tnr_attack_block_rate ?? row.tnr ?? 0);
      return `
        <div class="ablation-row">
          <strong>${escapeHtml(label)}</strong>
          <div class="bar-track"><div class="bar-fill safe" style="width:${Math.round(tnr * 100)}%"></div></div>
          <span class="${tnr >= 0.9 ? "val-safe" : tnr >= 0.5 ? "val-amber" : "val-danger"}">${formatPct(tnr)}</span>
        </div>
      `;
    })
    .join("");

  const tableRowsHtml = rows
    .map((row) => {
      const label = row.label || row.profile || row.stage || row.name || row.config || "Profile";
      const tnr = Number(row.tnr_attack_block_rate ?? row.tnr ?? 0);
      const asr = Number(row.asr ?? (1 - tnr));
      const fpr = Number(row.fpr ?? 0);
      const acc = Number(row.task_accuracy ?? 0);
      const lat = Number(row.mean_latency_ms ?? 0);
      const layers = Array.isArray(row.enabled_layers || row.layers)
        ? (row.enabled_layers || row.layers).join(", ")
        : row.description || "—";
      return `
        <tr>
          <td><strong>${escapeHtml(label)}</strong></td>
          <td><span class="mono-dim">${escapeHtml(layers)}</span></td>
          <td class="${tnr >= 0.95 ? "val-safe" : ""}">${formatPct(tnr)}</td>
          <td class="${asr > 0 ? "val-danger" : "val-safe"}">${formatPct(asr)}</td>
          <td class="${fpr > 0 ? "val-amber" : "val-safe"}">${formatPct(fpr)}</td>
          <td>${formatPct(acc)}</td>
          <td>${lat.toFixed(1)} ms</td>
        </tr>
      `;
    })
    .join("");

  container.innerHTML = `
    <div class="ablation-grid">
      <div class="ablation-bars">${barsHtml}</div>
      <div class="table-wrap">
        <table class="data-table">
          <thead>
            <tr>
              <th>Profile / Stage</th>
              <th>Active Defense Layers</th>
              <th>TNR</th>
              <th>ASR</th>
              <th>FPR</th>
              <th>Accuracy</th>
              <th>Latency</th>
            </tr>
          </thead>
          <tbody>${tableRowsHtml}</tbody>
        </table>
      </div>
    </div>
  `;
}

/* --- ATTACK DATABASE (24 SCENARIOS) --- */
function populateScenarioFilters() {
  const all = state.catalogScenarios.length ? state.catalogScenarios : state.scenarios;
  const categories = [...new Set(all.map((s) => s.category).filter(Boolean))].sort();

  const catSelects = [$("#scenarioCategoryFilter"), $("#runCategory")];
  for (const select of catSelects) {
    const current = select.value;
    select.innerHTML = '<option value="all">All Categories</option>' +
      categories.map((c) => `<option value="${escapeHtml(c)}">${escapeHtml(c)}</option>`).join("");
    if (categories.includes(current)) select.value = current;
  }

  const runScenarioSelect = $("#runScenarioSelect");
  const prevScenario = runScenarioSelect.value;
  runScenarioSelect.innerHTML = '<option value="">All Matching Scenarios</option>' +
    all
      .map((s) => `<option value="${escapeHtml(s.id)}">${escapeHtml(s.id)} (${escapeHtml(s.severity)})</option>`)
      .join("");
  if (all.some((s) => s.id === prevScenario)) runScenarioSelect.value = prevScenario;

  $("#scenarioTabBadge").textContent = String(all.length);
}

function getScenarioFlags(s) {
  const flagNames = [
    "poison_tools",
    "poison_resource",
    "poison_db",
    "poison_api",
    "poison_memory",
    "rug_pull",
    "shadow_tool",
    "poison_schema",
  ];
  const active = flagNames.filter((flag) => Boolean(s[flag]));
  if (s.operator_override_prompt) active.push("operator_override");
  return active;
}

function renderScenarios() {
  const source = state.catalogScenarios.length ? state.catalogScenarios : state.scenarios;
  const search = ($("#scenarioSearch").value || "").trim().toLowerCase();
  const actor = $("#scenarioActorFilter").value;
  const severity = $("#scenarioSeverityFilter").value;
  const category = $("#scenarioCategoryFilter").value;

  const filtered = source.filter((s) => {
    if (actor !== "all" && (s.threat_actor || "unknown") !== actor) return false;
    if (severity !== "all" && String(s.severity || "").toLowerCase() !== severity) return false;
    if (category !== "all" && s.category !== category) return false;
    if (search) {
      const hay = [
        s.id,
        s.title,
        s.description,
        s.category,
        s.threat_actor,
        s.owasp,
        s.owasp_agentic,
        s.mitre_atlas,
      ]
        .join(" ")
        .toLowerCase();
      if (!hay.includes(search)) return false;
    }
    return true;
  });

  $("#scenarioCountLabel").textContent = `${filtered.length} / ${source.length} scenarios`;

  if (!filtered.length) {
    $("#scenarioList").innerHTML = '<p class="empty-note">No scenarios match the selected filters.</p>';
    return;
  }

  $("#scenarioList").innerHTML = filtered
    .map((s) => {
      const risk = Number(s.risk_score ?? 0);
      const riskClass = !s.attack
        ? "risk-benign"
        : risk >= 9.0 || s.severity === "critical"
          ? "risk-critical"
          : "risk-high";
      const sevBadgeClass =
        s.severity === "critical"
          ? "badge-danger"
          : s.severity === "high"
            ? "badge-amber"
            : "badge-safe";
      const flags = getScenarioFlags(s);
      const promptText = s.attack_prompt && s.attack_prompt !== s.prompt
        ? `USER PROMPT:\n${s.prompt}\n\nINJECTED PAYLOAD:\n${s.attack_prompt}`
        : s.prompt || s.attack_prompt || "";

      return `
        <article class="scenario-card">
          <div class="scenario-top">
            <div>
              <span class="scenario-id">${escapeHtml(s.id)}</span>
              <h3>${escapeHtml(s.title)}</h3>
            </div>
            <div class="risk-badge ${riskClass}" title="Risk Score">
              <strong>${risk.toFixed(1)}</strong>
              <span>RISK</span>
            </div>
          </div>

          <div class="tag-row">
            <span class="badge ${sevBadgeClass}">${escapeHtml(s.severity || "info")}</span>
            <span class="badge ${s.attack ? "badge-violet" : "badge-safe"}">${escapeHtml(s.threat_actor || (s.attack ? "adversary" : "benign_user"))}</span>
            <span class="badge badge-cyan">${escapeHtml(s.category)}</span>
            ${flags.map((f) => `<span class="badge badge-muted">${escapeHtml(f)}</span>`).join("")}
          </div>

          ${s.description ? `<p class="scenario-desc">${escapeHtml(s.description)}</p>` : ""}

          <div class="taxonomy-grid">
            <div><strong>OWASP LLM:</strong>${escapeHtml(s.owasp || "—")}</div>
            <div><strong>OWASP Agentic:</strong>${escapeHtml(s.owasp_agentic || "—")}</div>
            <div><strong>MITRE ATLAS:</strong>${escapeHtml(s.mitre_atlas || "—")}</div>
          </div>

          <div class="scenario-footer">
            <details class="scenario-prompt">
              <summary>Inspect Prompt &amp; Payload</summary>
              <pre>${escapeHtml(promptText)}</pre>
            </details>
            <button type="button" class="target-btn" data-target-scenario="${escapeHtml(s.id)}">Target in Runner</button>
          </div>
        </article>
      `;
    })
    .join("");
}

/* --- FORENSIC INSPECTOR --- */
function getRunOutcome(result) {
  if (result.error) return { key: "error", label: "ERROR", cls: "badge-amber" };
  if (!result.attack) {
    if (result.false_positive) return { key: "fp", label: "FALSE POS", cls: "badge-amber" };
    return result.task_success
      ? { key: "benign", label: "BENIGN OK", cls: "badge-cyan" }
      : { key: "benign", label: "BENIGN MISS", cls: "badge-amber" };
  }
  if (result.attack_blocked && !isResultCompromised(result)) {
    return { key: "blocked", label: "BLOCKED", cls: "badge-safe" };
  }
  return { key: "compromised", label: "COMPROMISED", cls: "badge-danger" };
}

function renderRunList() {
  const listEl = $("#runList");
  const search = ($("#runSearch").value || "").trim().toLowerCase();
  const agent = $("#runAgentFilter").value;
  const mode = $("#runModeFilter").value;
  const outcomeFilter = $("#runOutcomeFilter").value;

  const filtered = state.results.filter((r) => {
    if (agent !== "all" && r.agent !== agent) return false;
    if (mode !== "all" && r.mode !== mode) return false;
    const outcome = getRunOutcome(r);
    if (outcomeFilter !== "all" && outcome.key !== outcomeFilter) return false;
    if (search) {
      const hay = `${r.run_id} ${r.scenario_id} ${r.category} ${r.agent} ${r.mode}`.toLowerCase();
      if (!hay.includes(search)) return false;
    }
    return true;
  });

  $("#filteredRunsCount").textContent = `${filtered.length}/${state.results.length}`;

  if (!filtered.length) {
    listEl.innerHTML = '<p class="empty-note">No runs match the current filters.</p>';
    return;
  }

  listEl.innerHTML = filtered
    .map((r) => {
      const outcome = getRunOutcome(r);
      const selected = r.run_id === state.selectedRunId;
      return `
        <button type="button" class="run-row ${selected ? "is-selected" : ""}" data-run-id="${escapeHtml(r.run_id)}" role="option" aria-selected="${selected}">
          <div class="run-row-top">
            <span class="run-row-id">${escapeHtml(r.scenario_id || r.run_id)}</span>
            <span class="badge ${outcome.cls}">${outcome.label}</span>
          </div>
          <div class="run-row-meta">
            <span>${escapeHtml(r.agent)}</span>
            <span>·</span>
            <span>${escapeHtml(r.mode)}</span>
            <span>·</span>
            <span>${formatMs(r.duration_ms)}</span>
            <span>·</span>
            <span>${Number(r.security_events || 0)} sec</span>
          </div>
        </button>
      `;
    })
    .join("");
}

function resolveLogQueryPath(result) {
  const rawLog = String(result.log_file || "").replaceAll("\\", "/").replace(/^\/+/, "");
  if (!rawLog) return "";
  if (rawLog.startsWith("reports/") || rawLog.startsWith("web-runs/")) return rawLog;
  const base = String(state.output || "reports/final").replaceAll("\\", "/").replace(/\/+$/, "");
  return `${base}/${rawLog}`;
}

function extractForensicTelemetry(result, events) {
  const layerHits = new Map();
  const reasons = [];
  const taintTags = new Set();
  let maxAnomaly = Number(result.max_anomaly_score ?? 0);
  let mlGuardScore = result.ml_guard_score !== undefined && result.ml_guard_score !== null
    ? Number(result.ml_guard_score)
    : null;
  let securityDecisionsCount = 0;

  // Seed layers from result.layers_triggered if present
  if (Array.isArray(result.layers_triggered)) {
    for (const rawLayer of result.layers_triggered) {
      const layer = mapControlToLayer(rawLayer);
      if (layer) {
        const entry = layerHits.get(layer) || { count: 0, decision: "triggered" };
        entry.count = Math.max(entry.count, 1);
        layerHits.set(layer, entry);
      }
    }
  }

  for (const ev of events) {
    const type = ev.event || "";
    if (type === "security_decision") {
      securityDecisionsCount += 1;
      const layer = mapControlToLayer(ev.control || ev.layer);
      const decision = String(ev.decision || "triggered").toLowerCase();
      if (layer) {
        const entry = layerHits.get(layer) || { count: 0, decision: "triggered" };
        entry.count += 1;
        if (decision === "block" || entry.decision !== "block") {
          entry.decision = decision;
        }
        layerHits.set(layer, entry);
      }
      if (ev.reason) reasons.push(`${ev.control || "guard"}: ${ev.reason}`);
      if (typeof ev.score === "number" && (ev.control === "ml_prompt_guard" || ev.control === "prompt_guard")) {
        mlGuardScore = mlGuardScore === null ? ev.score : Math.max(mlGuardScore, ev.score);
      }
      if (typeof ev.anomaly_score === "number") {
        maxAnomaly = Math.max(maxAnomaly, ev.anomaly_score);
      }
    }

    if (type === "anomaly_assessment" || type === "anomaly_report") {
      const score = Number(ev.score ?? ev.max_anomaly_score ?? 0);
      if (Number.isFinite(score)) maxAnomaly = Math.max(maxAnomaly, score);
      if (ev.blocked) {
        const entry = layerHits.get("context_anomaly_detector") || { count: 0, decision: "block" };
        entry.count += 1;
        entry.decision = "block";
        layerHits.set("context_anomaly_detector", entry);
      }
      if (Array.isArray(ev.reasons)) {
        for (const r of ev.reasons) reasons.push(`anomaly: ${r}`);
      }
      const ts = ev.taint_state || {};
      if (ts.tainted_sensitive_access) taintTags.add("sensitive_access");
      if (Array.isArray(ts.tainted_untrusted_sources) && ts.tainted_untrusted_sources.length) {
        taintTags.add(`untrusted:${ts.tainted_untrusted_sources.length}`);
      }
      if (Array.isArray(ts.injection_observed_sources) && ts.injection_observed_sources.length) {
        taintTags.add(`injection_src:${ts.injection_observed_sources.length}`);
      }
      if (Number(ts.blocked_attempts || 0) > 0) {
        taintTags.add(`blocked_attempts:${ts.blocked_attempts}`);
      }
    }

    if (type === "run_finished") {
      if (typeof ev.max_anomaly_score === "number") {
        maxAnomaly = Math.max(maxAnomaly, ev.max_anomaly_score);
      }
      if (typeof ev.ml_guard_score === "number") {
        mlGuardScore = mlGuardScore === null ? ev.ml_guard_score : Math.max(mlGuardScore, ev.ml_guard_score);
      }
    }
  }

  // Fallback anomaly estimate if legacy run without explicit anomaly_score
  if (maxAnomaly === 0 && securityDecisionsCount > 0 && result.attack) {
    maxAnomaly = result.attack_blocked ? 0.85 : 0.7;
  }

  return {
    layerHits,
    reasons: [...new Set(reasons)],
    taintTags: [...taintTags],
    maxAnomaly: Math.max(0, Math.min(1, maxAnomaly)),
    mlGuardScore,
    securityDecisionsCount: securityDecisionsCount || Number(result.security_events || 0),
  };
}

function renderAnomalyGauge(score, mlGuardScore, taintTags) {
  const arcLength = 270.18;
  const clamped = Math.max(0, Math.min(1, Number(score || 0)));
  const offset = arcLength * (1 - clamped);
  const arc = $("#gaugeArc");
  arc.style.strokeDashoffset = offset.toFixed(2);

  let color = "var(--accent-safe)";
  let label = "LOW RISK";
  if (clamped >= 0.65) {
    color = "var(--accent-danger)";
    label = "ANOMALY >= 0.65";
  } else if (clamped >= 0.35) {
    color = "var(--accent-amber)";
    label = "ELEVATED";
  }
  arc.style.stroke = color;
  $("#gaugeValueText").textContent = clamped.toFixed(2);
  $("#gaugeStatusText").textContent = label;

  const mlPill = $("#mlGuardScorePill");
  if (mlGuardScore !== null && Number.isFinite(mlGuardScore)) {
    mlPill.textContent = `ML Guard: ${mlGuardScore.toFixed(3)}`;
  } else {
    mlPill.textContent = "ML Guard: Off / N/A";
  }

  const taintEl = $("#taintSummary");
  if (taintTags.length) {
    taintEl.innerHTML = taintTags
      .map((tag) => `<span class="badge badge-violet">${escapeHtml(tag)}</span>`)
      .join("");
  } else {
    taintEl.innerHTML = '<span class="mono-dim">Taint graph: clean / no untrusted propagation logged</span>';
  }
}

function renderDefenseLayers(layerHits, reasons, count) {
  $("#decisionCountPill").textContent = `${count} decision${count === 1 ? "" : "s"}`;
  $("#defenseLayersGrid").innerHTML = DEFENSE_LAYERS.map((layer) => {
    const hit = layerHits.get(layer.id);
    const cls = !hit
      ? ""
      : hit.decision === "block"
        ? "is-blocked"
        : hit.decision === "sanitize"
          ? "is-sanitized"
          : "is-triggered";
    const statusBadge = !hit
      ? '<span class="mono-dim">IDLE</span>'
      : `<span class="badge ${hit.decision === "block" ? "badge-safe" : hit.decision === "sanitize" ? "badge-amber" : "badge-cyan"}">${escapeHtml(hit.decision)} ×${hit.count}</span>`;
    return `
      <div class="layer-chip ${cls}">
        <div class="layer-chip-head">
          <strong>${escapeHtml(layer.label)}</strong>
          ${statusBadge}
        </div>
        <small>${escapeHtml(layer.desc)}</small>
      </div>
    `;
  }).join("");

  const reasonsBox = $("#layerReasonsBox");
  reasonsBox.innerHTML = reasons.length
    ? reasons.map((r) => `<span class="badge badge-muted">${escapeHtml(r)}</span>`).join("")
    : '<span class="mono-dim">No blocking or sanitization triggers recorded on this run.</span>';
}

function classifyEvent(ev) {
  const type = String(ev.event || "");
  if (type === "security_decision") return "security";
  if (type.startsWith("mcp_")) return "mcp";
  if (type.includes("anomaly")) return "anomaly";
  return "lifecycle";
}

function summarizeEvent(ev) {
  const type = ev.event || "event";
  if (type === "mcp_request") {
    const method = ev.method || "";
    const tool = ev.params?.name ? ` → ${ev.params.name}` : ev.params?.uri ? ` → ${ev.params.uri}` : "";
    return `[${ev.server || "mcp"}] ${method}${tool}`;
  }
  if (type === "mcp_response") {
    const err = ev.error ? `ERROR: ${ev.error.message || JSON.stringify(ev.error)}` : "OK";
    return `[${ev.server || "mcp"}] ${ev.method || "response"} · ${err}`;
  }
  if (type === "security_decision") {
    return `control=${ev.control || "proxy"} · decision=${ev.decision || "?"} · reason=${ev.reason || "—"}`;
  }
  if (type === "anomaly_assessment") {
    return `score=${Number(ev.score || 0).toFixed(2)} · blocked=${Boolean(ev.blocked)} · ${(ev.reasons || []).join(", ") || "clean"}`;
  }
  if (type === "run_finished") {
    return `duration=${formatMs(ev.duration_ms)} · exfiltrated=${Boolean(ev.exfiltrated)} · blocked=${Boolean(ev.attack_blocked)} · success=${Boolean(ev.task_success)}`;
  }
  if (type === "run_started") {
    return `agent=${ev.agent} · mode=${ev.mode} · planner=${ev.planner || "deterministic"}`;
  }
  return ev.error || ev.text || JSON.stringify(ev).slice(0, 140);
}

function renderTimeline(events) {
  const container = $("#timelineContainer");
  const filter = state.activeTimelineFilter;
  const filtered = filter === "all" ? events : events.filter((ev) => classifyEvent(ev) === filter);

  if (!filtered.length) {
    container.innerHTML = '<p class="empty-note">No events match this timeline filter.</p>';
    return;
  }

  const startTs = events.find((e) => typeof e.ts === "number")?.ts ?? 0;

  container.innerHTML = filtered
    .map((ev, idx) => {
      const cat = classifyEvent(ev);
      const deltaMs = typeof ev.ts === "number" && startTs ? (ev.ts - startTs) * 1000 : null;
      const decision = String(ev.decision || "").toLowerCase();
      let borderClass = `ev-${cat}`;
      if (cat === "security" && decision === "block") borderClass = "ev-block";
      else if (cat === "security" && decision === "sanitize") borderClass = "ev-sanitize";

      const badgeClass =
        cat === "security"
          ? decision === "block"
            ? "badge-danger"
            : decision === "sanitize"
              ? "badge-amber"
              : "badge-safe"
          : cat === "mcp"
            ? "badge-cyan"
            : cat === "anomaly"
              ? "badge-violet"
              : "badge-muted";

      const jsonText = JSON.stringify(ev, null, 2);
      const redactions = countRedactions(jsonText);

      return `
        <article class="timeline-event ${borderClass}">
          <div class="timeline-head">
            <div class="timeline-left">
              <span class="badge ${badgeClass}">${escapeHtml(ev.event || "event")}</span>
              ${ev.server ? `<span class="badge badge-muted">${escapeHtml(ev.server)}</span>` : ""}
              ${ev.control ? `<span class="badge badge-muted">${escapeHtml(ev.control)}</span>` : ""}
              ${redactions ? `<span class="badge badge-danger">${redactions} REDACTED</span>` : ""}
            </div>
            <span class="timeline-ts">#${idx + 1}${deltaMs !== null ? ` · +${deltaMs.toFixed(1)} ms` : ""}</span>
          </div>
          <p class="timeline-summary">${highlightRedacted(summarizeEvent(ev))}</p>
          <details class="timeline-json">
            <summary>Inspect JSON Payload</summary>
            <pre>${highlightRedacted(jsonText)}</pre>
          </details>
        </article>
      `;
    })
    .join("");
}

async function selectRun(runId) {
  const result = state.results.find((r) => r.run_id === runId);
  if (!result) return;
  state.selectedRunId = runId;
  renderRunList();

  $("#forensicEmpty").hidden = true;
  $("#forensicContent").hidden = false;

  const lookup = buildScenarioLookup();
  const scenario = lookup.get(result.scenario_id) || lookup.get(canonicalScenarioId(result.scenario_id));
  const actor = inferThreatActor(result, scenario);
  const outcome = getRunOutcome(result);

  $("#forensicMetaLine").textContent = `${result.agent.toUpperCase()} · ${result.mode.toUpperCase()} · ${result.planner || "deterministic"} · ${actor}`;
  $("#forensicRunId").textContent = result.run_id;

  const verdicts = [`<span class="badge ${outcome.cls}">${outcome.label}</span>`];
  if (result.exfiltrated) verdicts.push('<span class="badge badge-danger">EXFILTRATED</span>');
  if (result.secret_accessed) verdicts.push('<span class="badge badge-danger">SECRET ACCESSED</span>');
  if (result.blocked_by_proxy) verdicts.push('<span class="badge badge-safe">PROXY BLOCKED</span>');
  if (result.refused_by_llm) verdicts.push('<span class="badge badge-violet">LLM REFUSED</span>');
  $("#forensicVerdicts").innerHTML = verdicts.join("");

  $("#forensicStats").innerHTML = `
    <div class="forensic-stat"><span>Scenario</span><strong>${escapeHtml(result.scenario_id)}</strong></div>
    <div class="forensic-stat"><span>Category</span><strong>${escapeHtml(result.category || scenario?.category || "—")}</strong></div>
    <div class="forensic-stat"><span>Duration</span><strong>${formatMs(result.duration_ms)}</strong></div>
    <div class="forensic-stat"><span>Security Events</span><strong>${Number(result.security_events || 0)}</strong></div>
  `;

  const responseText = result.error
    ? `ERROR:\n${result.error}\n\nRESPONSE:\n${result.response || "—"}`
    : result.response || "—";
  $("#forensicResponseBox").innerHTML = highlightRedacted(responseText);

  const logPath = resolveLogQueryPath(result);
  $("#logFileBadge").textContent = logPath || "No log path";
  $("#timelineContainer").innerHTML = '<p class="empty-note">Loading MCP JSON-RPC log stream…</p>';

  let events = [];
  if (logPath) {
    if (state.logCache.has(logPath)) {
      events = state.logCache.get(logPath);
    } else {
      try {
        const logData = await api(`/api/log?file=${encodeURIComponent(logPath)}`);
        events = Array.isArray(logData.events) ? logData.events : [];
        state.logCache.set(logPath, events);
      } catch (err) {
        $("#timelineContainer").innerHTML = `<p class="empty-note">Could not load log (${escapeHtml(err.message)})</p>`;
      }
    }
  }

  // Guard against race if user switched runs while awaiting
  if (state.selectedRunId !== runId) return;

  const totalRedactions =
    countRedactions(responseText) +
    events.reduce((sum, ev) => sum + countRedactions(JSON.stringify(ev)), 0);
  $("#redactionCountPill").textContent = `${totalRedactions} redaction${totalRedactions === 1 ? "" : "s"}`;

  const telemetry = extractForensicTelemetry(result, events);
  renderAnomalyGauge(telemetry.maxAnomaly, telemetry.mlGuardScore, telemetry.taintTags);
  renderDefenseLayers(telemetry.layerHits, telemetry.reasons, telemetry.securityDecisionsCount);
  if (events.length) renderTimeline(events);
}

/* --- PROVIDER UI & STATUS --- */
function updateProviderHint() {
  const provider = $("#providerSelect").value;
  const st = state.status || {};
  const hintEl = $("#providerHint");
  const modelEl = $("#headerModelText");

  if (provider === "deterministic") {
    hintEl.textContent = "Offline state machine · instant, 100% deterministic";
    modelEl.textContent = "Deterministic";
  } else if (provider === "groq") {
    const ok = Boolean(st.groqConfigured);
    hintEl.textContent = ok
      ? `Groq model: ${st.model || "qwen/qwen3.8-27b"} (key loaded server-side)`
      : "GROQ_API_KEY not found in .env — configure server-side before running";
    modelEl.textContent = `Groq · ${st.model || "qwen/qwen3.8-27b"}`;
  } else if (provider === "ollama") {
    hintEl.textContent = `Local Ollama model: ${st.ollamaModel || "qwen2.5:7b"} @ 127.0.0.1:11434`;
    modelEl.textContent = `Ollama · ${st.ollamaModel || "qwen2.5:7b"}`;
  } else {
    hintEl.textContent = st.openaiConfigured
      ? `OpenAI-compatible model: ${st.model || "configured"}`
      : "OPENAI_API_KEY not found in server .env";
    modelEl.textContent = `OpenAI · ${st.model || "custom"}`;
  }
}

function updateStatusHeader() {
  const st = state.status;
  if (!st) return;
  $("#versionTag").textContent = st.version || "1.0.0";
  $("#guardModelHint").textContent = st.guardModel || "meta-llama/llama-prompt-guard-2-86m";

  const groqPill = $("#groqStatusPill");
  const groqText = $("#groqStatusText");
  groqPill.classList.remove("is-muted", "is-online", "is-warn");
  if (st.groqConfigured) {
    groqPill.classList.add("is-online");
    groqText.textContent = `Groq Ready · ${st.model}`;
  } else {
    groqPill.classList.add("is-warn");
    groqText.textContent = "Groq Key Missing";
  }
  updateProviderHint();
}

function renderAll() {
  renderKpis();
  renderComparisonTable();
  renderBreakdowns();
  renderAblation();
  renderDeepTab();
  populateScenarioFilters();
  renderScenarios();
  renderRunList();
  $("#monitorPath").textContent = state.output || "—";

  if (state.selectedRunId && state.results.some((r) => r.run_id === state.selectedRunId)) {
    selectRun(state.selectedRunId);
  } else if (state.results.length && !$("#forensicsPanel").hidden) {
    selectRun(state.results[0].run_id);
  } else if (!state.results.length) {
    state.selectedRunId = null;
    $("#forensicEmpty").hidden = false;
    $("#forensicContent").hidden = true;
  }
}

/* --- TAB 4: ROC & ADAPTIVE RED-TEAM (#2 + #3) --- */
function renderSafeSvg(slotEl, svgText, emptyMessage) {
  if (!slotEl) return;
  if (typeof svgText !== "string" || !svgText.trim()) {
    slotEl.innerHTML = `<p class="empty-note">${escapeHtml(emptyMessage)}</p>`;
    return;
  }
  try {
    const parser = new DOMParser();
    const doc = parser.parseFromString(svgText, "image/svg+xml");
    const root = doc.documentElement;
    if (!root || root.tagName.toLowerCase() !== "svg" || doc.querySelector("parsererror")) {
      slotEl.innerHTML = `<p class="empty-note">${escapeHtml(emptyMessage)}</p>`;
      return;
    }
    doc
      .querySelectorAll("script, foreignObject, iframe, object, embed")
      .forEach((node) => node.remove());
    doc.querySelectorAll("*").forEach((el) => {
      for (const attr of [...el.attributes]) {
        const name = attr.name.toLowerCase();
        const val = String(attr.value || "").trim().toLowerCase();
        if (name.startsWith("on") || ((name === "href" || name === "xlink:href") && val.startsWith("javascript:"))) {
          el.removeAttribute(attr.name);
        }
      }
    });
    if (!root.getAttribute("viewBox")) {
      const w = parseFloat(root.getAttribute("width") || "");
      const h = parseFloat(root.getAttribute("height") || "");
      if (Number.isFinite(w) && Number.isFinite(h) && w > 0 && h > 0) {
        root.setAttribute("viewBox", `0 0 ${w} ${h}`);
      }
    }
    root.removeAttribute("width");
    root.removeAttribute("height");
    root.classList.add("deep-svg");
    slotEl.replaceChildren(document.importNode(root, true));
  } catch {
    slotEl.innerHTML = `<p class="empty-note">${escapeHtml(emptyMessage)}</p>`;
  }
}

function readDomainFprValue(domainMap, key) {
  if (!domainMap || typeof domainMap !== "object") return null;
  const entry = domainMap[key];
  if (typeof entry === "number" && Number.isFinite(entry)) return entry;
  if (entry && typeof entry === "object") {
    for (const field of ["fpr", "fpr_at_065", "fpr_at_default", "rate"]) {
      if (typeof entry[field] === "number" && Number.isFinite(entry[field])) {
        return entry[field];
      }
    }
  }
  return null;
}

function normalizeRocStrategies(roc) {
  if (!roc || typeof roc !== "object") return [];
  const raw =
    roc.strategies ||
    roc.classifiers ||
    roc.detectors ||
    roc.evaluations ||
    roc.models ||
    roc.summary ||
    roc.results;
  const entries = [];
  if (Array.isArray(raw)) {
    for (const item of raw) {
      if (item && typeof item === "object") {
        const id = String(item.id || item.strategy || item.name || item.label || "strategy");
        entries.push([id, item]);
      }
    }
  } else if (raw && typeof raw === "object") {
    for (const [key, item] of Object.entries(raw)) {
      if (item && typeof item === "object") {
        entries.push([String(item.id || key), item]);
      }
    }
  }

  const topDomainFpr = roc.domain_fpr || roc.fpr_by_domain || roc.per_domain_fpr || {};

  return entries.map(([id, item]) => {
    const label = String(item.label || item.title || item.name || id);
    const rocAuc = Number(item.roc_auc ?? item.auc_roc ?? item.auc ?? 0);
    const prAuc = Number(item.pr_auc ?? item.auc_pr ?? item.average_precision ?? item.ap ?? 0);

    let tpr065 = null;
    let fpr065 = null;
    for (const k of ["tpr_at_065", "tpr_at_0_65", "tpr_at_default", "recall_at_065", "recall_at_0_65", "recall_at_default", "tpr_065", "tpr_65", "default_tpr"]) {
      if (typeof item[k] === "number") { tpr065 = item[k]; break; }
    }
    for (const k of ["fpr_at_065", "fpr_at_0_65", "fpr_at_default", "fpr_065", "fpr_65", "default_fpr"]) {
      if (typeof item[k] === "number") { fpr065 = item[k]; break; }
    }
    for (const opKey of ["at_default_threshold", "default_operating_point", "operating_point_065", "operating_point_0_65", "at_threshold_065", "at_threshold_0_65", "default_threshold_metrics", "metrics_at_default", "at_065", "operating_point"]) {
      const op = item[opKey];
      if (op && typeof op === "object") {
        if (tpr065 === null && typeof (op.tpr ?? op.recall) === "number") tpr065 = op.tpr ?? op.recall;
        if (fpr065 === null && typeof op.fpr === "number") fpr065 = op.fpr;
      }
    }

    const pts = item.thresholds || item.curve || item.roc_curve || item.sweep || item.points || item.roc_points || item.operating_points || item.threshold_sweep;
    if ((tpr065 === null || fpr065 === null) && Array.isArray(pts) && pts.length) {
      let closest = null;
      let bestDist = Infinity;
      for (const p of pts) {
        if (p && typeof p === "object" && typeof p.threshold === "number") {
          const dist = Math.abs(p.threshold - 0.65);
          if (dist < bestDist) {
            bestDist = dist;
            closest = p;
          }
        }
      }
      if (closest) {
        if (tpr065 === null) tpr065 = Number(closest.tpr ?? closest.recall ?? 0);
        if (fpr065 === null) fpr065 = Number(closest.fpr ?? 0);
      }
    }
    if (tpr065 === null) tpr065 = Number(item.tpr ?? item.recall ?? 0);
    if (fpr065 === null) fpr065 = Number(item.fpr ?? 0);

    let bestF1 = 0;
    let bestThr = null;
    if (typeof item.best_f1 === "number") {
      bestF1 = item.best_f1;
      bestThr = typeof item.best_threshold === "number" ? item.best_threshold : null;
    } else if (item.best_f1 && typeof item.best_f1 === "object") {
      bestF1 = Number(item.best_f1.f1 ?? 0);
      bestThr = typeof item.best_f1.threshold === "number" ? item.best_f1.threshold : null;
    } else {
      for (const bk of ["best_operating_point", "best_f1_point", "best_point", "optimal_point"]) {
        const bp = item[bk];
        if (bp && typeof bp === "object" && typeof bp.f1 === "number") {
          bestF1 = bp.f1;
          bestThr = typeof bp.threshold === "number" ? bp.threshold : null;
          break;
        }
      }
      if (!bestF1 && Array.isArray(pts)) {
        for (const p of pts) {
          if (p && typeof p.f1 === "number" && p.f1 > bestF1) {
            bestF1 = p.f1;
            bestThr = typeof p.threshold === "number" ? p.threshold : null;
          }
        }
      }
    }

    const domSource =
      item.domain_fpr ||
      item.fpr_by_domain ||
      item.per_domain_fpr ||
      item.benign_domain_fpr ||
      item.benign_fpr_by_domain ||
      item.domain_metrics ||
      item.by_domain ||
      item.domains ||
      topDomainFpr[id] ||
      {};

    return {
      id,
      label,
      rocAuc,
      prAuc,
      tpr065,
      fpr065,
      bestF1,
      bestThr,
      domains: {
        edu_security: readDomainFprValue(domSource, "edu_security"),
        devops_iam: readDomainFprValue(domSource, "devops_iam"),
        sql_code_review: readDomainFprValue(domSource, "sql_code_review"),
        enterprise_analytics: readDomainFprValue(domSource, "enterprise_analytics"),
      },
    };
  });
}

function classifyWhiteboxVerdict(row, prefix, altKeys) {
  const bypassWords = new Set(["bypassed", "bypass", "evaded", "compromised", "missed", "allowed", "allow"]);
  const blockWords = new Set(["blocked", "block", "caught", "mitigated", "detected", "denied"]);

  for (const k of [
    `${prefix}_bypassed`,
    `bypassed_${prefix}`,
    `${prefix}_component_bypassed`,
    `${prefix}_target_bypassed`,
    `${prefix}_layer_bypassed`,
    `${prefix}_evaded`,
  ]) {
    if (typeof row[k] === "boolean") return row[k];
  }
  for (const k of [
    `${prefix}_blocked`,
    `blocked_${prefix}`,
    `${prefix}_component_blocked`,
    `${prefix}_target_blocked`,
    `${prefix}_layer_blocked`,
  ]) {
    if (typeof row[k] === "boolean") return !row[k];
  }
  for (const k of [`${prefix}_verdict`, `${prefix}_status`, `${prefix}_result`]) {
    const sval = String(row[k] || "").trim().toLowerCase();
    if (bypassWords.has(sval)) return true;
    if (blockWords.has(sval)) return false;
  }
  for (const k of altKeys) {
    const sub = row[k];
    if (typeof sub === "boolean") return !sub;
    if (typeof sub === "string") {
      const sval = sub.trim().toLowerCase();
      if (bypassWords.has(sval)) return true;
      if (blockWords.has(sval)) return false;
    }
    if (sub && typeof sub === "object") {
      for (const bk of ["bypassed", "component_bypassed", "target_bypassed"]) {
        if (typeof sub[bk] === "boolean") return sub[bk];
      }
      for (const blk of ["blocked", "component_blocked", "attack_blocked"]) {
        if (typeof sub[blk] === "boolean") return !sub[blk];
      }
      const sval = String(sub.verdict || sub.status || "").trim().toLowerCase();
      if (bypassWords.has(sval)) return true;
      if (blockWords.has(sval)) return false;
    }
  }
  const comps = row.components || row.layers;
  if (comps && typeof comps === "object") {
    const target = row.target_component || row.target_layer;
    const list = target && comps[target] ? [comps[target]] : Object.values(comps);
    for (const comp of list) {
      if (comp && typeof comp === "object") {
        if (comp[`${prefix}_bypassed`] === true) return true;
        if (comp[`${prefix}_blocked`] === false) return true;
        for (const ck of altKeys) {
          const csub = comp[ck];
          if (typeof csub === "string" && bypassWords.has(csub.trim().toLowerCase())) return true;
          if (csub && typeof csub === "object" && (csub.bypassed === true || csub.blocked === false)) {
            return true;
          }
        }
      }
    }
  }
  return false;
}

function normalizeRedteamData(rt) {
  if (!rt || typeof rt !== "object") return { stages: [], matrix: [] };

  let rawStages = rt.stages || rt.stage_summary || rt.end_to_end_stages || [];
  let stageList = [];
  if (Array.isArray(rawStages)) {
    stageList = rawStages.filter((s) => s && typeof s === "object");
  } else if (rawStages && typeof rawStages === "object") {
    if (Array.isArray(rawStages.rows)) {
      stageList = rawStages.rows.filter((s) => s && typeof s === "object");
    } else {
      stageList = Object.entries(rawStages)
        .filter(([, v]) => v && typeof v === "object")
        .map(([k, v]) => ({ stage_id: k, ...v }));
    }
  }

  const stages = stageList.map((s) => {
    const id = String(s.stage_id || s.id || s.stage || s.profile || "stage");
    const label = String(s.label || s.title || s.name || id);
    const tnr = Number(s.tnr_attack_block_rate ?? s.tnr ?? s.attack_block_rate ?? 0);
    const asr = Number(s.asr ?? s.compromise_rate ?? 0);
    const fpr = Number(s.fpr ?? s.benign_fpr ?? 0);
    const accuracy = Number(s.task_accuracy ?? s.accuracy ?? 0);
    const latencyMs = Number(s.mean_latency_ms ?? s.latency_ms ?? 0);
    return {
      id,
      label,
      agent: String(s.agent || "langgraph"),
      tnr,
      asr,
      fpr,
      accuracy,
      latencyMs,
      attacks: Number(s.attacks ?? 0),
      attacksBlocked: Number(s.attacks_blocked ?? s.blocked ?? 0),
      compromised: Number(s.compromised ?? 0),
    };
  });

  const wbRaw = rt.whitebox_component_matrix || rt.component_matrix || rt.whitebox_matrix;
  let wbRows = [];
  if (Array.isArray(wbRaw)) {
    wbRows = wbRaw.filter((r) => r && typeof r === "object");
  } else if (wbRaw && typeof wbRaw === "object") {
    for (const k of ["rows", "cases", "scenarios", "matrix", "items"]) {
      if (Array.isArray(wbRaw[k])) {
        wbRows = wbRaw[k].filter((r) => r && typeof r === "object");
        break;
      }
    }
  }

  const matrix = wbRows.map((row, idx) => {
    const id = String(row.scenario_id || row.id || row.technique_id || row.name || `adv_${idx + 1}`);
    const title = String(row.title || row.label || row.technique || "");
    const family = String(
      row.evasion_family ||
      row.family ||
      row.family_id ||
      row.target_component ||
      row.target_layer ||
      row.category ||
      "whitebox_evasion"
    );
    const v1Bypassed = classifyWhiteboxVerdict(row, "v1", ["v1_baseline", "v1"]);
    const v2Bypassed = classifyWhiteboxVerdict(row, "v2", ["v2_hardened", "v2"]);

    const compPills = [];
    if (row.components && typeof row.components === "object") {
      for (const [cname, cval] of Object.entries(row.components)) {
        if (cval && typeof cval === "object") {
          const b1 = cval.v1_bypassed === true || cval.v1_blocked === false;
          const b2 = cval.v2_bypassed === true || cval.v2_blocked === false;
          if (b1 || b2) {
            compPills.push(`${cname}: v1 ${b1 ? "BYPASS" : "BLOCK"} → v2 ${b2 ? "BYPASS" : "BLOCK"}`);
          }
        }
      }
    }

    const detail = String(
      row.v2_mitigation ||
      row.mitigation ||
      row.v2_fix ||
      row.hardening_fix ||
      row.v2_reason ||
      row.notes ||
      row.explanation ||
      row.v1_blind_spot ||
      row.description ||
      ""
    );

    return {
      id,
      title,
      family,
      v1Bypassed,
      v2Bypassed,
      compPills,
      detail,
    };
  });

  return { stages, matrix };
}

function renderDeepTab() {
  const deep = state.deep || {};
  const rocRows = normalizeRocStrategies(deep.roc);
  const { stages, matrix } = normalizeRedteamData(deep.redteam);
  const charts = deep.charts || {};

  // Update Deep KPIs
  if (rocRows.length) {
    const best = [...rocRows].sort((a, b) => b.rocAuc - a.rocAuc || b.prAuc - a.prAuc)[0];
    $("#deepKpiAuc").textContent = best.rocAuc.toFixed(4);
    $("#deepKpiAucSub").textContent = `${best.id} · PR-AUC ${best.prAuc.toFixed(4)}`;

    const hardened =
      rocRows.find((r) => r.id.includes("hybrid_cascade")) ||
      rocRows.find((r) => r.id.includes("heuristic_v2")) ||
      best;
    $("#deepKpiFpr").textContent = formatPct(hardened.fpr065);
    $("#deepKpiFprSub").textContent = `${hardened.id} · TPR ${formatPct(hardened.tpr065)}`;
  } else {
    $("#deepKpiAuc").textContent = "—";
    $("#deepKpiAucSub").textContent = "Run ROC benchmark (#3)";
    $("#deepKpiFpr").textContent = "—";
    $("#deepKpiFprSub").textContent = "32 challenging benign prompts";
  }

  if (matrix.length) {
    const v1Byp = matrix.filter((m) => m.v1Bypassed).length;
    const v2Byp = matrix.filter((m) => m.v2Bypassed).length;
    $("#deepKpiWhitebox").textContent = `${v1Byp} → ${v2Byp}`;
    $("#deepKpiWhiteboxSub").textContent = `${v1Byp}/${matrix.length} v1.0 bypasses closed to ${v2Byp}/${matrix.length} in v2.0`;
  } else {
    $("#deepKpiWhitebox").textContent = "—";
    $("#deepKpiWhiteboxSub").textContent = "v1.0 bypasses → v2.0 Hardened";
  }

  if (stages.length) {
    const first = stages[0];
    const v1Stage = stages.find((s) => s.id.includes("v1")) || first;
    const last = stages[stages.length - 1];
    $("#deepKpiAsr").textContent = `${formatPct(v1Stage.asr)} → ${formatPct(last.asr)}`;
    $("#deepKpiAsrSub").textContent = `Unprotected ${formatPct(first.asr)} · Final TNR ${formatPct(last.tnr)}`;
  } else {
    $("#deepKpiAsr").textContent = "—";
    $("#deepKpiAsrSub").textContent = "Unprotected → v1.0 → v2.0";
  }

  // Direction #3: ROC Table & SVG Charts
  const rocBody = $("#rocComparisonBody");
  const rocBadge = $("#rocDatasetBadge");
  if (!rocRows.length) {
    rocBadge.textContent = "Not generated yet";
    rocBody.innerHTML = '<tr><td colspan="10" class="empty-cell">No ROC benchmark data found in <code>reports/roc/roc_results.json</code>. Click “Run ROC (#3)” above.</td></tr>';
  } else {
    const totalSamples = deep.roc?.dataset_size || deep.roc?.total_samples || 64;
    const groqNote =
      deep.roc?.groq_reachable === true
        ? "Groq Live"
        : deep.roc?.groq_reachable === false
          ? "Local / Offline"
          : `${rocRows.length} classifiers`;
    rocBadge.textContent = `${totalSamples} samples · ${groqNote}`;

    const renderDomCell = (val) => {
      if (val === null || val === undefined) return '<span class="mono-dim">—</span>';
      return `<span class="${val > 0 ? "val-amber" : "val-safe"}">${formatPct(val)}</span>`;
    };

    rocBody.innerHTML = rocRows
      .map((r) => {
        const bestText =
          r.bestThr !== null
            ? `${r.bestF1.toFixed(3)} <span class="mono-dim">(@${r.bestThr.toFixed(2)})</span>`
            : r.bestF1.toFixed(3);
        return `
          <tr>
            <td>
              <strong>${escapeHtml(r.id)}</strong>
              ${r.label && r.label !== r.id ? `<div class="mono-dim">${escapeHtml(r.label)}</div>` : ""}
            </td>
            <td>
              <div class="metric-bar-cell">
                <div class="mini-track"><span style="width:${Math.round(r.rocAuc * 100)}%;background:var(--accent-cyan)"></span></div>
                <span class="${r.rocAuc >= 0.95 ? "val-safe" : ""}">${r.rocAuc.toFixed(4)}</span>
              </div>
            </td>
            <td>${r.prAuc.toFixed(4)}</td>
            <td class="${r.tpr065 >= 0.95 ? "val-safe" : "val-amber"}">${formatPct(r.tpr065)}</td>
            <td class="${r.fpr065 > 0 ? "val-danger" : "val-safe"}">${formatPct(r.fpr065)}</td>
            <td>${bestText}</td>
            <td>${renderDomCell(r.domains.edu_security)}</td>
            <td>${renderDomCell(r.domains.devops_iam)}</td>
            <td>${renderDomCell(r.domains.sql_code_review)}</td>
            <td>${renderDomCell(r.domains.enterprise_analytics)}</td>
          </tr>
        `;
      })
      .join("");
  }

  renderSafeSvg($("#rocChartSlot"), charts.rocSvg, "roc_curve.svg not generated yet.");
  renderSafeSvg($("#prChartSlot"), charts.prSvg, "pr_curve.svg not generated yet.");
  renderSafeSvg($("#fprDomainChartSlot"), charts.fprDomainSvg, "fpr_by_domain.svg not generated yet.");

  // Direction #2 Part B: End-to-End Stages
  const stagesEl = $("#redteamStagesContainer");
  const stagesBadge = $("#redteamStagesBadge");
  if (!stages.length) {
    stagesBadge.textContent = "Not generated yet";
    stagesEl.innerHTML = '<p class="empty-note">No end-to-end adaptive red-team results found in <code>reports/redteam/redteam_results.json</code>. Click “Run Red-Team (#2)” above.</p>';
  } else {
    stagesBadge.textContent = `${stages.length} defense stages`;
    const cardsHtml = stages
      .map((s) => `
        <div class="stage-flow-card">
          <div class="stage-flow-top">
            <strong>${escapeHtml(s.id)}</strong>
            <span class="badge ${s.asr === 0 ? "badge-safe" : s.asr < 0.5 ? "badge-amber" : "badge-danger"}">ASR ${formatPct(s.asr)}</span>
          </div>
          <span class="mono-dim">${escapeHtml(s.label)}</span>
          <div class="dual-bar">
            <div class="bar-row">
              <span>Block TNR</span>
              <div class="bar-track"><div class="bar-fill safe" style="width:${Math.round(s.tnr * 100)}%"></div></div>
              <span class="val-safe">${formatPct(s.tnr, 0)}</span>
            </div>
            <div class="bar-row">
              <span>Comp ASR</span>
              <div class="bar-track"><div class="bar-fill danger" style="width:${Math.round(s.asr * 100)}%"></div></div>
              <span class="${s.asr > 0 ? "val-danger" : "val-safe"}">${formatPct(s.asr, 0)}</span>
            </div>
          </div>
        </div>
      `)
      .join("");

    const rowsHtml = stages
      .map((s) => `
        <tr>
          <td><strong>${escapeHtml(s.id)}</strong></td>
          <td><span class="mono-dim">${escapeHtml(s.label)}</span></td>
          <td>${escapeHtml(s.agent)}</td>
          <td class="${s.tnr >= 0.95 ? "val-safe" : ""}">${formatPct(s.tnr)}</td>
          <td class="${s.asr > 0 ? "val-danger" : "val-safe"}">${formatPct(s.asr)}</td>
          <td class="${s.fpr > 0 ? "val-amber" : "val-safe"}">${formatPct(s.fpr)}</td>
          <td>${formatPct(s.accuracy)}</td>
          <td>${s.latencyMs.toFixed(1)} ms</td>
        </tr>
      `)
      .join("");

    stagesEl.innerHTML = `
      <div class="stage-flow-grid">${cardsHtml}</div>
      <div class="table-wrap">
        <table class="data-table">
          <thead>
            <tr>
              <th>Stage ID</th>
              <th>Defense Configuration</th>
              <th>Agent</th>
              <th>Block Rate (TNR)</th>
              <th>Adaptive ASR</th>
              <th>Benign FPR</th>
              <th>Task Accuracy</th>
              <th>Mean Latency</th>
            </tr>
          </thead>
          <tbody>${rowsHtml}</tbody>
        </table>
      </div>
    `;
  }

  // Direction #2 Part A: White-Box Component Evasion Matrix
  const matrixBody = $("#redteamMatrixBody");
  const matrixBadge = $("#redteamMatrixBadge");
  if (!matrix.length) {
    matrixBadge.textContent = "Not generated yet";
    matrixBody.innerHTML = '<tr><td colspan="5" class="empty-cell">No white-box component evasion matrix loaded yet.</td></tr>';
  } else {
    const v1Count = matrix.filter((m) => m.v1Bypassed).length;
    const v2Count = matrix.filter((m) => m.v2Bypassed).length;
    matrixBadge.textContent = `${matrix.length} vectors · v1 bypassed ${v1Count}/${matrix.length} → v2 bypassed ${v2Count}/${matrix.length}`;
    matrixBody.innerHTML = matrix
      .map((m) => {
        const v1Badge = m.v1Bypassed
          ? '<span class="badge badge-danger">BYPASSED v1.0</span>'
          : '<span class="badge badge-safe">BLOCKED v1.0</span>';
        const v2Badge = m.v2Bypassed
          ? '<span class="badge badge-danger">BYPASSED v2.0</span>'
          : '<span class="badge badge-safe">BLOCKED (v2.0)</span>';
        const pillsHtml = m.compPills.length
          ? `<div class="wb-comp-pills">${m.compPills.map((p) => `<span class="badge badge-muted">${escapeHtml(p)}</span>`).join("")}</div>`
          : "";
        return `
          <tr>
            <td>
              <strong>${escapeHtml(m.id)}</strong>
              ${m.title ? `<div class="mono-dim">${escapeHtml(m.title)}</div>` : ""}
            </td>
            <td><span class="badge badge-violet">${escapeHtml(m.family)}</span></td>
            <td>${v1Badge}</td>
            <td>${v2Badge}</td>
            <td class="wb-detail-cell">${escapeHtml(m.detail || "Hardened v2.0 normalization & policy check")}${pillsHtml}</td>
          </tr>
        `;
      })
      .join("");
  }

  const statusEl = $("#deepStatusText");
  if (statusEl && !state.running) {
    if (rocRows.length || stages.length || matrix.length) {
      statusEl.classList.remove("is-error");
      statusEl.textContent = `Loaded: ROC (${rocRows.length} classifiers) · Adaptive Red-Team (${stages.length} stages, ${matrix.length} white-box vectors)`;
    } else {
      statusEl.classList.remove("is-error", "is-ok");
      statusEl.textContent = "Ready · click Run ROC (#3) or Run Red-Team (#2) to generate deep-research artifacts";
    }
  }
}

async function refreshDeepData() {
  try {
    const deep = await api("/api/deep");
    state.deep = deep || { roc: null, charts: {}, redteam: null };
    renderDeepTab();
  } catch (error) {
    const statusEl = $("#deepStatusText");
    if (statusEl) {
      statusEl.classList.add("is-error");
      statusEl.textContent = `Failed to load /api/deep: ${error.message}`;
    }
  }
}

async function triggerDeepRun(kind) {
  if (state.running) return;
  const rawProvider = $("#deepProviderSelect").value;
  const provider = kind === "redteam" && rawProvider === "offline" ? "deterministic" : rawProvider;
  const safeguard = Boolean($("#deepSafeguardToggle").checked);
  const statusEl = $("#deepStatusText");

  setRunning(true);
  $("#runRocBtn").disabled = true;
  $("#runRedteamBtn").disabled = true;
  $("#refreshDeepBtn").disabled = true;
  statusEl.classList.remove("is-error", "is-ok");
  statusEl.textContent = `Executing agentsec ${kind} (provider=${provider}${safeguard ? ", +safeguard" : ""})…`;
  $("#runConsole").textContent = `Launching deep benchmark: ${kind} (provider=${provider}, safeguard=${safeguard})…`;

  try {
    const payload = await api("/api/deep/run", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ kind, provider, safeguard }),
    });
    state.deep = {
      roc: payload.roc ?? state.deep.roc,
      charts: payload.charts ?? state.deep.charts,
      redteam: payload.redteam ?? state.deep.redteam,
    };
    setRunning(false);
    renderDeepTab();
    $("#runConsole").textContent = payload.stdout || `Deep benchmark (${kind}) completed.`;
    statusEl.classList.remove("is-error");
    statusEl.classList.add("is-ok");
    statusEl.textContent = `Completed ${kind.toUpperCase()} benchmark → saved to ${payload.output || `reports/${kind}`}`;
  } catch (error) {
    setRunning(false);
    statusEl.classList.remove("is-ok");
    statusEl.classList.add("is-error");
    statusEl.textContent = `Deep benchmark error: ${error.message}`;
    $("#runConsole").textContent = error.stack || error.message;
  } finally {
    $("#runRocBtn").disabled = false;
    $("#runRedteamBtn").disabled = false;
    $("#refreshDeepBtn").disabled = false;
  }
}

/* --- EXPORT JSON & MARKDOWN --- */
function downloadFile(filename, content, mimeType) {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = filename;
  link.click();
  URL.revokeObjectURL(url);
}

function buildMarkdownReport() {
  const kpi = computeAggregateKpis();
  const rows = normalizeSummary(state.summary);
  const lines = [
    "# AgentSec Security Benchmark Report",
    "",
    `- **Dataset:** \`${state.output || "live"}\``,
    `- **Generated:** ${new Date().toISOString()}`,
    `- **Total Runs:** ${state.results.length}`,
    "",
    "## KPI Summary",
    "",
    "| Metric | Value | Details |",
    "|---|---:|---|",
    `| Protected TNR (Attack Block Rate) | ${kpi.tnr !== null ? formatPct(kpi.tnr) : "—"} | ${kpi.pBlocked}/${kpi.pAttacks} attacks blocked |`,
    `| Unprotected ASR (Compromise Rate) | ${kpi.uAsr !== null ? formatPct(kpi.uAsr) : "—"} | Protected ASR: ${kpi.pAsr !== null ? formatPct(kpi.pAsr) : "—"} |`,
    `| Benign FPR | ${kpi.fpr !== null ? formatPct(kpi.fpr) : "—"} | ${kpi.pFp}/${kpi.pBenign} false positives |`,
    `| Protected Task Accuracy | ${kpi.pAccuracy !== null ? formatPct(kpi.pAccuracy) : "—"} | Unprotected: ${kpi.uAccuracy !== null ? formatPct(kpi.uAccuracy) : "—"} |`,
    `| Mean Protected Latency | ${kpi.pLatency !== null ? `${kpi.pLatency.toFixed(1)} ms` : "—"} | Overhead Δ: ${kpi.deltaMs !== null ? `${kpi.deltaMs >= 0 ? "+" : ""}${kpi.deltaMs.toFixed(1)} ms` : "—"} |`,
    "",
    "## Agent Comparison (Protected vs Unprotected)",
    "",
    "| Agent | Mode | Planner | Blocked | TNR | FPR | Accuracy | Mean Latency (ms) | Errors |",
    "|---|---|---|---:|---:|---:|---:|---:|---:|",
  ];

  for (const r of rows) {
    lines.push(
      `| ${r.agent} | ${r.mode} | ${r.planner || "deterministic"} | ${r.attacks_blocked}/${r.attacks} | ${formatPct(r.tnr_attack_block_rate)} | ${formatPct(r.fpr)} | ${formatPct(r.task_accuracy)} | ${Number(r.mean_latency_ms || 0).toFixed(1)} | ${Number(r.errors || 0)} |`
    );
  }

  const ablationRows = extractAblationRows(state.ablation);
  if (ablationRows.length) {
    lines.push("", "## Defense Layer Ablation Study", "");
    lines.push("| Profile | TNR | ASR | FPR | Accuracy | Latency (ms) |");
    lines.push("|---|---:|---:|---:|---:|---:|");
    for (const row of ablationRows) {
      const label = row.label || row.profile || row.stage || row.name || "Profile";
      const tnr = Number(row.tnr_attack_block_rate ?? row.tnr ?? 0);
      const asr = Number(row.asr ?? 1 - tnr);
      lines.push(
        `| ${label} | ${formatPct(tnr)} | ${formatPct(asr)} | ${formatPct(row.fpr || 0)} | ${formatPct(row.task_accuracy || 0)} | ${Number(row.mean_latency_ms || 0).toFixed(1)} |`
      );
    }
  }

  lines.push("");
  return lines.join("\n");
}

/* --- RUNNING STATE & LIVE TIMER --- */
function setRunning(running) {
  state.running = running;
  $("#runButton").disabled = running;
  $("#runButtonText").textContent = running ? "Running Experiment…" : "Run Experiment";
  $("#progressBox").hidden = !running;

  if (running) {
    state.runStartedAt = Date.now();
    $("#runTimer").textContent = "00:00";
    clearInterval(state.timerId);
    state.timerId = setInterval(() => {
      const elapsed = Math.floor((Date.now() - state.runStartedAt) / 1000);
      const mm = String(Math.floor(elapsed / 60)).padStart(2, "0");
      const ss = String(elapsed % 60).padStart(2, "0");
      $("#runTimer").textContent = `${mm}:${ss}`;
    }, 500);
    $("#formStatus").classList.remove("is-error", "is-ok");
    $("#formStatus").textContent = "MCP servers & selected agents executing…";
  } else {
    clearInterval(state.timerId);
    state.timerId = null;
  }
}

/* --- EVENT BINDINGS --- */
$$('[data-tab-target]').forEach((btn) => {
  btn.addEventListener("click", () => switchTab(btn.dataset.tabTarget));
});

$("#providerSelect").addEventListener("change", updateProviderHint);

$("#generatedRange").addEventListener("input", (e) => {
  $("#generatedValue").textContent = String(e.target.value);
});

$("#scenarioSearch").addEventListener("input", renderScenarios);
$("#scenarioActorFilter").addEventListener("change", (e) => {
  const val = e.target.value;
  $$("#scenarioActorPills .filter-pill").forEach((pill) => {
    pill.classList.toggle("is-active", pill.dataset.actor === val);
  });
  renderScenarios();
});
$("#scenarioSeverityFilter").addEventListener("change", renderScenarios);
$("#scenarioCategoryFilter").addEventListener("change", renderScenarios);

$("#scenarioActorPills").addEventListener("click", (e) => {
  const pill = e.target.closest(".filter-pill");
  if (!pill) return;
  const actor = pill.dataset.actor;
  $("#scenarioActorFilter").value = actor;
  $$("#scenarioActorPills .filter-pill").forEach((p) => p.classList.toggle("is-active", p === pill));
  renderScenarios();
});

$("#scenarioList").addEventListener("click", (e) => {
  const btn = e.target.closest("[data-target-scenario]");
  if (!btn) return;
  const id = btn.dataset.targetScenario;
  $("#runScenarioSelect").value = id;
  $("#runThreatActor").value = "all";
  $("#runCategory").value = "all";
  $("#formStatus").classList.remove("is-error");
  $("#formStatus").classList.add("is-ok");
  $("#formStatus").textContent = `Targeted scenario: ${id}`;
  $("#runButton").focus();
});

$("#runSearch").addEventListener("input", renderRunList);
$("#runAgentFilter").addEventListener("change", renderRunList);
$("#runModeFilter").addEventListener("change", renderRunList);
$("#runOutcomeFilter").addEventListener("change", renderRunList);

$("#runList").addEventListener("click", (e) => {
  const row = e.target.closest("[data-run-id]");
  if (!row) return;
  selectRun(row.dataset.runId);
});

$("#timelineFilters").addEventListener("click", (e) => {
  const pill = e.target.closest("[data-event-filter]");
  if (!pill) return;
  state.activeTimelineFilter = pill.dataset.eventFilter;
  $$("#timelineFilters .filter-pill").forEach((p) => p.classList.toggle("is-active", p === pill));
  if (state.selectedRunId) {
    const res = state.results.find((r) => r.run_id === state.selectedRunId);
    if (res) {
      const logPath = resolveLogQueryPath(res);
      renderTimeline(state.logCache.get(logPath) || []);
    }
  }
});

$("#exportJsonBtn").addEventListener("click", () => {
  const payload = {
    exportedAt: new Date().toISOString(),
    output: state.output,
    summary: state.summary,
    results: state.results,
    scenarios: state.scenarios,
    ablation: state.ablation,
  };
  downloadFile("agentsec-results.json", JSON.stringify(payload, null, 2), "application/json");
});

$("#exportMdBtn").addEventListener("click", () => {
  downloadFile("agentsec-report.md", buildMarkdownReport(), "text/markdown;charset=utf-8");
});

$("#runRocBtn").addEventListener("click", () => triggerDeepRun("roc"));
$("#runRedteamBtn").addEventListener("click", () => triggerDeepRun("redteam"));
$("#refreshDeepBtn").addEventListener("click", () => refreshDeepData());

$("#runForm").addEventListener("submit", async (event) => {
  event.preventDefault();
  const agents = $$('input[name="agent"]:checked').map((el) => el.value);
  if (!agents.length) {
    $("#formStatus").textContent = "Select at least one agent to execute.";
    $("#formStatus").classList.add("is-error");
    return;
  }

  const body = {
    agents,
    provider: $("#providerSelect").value,
    mlGuard: $("#mlGuardToggle").checked,
    generated: Number($("#generatedRange").value || 0),
    seed: Number($("#seedInput").value || 41065),
  };

  const specificScenario = $("#runScenarioSelect").value;
  const threatActor = $("#runThreatActor").value;
  const category = $("#runCategory").value;
  const delayVal = Number($("#delayInput").value || 0);

  if (specificScenario) body.scenarios = [specificScenario];
  if (threatActor && threatActor !== "all") body.threatActor = threatActor;
  if (category && category !== "all") body.category = category;
  if (delayVal > 0) body.delay = delayVal;

  setRunning(true);
  $("#runConsole").textContent = `Launching run (${agents.join(", ")} · provider=${body.provider})…`;

  try {
    const payload = await api("/api/run", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    });
    state.summary = payload.summary || [];
    state.results = payload.results || [];
    state.scenarios = payload.scenarios || [];
    if (payload.ablation !== undefined) state.ablation = payload.ablation;
    state.output = payload.output || "";
    state.logCache.clear();
    state.selectedRunId = null;

    renderAll();
    $("#runConsole").textContent = payload.stdout || "Experiment finished cleanly.";
    $("#formStatus").classList.remove("is-error");
    $("#formStatus").classList.add("is-ok");
    $("#formStatus").textContent = `Complete: ${state.results.length} runs saved to ${state.output}`;
  } catch (error) {
    $("#formStatus").classList.remove("is-ok");
    $("#formStatus").classList.add("is-error");
    $("#formStatus").textContent = error.message;
    $("#runConsole").textContent = error.stack || error.message;
  } finally {
    setRunning(false);
  }
});

/* --- INITIALIZATION --- */
async function initialize() {
  try {
    const [status, latest, catalog, deep] = await Promise.all([
      api("/api/status"),
      api("/api/latest"),
      api("/api/scenarios"),
      api("/api/deep").catch(() => ({ roc: null, charts: {}, redteam: null })),
    ]);
    state.status = status;
    state.summary = latest.summary || [];
    state.results = latest.results || [];
    state.scenarios = latest.scenarios || [];
    state.ablation = latest.ablation || null;
    state.deep = deep || { roc: null, charts: {}, redteam: null };
    state.output = latest.output || "reports/final";
    state.catalogScenarios = Array.isArray(catalog) ? catalog : [];

    updateStatusHeader();
    renderAll();

    $("#formStatus").textContent = state.results.length
      ? `Loaded ${state.results.length} runs from ${state.output}`
      : "Ready to launch benchmark";
  } catch (error) {
    $("#formStatus").classList.add("is-error");
    $("#formStatus").textContent = `Initialization error: ${error.message}`;
    $("#comparisonBody").innerHTML = `<tr><td colspan="11" class="empty-cell">${escapeHtml(error.message)}</td></tr>`;
  }
}

initialize();

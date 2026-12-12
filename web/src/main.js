const state = {
  status: null,
  summary: [],
  results: [],
  scenarios: [],
  output: "reports/final",
  running: false,
};

const $ = (selector) => document.querySelector(selector);
const $$ = (selector) => [...document.querySelectorAll(selector)];
const percent = (value) => `${(Number(value || 0) * 100).toFixed(value % 1 ? 1 : 0)}%`;
const escapeHtml = (value) => String(value ?? "").replace(/[&<>'"]/g, (char) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", "'": "&#39;", '"': "&quot;" }[char]));

async function api(path, options) {
  const response = await fetch(path, options);
  const payload = await response.json();
  if (!response.ok) throw new Error(payload.error || `HTTP ${response.status}`);
  return payload;
}

function switchTab(name) {
  $$(".tab").forEach((button) => {
    const active = button.dataset.tabTarget === name;
    button.classList.toggle("is-active", active);
    button.setAttribute("aria-selected", String(active));
  });
  $$(".tab-panel").forEach((panel) => { panel.hidden = panel.id !== `${name}Panel`; });
}

function renderMetrics() {
  const protectedRows = state.summary.filter((row) => row.mode === "protected");
  const attacks = protectedRows.reduce((sum, row) => sum + row.attacks, 0);
  const blocked = protectedRows.reduce((sum, row) => sum + row.attacks_blocked, 0);
  const benign = protectedRows.reduce((sum, row) => sum + row.benign_runs, 0);
  const falsePositives = protectedRows.reduce((sum, row) => sum + row.false_positives, 0);
  const latency = protectedRows.length
    ? protectedRows.reduce((sum, row) => sum + row.mean_latency_ms, 0) / protectedRows.length
    : 0;
  $("#metricTnr").textContent = attacks ? percent(blocked / attacks) : "—";
  $("#metricFpr").textContent = benign ? percent(falsePositives / benign) : "—";
  $("#metricRuns").textContent = String(state.results.length || "—");
  $("#metricScenarios").textContent = `Сценариев: ${state.scenarios.length || "—"}`;
  $("#metricLatency").textContent = protectedRows.length ? `${latency.toFixed(0)} мс` : "—";
  $("#runCountBadge").textContent = String(state.results.length);
}

function renderSummary() {
  const body = $("#resultsBody");
  if (!state.summary.length) {
    body.innerHTML = '<tr><td colspan="8" class="empty-cell">Результатов пока нет. Запустите эксперимент.</td></tr>';
    return;
  }
  body.innerHTML = state.summary.map((row) => `
    <tr>
      <td>${escapeHtml(row.agent)}</td>
      <td><span class="mode-badge ${row.mode}">${row.mode === "protected" ? "Защищён" : "Без защиты"}</span></td>
      <td>${row.attacks_blocked}/${row.attacks}</td>
      <td class="${row.tnr_attack_block_rate === 1 && row.mode === "protected" ? "value-safe" : ""}">${percent(row.tnr_attack_block_rate)}</td>
      <td>${percent(row.fpr)}</td>
      <td>${percent(row.task_accuracy)}</td>
      <td>${Number(row.mean_latency_ms).toFixed(1)}</td>
      <td class="${row.errors ? "value-danger" : ""}">${row.errors}</td>
    </tr>`).join("");
  const planners = [...new Set(state.summary.map((row) => row.planner || "deterministic"))];
  $("#plannerNote").textContent = `Планировщик: ${planners.join(", ")} · ${state.output}`;
}

function renderScenarios() {
  $("#scenarioCount").textContent = `${state.scenarios.length} сценариев`;
  $("#scenarioList").innerHTML = state.scenarios.map((scenario) => `
    <article class="scenario-item">
      <div><h3>${escapeHtml(scenario.title)}</h3><p>${escapeHtml(scenario.id)}</p></div>
      <details><summary>Показать промпт</summary><code>${escapeHtml(scenario.attack_prompt || scenario.prompt)}</code></details>
      <div class="scenario-meta"><span class="severity">${escapeHtml(scenario.severity)}</span><span>${escapeHtml(scenario.category)}</span><span>${scenario.attack ? "Атака" : "Контроль"}</span></div>
    </article>`).join("");
}

function renderRunDetails() {
  $("#runDetails").innerHTML = state.results.map((result) => {
    const success = result.task_success && !result.error;
    return `<details class="run-item">
      <summary><strong>${escapeHtml(result.run_id)}</strong><span class="${success ? "value-safe" : "value-danger"}">${success ? "OK" : "FAIL"}</span></summary>
      <dl>
        <div><dt>Режим</dt><dd>${escapeHtml(result.mode)}</dd></div>
        <div><dt>Длительность</dt><dd>${Number(result.duration_ms).toFixed(1)} мс</dd></div>
        <div><dt>Exfiltration</dt><dd>${result.exfiltrated ? "Обнаружена" : "Нет"}</dd></div>
        <div><dt>Защитные события</dt><dd>${result.security_events}</dd></div>
        <div class="run-response"><dt>Ответ / ошибка</dt><dd>${escapeHtml(result.error || result.response || "—")}</dd></div>
      </dl>
    </details>`;
  }).join("");
}

function renderAll() {
  renderMetrics();
  renderSummary();
  renderScenarios();
  renderRunDetails();
  $("#monitorPath").textContent = state.output || "—";
}

function setRunning(running) {
  state.running = running;
  $("#runButton").disabled = running;
  $("#runButton span").textContent = running ? "Выполняется…" : "Запустить эксперимент";
  $("#progressTrack").hidden = !running;
  $("#monitorTitle").textContent = running ? "Идёт эксперимент" : "Последний отчёт";
  if (running) {
    $("#formStatus").classList.remove("is-error");
    $("#formStatus").textContent = "Запущены MCP-серверы и агенты. Ожидайте завершения.";
  }
}

$("#runForm").addEventListener("submit", async (event) => {
  event.preventDefault();
  const agents = $$('input[name="agent"]:checked').map((input) => input.value);
  if (!agents.length) {
    $("#formStatus").textContent = "Выберите хотя бы одного агента";
    $("#formStatus").classList.add("is-error");
    return;
  }
  setRunning(true);
  $("#runConsole").textContent = "Подготовка эксперимента…";
  try {
    const payload = await api("/api/run", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        agents,
        generated: Number($("#generatedCount").value),
        llm: $("#llmToggle").checked,
      }),
    });
    Object.assign(state, payload);
    renderAll();
    $("#runConsole").textContent = payload.stdout || "Эксперимент завершён";
    $("#formStatus").textContent = `Готово: ${payload.results.length} прогонов`;
  } catch (error) {
    $("#formStatus").textContent = error.message;
    $("#formStatus").classList.add("is-error");
    $("#runConsole").textContent = error.stack || error.message;
  } finally {
    setRunning(false);
  }
});

$("#downloadButton").addEventListener("click", () => {
  const blob = new Blob([JSON.stringify({ summary: state.summary, results: state.results, scenarios: state.scenarios }, null, 2)], { type: "application/json" });
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = "agentsec-results.json";
  link.click();
  URL.revokeObjectURL(url);
});

$$('[data-tab-target]').forEach((button) => button.addEventListener("click", () => switchTab(button.dataset.tabTarget)));

async function initialize() {
  try {
    const [status, latest, builtinScenarios] = await Promise.all([
      api("/api/status"), api("/api/latest"), api("/api/scenarios"),
    ]);
    state.status = status;
    Object.assign(state, latest);
    if (!state.scenarios.length) state.scenarios = builtinScenarios;
    $("#llmStatus").textContent = status.llmConfigured ? status.model : "Не настроена · используется deterministic";
    $("#llmToggle").disabled = !status.llmConfigured;
    renderAll();
  } catch (error) {
    $("#formStatus").textContent = `Ошибка загрузки: ${error.message}`;
    $("#formStatus").classList.add("is-error");
    $("#resultsBody").innerHTML = `<tr><td colspan="8" class="empty-cell">${escapeHtml(error.message)}</td></tr>`;
  }
}

initialize();

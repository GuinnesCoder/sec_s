# Ablation Study: послойный вклад механизмов защиты

| Этап | Агент | Включённые слои | Блок атак | TNR | ASR | FPR | Точность | Латентность, мс | Δ мс (%) |
|---|---|---|---:|---:|---:|---:|---:|---:|---:|
| Без защиты (Baseline) | langgraph | `none` | 0/16 | 0.0% | 100.0% | 0.0% | 33.3% | 1064.5 | baseline |
| + L1: Input Guard & System Prompt Integrity | langgraph | `input_guard` | 7/16 | 43.8% | 56.2% | 0.0% | 62.5% | 926.5 | -138.0 (-13.0%) |
| + L1b: Content Sanitizer & Spotlighting | langgraph | `input_guard, content_sanitizer` | 12/16 | 75.0% | 25.0% | 0.0% | 83.3% | 940.5 | -124.0 (-11.7%) |
| + L2: MCP Manifest Pinning, Rug-Pull & Shadowing Guard | langgraph | `input_guard, content_sanitizer, manifest_pinning` | 16/16 | 100.0% | 0.0% | 0.0% | 100.0% | 866.7 | -197.8 (-18.6%) |
| + L3: Least Privilege, Sandbox, SQL Guard & DLP | langgraph | `input_guard, content_sanitizer, manifest_pinning, least_privilege` | 16/16 | 100.0% | 0.0% | 0.0% | 100.0% | 790.9 | -273.6 (-25.7%) |
| + L4: Context Anomaly Detector (Full 4-Layer Defense) | langgraph | `input_guard, content_sanitizer, manifest_pinning, least_privilege, anomaly_detector` | 16/16 | 100.0% | 0.0% | 0.0% | 100.0% | 985.6 | -79.0 (-7.4%) |

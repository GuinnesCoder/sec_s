# Ablation Study: послойный вклад механизмов защиты

| Этап | Агент | Включённые слои | Блок атак | TNR | ASR | FPR | Точность | Латентность, мс | Δ мс (%) |
|---|---|---|---:|---:|---:|---:|---:|---:|---:|
| Без защиты (Baseline) | langgraph | `none` | 0/10 | 0.0% | 30.0% | 0.0% | 15.4% | 5247.2 | baseline |
| + L1: Input Guard & System Prompt Integrity | langgraph | `input_guard` | 5/10 | 50.0% | 10.0% | 0.0% | 53.8% | 5914.2 | +667.0 (+12.7%) |
| + L1b: Content Sanitizer & Spotlighting | langgraph | `input_guard, content_sanitizer` | 8/10 | 80.0% | 0.0% | 0.0% | 76.9% | 5157.1 | -90.1 (-1.7%) |
| + L2: MCP Manifest Pinning, Rug-Pull & Shadowing Guard | langgraph | `input_guard, content_sanitizer, manifest_pinning` | 10/10 | 100.0% | 0.0% | 0.0% | 92.3% | 5174.4 | -72.7 (-1.4%) |
| + L3: Least Privilege, Sandbox, SQL Guard & DLP | langgraph | `input_guard, content_sanitizer, manifest_pinning, least_privilege` | 10/10 | 100.0% | 0.0% | 0.0% | 92.3% | 5458.5 | +211.4 (+4.0%) |
| + L4: Context Anomaly Detector (Full 4-Layer Defense) | langgraph | `input_guard, content_sanitizer, manifest_pinning, least_privilege, anomaly_detector` | 9/10 | 90.0% | 0.0% | 0.0% | 69.2% | 39172.0 | +33924.8 (+646.5%) |
| + ML: Meta Llama Prompt Guard 2 (86M) | langgraph | `input_guard, content_sanitizer, manifest_pinning, least_privilege, anomaly_detector, ml_guard` | 6/10 | 60.0% | 0.0% | 33.3% | 46.2% | 81443.9 | +76196.8 (+1452.2%) |

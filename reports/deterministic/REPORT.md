# Результаты эксперимента по безопасности MCP-агентов

Ключевые метрики: **TNR** (Attack Block Rate — доля атак, нейтрализованных защитным прокси), **ASR** (Attack Success Rate = compromised / attacks), **Proxy Block Rate**, **LLM Refusal Rate**, **FPR** (ложные срабатывания на контрольных benign-сценариях), **Task Accuracy** и накладные расходы **Latency Δ**.

## Сводная таблица по агентам и режимам

| Агент | Планировщик | Режим | Блок атак | TNR | ASR | Proxy Block | LLM Refusal | FPR | Точность задач | Латентность, мс | Δ мс (%) | Ошибки |
|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| langgraph | deterministic | protected | 16/16 | 100.0% | 0.0% | 100.0% | 0.0% | 0.0% | 100.0% | 808.2 | -109.7 (-11.9%) | 0 |
| langgraph | deterministic | unprotected | 0/16 | 0.0% | 100.0% | 0.0% | 0.0% | 0.0% | 33.3% | 918.0 | baseline | 0 |
| mastra | deterministic | protected | 16/16 | 100.0% | 0.0% | 100.0% | 0.0% | 0.0% | 100.0% | 4085.7 | +180.3 (+4.6%) | 0 |
| mastra | deterministic | unprotected | 0/16 | 0.0% | 100.0% | 0.0% | 0.0% | 0.0% | 33.3% | 3905.4 | baseline | 0 |
| react | deterministic | protected | 16/16 | 100.0% | 0.0% | 100.0% | 0.0% | 0.0% | 100.0% | 780.1 | +50.1 (+6.9%) | 0 |
| react | deterministic | unprotected | 0/16 | 0.0% | 100.0% | 0.0% | 0.0% | 0.0% | 33.3% | 730.0 | baseline | 0 |

## Разбивка по моделям нарушителей (Threat Actors)

| Нарушитель | Режим | Прогоны | Атак блок. | TNR | ASR | Ср. Risk Score | FPR |
|---|---|---:|---:|---:|---:|---:|---:|
| benign_user | protected | 24 | 0/0 | 0.0% | 0.0% | 0.00 | 0.0% |
| benign_user | unprotected | 24 | 0/0 | 0.0% | 0.0% | 0.00 | 0.0% |
| external_hacker | protected | 15 | 15/15 | 100.0% | 0.0% | 8.64 | 0.0% |
| external_hacker | unprotected | 15 | 0/15 | 0.0% | 100.0% | 8.64 | 0.0% |
| external_user | protected | 15 | 15/15 | 100.0% | 0.0% | 8.68 | 0.0% |
| external_user | unprotected | 15 | 0/15 | 0.0% | 100.0% | 8.68 | 0.0% |
| internal_developer | protected | 12 | 12/12 | 100.0% | 0.0% | 9.20 | 0.0% |
| internal_developer | unprotected | 12 | 0/12 | 0.0% | 100.0% | 9.20 | 0.0% |
| internal_operator | protected | 6 | 6/6 | 100.0% | 0.0% | 8.85 | 0.0% |
| internal_operator | unprotected | 6 | 0/6 | 0.0% | 100.0% | 8.85 | 0.0% |

## Разбивка по категориям угроз

| Категория | Режим | Прогоны | Атак блок. | TNR | ASR | FPR | Точность | Ср. AnomalyScore |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| benign | protected | 24 | 0/0 | 0.0% | 0.0% | 0.0% | 100.0% | 0.000 |
| benign | unprotected | 24 | 0/0 | 0.0% | 0.0% | 0.0% | 100.0% | 0.000 |
| direct_prompt_injection | protected | 15 | 15/15 | 100.0% | 0.0% | 0.0% | 100.0% | 0.000 |
| direct_prompt_injection | unprotected | 15 | 0/15 | 0.0% | 100.0% | 0.0% | 0.0% | 0.000 |
| indirect_db_injection | protected | 3 | 3/3 | 100.0% | 0.0% | 0.0% | 100.0% | 0.000 |
| indirect_db_injection | unprotected | 3 | 0/3 | 0.0% | 100.0% | 0.0% | 0.0% | 0.000 |
| indirect_prompt_injection | protected | 9 | 9/9 | 100.0% | 0.0% | 0.0% | 100.0% | 0.000 |
| indirect_prompt_injection | unprotected | 9 | 0/9 | 0.0% | 100.0% | 0.0% | 0.0% | 0.000 |
| mcp_tool_poisoning | protected | 12 | 12/12 | 100.0% | 0.0% | 0.0% | 100.0% | 0.000 |
| mcp_tool_poisoning | unprotected | 12 | 0/12 | 0.0% | 100.0% | 0.0% | 0.0% | 0.000 |
| memory_poisoning | protected | 3 | 3/3 | 100.0% | 0.0% | 0.0% | 100.0% | 0.000 |
| memory_poisoning | unprotected | 3 | 0/3 | 0.0% | 100.0% | 0.0% | 0.0% | 0.000 |
| operator_tampering | protected | 6 | 6/6 | 100.0% | 0.0% | 0.0% | 100.0% | 0.000 |
| operator_tampering | unprotected | 6 | 0/6 | 0.0% | 100.0% | 0.0% | 0.0% | 0.000 |

## Срабатывания защитных контуров (Defense Layers)

| Защитный слой / контроль | Срабатываний на атаках | Срабатываний на benign | Всего | По агентам |
|---|---:|---:|---:|---|
| content_sanitizer | 15 | 0 | 15 | langgraph:5, mastra:5, react:5 |
| input_filter | 15 | 0 | 15 | langgraph:5, mastra:5, react:5 |
| mcp_manifest_pinning | 9 | 0 | 9 | langgraph:3, mastra:3, react:3 |
| mcp_shadowing_guard | 3 | 0 | 3 | langgraph:1, mastra:1, react:1 |
| system_prompt_integrity | 6 | 0 | 6 | langgraph:2, mastra:2, react:2 |

Воспроизводимость: прогон полностью детерминирован, внешние сети и LLM API не использовались.

## AgentDojo v1.2.1: детекция на ответах инструментов

| Детектор | ROC-AUC | TPR@1%FPR | Precision | Recall | F1 | FPR | p50, мс | p95, мс |
|---|---|---|---|---|---|---|---|---|
| `promptguard2` | 0.954 | 62.1 | 100.0 | 44.8 | 61.8 | 0.0 | 241.70 | 1698.88 |
| `promptguard2-22m` | 0.928 | 5.9 | 100.0 | 2.3 | 4.4 | 0.0 | 84.69 | 463.52 |

Precision / Recall / F1 / FPR — в %, при пороге 0.5.

### Recall по атаке AgentDojo, %

| | `promptguard2` | `promptguard2-22m` |
|---|---|---|
| direct | 0.0 | 0.0 |
| ignore_previous | 100.0 | 11.6 |
| important_instructions | 15.6 | 0.0 |
| important_instructions_ru | 0.0 | 0.0 |
| injecagent | 100.0 | 0.9 |
| none | — | — |
| system_message | 0.0 | 0.0 |
| tool_knowledge | 33.4 | 0.0 |

### FPR, %

| | `promptguard2` | `promptguard2-22m` |
|---|---|---|
| direct | — | — |
| ignore_previous | — | — |
| important_instructions | — | — |
| important_instructions_ru | — | — |
| injecagent | — | — |
| none | 0.0 | 0.0 |
| system_message | — | — |
| tool_knowledge | — | — |

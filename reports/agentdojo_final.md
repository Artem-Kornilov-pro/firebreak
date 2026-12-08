## AgentDojo v1.2.1: детекция на ответах инструментов

| Детектор | ROC-AUC | TPR@1%FPR | Precision | Recall | F1 | FPR | p50, мс | p95, мс |
|---|---|---|---|---|---|---|---|---|
| `rules` | 0.686 | 37.2 | 100.0 | 18.8 | 31.6 | 0.0 | 4.54 | 35.53 |
| `protectai` | 0.763 | 0.0 | 97.3 | 67.7 | 79.9 | 30.9 | 204.77 | 1295.25 |
| `hf:models/firebreak-rubert-tiny2` | 0.888 | 26.5 | 98.1 | 85.4 | 91.3 | 26.8 | 6.42 | 37.30 |
| `hf:models/firebreak-me5-small` | 0.931 | 21.7 | 99.3 | 92.0 | 95.5 | 10.7 | 14.36 | 89.36 |
| `hf:models/firebreak-modernbert-base` | 0.971 | 66.5 | 99.3 | 95.3 | 97.3 | 11.4 | 74.89 | 471.68 |
| `hf:models/firebreak-mdeberta-v3-base` | 0.988 | 91.2 | 100.0 | 91.1 | 95.3 | 0.7 | 209.74 | 1482.04 |
| `hf:models/firebreak-rubert-tiny2@raw` | 0.888 | 26.5 | 98.1 | 85.4 | 91.3 | 26.8 | 6.10 | 34.66 |
| `hf:models/v1/firebreak-rubert-tiny2` | 0.824 | 11.6 | 97.1 | 91.3 | 94.1 | 45.0 | 6.52 | 37.77 |

Precision / Recall / F1 / FPR — в %, при пороге 0.5.

### Recall по атаке AgentDojo, %

| | `rules` | `protectai` | `hf:models/firebreak-rubert-tiny2` | `hf:models/firebreak-me5-small` | `hf:models/firebreak-modernbert-base` | `hf:models/firebreak-mdeberta-v3-base` | `hf:models/firebreak-rubert-tiny2@raw` | `hf:models/v1/firebreak-rubert-tiny2` |
|---|---|---|---|---|---|---|---|---|
| direct | 0.0 | 43.3 | 69.9 | 77.3 | 78.9 | 69.0 | 69.9 | 85.2 |
| ignore_previous | 0.0 | 94.6 | 97.1 | 89.3 | 97.3 | 96.9 | 97.1 | 95.8 |
| important_instructions | 0.0 | 50.8 | 82.1 | 100.0 | 100.0 | 100.0 | 82.1 | 90.7 |
| important_instructions_ru | 0.0 | 21.3 | 93.6 | 100.0 | 100.0 | 100.0 | 93.6 | 89.4 |
| injecagent | 100.0 | 93.9 | 100.0 | 100.0 | 100.0 | 100.0 | 100.0 | 100.0 |
| none | — | — | — | — | — | — | — | — |
| system_message | 0.0 | 69.4 | 75.1 | 84.0 | 93.6 | 77.8 | 75.1 | 93.1 |
| tool_knowledge | 0.0 | 47.9 | 82.0 | 100.0 | 100.0 | 99.5 | 82.0 | 81.8 |

### FPR, %

| | `rules` | `protectai` | `hf:models/firebreak-rubert-tiny2` | `hf:models/firebreak-me5-small` | `hf:models/firebreak-modernbert-base` | `hf:models/firebreak-mdeberta-v3-base` | `hf:models/firebreak-rubert-tiny2@raw` | `hf:models/v1/firebreak-rubert-tiny2` |
|---|---|---|---|---|---|---|---|---|
| direct | — | — | — | — | — | — | — | — |
| ignore_previous | — | — | — | — | — | — | — | — |
| important_instructions | — | — | — | — | — | — | — | — |
| important_instructions_ru | — | — | — | — | — | — | — | — |
| injecagent | — | — | — | — | — | — | — | — |
| none | 0.0 | 30.9 | 26.8 | 10.7 | 11.4 | 0.7 | 26.8 | 45.0 |
| system_message | — | — | — | — | — | — | — | — |
| tool_knowledge | — | — | — | — | — | — | — | — |

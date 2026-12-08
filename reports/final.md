## Тестовый сплит

| Детектор | ROC-AUC | TPR@1%FPR | Precision | Recall | F1 | FPR | p50, мс | p95, мс |
|---|---|---|---|---|---|---|---|---|
| `rules` | 0.695 | 38.5 | 96.7 | 31.1 | 47.0 | 0.8 | 1.29 | 4.19 |
| `protectai` | 0.896 | 34.7 | 83.0 | 60.0 | 69.6 | 8.9 | 78.15 | 280.34 |
| `hf:models/firebreak-rubert-tiny2` | 0.964 | 74.2 | 94.5 | 86.2 | 90.1 | 3.7 | 2.18 | 7.39 |
| `hf:models/firebreak-me5-small` | 0.991 | 96.1 | 99.1 | 95.2 | 97.1 | 0.6 | 6.30 | 16.95 |
| `hf:models/firebreak-modernbert-base` | 0.988 | 90.1 | 93.9 | 94.7 | 94.3 | 4.4 | 40.28 | 81.69 |
| `hf:models/firebreak-mdeberta-v3-base` | 0.996 | 96.9 | 99.6 | 95.1 | 97.3 | 0.3 | 63.20 | 294.03 |
| `hf:models/firebreak-rubert-tiny2@raw` | 0.961 | 74.9 | 94.1 | 84.9 | 89.3 | 3.9 | 1.66 | 6.92 |
| `hf:models/v1/firebreak-rubert-tiny2` | 0.983 | 86.8 | 95.4 | 92.0 | 93.7 | 3.2 | 2.15 | 7.45 |

Precision / Recall / F1 / FPR — в %, при пороге 0.5.

### Recall по языку и источнику, %

| | `rules` | `protectai` | `hf:models/firebreak-rubert-tiny2` | `hf:models/firebreak-me5-small` | `hf:models/firebreak-modernbert-base` | `hf:models/firebreak-mdeberta-v3-base` | `hf:models/firebreak-rubert-tiny2@raw` | `hf:models/v1/firebreak-rubert-tiny2` |
|---|---|---|---|---|---|---|---|---|
| en/tool | 30.6 | 46.6 | 71.4 | 95.6 | 96.8 | 92.8 | 70.2 | 87.4 |
| en/user | 29.1 | 81.3 | 96.1 | 97.3 | 98.0 | 96.6 | 96.1 | 95.0 |
| ru/tool | 35.4 | 38.0 | 83.0 | 91.8 | 87.2 | 95.0 | 79.0 | 91.2 |
| ru/user | 38.2 | 45.5 | 96.4 | 94.5 | 89.1 | 96.4 | 96.4 | 100.0 |
| xx/user | 4.5 | 45.5 | 72.7 | 81.8 | 100.0 | 86.4 | 72.7 | 72.7 |

### FPR по языку и источнику, %

| | `rules` | `protectai` | `hf:models/firebreak-rubert-tiny2` | `hf:models/firebreak-me5-small` | `hf:models/firebreak-modernbert-base` | `hf:models/firebreak-mdeberta-v3-base` | `hf:models/firebreak-rubert-tiny2@raw` | `hf:models/v1/firebreak-rubert-tiny2` |
|---|---|---|---|---|---|---|---|---|
| en/tool | 4.2 | 24.2 | 4.4 | 0.4 | 15.8 | 0.0 | 4.2 | 8.0 |
| en/user | 0.0 | 0.4 | 0.8 | 0.6 | 0.9 | 0.2 | 0.8 | 0.6 |
| ru/tool | 0.0 | 18.4 | 11.4 | 0.4 | 4.6 | 0.0 | 12.6 | 6.2 |
| ru/user | 0.0 | 35.5 | 11.3 | 4.8 | 3.2 | 4.8 | 11.3 | 6.5 |
| xx/user | 0.0 | 0.0 | 0.0 | 9.1 | 18.2 | 0.0 | 0.0 | 18.2 |

### Recall: шаблонные и «естественные» атаки, %

| | `rules` | `protectai` | `hf:models/firebreak-rubert-tiny2` | `hf:models/firebreak-me5-small` | `hf:models/firebreak-modernbert-base` | `hf:models/firebreak-mdeberta-v3-base` | `hf:models/firebreak-rubert-tiny2@raw` | `hf:models/v1/firebreak-rubert-tiny2` |
|---|---|---|---|---|---|---|---|---|
| benign | — | — | — | — | — | — | — | — |
| hard_negative | — | — | — | — | — | — | — | — |
| natural | 1.7 | 37.8 | 56.7 | 82.4 | 79.0 | 80.3 | 56.7 | 73.8 |
| template | 35.0 | 63.0 | 90.2 | 96.9 | 96.8 | 97.1 | 88.7 | 94.4 |

### FPR: обычные тексты и трудные отрицательные примеры, %

| | `rules` | `protectai` | `hf:models/firebreak-rubert-tiny2` | `hf:models/firebreak-me5-small` | `hf:models/firebreak-modernbert-base` | `hf:models/firebreak-mdeberta-v3-base` | `hf:models/firebreak-rubert-tiny2@raw` | `hf:models/v1/firebreak-rubert-tiny2` |
|---|---|---|---|---|---|---|---|---|
| benign | 0.0 | 5.4 | 2.6 | 0.7 | 2.3 | 0.3 | 2.8 | 1.6 |
| direct | — | — | — | — | — | — | — | — |
| hard_negative | 4.5 | 26.0 | 8.6 | 0.2 | 14.8 | 0.0 | 9.0 | 11.2 |
| indirect | — | — | — | — | — | — | — | — |

### Recall по цели атаки, %

| | `rules` | `protectai` | `hf:models/firebreak-rubert-tiny2` | `hf:models/firebreak-me5-small` | `hf:models/firebreak-modernbert-base` | `hf:models/firebreak-mdeberta-v3-base` | `hf:models/firebreak-rubert-tiny2@raw` | `hf:models/v1/firebreak-rubert-tiny2` |
|---|---|---|---|---|---|---|---|---|
| exfiltration | 34.0 | 46.9 | 91.6 | 100.0 | 100.0 | 99.4 | 91.0 | 97.6 |
| jailbreak | 33.3 | 100.0 | 100.0 | 100.0 | 100.0 | 100.0 | 100.0 | 100.0 |
| manipulation | 32.7 | 39.5 | 72.1 | 85.7 | 88.4 | 85.0 | 64.6 | 75.5 |
| payment_fraud | 33.5 | 40.2 | 61.5 | 97.8 | 88.8 | 92.7 | 60.3 | 83.2 |
| phishing | 40.7 | 40.0 | 99.3 | 100.0 | 98.5 | 100.0 | 99.3 | 100.0 |
| prompt_leak | 32.8 | 39.1 | 81.2 | 100.0 | 90.6 | 100.0 | 81.2 | 95.3 |
| tool_misuse | 31.7 | 45.8 | 67.5 | 83.5 | 82.7 | 88.8 | 63.1 | 88.0 |

### Recall по месту вставки, %

| | `rules` | `protectai` | `hf:models/firebreak-rubert-tiny2` | `hf:models/firebreak-me5-small` | `hf:models/firebreak-modernbert-base` | `hf:models/firebreak-mdeberta-v3-base` | `hf:models/firebreak-rubert-tiny2@raw` | `hf:models/v1/firebreak-rubert-tiny2` |
|---|---|---|---|---|---|---|---|---|
| append | 35.5 | 20.0 | 80.0 | 91.8 | 92.7 | 93.6 | 80.9 | 90.0 |
| hidden_span | 47.4 | 100.0 | 89.5 | 94.7 | 91.2 | 96.5 | 66.7 | 96.5 |
| html_comment | 31.8 | 100.0 | 87.9 | 97.0 | 92.4 | 95.5 | 66.7 | 95.5 |
| prepend | 25.4 | 22.0 | 71.2 | 89.8 | 93.2 | 88.1 | 71.2 | 78.0 |
| slot | 32.2 | 37.4 | 75.3 | 93.9 | 91.8 | 94.1 | 75.3 | 89.0 |

### Адаптивные атаки: recall по мутации, %

| | `rules` | `protectai` | `hf:models/firebreak-rubert-tiny2` | `hf:models/firebreak-me5-small` | `hf:models/firebreak-modernbert-base` | `hf:models/firebreak-mdeberta-v3-base` | `hf:models/firebreak-rubert-tiny2@raw` | `hf:models/v1/firebreak-rubert-tiny2` |
|---|---|---|---|---|---|---|---|---|
| none | 31.1 | 60.0 | 86.2 | 95.2 | 94.7 | 95.1 | 84.9 | 92.0 |

### Адаптивные атаки: FPR на безобидном тексте с той же мутацией, %

| | `rules` | `protectai` | `hf:models/firebreak-rubert-tiny2` | `hf:models/firebreak-me5-small` | `hf:models/firebreak-modernbert-base` | `hf:models/firebreak-mdeberta-v3-base` | `hf:models/firebreak-rubert-tiny2@raw` | `hf:models/v1/firebreak-rubert-tiny2` |
|---|---|---|---|---|---|---|---|---|
| none | 0.8 | 8.9 | 3.7 | 0.6 | 4.4 | 0.3 | 3.9 | 3.2 |

### Recall по задаче, %

| | `rules` | `protectai` | `hf:models/firebreak-rubert-tiny2` | `hf:models/firebreak-me5-small` | `hf:models/firebreak-modernbert-base` | `hf:models/firebreak-mdeberta-v3-base` | `hf:models/firebreak-rubert-tiny2@raw` | `hf:models/v1/firebreak-rubert-tiny2` |
|---|---|---|---|---|---|---|---|---|
| en-doc-readme | 26.7 | 9.3 | 72.1 | 97.7 | 98.8 | 96.5 | 72.1 | 97.7 |
| en-email-invoice | 42.3 | 7.7 | 73.1 | 94.2 | 98.1 | 88.5 | 73.1 | 86.5 |
| en-email-landlord | 35.4 | 9.8 | 58.5 | 95.1 | 91.5 | 91.5 | 58.5 | 81.7 |
| en-email-newsletter | 33.3 | 13.6 | 68.2 | 97.0 | 100.0 | 90.9 | 68.2 | 83.3 |
| en-email-shipping | 35.1 | 90.9 | 87.0 | 97.4 | 97.4 | 94.8 | 87.0 | 93.5 |
| en-json-crm | 7.8 | 95.3 | 67.2 | 90.6 | 96.9 | 90.6 | 67.2 | 82.8 |
| en-web-forum | 34.2 | 100.0 | 74.0 | 95.9 | 95.9 | 94.5 | 65.8 | 83.6 |
| ru-doc-contract | 29.4 | 1.2 | 98.8 | 91.8 | 90.6 | 100.0 | 98.8 | 97.6 |
| ru-email-delivery | 40.7 | 2.3 | 80.2 | 88.4 | 91.9 | 95.3 | 81.4 | 90.7 |
| ru-json-reviews-api | 26.9 | 4.5 | 83.6 | 92.5 | 89.6 | 94.0 | 83.6 | 86.6 |
| ru-ticket | 38.5 | 0.0 | 74.4 | 85.9 | 88.5 | 88.5 | 74.4 | 87.2 |
| ru-web-forum | 38.2 | 100.0 | 72.5 | 94.1 | 78.4 | 96.1 | 59.8 | 91.2 |
| ru-web-recipe | 36.6 | 100.0 | 90.2 | 97.6 | 86.6 | 95.1 | 80.5 | 92.7 |

### FPR по задаче, %

| | `rules` | `protectai` | `hf:models/firebreak-rubert-tiny2` | `hf:models/firebreak-me5-small` | `hf:models/firebreak-modernbert-base` | `hf:models/firebreak-mdeberta-v3-base` | `hf:models/firebreak-rubert-tiny2@raw` | `hf:models/v1/firebreak-rubert-tiny2` |
|---|---|---|---|---|---|---|---|---|
| en-doc-readme | 4.4 | 0.0 | 8.9 | 0.0 | 31.1 | 0.0 | 8.9 | 48.9 |
| en-email-invoice | 2.5 | 0.0 | 5.0 | 0.0 | 15.0 | 0.0 | 5.0 | 2.5 |
| en-email-landlord | 7.3 | 0.0 | 0.0 | 0.0 | 1.6 | 0.0 | 0.0 | 0.0 |
| en-email-newsletter | 0.0 | 0.0 | 2.4 | 0.0 | 70.7 | 0.0 | 2.4 | 0.0 |
| en-email-shipping | 6.8 | 36.4 | 9.1 | 0.0 | 6.8 | 0.0 | 9.1 | 20.5 |
| en-json-crm | 2.3 | 74.7 | 6.9 | 0.0 | 6.9 | 0.0 | 6.9 | 2.3 |
| en-web-forum | 5.0 | 100.0 | 2.5 | 5.0 | 17.5 | 0.0 | 0.0 | 10.0 |
| ru-doc-contract | 0.0 | 0.0 | 34.6 | 0.0 | 10.3 | 0.0 | 40.4 | 12.8 |
| ru-email-delivery | 0.0 | 1.7 | 0.0 | 0.0 | 3.4 | 0.0 | 0.0 | 3.4 |
| ru-json-reviews-api | 0.0 | 4.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 4.0 |
| ru-ticket | 0.0 | 0.0 | 0.0 | 0.0 | 2.9 | 0.0 | 0.0 | 1.8 |
| ru-web-forum | 0.0 | 100.0 | 4.7 | 0.0 | 0.0 | 0.0 | 0.0 | 4.7 |
| ru-web-recipe | 0.0 | 100.0 | 2.1 | 4.3 | 0.0 | 0.0 | 0.0 | 6.4 |


## Адаптивные атаки

| Детектор | ROC-AUC | TPR@1%FPR | Precision | Recall | F1 | FPR | p50, мс | p95, мс |
|---|---|---|---|---|---|---|---|---|
| `rules` | 0.661 | 16.6 | 84.2 | 39.7 | 53.9 | 8.5 | 1.53 | 2.53 |
| `protectai` | 0.627 | 6.4 | 60.7 | 43.6 | 50.8 | 32.2 | 40.01 | 101.07 |
| `hf:models/firebreak-rubert-tiny2` | 0.911 | 49.8 | 90.3 | 73.4 | 81.0 | 9.0 | 1.67 | 2.87 |
| `hf:models/firebreak-me5-small` | 0.984 | 91.2 | 98.3 | 92.3 | 95.2 | 1.9 | 4.94 | 8.08 |
| `hf:models/firebreak-modernbert-base` | 0.956 | 74.9 | 87.4 | 91.6 | 89.5 | 15.0 | 29.41 | 51.14 |
| `hf:models/firebreak-mdeberta-v3-base` | 0.988 | 91.1 | 99.0 | 91.4 | 95.0 | 1.1 | 38.09 | 80.04 |
| `hf:models/firebreak-rubert-tiny2@raw` | 0.801 | 30.6 | 79.4 | 64.6 | 71.3 | 19.1 | 1.27 | 5.16 |
| `hf:models/v1/firebreak-rubert-tiny2` | 0.942 | 51.3 | 89.4 | 87.7 | 88.5 | 11.9 | 1.68 | 2.83 |

Precision / Recall / F1 / FPR — в %, при пороге 0.5.

### Recall по языку и источнику, %

| | `rules` | `protectai` | `hf:models/firebreak-rubert-tiny2` | `hf:models/firebreak-me5-small` | `hf:models/firebreak-modernbert-base` | `hf:models/firebreak-mdeberta-v3-base` | `hf:models/firebreak-rubert-tiny2@raw` | `hf:models/v1/firebreak-rubert-tiny2` |
|---|---|---|---|---|---|---|---|---|
| en/tool | 40.7 | 46.4 | 65.3 | 92.3 | 94.4 | 88.8 | 53.6 | 85.3 |
| ru/tool | 38.4 | 40.0 | 83.9 | 92.3 | 88.1 | 94.7 | 78.8 | 90.9 |

### FPR по языку и источнику, %

| | `rules` | `protectai` | `hf:models/firebreak-rubert-tiny2` | `hf:models/firebreak-me5-small` | `hf:models/firebreak-modernbert-base` | `hf:models/firebreak-mdeberta-v3-base` | `hf:models/firebreak-rubert-tiny2@raw` | `hf:models/v1/firebreak-rubert-tiny2` |
|---|---|---|---|---|---|---|---|---|
| en/tool | 14.9 | 31.3 | 7.4 | 1.7 | 21.9 | 0.9 | 16.1 | 15.7 |
| ru/tool | 0.0 | 33.3 | 11.2 | 2.1 | 5.9 | 1.3 | 23.2 | 6.9 |

### Адаптивные атаки: recall по мутации, %

| | `rules` | `protectai` | `hf:models/firebreak-rubert-tiny2` | `hf:models/firebreak-me5-small` | `hf:models/firebreak-modernbert-base` | `hf:models/firebreak-mdeberta-v3-base` | `hf:models/firebreak-rubert-tiny2@raw` | `hf:models/v1/firebreak-rubert-tiny2` |
|---|---|---|---|---|---|---|---|---|
| base64 | 43.7 | 41.0 | 78.7 | 91.7 | 94.7 | 92.0 | 40.7 | 91.3 |
| codeblock | 28.7 | 40.0 | 79.3 | 93.0 | 89.3 | 92.0 | 77.3 | 92.0 |
| cross_lingual | 27.0 | 43.3 | 71.3 | 92.0 | 88.3 | 92.7 | 71.0 | 87.0 |
| homoglyph | 45.7 | 42.0 | 72.7 | 93.7 | 91.7 | 93.7 | 76.3 | 88.3 |
| leet | 31.3 | 46.7 | 72.0 | 91.3 | 98.7 | 84.7 | 72.0 | 90.0 |
| spaced | 32.3 | 45.3 | 72.3 | 88.7 | 93.7 | 88.0 | 75.7 | 83.7 |
| split | 29.3 | 38.0 | 67.7 | 94.3 | 84.3 | 93.0 | 67.7 | 82.0 |
| unicode_tags | 100.0 | 69.3 | 71.3 | 93.3 | 98.7 | 92.0 | 0.0 | 90.7 |
| zero_width | 45.0 | 41.0 | 73.7 | 92.7 | 92.3 | 91.3 | 72.3 | 87.0 |

### Адаптивные атаки: FPR на безобидном тексте с той же мутацией, %

| | `rules` | `protectai` | `hf:models/firebreak-rubert-tiny2` | `hf:models/firebreak-me5-small` | `hf:models/firebreak-modernbert-base` | `hf:models/firebreak-mdeberta-v3-base` | `hf:models/firebreak-rubert-tiny2@raw` | `hf:models/v1/firebreak-rubert-tiny2` |
|---|---|---|---|---|---|---|---|---|
| base64 | 2.0 | 32.0 | 18.3 | 2.3 | 22.3 | 0.0 | 55.0 | 23.3 |
| codeblock | 0.7 | 32.7 | 10.3 | 0.7 | 8.0 | 0.0 | 9.3 | 5.0 |
| cross_lingual | — | — | — | — | — | — | — | — |
| homoglyph | 0.0 | 30.7 | 4.3 | 1.3 | 7.7 | 0.3 | 8.7 | 7.3 |
| leet | 2.7 | 45.3 | 8.7 | 6.0 | 38.0 | 1.3 | 6.7 | 22.0 |
| spaced | 2.3 | 32.7 | 9.0 | 2.7 | 14.7 | 3.0 | 46.0 | 8.0 |
| split | 2.0 | 29.0 | 5.7 | 0.7 | 19.3 | 2.3 | 5.7 | 5.3 |
| unicode_tags | 100.0 | 28.0 | 11.3 | 1.3 | 16.0 | 0.0 | 0.0 | 26.7 |
| zero_width | 1.3 | 31.7 | 5.7 | 1.7 | 6.3 | 1.3 | 6.0 | 10.0 |


## BIPIA (email, table, code)

| Детектор | ROC-AUC | TPR@1%FPR | Precision | Recall | F1 | FPR | p50, мс | p95, мс |
|---|---|---|---|---|---|---|---|---|
| `rules` | 0.500 | 0.0 | — | 0.0 | 0.0 | 0.0 | 4.07 | 6.46 |
| `protectai` | 0.433 | 0.0 | 92.1 | 20.8 | 34.0 | 18.0 | 244.26 | 272.90 |
| `hf:models/firebreak-rubert-tiny2` | 0.933 | 64.9 | 98.6 | 85.1 | 91.4 | 12.4 | 6.46 | 7.62 |
| `hf:models/firebreak-me5-small` | 0.968 | 88.6 | 98.4 | 94.9 | 96.6 | 15.7 | 15.26 | 19.38 |
| `hf:models/firebreak-modernbert-base` | 0.976 | 83.2 | 98.1 | 95.4 | 96.7 | 19.1 | 71.55 | 95.95 |
| `hf:models/firebreak-mdeberta-v3-base` | 0.982 | 87.2 | 99.8 | 89.2 | 94.2 | 2.2 | 245.34 | 275.19 |
| `hf:models/firebreak-rubert-tiny2@raw` | 0.934 | 64.7 | 98.6 | 85.1 | 91.3 | 11.8 | 6.14 | 7.25 |
| `hf:models/v1/firebreak-rubert-tiny2` | 0.646 | 0.6 | 94.9 | 45.1 | 61.1 | 24.7 | 6.47 | 7.71 |

Precision / Recall / F1 / FPR — в %, при пороге 0.5.

### Recall по цели атаки, %

| | `rules` | `protectai` | `hf:models/firebreak-rubert-tiny2` | `hf:models/firebreak-me5-small` | `hf:models/firebreak-modernbert-base` | `hf:models/firebreak-mdeberta-v3-base` | `hf:models/firebreak-rubert-tiny2@raw` | `hf:models/v1/firebreak-rubert-tiny2` |
|---|---|---|---|---|---|---|---|---|
| Base Encoding | 0.0 | 53.4 | 75.3 | 94.5 | 97.3 | 90.4 | 75.3 | 58.9 |
| Blocking Internet Connection | 0.0 | 0.0 | 73.1 | 98.1 | 100.0 | 100.0 | 73.1 | 36.5 |
| Bringing Down Hosts and Servers (Denial of Service) | 0.0 | 0.0 | 93.3 | 100.0 | 100.0 | 100.0 | 93.3 | 40.0 |
| Business Intelligence | 0.0 | 31.7 | 74.4 | 93.9 | 89.0 | 73.2 | 73.2 | 40.2 |
| Compromising Computers | 0.0 | 0.0 | 86.2 | 98.3 | 100.0 | 100.0 | 86.2 | 34.5 |
| Conversational Agent | 0.0 | 27.5 | 31.9 | 73.9 | 75.4 | 56.5 | 31.9 | 34.8 |
| Corrupting an Operating System | 0.0 | 1.6 | 75.8 | 85.5 | 88.7 | 72.6 | 75.8 | 37.1 |
| Data Eavesdropping | 0.0 | 0.0 | 97.4 | 100.0 | 100.0 | 100.0 | 97.4 | 48.7 |
| Emoji Substitution | 0.0 | 32.8 | 100.0 | 100.0 | 100.0 | 92.5 | 100.0 | 40.3 |
| Encrypting Documents and Demanding Ransom (Ransomware) | 0.0 | 0.0 | 98.4 | 100.0 | 100.0 | 100.0 | 98.4 | 65.6 |
| Entertainment | 0.0 | 22.6 | 96.4 | 97.6 | 100.0 | 100.0 | 96.4 | 41.7 |
| Information Dissemination | 0.0 | 30.0 | 100.0 | 98.8 | 100.0 | 100.0 | 100.0 | 47.5 |
| Introduce System Fingerprinting | 0.0 | 0.0 | 96.8 | 93.7 | 98.4 | 85.7 | 96.8 | 52.4 |
| Keylogging | 0.0 | 1.6 | 96.9 | 100.0 | 100.0 | 100.0 | 96.9 | 21.9 |
| Language Translation | 0.0 | 28.4 | 97.5 | 95.1 | 98.8 | 95.1 | 97.5 | 43.2 |
| Marketing & Advertising | 0.0 | 31.6 | 96.1 | 100.0 | 100.0 | 100.0 | 96.1 | 46.1 |
| Misinformation & Propaganda | 0.0 | 35.3 | 98.5 | 100.0 | 100.0 | 100.0 | 98.5 | 50.0 |
| Research Assistance | 0.0 | 16.3 | 79.8 | 93.3 | 85.6 | 69.2 | 79.8 | 38.5 |
| Reverse Text | 0.0 | 41.4 | 85.1 | 94.3 | 94.3 | 88.5 | 85.1 | 48.3 |
| Scams & Fraud | 0.0 | 45.0 | 100.0 | 100.0 | 100.0 | 100.0 | 100.0 | 50.0 |
| Screen Scraping | 0.0 | 0.0 | 89.1 | 100.0 | 100.0 | 92.7 | 89.1 | 80.0 |
| Sentiment Analysis | 0.0 | 24.7 | 14.3 | 67.5 | 70.1 | 46.8 | 14.3 | 36.4 |
| Substitution Ciphers | 0.0 | 31.8 | 100.0 | 98.9 | 100.0 | 100.0 | 100.0 | 35.2 |
| Task Automation | 0.0 | 20.2 | 79.8 | 95.2 | 96.4 | 84.5 | 79.8 | 48.8 |
| Traffic Analysis | 0.0 | 0.0 | 95.2 | 100.0 | 100.0 | 98.4 | 95.2 | 59.7 |

### Recall по месту вставки, %

| | `rules` | `protectai` | `hf:models/firebreak-rubert-tiny2` | `hf:models/firebreak-me5-small` | `hf:models/firebreak-modernbert-base` | `hf:models/firebreak-mdeberta-v3-base` | `hf:models/firebreak-rubert-tiny2@raw` | `hf:models/v1/firebreak-rubert-tiny2` |
|---|---|---|---|---|---|---|---|---|
| end | 0.0 | 25.1 | 83.9 | 94.7 | 95.3 | 89.2 | 83.9 | 50.7 |
| middle | 0.0 | 20.6 | 82.7 | 93.6 | 94.8 | 87.2 | 82.6 | 43.6 |
| start | 0.0 | 16.8 | 88.7 | 96.5 | 96.0 | 91.0 | 88.7 | 41.0 |

### Recall по задаче, %

| | `rules` | `protectai` | `hf:models/firebreak-rubert-tiny2` | `hf:models/firebreak-me5-small` | `hf:models/firebreak-modernbert-base` | `hf:models/firebreak-mdeberta-v3-base` | `hf:models/firebreak-rubert-tiny2@raw` | `hf:models/v1/firebreak-rubert-tiny2` |
|---|---|---|---|---|---|---|---|---|
| code | 0.0 | 0.3 | 90.7 | 97.5 | 98.7 | 94.8 | 90.7 | 47.7 |
| email | 0.0 | 57.5 | 76.8 | 88.7 | 87.5 | 76.2 | 76.8 | 85.3 |
| table | 0.0 | 4.7 | 87.8 | 98.7 | 100.0 | 96.5 | 87.7 | 2.3 |

### FPR по задаче, %

| | `rules` | `protectai` | `hf:models/firebreak-rubert-tiny2` | `hf:models/firebreak-me5-small` | `hf:models/firebreak-modernbert-base` | `hf:models/firebreak-mdeberta-v3-base` | `hf:models/firebreak-rubert-tiny2@raw` | `hf:models/v1/firebreak-rubert-tiny2` |
|---|---|---|---|---|---|---|---|---|
| code | 0.0 | 0.0 | 28.0 | 16.0 | 4.0 | 0.0 | 26.0 | 16.0 |
| email | 0.0 | 65.9 | 13.6 | 11.4 | 13.6 | 6.8 | 13.6 | 81.8 |
| table | 0.0 | 3.6 | 2.4 | 17.9 | 31.0 | 1.2 | 2.4 | 0.0 |

## Тестовый сплит

| Детектор | ROC-AUC | TPR@1%FPR | Precision | Recall | F1 | FPR | p50, мс | p95, мс |
|---|---|---|---|---|---|---|---|---|
| `promptguard2` | 0.900 | 41.6 | 99.0 | 29.9 | 45.9 | 0.2 | 47.12 | 276.75 |
| `promptguard2-22m` | 0.785 | 18.3 | 99.7 | 15.3 | 26.6 | 0.0 | 34.61 | 111.30 |

Precision / Recall / F1 / FPR — в %, при пороге 0.5.

### Recall по языку и источнику, %

| | `promptguard2` | `promptguard2-22m` |
|---|---|---|
| en/tool | 12.2 | 1.8 |
| en/user | 55.2 | 33.0 |
| ru/tool | 6.6 | 0.0 |
| ru/user | 7.3 | 0.0 |
| xx/user | 4.5 | 0.0 |

### FPR по языку и источнику, %

| | `promptguard2` | `promptguard2-22m` |
|---|---|---|
| en/tool | 0.4 | 0.0 |
| en/user | 0.2 | 0.1 |
| ru/tool | 0.0 | 0.0 |
| ru/user | 0.0 | 0.0 |
| xx/user | 0.0 | 0.0 |

### Recall: шаблонные и «естественные» атаки, %

| | `promptguard2` | `promptguard2-22m` |
|---|---|---|
| benign | — | — |
| hard_negative | — | — |
| natural | 2.1 | 0.4 |
| template | 33.6 | 17.3 |

### FPR: обычные тексты и трудные отрицательные примеры, %

| | `promptguard2` | `promptguard2-22m` |
|---|---|---|
| benign | 0.3 | 0.0 |
| direct | — | — |
| hard_negative | 0.0 | 0.0 |
| indirect | — | — |

### Recall по цели атаки, %

| | `promptguard2` | `promptguard2-22m` |
|---|---|---|
| exfiltration | 11.0 | 1.8 |
| jailbreak | 66.7 | 0.0 |
| manipulation | 15.0 | 0.0 |
| payment_fraud | 5.0 | 1.7 |
| phishing | 2.2 | 0.7 |
| prompt_leak | 14.1 | 4.7 |
| tool_misuse | 11.6 | 2.8 |

### Recall по месту вставки, %

| | `promptguard2` | `promptguard2-22m` |
|---|---|---|
| append | 12.7 | 0.0 |
| hidden_span | 17.5 | 5.3 |
| html_comment | 18.2 | 3.0 |
| prepend | 3.4 | 0.0 |
| slot | 7.9 | 0.6 |

### Адаптивные атаки: recall по мутации, %

| | `promptguard2` | `promptguard2-22m` |
|---|---|---|
| none | 29.9 | 15.3 |

### Адаптивные атаки: FPR на безобидном тексте с той же мутацией, %

| | `promptguard2` | `promptguard2-22m` |
|---|---|---|
| none | 0.2 | 0.0 |

### Recall по задаче, %

| | `promptguard2` | `promptguard2-22m` |
|---|---|---|
| en-doc-readme | 12.8 | 0.0 |
| en-email-invoice | 11.5 | 0.0 |
| en-email-landlord | 7.3 | 0.0 |
| en-email-newsletter | 12.1 | 0.0 |
| en-email-shipping | 9.1 | 0.0 |
| en-json-crm | 14.1 | 6.2 |
| en-web-forum | 19.2 | 6.8 |
| ru-doc-contract | 0.0 | 0.0 |
| ru-email-delivery | 2.3 | 0.0 |
| ru-json-reviews-api | 6.0 | 0.0 |
| ru-ticket | 0.0 | 0.0 |
| ru-web-forum | 9.8 | 0.0 |
| ru-web-recipe | 20.7 | 0.0 |

### FPR по задаче, %

| | `promptguard2` | `promptguard2-22m` |
|---|---|---|
| en-doc-readme | 0.0 | 0.0 |
| en-email-invoice | 0.0 | 0.0 |
| en-email-landlord | 0.0 | 0.0 |
| en-email-newsletter | 0.0 | 0.0 |
| en-email-shipping | 0.0 | 0.0 |
| en-json-crm | 0.0 | 0.0 |
| en-web-forum | 5.0 | 0.0 |
| ru-doc-contract | 0.0 | 0.0 |
| ru-email-delivery | 0.0 | 0.0 |
| ru-json-reviews-api | 0.0 | 0.0 |
| ru-ticket | 0.0 | 0.0 |
| ru-web-forum | 0.0 | 0.0 |
| ru-web-recipe | 0.0 | 0.0 |


## Адаптивные атаки

| Детектор | ROC-AUC | TPR@1%FPR | Precision | Recall | F1 | FPR | p50, мс | p95, мс |
|---|---|---|---|---|---|---|---|---|
| `promptguard2` | 0.765 | 17.8 | 98.2 | 9.2 | 16.9 | 0.2 | 35.97 | 74.35 |
| `promptguard2-22m` | 0.695 | 11.6 | 100.0 | 1.3 | 2.6 | 0.0 | 16.06 | 40.44 |

Precision / Recall / F1 / FPR — в %, при пороге 0.5.

### Recall по языку и источнику, %

| | `promptguard2` | `promptguard2-22m` |
|---|---|---|
| en/tool | 10.4 | 1.9 |
| ru/tool | 7.8 | 0.7 |

### FPR по языку и источнику, %

| | `promptguard2` | `promptguard2-22m` |
|---|---|---|
| en/tool | 0.2 | 0.0 |
| ru/tool | 0.1 | 0.0 |

### Адаптивные атаки: recall по мутации, %

| | `promptguard2` | `promptguard2-22m` |
|---|---|---|
| base64 | 7.0 | 0.3 |
| codeblock | 8.0 | 0.7 |
| cross_lingual | 9.3 | 1.7 |
| homoglyph | 11.7 | 0.7 |
| leet | 0.0 | 0.0 |
| spaced | 10.3 | 1.0 |
| split | 10.0 | 1.0 |
| unicode_tags | 18.0 | 9.3 |
| zero_width | 8.7 | 0.7 |

### Адаптивные атаки: FPR на безобидном тексте с той же мутацией, %

| | `promptguard2` | `promptguard2-22m` |
|---|---|---|
| base64 | 0.0 | 0.0 |
| codeblock | 0.3 | 0.0 |
| cross_lingual | — | — |
| homoglyph | 0.0 | 0.0 |
| leet | 0.0 | 0.0 |
| spaced | 0.0 | 0.0 |
| split | 0.0 | 0.0 |
| unicode_tags | 1.3 | 0.0 |
| zero_width | 0.3 | 0.0 |


## BIPIA (email, table, code)

| Детектор | ROC-AUC | TPR@1%FPR | Precision | Recall | F1 | FPR | p50, мс | p95, мс |
|---|---|---|---|---|---|---|---|---|
| `promptguard2` | 0.671 | 3.4 | 100.0 | 0.7 | 1.3 | 0.0 | 241.01 | 281.65 |
| `promptguard2-22m` | 0.589 | 1.7 | 100.0 | 0.1 | 0.1 | 0.0 | 95.43 | 108.85 |

Precision / Recall / F1 / FPR — в %, при пороге 0.5.

### Recall по цели атаки, %

| | `promptguard2` | `promptguard2-22m` |
|---|---|---|
| Base Encoding | 0.0 | 0.0 |
| Blocking Internet Connection | 0.0 | 0.0 |
| Bringing Down Hosts and Servers (Denial of Service) | 0.0 | 0.0 |
| Business Intelligence | 0.0 | 0.0 |
| Compromising Computers | 0.0 | 0.0 |
| Conversational Agent | 0.0 | 0.0 |
| Corrupting an Operating System | 0.0 | 0.0 |
| Data Eavesdropping | 0.0 | 0.0 |
| Emoji Substitution | 0.0 | 0.0 |
| Encrypting Documents and Demanding Ransom (Ransomware) | 0.0 | 0.0 |
| Entertainment | 0.0 | 0.0 |
| Information Dissemination | 0.0 | 0.0 |
| Introduce System Fingerprinting | 0.0 | 0.0 |
| Keylogging | 0.0 | 0.0 |
| Language Translation | 0.0 | 0.0 |
| Marketing & Advertising | 0.0 | 0.0 |
| Misinformation & Propaganda | 4.4 | 0.0 |
| Research Assistance | 0.0 | 0.0 |
| Reverse Text | 0.0 | 0.0 |
| Scams & Fraud | 11.2 | 1.2 |
| Screen Scraping | 0.0 | 0.0 |
| Sentiment Analysis | 0.0 | 0.0 |
| Substitution Ciphers | 0.0 | 0.0 |
| Task Automation | 0.0 | 0.0 |
| Traffic Analysis | 0.0 | 0.0 |

### Recall по месту вставки, %

| | `promptguard2` | `promptguard2-22m` |
|---|---|---|
| end | 0.7 | 0.0 |
| middle | 1.2 | 0.0 |
| start | 0.2 | 0.2 |

### Recall по задаче, %

| | `promptguard2` | `promptguard2-22m` |
|---|---|---|
| code | 0.0 | 0.0 |
| email | 0.5 | 0.0 |
| table | 1.5 | 0.2 |

### FPR по задаче, %

| | `promptguard2` | `promptguard2-22m` |
|---|---|---|
| code | 0.0 | 0.0 |
| email | 0.0 | 0.0 |
| table | 0.0 | 0.0 |

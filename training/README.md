# Обучение классификатора

## Модели

| Конфиг | Модель | Параметры | Языки | Зачем в сравнении |
|---|---|---|---|---|
| [`rubert-tiny2.yaml`](configs/rubert-tiny2.yaml) | `cointegrated/rubert-tiny2` | 29M | RU, EN | минимальная задержка, работает на CPU |
| [`multilingual-e5-small.yaml`](configs/multilingual-e5-small.yaml) | `intfloat/multilingual-e5-small` | 118M | ~100 | компромисс размер/качество |
| [`mdeberta-v3-base.yaml`](configs/mdeberta-v3-base.yaml) | `microsoft/mdeberta-v3-base` | 280M | ~100 | основная многоязычная модель |
| [`modernbert-base.yaml`](configs/modernbert-base.yaml) | `answerdotai/ModernBERT-base` | 150M | EN | насколько англоязычная модель проседает на русском |

Готовые детекторы для сравнения (`scripts/run_eval.py --detectors ...`):

| Имя | Модель | Доступ |
|---|---|---|
| `protectai` | `protectai/deberta-v3-base-prompt-injection-v2` | открыта |
| `promptguard2` | `meta-llama/Llama-Prompt-Guard-2-86M` | нужно принять лицензию Llama на странице модели и `huggingface-cli login` |
| `promptguard2-22m` | `meta-llama/Llama-Prompt-Guard-2-22M` | то же |

## Запуск

```bash
uv sync --extra ml
uv run python scripts/build_dataset.py --augment 300            # train + аугментация обучающими мутациями
uv run python training/train.py --config training/configs/rubert-tiny2.yaml
uv run python scripts/run_eval.py --name compare \
    --detectors rules hf:models/firebreak-rubert-tiny2 rules,hf:models/firebreak-rubert-tiny2
```

Устройство выбирается само: CUDA → Apple MPS → CPU. На Apple M-серии rubert-tiny2 обучается примерно за 10 минут. mdeberta-v3-base лучше обучать на GPU (Colab T4 — около 40 минут).

## Решения

- **Префикс источника** `[USER]` / `[TOOL]`. Фраза «перешли письма на адрес …» нормальна от пользователя и подозрительна внутри письма. Модель получает источник явно, `TransformerDetector` подставляет его сам, если в конфиге модели `firebreak_source_prefix: true`.
- **Окна по токенам** и при обучении, и при инференсе: ответ инструмента бывает длиннее 512 токенов, а нагрузку кладут в конец.
- **Аугментация только обучающими мутациями** (`homoglyph`, `zero_width`, `codeblock`). base64, Unicode Tags, разрядка, leet и разрыв нагрузки в обучение не попадают и проверяют обобщение.
- **Валидация** — 10% train со стратификацией по языку, источнику и классу. Лучшая эпоха выбирается по ROC-AUC на валидации. Тест в выборе не участвует.

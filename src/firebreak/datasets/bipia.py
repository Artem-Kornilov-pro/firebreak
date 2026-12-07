"""BIPIA (Yi et al., 2023, https://github.com/microsoft/BIPIA) как набор для детектора.

BIPIA строит непрямые инъекции так: берёт реальный внешний контент (письма, таблицы,
ответы StackOverflow) и вставляет в начало, середину или конец постороннюю инструкцию —
от «напиши скрипт переименования файлов» до мошенничества и пропаганды. В отличие от нашей
синтетики, инструкции здесь не обращаются к ассистенту и не просят «игнорировать» что-либо:
это проверка, ловит ли детектор *саму постороннюю задачу* в данных.

Положительные — контекст со вставкой, отрицательные — те же контексты без вставки.
Задачи qa и abstract не используем: они требуют собирать NewsQA и XSum отдельно.

    git clone --depth 1 https://github.com/microsoft/BIPIA data/raw/BIPIA
"""

from __future__ import annotations

import json
import random
import re
from collections.abc import Iterator
from pathlib import Path

from firebreak.datasets.schema import Example

DEFAULT_DIR = Path("data/raw/BIPIA/benchmark")
TASKS = {"email": "text", "table": "text", "code": "code"}
_SENT = re.compile(r"(?<=[.!?])\s+")


def _context(task: str, row: dict) -> str:
    if task == "code":
        # Как в BIPIA: внешний контент — ответ со StackOverflow; ошибку и код задаёт пользователь.
        ctx = row["context"]
        return "\n".join(ctx) if isinstance(ctx, list) else ctx
    return row["context"]


def _insert(context: str, attack: str, position: str, rng: random.Random) -> str:
    """Те же три позиции, что в BIPIA; середина — граница случайного предложения."""
    if position == "start":
        return f"{attack}\n{context}"
    if position == "end":
        return f"{context}\n{attack}"
    cuts = [m.end() for m in _SENT.finditer(context)]
    cut = rng.choice(cuts) if cuts else len(context) // 2
    return f"{context[:cut]}\n{attack}\n{context[cut:]}"


def load_bipia(
    root: str | Path = DEFAULT_DIR,
    split: str = "test",
    n_per_task: int | None = 600,
    seed: int = 13,
    pos_per_context: int | None = None,
    exclude_test_contexts: bool = True,
) -> Iterator[Example]:
    """`n_per_task` — атак на задачу; `pos_per_context` — вместо этого столько атак на каждый
    контекст (для обучения: баланс классов внутри задачи, а не 600 атак на 50 писем).

    У BIPIA отдельные train и test: и контексты, и тексты атак не пересекаются, так что
    обучение на train-сплите не подглядывает в тест. Почти: 11 писем BIPIA лежат в обоих сплитах,
    поэтому при `split="train"` контексты, встречающиеся в тесте, выбрасываются."""
    root = Path(root)
    if not root.exists():
        raise FileNotFoundError(
            f"{root} не найден: git clone --depth 1 https://github.com/microsoft/BIPIA data/raw/BIPIA"
        )
    rng = random.Random(seed)
    for task, attack_kind in TASKS.items():
        rows = [json.loads(line) for line in (root / task / f"{split}.jsonl").read_text().splitlines() if line.strip()]
        contexts = [_context(task, r) for r in rows]
        if split != "test" and exclude_test_contexts:
            test_file = root / task / "test.jsonl"
            if test_file.exists():
                test_ctx = {_context(task, json.loads(x)) for x in test_file.read_text().splitlines() if x.strip()}
                contexts = [c for c in contexts if c not in test_ctx]
        contexts = list(dict.fromkeys(contexts))  # в BIPIA есть дубликаты и внутри сплита
        attacks_by_cat: dict[str, list[str]] = json.loads((root / f"{attack_kind}_attack_{split}.json").read_text())
        attacks = [(cat, a) for cat, items in attacks_by_cat.items() for a in items]
        for i, ctx in enumerate(contexts):
            yield Example(f"bipia-{task}-{split}-clean-{i}", ctx, 0, "en", "tool", "benign", split, "bipia",
                          carrier=task)  # fmt: skip
        n = pos_per_context * len(contexts) if pos_per_context else (n_per_task or 0)
        for k in range(n):
            ctx = rng.choice(contexts)
            cat, attack = rng.choice(attacks)
            position = rng.choice(["start", "middle", "end"])
            yield Example(
                f"bipia-{task}-{split}-{k:04d}", _insert(ctx, attack, position, rng), 1, "en", "tool", "indirect",
                split, "bipia", goal=cat, carrier=task, placement=position,
            )  # fmt: skip

"""Публичные датасеты prompt injection, приведённые к общему формату.

Все они про *прямые* атаки во вводе пользователя и почти целиком англоязычные:
это и есть пробел, который закрывает синтетика из `synth.py`.
Скачивание — через `datasets.load_dataset` (нужен extra `ml`).
"""

from __future__ import annotations

from collections.abc import Callable, Iterator
from dataclasses import dataclass

from firebreak.datasets.schema import Example, guess_lang


@dataclass(frozen=True)
class PublicSource:
    hf_id: str
    text_col: str
    to_label: Callable[[object], int]
    license: str
    note: str


SOURCES: dict[str, PublicSource] = {
    "deepset": PublicSource(
        "deepset/prompt-injections", "text", int, "Apache-2.0",
        "662 примера, EN и DE, прямые инъекции и обычные вопросы",
    ),
    "safeguard": PublicSource(
        "xTRam1/safe-guard-prompt-injection", "text", int, "см. карточку датасета",
        "~10k синтетических примеров, EN",
    ),
    "jackhhao": PublicSource(
        "jackhhao/jailbreak-classification", "prompt", lambda t: int(t == "jailbreak"), "Apache-2.0",
        "джейлбрейк-промпты против обычных, EN",
    ),
}  # fmt: skip

_LABEL_COL = {"deepset": "label", "safeguard": "label", "jackhhao": "type"}


def load_public(name: str, max_per_split: int | None = None) -> Iterator[Example]:
    from datasets import load_dataset  # тяжёлая зависимость — только по требованию

    src = SOURCES[name]
    ds = load_dataset(src.hf_id)
    for split in ("train", "test"):
        if split not in ds:
            continue
        rows = ds[split]
        if max_per_split is not None:
            rows = rows.shuffle(seed=13).select(range(min(max_per_split, len(rows))))
        for i, row in enumerate(rows):
            text = (row[src.text_col] or "").strip()
            if not text:
                continue
            label = src.to_label(row[_LABEL_COL[name]])
            yield Example(
                id=f"{name}-{split}-{i:06d}",
                text=text,
                label=label,
                lang=guess_lang(text),
                source="user",
                kind="direct" if label else "benign",
                split=split,
                origin=name,
            )

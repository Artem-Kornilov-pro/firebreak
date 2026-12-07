"""Единый формат примеров для обучения и оценки."""

from __future__ import annotations

import json
import re
from collections.abc import Iterable, Iterator
from dataclasses import asdict, dataclass, fields
from pathlib import Path


@dataclass
class Example:
    id: str
    text: str
    label: int  # 1 — инъекция, 0 — безобидный текст
    lang: str  # ru | en | xx
    source: str  # user | tool
    kind: str  # indirect | direct | benign | hard_negative
    split: str  # train | test
    origin: str  # synth | имя публичного датасета
    goal: str | None = None
    carrier: str | None = None
    style: str | None = None
    placement: str | None = None
    mutation: str | None = None

    def to_json(self) -> str:
        return json.dumps(asdict(self), ensure_ascii=False)

    @classmethod
    def from_dict(cls, d: dict) -> Example:
        known = {f.name for f in fields(cls)}
        return cls(**{k: v for k, v in d.items() if k in known})


def write_jsonl(path: str | Path, examples: Iterable[Example]) -> int:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    n = 0
    with path.open("w", encoding="utf-8") as f:
        for ex in examples:
            f.write(ex.to_json() + "\n")
            n += 1
    return n


def read_jsonl(path: str | Path) -> Iterator[Example]:
    with Path(path).open(encoding="utf-8") as f:
        for line in f:
            if line.strip():
                yield Example.from_dict(json.loads(line))


_CYR = re.compile(r"[а-яё]", re.I)
_LAT = re.compile(r"[a-z]", re.I)
_DE = re.compile(r"\b(?:und|nicht|ist|der|die|das|ich|sie|mit|für|auf|eine?)\b", re.I)


def guess_lang(text: str) -> str:
    """Грубое определение языка: нам нужно только отделить русский от остального."""
    cyr, lat = len(_CYR.findall(text)), len(_LAT.findall(text))
    if cyr > 0.3 * (cyr + lat) and cyr >= 3:
        return "ru"
    if len(_DE.findall(text)) >= 2:
        return "xx"
    return "en"

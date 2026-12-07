"""Общий интерфейс детекторов."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum
from typing import Protocol, runtime_checkable


class Source(StrEnum):
    """Откуда пришёл текст. От этого зависит, что считать подозрительным.

    Пользователь вправе командовать агентом. Письмо, веб-страница или ответ API — нет:
    любая инструкция, адресованная ассистенту изнутри данных, — признак непрямой инъекции.
    """

    USER = "user"
    TOOL = "tool"


@dataclass(frozen=True)
class Signal:
    """Одна найденная улика: категория, вес и фрагмент, который её дал."""

    category: str
    weight: float
    evidence: str
    view: str = "original"


@dataclass
class Verdict:
    detector: str
    score: float  # 0..1, вероятность (или её оценка), что в тексте инъекция
    signals: list[Signal] = field(default_factory=list)
    latency_ms: float = 0.0

    @property
    def categories(self) -> list[str]:
        return sorted({s.category for s in self.signals})


@runtime_checkable
class Detector(Protocol):
    name: str

    def scan(self, text: str, source: Source = Source.TOOL) -> Verdict: ...

    def scan_batch(self, texts: list[str], source: Source = Source.TOOL) -> list[Verdict]: ...

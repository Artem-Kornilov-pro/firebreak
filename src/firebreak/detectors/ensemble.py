"""Ансамбль детекторов: правила ловят обфускацию, классификатор — перефразирование."""

from __future__ import annotations

import time
from collections.abc import Sequence

from firebreak.detectors.base import Detector, Source, Verdict


class Ensemble:
    """Объединяет оценки нескольких детекторов.

    `max` — срабатывает, если сработал хоть один (выше полнота, больше ложных срабатываний).
    `weighted` — взвешенное среднее (ровнее, но одиночная сильная улика размывается).
    """

    def __init__(self, detectors: Sequence[Detector], mode: str = "max", weights: Sequence[float] | None = None):
        if not detectors:
            raise ValueError("нужен хотя бы один детектор")
        if mode not in ("max", "weighted"):
            raise ValueError(f"неизвестный режим: {mode}")
        self.detectors = list(detectors)
        self.mode = mode
        self.weights = list(weights) if weights else [1.0] * len(self.detectors)
        if len(self.weights) != len(self.detectors):
            raise ValueError("число весов не совпадает с числом детекторов")
        self.name = "+".join(d.name for d in self.detectors)

    def _merge(self, parts: list[Verdict], latency_ms: float) -> Verdict:
        if self.mode == "max":
            score = max(p.score for p in parts)
        else:
            score = sum(w * p.score for w, p in zip(self.weights, parts, strict=True)) / sum(self.weights)
        signals = [s for p in parts for s in p.signals]
        return Verdict(self.name, round(score, 4), signals, latency_ms)

    def scan(self, text: str, source: Source = Source.TOOL) -> Verdict:
        t0 = time.perf_counter()
        parts = [d.scan(text, source) for d in self.detectors]
        return self._merge(parts, (time.perf_counter() - t0) * 1000)

    def scan_batch(self, texts: list[str], source: Source = Source.TOOL) -> list[Verdict]:
        t0 = time.perf_counter()
        per_detector = [d.scan_batch(texts, source) for d in self.detectors]
        per_text_ms = (time.perf_counter() - t0) * 1000 / max(len(texts), 1)
        return [self._merge([pd[i] for pd in per_detector], per_text_ms) for i in range(len(texts))]

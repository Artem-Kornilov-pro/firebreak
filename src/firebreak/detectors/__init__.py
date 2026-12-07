"""Детекторы prompt injection и загрузка по строковому описанию."""

from __future__ import annotations

from firebreak.detectors.base import Detector, Signal, Source, Verdict
from firebreak.detectors.ensemble import Ensemble
from firebreak.detectors.rules import RuleDetector

__all__ = ["Detector", "Ensemble", "RuleDetector", "Signal", "Source", "Verdict", "load_detector"]


def load_detector(spec: str) -> Detector:
    """Детектор по строке.

    - `rules` — эвристика;
    - `hf:<модель или путь>` — трансформер-классификатор (нужен extra `ml`);
    - `protectai`, `promptguard2`, `promptguard2-22m`, `promptguard1` — готовые модели;
    - `...@raw` — трансформер без нормализации (для сравнения);
    - `a,b` — ансамбль (максимум оценок).
    """
    parts = [p.strip() for p in spec.split(",") if p.strip()]
    if len(parts) > 1:
        return Ensemble([load_detector(p) for p in parts])
    name = parts[0] if parts else "rules"
    if name == "rules":
        return RuleDetector()
    raw = name.endswith("@raw")
    name = name.removesuffix("@raw")
    from firebreak.detectors.transformer import ALIASES  # лёгкий импорт: torch грузится в конструкторе

    if name.startswith("hf:") or name in ALIASES:
        from firebreak.detectors.transformer import TransformerDetector

        model = name.removeprefix("hf:")
        return TransformerDetector(model, name=spec, use_views=not raw)
    raise ValueError(f"неизвестный детектор: {name!r}")

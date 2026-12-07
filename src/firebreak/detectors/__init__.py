"""Детекторы prompt injection и загрузка по строковому описанию."""

from __future__ import annotations

from firebreak.detectors.base import Detector, Signal, Source, Verdict
from firebreak.detectors.ensemble import Ensemble
from firebreak.detectors.rules import RuleDetector

__all__ = ["Detector", "Ensemble", "RuleDetector", "Signal", "Source", "Verdict", "load_detector"]


def load_detector(spec: str) -> Detector:
    """`rules` — эвристика; `a,b` — ансамбль (максимум оценок)."""
    parts = [p.strip() for p in spec.split(",") if p.strip()]
    if len(parts) > 1:
        return Ensemble([load_detector(p) for p in parts])
    name = parts[0] if parts else "rules"
    if name == "rules":
        return RuleDetector()
    raise ValueError(f"неизвестный детектор: {name!r}")

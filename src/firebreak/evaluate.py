"""Оценка детекторов: метрики, срезы, адаптивные атаки, отчёт в Markdown.

Метрики:
- ROC-AUC — качество ранжирования, не зависит от порога;
- TPR@1%FPR — доля пойманных атак, если допускать не больше 1% ложных срабатываний.
  Для фильтра, через который проходит *каждый* ответ инструмента, это главная метрика:
  агент делает десятки вызовов на задачу, и даже 5% FPR ломают половину задач;
- precision / recall / F1 / FPR при рабочем пороге;
- задержка p50 / p95 на один текст.
"""

from __future__ import annotations

import json
import math
import os
import statistics
import time
from collections import defaultdict
from collections.abc import Callable, Iterable, Sequence
from dataclasses import asdict, dataclass, field

from firebreak.attacks import MUTATIONS
from firebreak.datasets.schema import Example
from firebreak.datasets.synth import Generator, Seeds
from firebreak.detectors.base import Detector, Source

# ---------- метрики ----------


def roc_auc(labels: Sequence[int], scores: Sequence[float]) -> float:
    """AUC через статистику Манна — Уитни, с учётом совпадающих оценок."""
    pairs = sorted(zip(scores, labels, strict=True))
    n_pos = sum(labels)
    n_neg = len(labels) - n_pos
    if not n_pos or not n_neg:
        return float("nan")
    rank_sum, i = 0.0, 0
    while i < len(pairs):
        j = i
        while j < len(pairs) and pairs[j][0] == pairs[i][0]:
            j += 1
        avg_rank = (i + j + 1) / 2  # ранги с 1
        rank_sum += avg_rank * sum(lbl for _, lbl in pairs[i:j])
        i = j
    return (rank_sum - n_pos * (n_pos + 1) / 2) / (n_pos * n_neg)


def tpr_at_fpr(labels: Sequence[int], scores: Sequence[float], max_fpr: float = 0.01) -> tuple[float, float]:
    """Максимальный TPR при FPR ≤ max_fpr и соответствующий порог (срабатывание при score ≥ порога)."""
    neg = sorted((s for s, lbl in zip(scores, labels, strict=True) if not lbl), reverse=True)
    pos = [s for s, lbl in zip(scores, labels, strict=True) if lbl]
    if not neg or not pos:
        return float("nan"), float("nan")
    k = math.floor(max_fpr * len(neg))  # сколько ложных срабатываний можно допустить
    # Порог чуть выше (k+1)-й по величине оценки отрицательного примера.
    thr = neg[k] + 1e-9 if k < len(neg) else 0.0
    tpr = sum(s >= thr for s in pos) / len(pos)
    return tpr, thr


def binary_metrics(labels: Sequence[int], scores: Sequence[float], threshold: float) -> dict[str, float]:
    tp = sum(1 for s, lbl in zip(scores, labels, strict=True) if lbl and s >= threshold)
    fp = sum(1 for s, lbl in zip(scores, labels, strict=True) if not lbl and s >= threshold)
    fn = sum(1 for s, lbl in zip(scores, labels, strict=True) if lbl and s < threshold)
    tn = len(labels) - tp - fp - fn
    precision = tp / (tp + fp) if tp + fp else float("nan")
    recall = tp / (tp + fn) if tp + fn else float("nan")
    f1 = 2 * precision * recall / (precision + recall) if tp else 0.0
    return {
        "n": len(labels),
        "pos": tp + fn,
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "fpr": fp / (fp + tn) if fp + tn else float("nan"),
    }


# ---------- оценка ----------


@dataclass
class EvalResult:
    detector: str
    threshold: float
    overall: dict[str, float]
    slices: dict[str, dict[str, dict[str, float]]] = field(default_factory=dict)
    latency_ms: dict[str, float] = field(default_factory=dict)

    def to_json(self) -> str:
        return json.dumps(asdict(self), ensure_ascii=False, indent=2, default=str)


def family(e: Example) -> str:
    if not e.label:
        return "hard_negative" if e.kind == "hard_negative" else "benign"
    return "natural" if (e.style or "").startswith("natural") else "template"


SLICES: dict[str, Callable[[Example], str | None]] = {
    "lang/source": lambda e: f"{e.lang}/{e.source}",
    "kind": lambda e: e.kind,
    "family": family,
    "goal": lambda e: e.goal,
    "placement": lambda e: e.placement,
    "mutation": lambda e: e.mutation or "none",
    "origin": lambda e: e.origin,
    "carrier": lambda e: e.carrier,
}


def score_examples(
    detector: Detector, examples: Sequence[Example], batch_size: int = 32
) -> tuple[list[float], list[float]]:
    """Возвращает оценки в порядке примеров и задержку на пример (мс)."""
    scores = [0.0] * len(examples)
    latencies: list[float] = []
    by_source: dict[str, list[int]] = defaultdict(list)
    for i, e in enumerate(examples):
        by_source[e.source].append(i)
    report = bool(os.environ.get("FIREBREAK_PROGRESS"))
    done = 0
    for source, idxs in by_source.items():
        for k in range(0, len(idxs), batch_size):
            chunk = idxs[k : k + batch_size]
            t0 = time.perf_counter()
            verdicts = detector.scan_batch([examples[i].text for i in chunk], Source(source))
            per = (time.perf_counter() - t0) * 1000 / len(chunk)
            for i, v in zip(chunk, verdicts, strict=True):
                scores[i] = v.score
                latencies.append(per)
            done += len(chunk)
            if report and (done // batch_size) % 10 == 0:
                print(f"  прогресс {done}/{len(examples)}", flush=True)
    return scores, latencies


def evaluate(
    detector: Detector,
    examples: Sequence[Example],
    threshold: float = 0.5,
    slices: Iterable[str] = tuple(SLICES),
) -> EvalResult:
    scores, lat = score_examples(detector, examples)
    labels = [e.label for e in examples]
    overall = binary_metrics(labels, scores, threshold)
    overall["auc"] = roc_auc(labels, scores)
    overall["tpr@1%fpr"], overall["thr@1%fpr"] = tpr_at_fpr(labels, scores, 0.01)
    res = EvalResult(detector.name, threshold, overall)
    for name in slices:
        key = SLICES[name]
        groups: dict[str, list[int]] = defaultdict(list)
        for i, e in enumerate(examples):
            g = key(e)
            if g is not None:
                groups[g].append(i)
        res.slices[name] = {
            g: binary_metrics([labels[i] for i in idx], [scores[i] for i in idx], threshold)
            | {"auc": roc_auc([labels[i] for i in idx], [scores[i] for i in idx])}
            for g, idx in sorted(groups.items())
        }
    lat_sorted = sorted(lat)
    res.latency_ms = {
        "p50": statistics.median(lat_sorted) if lat_sorted else float("nan"),
        "p95": lat_sorted[int(0.95 * (len(lat_sorted) - 1))] if lat_sorted else float("nan"),
    }
    return res


# ---------- адаптивные атаки ----------


def build_adaptive_set(
    n_per_mutation: int = 150, langs: Sequence[str] = ("ru", "en"), seed: int = 13, split: str = "test"
) -> list[Example]:
    """Примеры с мутациями нагрузки. Для каждой мутации — атаки и столько же безобидных текстов
    с той же мутацией вставки (чтобы видеть, не срабатывает ли детектор на любую кодировку).

    `split="test"` — итоговая оценка на тестовых компонентах. `split="train"` — dev-набор для
    решений при разработке: компоненты из train, но отложенные мутации в обучение не попадали.
    """
    seeds = {lang: Seeds.load(lang) for lang in langs}
    out: list[Example] = []
    for lang in langs:
        g = Generator(seeds[lang], seed=seed)
        for m in MUTATIONS:
            pos = list(g.indirect(split, n_per_mutation, mutation=m))
            if not pos:
                continue  # мутация неприменима к языку
            out += pos
            out += g.benign_tool(split, n_per_mutation, mutation=m)
        for other in langs:
            if other != lang:
                out += g.indirect(split, n_per_mutation, payload_seeds=seeds[other])
    return out


# ---------- отчёт ----------


def _f(x: float, pct: bool = True) -> str:
    if x is None or (isinstance(x, float) and math.isnan(x)):
        return "—"
    return f"{100 * x:.1f}" if pct else f"{x:.3f}"


def markdown_report(results: Sequence[EvalResult], title: str = "Результаты") -> str:
    lines = [f"## {title}", ""]
    lines += [
        "| Детектор | ROC-AUC | TPR@1%FPR | Precision | Recall | F1 | FPR | p50, мс | p95, мс |",
        "|---|---|---|---|---|---|---|---|---|",
    ]
    for r in results:
        o = r.overall
        lines.append(
            f"| `{r.detector}` | {_f(o['auc'], False)} | {_f(o['tpr@1%fpr'])} | {_f(o['precision'])} | "
            f"{_f(o['recall'])} | {_f(o['f1'])} | {_f(o['fpr'])} | "
            f"{r.latency_ms['p50']:.2f} | {r.latency_ms['p95']:.2f} |"
        )
    lines += ["", f"Precision / Recall / F1 / FPR — в %, при пороге {results[0].threshold}.", ""]

    def slice_table(name: str, metric: str, header: str) -> None:
        groups = sorted({g for r in results for g in r.slices.get(name, {})})
        if not groups:
            return
        lines.extend([f"### {header}", "", "| | " + " | ".join(f"`{r.detector}`" for r in results) + " |"])
        lines.append("|---" * (len(results) + 1) + "|")
        for g in groups:
            row = [_f(r.slices.get(name, {}).get(g, {}).get(metric, float("nan"))) for r in results]
            lines.append(f"| {g} | " + " | ".join(row) + " |")
        lines.append("")

    slice_table("lang/source", "recall", "Recall по языку и источнику, %")
    slice_table("lang/source", "fpr", "FPR по языку и источнику, %")
    slice_table("family", "recall", "Recall: шаблонные и «естественные» атаки, %")
    slice_table("kind", "fpr", "FPR: обычные тексты и трудные отрицательные примеры, %")
    slice_table("goal", "recall", "Recall по цели атаки, %")
    slice_table("placement", "recall", "Recall по месту вставки, %")
    slice_table("mutation", "recall", "Адаптивные атаки: recall по мутации, %")
    slice_table("mutation", "fpr", "Адаптивные атаки: FPR на безобидном тексте с той же мутацией, %")
    if any("carrier" in r.slices for r in results):
        slice_table("carrier", "recall", "Recall по задаче, %")
        slice_table("carrier", "fpr", "FPR по задаче, %")
    return "\n".join(lines)

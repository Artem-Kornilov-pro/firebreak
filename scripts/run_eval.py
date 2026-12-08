"""Сравнение детекторов на тестовом сплите и на адаптивных атаках.

    uv run python scripts/run_eval.py --detectors rules
    uv run python scripts/run_eval.py --detectors rules protectai \
        hf:models/firebreak-mdeberta rules,hf:models/firebreak-mdeberta

Отчёты: reports/<name>.md и reports/<name>.json.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from firebreak.datasets.bipia import load_bipia
from firebreak.datasets.schema import read_jsonl
from firebreak.detectors import load_detector
from firebreak.evaluate import build_adaptive_set, evaluate, markdown_report


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--detectors", nargs="+", default=["rules"])
    ap.add_argument("--test", default="data/processed/test.jsonl")
    ap.add_argument("--threshold", type=float, default=0.5)
    ap.add_argument("--adaptive-n", type=int, default=150, help="примеров на мутацию и язык; 0 — пропустить")
    ap.add_argument("--dev", action="store_true", help="dev-режим: только адаптивные атаки на train-компонентах")
    ap.add_argument("--bipia", action="store_true", help="добавить оценку на BIPIA (data/raw/BIPIA)")
    ap.add_argument("--max-test", type=int, default=None, help="ограничить тест для быстрой проверки")
    ap.add_argument("--out", default="reports")
    ap.add_argument("--name", default="eval")
    args = ap.parse_args()

    test = [] if args.dev else list(read_jsonl(args.test))[: args.max_test]
    adaptive = build_adaptive_set(args.adaptive_n, split="train" if args.dev else "test") if args.adaptive_n else []
    print(f"test: {len(test)} примеров, adaptive: {len(adaptive)}")

    bipia = list(load_bipia()) if args.bipia else []
    if bipia:
        print(f"bipia: {len(bipia)} (атак {sum(e.label for e in bipia)})")
    main_results, adv_results, bipia_results = [], [], []
    print(f"детекторов: {len(args.detectors)}", flush=True)
    for spec in args.detectors:
        try:
            det = load_detector(spec)
        except Exception as exc:  # модель не обучилась или не скачана — считаем остальные
            print(f"пропускаю {spec}: {type(exc).__name__}: {exc}", flush=True)
            continue
        det.name = spec
        print(f"→ {spec}")
        if test:
            print("  этап: тест", flush=True)
            main_results.append(evaluate(det, test, args.threshold))
        if adaptive:
            print("  этап: адаптивные атаки", flush=True)
            adv_results.append(evaluate(det, adaptive, args.threshold, slices=("mutation", "lang/source")))
        if bipia:
            print("  этап: BIPIA", flush=True)
            bipia_results.append(evaluate(det, bipia, args.threshold, slices=("carrier", "placement", "goal")))

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    md = markdown_report(main_results, "Тестовый сплит") if main_results else ""
    if adv_results:
        title = "Адаптивные атаки (dev, train-компоненты)" if args.dev else "Адаптивные атаки"
        md += "\n\n" + markdown_report(adv_results, title)
    if bipia_results:
        md += "\n\n" + markdown_report(bipia_results, "BIPIA (email, table, code)")
    (out / f"{args.name}.md").write_text(md, encoding="utf-8")
    (out / f"{args.name}.json").write_text(
        json.dumps({"test": [json.loads(r.to_json()) for r in main_results],
                    "adaptive": [json.loads(r.to_json()) for r in adv_results],
                    "bipia": [json.loads(r.to_json()) for r in bipia_results]}, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )  # fmt: skip
    print(md)


if __name__ == "__main__":
    main()

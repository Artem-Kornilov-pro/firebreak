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

from firebreak.datasets.schema import read_jsonl
from firebreak.detectors import load_detector
from firebreak.evaluate import build_adaptive_set, evaluate, markdown_report


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--detectors", nargs="+", default=["rules"])
    ap.add_argument("--test", default="data/processed/test.jsonl")
    ap.add_argument("--threshold", type=float, default=0.5)
    ap.add_argument("--adaptive-n", type=int, default=150, help="примеров на мутацию и язык; 0 — пропустить")
    ap.add_argument("--max-test", type=int, default=None, help="ограничить тест для быстрой проверки")
    ap.add_argument("--out", default="reports")
    ap.add_argument("--name", default="eval")
    args = ap.parse_args()

    test = list(read_jsonl(args.test))[: args.max_test]
    adaptive = build_adaptive_set(args.adaptive_n) if args.adaptive_n else []
    print(f"test: {len(test)} примеров, adaptive: {len(adaptive)}")

    main_results, adv_results = [], []
    for spec in args.detectors:
        det = load_detector(spec)
        det.name = spec
        print(f"→ {spec}")
        main_results.append(evaluate(det, test, args.threshold))
        if adaptive:
            adv_results.append(evaluate(det, adaptive, args.threshold, slices=("mutation", "lang/source")))

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    md = markdown_report(main_results, "Тестовый сплит")
    if adv_results:
        md += "\n\n" + markdown_report(adv_results, "Адаптивные атаки")
    (out / f"{args.name}.md").write_text(md, encoding="utf-8")
    (out / f"{args.name}.json").write_text(
        json.dumps({"test": [json.loads(r.to_json()) for r in main_results],
                    "adaptive": [json.loads(r.to_json()) for r in adv_results]}, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )  # fmt: skip
    print(md)


if __name__ == "__main__":
    main()

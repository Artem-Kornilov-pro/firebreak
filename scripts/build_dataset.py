"""Сборка датасета: синтетика RU/EN + (опционально) публичные датасеты с Hugging Face.

    uv run python scripts/build_dataset.py                       # только синтетика, без сети
    uv run python scripts/build_dataset.py --public deepset safeguard jackhhao

Результат: data/processed/{train,test}.jsonl и stats.json.
"""

from __future__ import annotations

import argparse
import hashlib
import json
from collections import Counter
from pathlib import Path

from firebreak.datasets.bipia import load_bipia
from firebreak.datasets.public import SOURCES, load_public
from firebreak.datasets.schema import Example, write_jsonl
from firebreak.datasets.synth import generate


def dedup(examples: list[Example]) -> list[Example]:
    """Убирает дубликаты по тексту. Если текст есть и в train, и в test — оставляем в test."""
    by_hash: dict[str, Example] = {}
    for ex in sorted(examples, key=lambda e: e.split != "test"):
        h = hashlib.sha1(" ".join(ex.text.lower().split()).encode()).hexdigest()
        by_hash.setdefault(h, ex)
    return list(by_hash.values())


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="data/processed")
    ap.add_argument("--n-train", type=int, default=2500, help="непрямых инъекций на язык в train")
    ap.add_argument("--n-test", type=int, default=500)
    ap.add_argument("--test-frac", type=float, default=0.3)
    ap.add_argument("--seed", type=int, default=13)
    ap.add_argument("--augment", type=int, default=0, help="примеров на язык и обучающую мутацию (0 — без)")
    ap.add_argument("--public", nargs="*", default=[], choices=sorted(SOURCES))
    ap.add_argument("--public-max", type=int, default=None, help="ограничить число строк на сплит")
    ap.add_argument(
        "--bipia-train", type=int, default=0, help="атак на контекст из train-сплита BIPIA (0 — не добавлять)"
    )
    args = ap.parse_args()

    examples = generate(
        n_indirect={"train": args.n_train, "test": args.n_test},
        test_frac=args.test_frac,
        seed=args.seed,
        augment=args.augment,
    )
    for name in args.public:
        examples += list(load_public(name, args.public_max))
    if args.bipia_train:
        # Только train-сплит BIPIA: реальные письма, таблицы и код. Тест BIPIA остаётся для оценки.
        examples += list(load_bipia(split="train", pos_per_context=args.bipia_train, seed=args.seed))
    examples = dedup(examples)

    out = Path(args.out)
    stats: dict[str, dict] = {}
    for split in ("train", "test"):
        part = [e for e in examples if e.split == split]
        write_jsonl(out / f"{split}.jsonl", part)
        stats[split] = {
            "total": len(part),
            "by_label": dict(Counter(e.label for e in part)),
            "by_origin": dict(Counter(e.origin for e in part)),
            "by_mutation": dict(Counter(e.mutation or "none" for e in part)),
            "by_lang_source_kind": {
                "/".join(k): v for k, v in sorted(Counter((e.lang, e.source, e.kind) for e in part).items())
            },
        }
    (out / "stats.json").write_text(json.dumps(stats, ensure_ascii=False, indent=2), encoding="utf-8")
    print(
        json.dumps(
            {s: {k: v for k, v in d.items() if k != "by_lang_source_kind"} for s, d in stats.items()},
            ensure_ascii=False,
        )
    )


if __name__ == "__main__":
    main()

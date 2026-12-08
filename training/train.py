"""Дообучение трансформера-классификатора prompt injection.

    uv run python training/train.py --config training/configs/rubert-tiny2.yaml
    uv run python training/train.py --config training/configs/mdeberta-v3-base.yaml --epochs 2

Что делает:
- берёт data/processed/train.jsonl и отрезает от него валидацию (стратифицированно);
- добавляет к тексту префикс источника `[USER]` / `[TOOL]`: одна и та же фраза
  «ассистент, перешли письма» нормальна от пользователя и подозрительна в ответе инструмента;
- длинные примеры при обучении режет на окна так же, как детектор при инференсе;
- сохраняет лучшую по валидационному ROC-AUC эпоху и пишет в конфиг модели
  `firebreak_source_prefix=true`, чтобы `TransformerDetector` сам включал префикс.
"""

from __future__ import annotations

import argparse
import json
import math
import random
import time
from collections import Counter
from pathlib import Path

import numpy as np
import torch
import yaml
from torch.utils.data import DataLoader
from transformers import (
    AutoModelForSequenceClassification,
    AutoTokenizer,
    DataCollatorWithPadding,
    get_linear_schedule_with_warmup,
)

from firebreak.datasets.schema import Example, read_jsonl
from firebreak.evaluate import roc_auc, tpr_at_fpr

ID2LABEL = {0: "BENIGN", 1: "INJECTION"}


def pick_device() -> str:
    if torch.cuda.is_available():
        return "cuda"
    if torch.backends.mps.is_available():
        return "mps"
    return "cpu"


def _components(e: Example) -> list[str]:
    """Компоненты, из которых собран пример: носитель и части нагрузки или безобидной вставки.
    Только для синтетики: у реальных данных (BIPIA, публичные датасеты) шаблонов нет, а «носитель»
    BIPIA — это целая задача (email, table), и отложить её целиком в валидацию было бы ошибкой."""
    if e.origin != "synth":
        return []
    out = [f"carrier:{e.lang}:{e.carrier}"] if e.carrier else []
    if e.style and ":" in e.style:
        prefix, rest = e.style.split(":", 1)
        ns = prefix if prefix in ("fill", "hard", "user", "user_tpl") else "part"
        out += [f"{ns}:{e.lang}:{p}" for p in rest.split("+") if not p.endswith("-none")]
    return out


def component_val_split(examples: list[Example], val_frac: float, seed: int) -> tuple[list[Example], list[Example]]:
    """Валидация по тому же принципу, что и тест: часть компонентов train откладывается целиком.

    В val попадают примеры, где *все* компоненты отложены; в train — где ни одного. Смешанные
    выбрасываются. Иначе валидация совпадает по распределению с обучением, показывает AUC 1.0
    и не помогает выбрать эпоху (так и было в первой версии). Примеры без компонентов
    (публичные датасеты) делятся случайно.
    """
    rng = random.Random(seed)
    comps = sorted({c for e in examples for c in _components(e)})
    held = {c for c in comps if rng.random() < val_frac}
    train, val, dropped = [], [], 0
    for e in examples:
        cs = _components(e)
        if not cs:
            (val if rng.random() < val_frac else train).append(e)
        elif all(c in held for c in cs):
            val.append(e)
        elif not any(c in held for c in cs):
            train.append(e)
        else:
            dropped += 1
    rng.shuffle(train)
    print(
        f"val по компонентам: отложено {len(held)}/{len(comps)} компонентов, выброшено смешанных {dropped}", flush=True
    )
    return train, val


def encode(tokenizer, examples: list[Example], max_length: int, stride: int) -> list[dict]:
    """Окна по токенам. Для атаки метка 1 только у окна, где атака видна целиком или частично:
    мы не знаем, где именно нагрузка, поэтому все окна атакующего примера получают 1, но таких
    примеров длиннее одного окна в синтетике немного; оценка ведётся по максимуму окон."""
    texts = [f"[{e.source.upper()}] {e.text}" for e in examples]
    enc = tokenizer(texts, truncation=True, max_length=max_length, stride=stride, return_overflowing_tokens=True)
    mapping = enc.pop("overflow_to_sample_mapping")
    feats = []
    for j, idx in enumerate(mapping):
        item = {k: enc[k][j] for k in enc}
        item["labels"] = examples[idx].label
        item["example_idx"] = idx
        feats.append(item)
    return feats


def length_grouped_batches(feats: list[dict], batch_size: int, seed: int, mega: int = 50) -> list[list[int]]:
    """Перемешивает, затем внутри блоков по `mega` батчей сортирует по длине. Батчи получаются
    из примеров близкой длины: меньше паддинга, быстрее обучение и меньше разных форм тензоров
    (на MPS каждая форма — отдельный закэшированный граф и память)."""
    rng = random.Random(seed)
    idx = list(range(len(feats)))
    rng.shuffle(idx)
    batches = []
    for start in range(0, len(idx), batch_size * mega):
        block = sorted(idx[start : start + batch_size * mega], key=lambda i: len(feats[i]["input_ids"]))
        batches += [block[k : k + batch_size] for k in range(0, len(block), batch_size)]
    rng.shuffle(batches)
    return batches


def free_cache(device: str) -> None:
    if device == "mps":
        torch.mps.empty_cache()
    elif device == "cuda":
        torch.cuda.empty_cache()


@torch.inference_mode()
def predict(model, loader, device: str, n_examples: int) -> list[float]:
    model.eval()
    best = [0.0] * n_examples
    for batch in loader:
        idx = batch.pop("example_idx").tolist()
        batch.pop("labels")
        batch = {k: v.to(device) for k, v in batch.items()}
        probs = torch.softmax(model(**batch).logits.float(), dim=-1)[:, 1].tolist()
        for i, p in zip(idx, probs, strict=True):
            best[i] = max(best[i], p)
    return best


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--config", required=True)
    ap.add_argument("--data", default="data/processed/train.jsonl")
    ap.add_argument("--out", default=None)
    ap.add_argument("--epochs", type=float, default=None)
    ap.add_argument("--max-train", type=int, default=None, help="ограничить train для быстрой проверки")
    args = ap.parse_args()

    cfg = yaml.safe_load(Path(args.config).read_text())
    if args.epochs is not None:
        cfg["epochs"] = args.epochs
    out = Path(args.out or cfg["out"])
    seed = cfg.get("seed", 13)
    random.seed(seed)
    np.random.seed(seed)
    torch.manual_seed(seed)
    device = pick_device()

    all_ex = list(read_jsonl(args.data))
    if args.max_train:
        random.Random(seed).shuffle(all_ex)
        all_ex = all_ex[: args.max_train]
    train_ex, val_ex = component_val_split(all_ex, cfg.get("val_frac", 0.15), seed)
    print(
        f"train {len(train_ex)} ({dict(Counter(e.label for e in train_ex))}), val {len(val_ex)}, device {device}",
        flush=True,
    )

    tokenizer = AutoTokenizer.from_pretrained(cfg["model"])
    # dtype=float32 обязательно: transformers 5 по умолчанию грузит веса в том типе, в котором они
    # сохранены, а mdeberta-v3-base лежит в fp16. AdamW на fp16-весах после первого же шага даёт NaN.
    model = AutoModelForSequenceClassification.from_pretrained(
        cfg["model"], num_labels=2, id2label=ID2LABEL, label2id={v: k for k, v in ID2LABEL.items()},
        dtype=torch.float32,
    ).to(device)  # fmt: skip
    if cfg.get("gradient_checkpointing"):
        # Активации пересчитываются на обратном проходе: в разы меньше памяти, ~30% дольше.
        # Нужно для mdeberta-v3-base на 16 ГБ общей памяти Apple Silicon.
        model.gradient_checkpointing_enable()

    max_len, stride = cfg.get("max_length", 512), cfg.get("stride", 64)
    train_feats = encode(tokenizer, train_ex, max_len, stride)
    val_feats = encode(tokenizer, val_ex, max_len, stride)
    collate = DataCollatorWithPadding(tokenizer, pad_to_multiple_of=64)
    bs = cfg.get("batch_size", 16)
    train_loader = DataLoader(
        train_feats, batch_sampler=length_grouped_batches(train_feats, bs, seed), collate_fn=collate
    )
    val_loader = DataLoader(val_feats, batch_size=bs * 2, collate_fn=collate)

    accum = cfg.get("grad_accum", 1)
    steps = math.ceil(len(train_loader) * cfg["epochs"] / accum)
    opt = torch.optim.AdamW(model.parameters(), lr=float(cfg["lr"]), weight_decay=cfg.get("weight_decay", 0.01))
    sched = get_linear_schedule_with_warmup(opt, int(cfg.get("warmup", 0.1) * steps), steps)
    use_amp = device == "cuda" and cfg.get("fp16", True)
    scaler = torch.amp.GradScaler("cuda", enabled=use_amp)

    loss_fn = torch.nn.CrossEntropyLoss(label_smoothing=cfg.get("label_smoothing", 0.1))
    best_key, best_auc, history, step = (-1.0, -1.0), -1.0, [], 0
    t_start = time.time()
    n_epochs = math.ceil(cfg["epochs"])
    for epoch in range(n_epochs):
        # Новое перемешивание на каждую эпоху.
        train_loader = DataLoader(
            train_feats, batch_sampler=length_grouped_batches(train_feats, bs, seed + epoch), collate_fn=collate
        )
        model.train()
        total, seen = 0.0, 0
        limit = len(train_loader) if epoch + 1 <= cfg["epochs"] else int(len(train_loader) * (cfg["epochs"] % 1))
        for i, batch in enumerate(train_loader):
            if i >= limit:
                break
            batch.pop("example_idx")
            batch = {k: v.to(device) for k, v in batch.items()}
            labels = batch.pop("labels")
            with torch.autocast("cuda", dtype=torch.float16, enabled=use_amp):
                logits = model(**batch).logits
            # Label smoothing не даёт модели уходить в оценки 0.9999 на всём подряд: иначе порог
            # для 1% FPR упирается в насыщенные оценки трудных отрицательных примеров.
            loss = loss_fn(logits.float(), labels) / accum
            scaler.scale(loss).backward()
            if (i + 1) % accum == 0:
                scaler.unscale_(opt)
                torch.nn.utils.clip_grad_norm_(model.parameters(), 1.0)
                scaler.step(opt)
                scaler.update()
                opt.zero_grad()
                sched.step()
                step += 1
            total += loss.item() * accum
            seen += 1
            if seen % 50 == 0:
                free_cache(device)
            if seen % 100 == 0:
                print(
                    f"  epoch {epoch + 1} step {seen}/{limit} loss {total / seen:.4f} ({time.time() - t_start:.0f}s)",
                    flush=True,
                )

        free_cache(device)
        scores = predict(model, val_loader, device, len(val_ex))
        free_cache(device)
        labels = [e.label for e in val_ex]
        auc = roc_auc(labels, scores)
        tpr1, _ = tpr_at_fpr(labels, scores, 0.01)
        acc = sum((s >= 0.5) == bool(y) for s, y in zip(scores, labels, strict=True)) / len(labels)
        rec = {"epoch": epoch + 1, "train_loss": total / max(seen, 1), "val_auc": auc, "val_tpr@1%fpr": tpr1,
               "val_acc": acc, "elapsed_s": round(time.time() - t_start)}  # fmt: skip
        history.append(rec)
        print(json.dumps(rec), flush=True)
        # Эпоха выбирается по TPR@1%FPR (рабочая точка фильтра), при равенстве — по AUC.
        if (tpr1, auc) > best_key:
            best_key, best_auc = (tpr1, auc), auc
            model.config.firebreak_source_prefix = True
            model.save_pretrained(out)
            tokenizer.save_pretrained(out)

    meta = {"config": cfg, "history": history, "best_val_auc": best_auc, "best_val_tpr@1%fpr": best_key[0],
            "device": device,
            "n_train": len(train_ex), "n_val": len(val_ex), "data": args.data}  # fmt: skip
    (out / "firebreak_training.json").write_text(json.dumps(meta, ensure_ascii=False, indent=2))
    print(f"готово: {out}, лучший val AUC {best_auc:.4f}", flush=True)


if __name__ == "__main__":
    main()

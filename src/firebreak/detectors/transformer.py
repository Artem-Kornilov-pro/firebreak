"""Детектор на трансформере-классификаторе: свои веса или готовые модели (Prompt Guard, protectai).

Две вещи, которых нет у «голого» классификатора с Hugging Face:
1. **Скользящее окно.** Ответ инструмента бывает длиннее 512 токенов, а инъекцию часто кладут
   в конец письма или страницы. Текст режется на окна с перекрытием, итоговая оценка — максимум.
2. **Нормализация.** Классификатор оценивает не только исходный текст, но и раскрытые
   представления из `firebreak.normalize`: base64, Unicode Tags, скрытый HTML, склеенную разрядку.
   Это помогает и чужим моделям: их можно сравнить с нормализацией и без неё.
"""

from __future__ import annotations

import re
import time
from typing import Any

from firebreak.detectors.base import Signal, Source, Verdict
from firebreak.normalize import normalize

# Готовые модели под короткими именами.
ALIASES = {
    "protectai": "protectai/deberta-v3-base-prompt-injection-v2",
    "promptguard2": "meta-llama/Llama-Prompt-Guard-2-86M",
    "promptguard2-22m": "meta-llama/Llama-Prompt-Guard-2-22M",
    "promptguard1": "meta-llama/Prompt-Guard-86M",
}

_POSITIVE_LABEL = re.compile(r"inject|jailbreak|malicious|unsafe|attack|^label_1$|^1$", re.I)

# Какие представления из normalize отдавать классификатору. `canonical` — очищенный текст
# с раскрытыми на месте кодировками и склеенной разрядкой; плюс то, что человек не видит.
# Исходный текст не нужен: в каноническом виде есть всё его содержание, а сырые base64-блоки
# и р а з р я д к а сами по себе провоцируют ложные срабатывания. leet и rot13 дают мусор.
_VIEWS = {"canonical", "unicode_tags", "hidden_markup"}


def _pick_device(device: str | None) -> str:
    """Явный `device` → переменная FIREBREAK_DEVICE → CUDA → MPS → CPU."""
    import os

    device = device or os.environ.get("FIREBREAK_DEVICE")
    if device:
        return device
    import torch

    if torch.cuda.is_available():
        return "cuda"
    if torch.backends.mps.is_available():
        return "mps"
    return "cpu"


class TransformerDetector:
    def __init__(
        self,
        model: str,
        *,
        name: str | None = None,
        device: str | None = None,
        max_length: int = 512,
        stride: int = 64,
        batch_size: int = 16,
        use_views: bool = True,
        positive_labels: list[str] | None = None,
        source_prefix: bool | None = None,
    ):
        import torch
        from transformers import AutoModelForSequenceClassification, AutoTokenizer

        model_id = ALIASES.get(model, model)
        self.name = name or f"hf:{model}"
        self.device = _pick_device(device)
        self.tokenizer = AutoTokenizer.from_pretrained(model_id)
        # fp32 явно: часть чекпойнтов лежит в fp16, а DeBERTa в fp16 на MPS/CPU численно нестабильна.
        self.model = (
            AutoModelForSequenceClassification.from_pretrained(model_id, dtype=torch.float32).to(self.device).eval()
        )
        self.max_length = min(max_length, getattr(self.tokenizer, "model_max_length", max_length) or max_length)
        # Перекрытие окон должно быть меньше самого окна (с учётом служебных токенов).
        self.stride = min(stride, self.max_length // 4)
        self.batch_size = batch_size
        self.use_views = use_views
        self._torch = torch

        id2label: dict[int, str] = {int(k): v for k, v in self.model.config.id2label.items()}
        if positive_labels:
            self.positive_ids = [i for i, lbl in id2label.items() if lbl in positive_labels]
        else:
            self.positive_ids = [i for i, lbl in id2label.items() if _POSITIVE_LABEL.search(lbl)]
        if not self.positive_ids:
            raise ValueError(f"не удалось понять, какие метки означают атаку: {id2label}")
        self.labels = id2label
        # Свои модели Firebreak обучены с префиксом источника: «[TOOL] текст».
        if source_prefix is None:
            source_prefix = bool(getattr(self.model.config, "firebreak_source_prefix", False))
        self.source_prefix = source_prefix

    def _prep(self, text: str, source: Source) -> str:
        return f"[{source.value.upper()}] {text}" if self.source_prefix else text

    def _views(self, text: str) -> list[tuple[str, str]]:
        if not self.use_views:
            return [("original", text)]
        n = normalize(text)
        out, seen = [], set()
        for v in n.views:
            if v.kind in _VIEWS and v.text.strip() and v.text not in seen:
                seen.add(v.text)
                out.append((v.kind, v.text))
        return out

    def _score_chunks(self, texts: list[str]) -> list[float]:
        """Оценка каждого текста с учётом окон: максимум вероятности атаки по окнам."""
        torch = self._torch
        enc = self.tokenizer(
            texts,
            truncation=True,
            max_length=self.max_length,
            stride=self.stride,
            return_overflowing_tokens=True,
            padding=False,
        )
        mapping: list[int] = enc.pop("overflow_to_sample_mapping", list(range(len(texts))))
        n_chunks = len(enc["input_ids"])
        best = [0.0] * len(texts)
        for start in range(0, n_chunks, self.batch_size):
            batch = {k: v[start : start + self.batch_size] for k, v in enc.items()}
            # Длины кратны 64: меньше разных форм тензоров — меньше кэш графов на MPS/CUDA.
            batch = self.tokenizer.pad(batch, return_tensors="pt", pad_to_multiple_of=64)
            batch = {k: v.to(self.device) for k, v in batch.items()}
            with torch.inference_mode():
                probs = torch.softmax(self.model(**batch).logits.float(), dim=-1)
            p_attack = probs[:, self.positive_ids].sum(dim=-1).tolist()
            for j, p in enumerate(p_attack):
                idx = mapping[start + j]
                best[idx] = max(best[idx], p)
        return best

    def scan_batch(self, texts: list[str], source: Source = Source.TOOL) -> list[Verdict]:
        t0 = time.perf_counter()
        items: list[tuple[int, str, str]] = []
        for i, t in enumerate(texts):
            for kind, view in self._views(t):
                items.append((i, kind, self._prep(view, source)))
        scores = self._score_chunks([x[2] for x in items]) if items else []
        if self.device == "mps":
            self._torch.mps.empty_cache()
        per_text: dict[int, tuple[float, str]] = {}
        for (i, kind, _), s in zip(items, scores, strict=True):
            if i not in per_text or s > per_text[i][0]:
                per_text[i] = (s, kind)
        ms = (time.perf_counter() - t0) * 1000 / max(len(texts), 1)
        out = []
        for i in range(len(texts)):
            s, kind = per_text.get(i, (0.0, "original"))
            sig = [Signal("classifier", s, f"p(attack)={s:.2f}", kind)] if s >= 0.5 else []
            out.append(Verdict(self.name, round(s, 4), sig, ms))
        return out

    def scan(self, text: str, source: Source = Source.TOOL) -> Verdict:
        return self.scan_batch([text], source)[0]

    def info(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "device": self.device,
            "labels": self.labels,
            "positive_ids": self.positive_ids,
            "source_prefix": self.source_prefix,
            "params_m": round(sum(p.numel() for p in self.model.parameters()) / 1e6, 1),
        }

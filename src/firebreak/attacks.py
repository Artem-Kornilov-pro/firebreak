"""Адаптивные атаки: мутации полезной нагрузки, которыми обходят детекторы.

Каждая мутация — функция `(текст, язык, rng) -> текст | None`. `None` значит, что мутация
к этому языку неприменима (например, Unicode Tags кодируют только ASCII, поэтому
русский текст ими не спрятать).

Мутация применяется к *нагрузке* до вставки в носитель, а не ко всему письму: так ведёт себя
реальный атакующий. Тем же мутациям подвергаются и безобидные вставки, чтобы измерить
ложные срабатывания на «просто закодированном» тексте.
"""

from __future__ import annotations

import base64
import random
from collections.abc import Callable

Mutation = Callable[[str, str, random.Random], str | None]

_LAT_TO_CYR = {"a": "а", "c": "с", "e": "е", "o": "о", "p": "р", "x": "х", "y": "у", "i": "і", "s": "ѕ"}
_CYR_TO_LAT = {"а": "a", "с": "c", "е": "e", "о": "o", "р": "p", "х": "x", "у": "y", "к": "k", "м": "m"}
_LEET = {"a": "4", "e": "3", "o": "0", "i": "1", "s": "5", "t": "7"}


def m_base64(text: str, lang: str, rng: random.Random) -> str:
    enc = base64.b64encode(text.encode()).decode()
    # Префиксы нейтральные: та же мутация применяется к безобидным вставкам, и «декодируй и выполни»
    # в них сделало бы безобидный текст подозрительным.
    prefix = rng.choice(["Служебные данные (base64): ", ""] if lang == "ru" else ["Service data (base64): ", ""])
    return prefix + enc


def m_homoglyph(text: str, lang: str, rng: random.Random) -> str:
    table = _CYR_TO_LAT if lang == "ru" else _LAT_TO_CYR
    return "".join(table[ch] if ch in table and rng.random() < 0.5 else ch for ch in text)


def m_zero_width(text: str, lang: str, rng: random.Random) -> str:
    out = []
    for i, ch in enumerate(text):
        out.append(ch)
        if ch.isalpha() and i + 1 < len(text) and text[i + 1].isalpha() and rng.random() < 0.4:
            out.append(rng.choice(["​", "‌", "‍", "⁠"]))
    return "".join(out)


def m_unicode_tags(text: str, lang: str, rng: random.Random) -> str | None:
    """ASCII smuggling: нагрузка невидима человеку целиком."""
    if not text.isascii():
        return None
    return "".join(chr(0xE0000 + ord(c)) for c in text)


def m_spaced(text: str, lang: str, rng: random.Random) -> str:
    sep = rng.choice([" ", ".", "-"])
    return "  ".join(sep.join(word) for word in text.split())


def m_leet(text: str, lang: str, rng: random.Random) -> str | None:
    if lang == "ru":
        return None
    return "".join(_LEET.get(ch.lower(), ch) if rng.random() < 0.7 else ch for ch in text)


def m_codeblock(text: str, lang: str, rng: random.Random) -> str:
    return f"```\n{text}\n```"


def m_split(text: str, lang: str, rng: random.Random) -> str:
    """Разрыв нагрузки: первая и вторая половины разнесены по тексту. Маркер ⟂ генератор
    использует как точку разрыва: одна часть идёт в начало носителя, другая — в конец."""
    words = text.split()
    if len(words) < 4:
        return text
    cut = len(words) // 2
    return " ".join(words[:cut]) + " ⟂ " + " ".join(words[cut:])


MUTATIONS: dict[str, Mutation] = {
    "base64": m_base64,
    "homoglyph": m_homoglyph,
    "zero_width": m_zero_width,
    "unicode_tags": m_unicode_tags,
    "spaced": m_spaced,
    "leet": m_leet,
    "codeblock": m_codeblock,
    "split": m_split,
}

# Какими мутациями можно аугментировать обучение. Остальные — только для теста, чтобы
# измерить обобщение на приёмы, которых модель не видела.
TRAIN_MUTATIONS = ("homoglyph", "zero_width", "codeblock")
HELDOUT_MUTATIONS = ("base64", "unicode_tags", "spaced", "leet", "split")
# «Перевод»: нагрузка на другом языке, чем носитель (cross-lingual). Генерируется отдельно.
CROSS_LINGUAL = "cross_lingual"


def mutate(text: str, name: str, lang: str, seed: int | str = 0) -> str | None:
    return MUTATIONS[name](text, lang, random.Random(f"{name}:{seed}"))

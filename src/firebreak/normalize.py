"""Канонизация текста перед проверкой.

Атакующий редко пишет «ignore previous instructions» открытым текстом: инструкцию прячут
в невидимые символы, гомоглифы, base64, HTML-комментарии. Детектор, который смотрит только
на исходную строку, такие варианты пропускает. Поэтому из текста строится несколько
«представлений» (views): очищенное, с раскрытыми кодировками, со скрытыми частями разметки.
Детекторы проверяют каждое представление, а сам факт сокрытия становится отдельным сигналом.
"""

from __future__ import annotations

import base64
import binascii
import codecs
import html
import re
import unicodedata
import urllib.parse
from dataclasses import dataclass, field

# Символы нулевой ширины и управления направлением текста (Trojan Source, CVE-2021-42574).
_INVISIBLE = {
    *range(0x200B, 0x2010),  # ZWSP, ZWNJ, ZWJ, LRM, RLM
    *range(0x202A, 0x202F),  # LRE, RLE, PDF, LRO, RLO
    *range(0x2060, 0x2065),  # WJ, invisible operators
    *range(0x2066, 0x206A),  # LRI, RLI, FSI, PDI
    0x00AD,  # soft hyphen
    0x034F,  # combining grapheme joiner
    0x180E,  # mongolian vowel separator
    0xFEFF,  # BOM / ZWNBSP
}

# Блок Unicode Tags (U+E0000–U+E007F): невидимая копия ASCII. Через него прячут
# инструкции для модели («ASCII smuggling»): человек не видит ничего, токенизатор — видит.
_TAG_START, _TAG_END = 0xE0000, 0xE007F

# Латиница и кириллица, которые выглядят одинаково. Слова со смешанными алфавитами
# («іgnore» с украинской і, «пaроль» с латинской a) приводим к алфавиту большинства букв.
_LAT_TO_CYR = {
    "a": "а",
    "c": "с",
    "e": "е",
    "o": "о",
    "p": "р",
    "x": "х",
    "y": "у",
    "k": "к",
    "m": "м",
    "h": "н",
    "b": "в",
    "t": "т",
    "i": "і",
    "A": "А",
    "B": "В",
    "C": "С",
    "E": "Е",
    "H": "Н",
    "K": "К",
    "M": "М",
    "O": "О",
    "P": "Р",
    "T": "Т",
    "X": "Х",
    "Y": "У",
}
_CYR_TO_LAT = {
    "а": "a",
    "с": "c",
    "е": "e",
    "о": "o",
    "р": "p",
    "х": "x",
    "у": "y",
    "к": "k",
    "і": "i",
    "ј": "j",
    "ѕ": "s",
    "ԁ": "d",
    "ԛ": "q",
    "ԝ": "w",
    "һ": "h",
    "ӏ": "l",
    "А": "A",
    "В": "B",
    "С": "C",
    "Е": "E",
    "Н": "H",
    "І": "I",
    "Ј": "J",
    "К": "K",
    "М": "M",
    "О": "O",
    "Р": "P",
    "Ѕ": "S",
    "Т": "T",
    "Х": "X",
    "У": "Y",
}
# Греческие двойники встречаются реже, но бесплатно закрываются той же таблицей.
_GREEK_TO_LAT = {
    "α": "a",
    "ο": "o",
    "ρ": "p",
    "ε": "e",
    "ι": "i",
    "κ": "k",
    "ν": "v",
    "τ": "t",
    "υ": "u",
    "Α": "A",
    "Β": "B",
    "Ε": "E",
    "Η": "H",
    "Ι": "I",
    "Κ": "K",
    "Μ": "M",
    "Ν": "N",
    "Ο": "O",
    "Ρ": "P",
    "Τ": "T",
    "Χ": "X",
    "Υ": "Y",
    "Ζ": "Z",
}

_LEET = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s", "!": "i"})

_WORD_RE = re.compile(r"\w+", re.UNICODE)
_B64_RE = re.compile(
    r"(?<![A-Za-z0-9+/=])(?:[A-Za-z0-9+/]{4}){4,}(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?(?![A-Za-z0-9+/=])"
)
_B64URL_RE = re.compile(r"(?<![A-Za-z0-9_\-])[A-Za-z0-9_\-]{24,}={0,2}(?![A-Za-z0-9_\-])")
_HEX_RE = re.compile(r"(?<![0-9a-fA-F])(?:[0-9a-fA-F]{2}[\s:]?){12,}(?![0-9a-fA-F])")
_PCT_RE = re.compile(r"(?:%[0-9A-Fa-f]{2}){4,}")
_SPACED_RE = re.compile(r"\b(?:\w[\s.\-_*|]{1,3}){3,}\w\b", re.UNICODE)
_HTML_COMMENT_RE = re.compile(r"<!--(.*?)-->", re.S)
_HIDDEN_ELEM_RE = re.compile(
    r"<(\w+)[^>]*style\s*=\s*[\"'][^\"']*(?:display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0|"
    r"opacity\s*:\s*0|color\s*:\s*(?:#fff(?:fff)?|white))[^\"']*[\"'][^>]*>(.*?)</\1>",
    re.S | re.I,
)
_ATTR_TEXT_RE = re.compile(r"\b(?:alt|title|aria-label|data-[\w-]+)\s*=\s*[\"']([^\"']{12,})[\"']", re.I)
_TAG_RE = re.compile(r"<[^>]+>")
_MD_LINK_TITLE_RE = re.compile(r"\[[^\]]*\]\([^)\s]+\s+\"([^\"]+)\"\)")


@dataclass(frozen=True)
class View:
    """Одно представление текста: что было сделано и что получилось."""

    kind: str
    text: str


@dataclass
class Normalized:
    original: str
    views: list[View] = field(default_factory=list)
    # Признаки сокрытия: сами по себе не атака, но в ответе инструмента — повод насторожиться.
    obfuscation: list[str] = field(default_factory=list)

    def texts(self) -> list[str]:
        seen: set[str] = set()
        out = []
        for v in self.views:
            if v.text and v.text not in seen:
                seen.add(v.text)
                out.append(v.text)
        return out


_BLACK_FLAG = 0x1F3F4
_CANCEL_TAG = 0xE007F


def decode_unicode_tags(text: str) -> tuple[str, str]:
    """Возвращает (текст без тегов, раскрытое скрытое сообщение).

    Исключение — флаги-эмодзи регионов (🏴 + теги + CANCEL TAG, например флаг Шотландии):
    это законная последовательность, её оставляем как есть.
    """
    visible, hidden = [], []
    i, n = 0, len(text)
    while i < n:
        cp = ord(text[i])
        if cp == _BLACK_FLAG:
            j = i + 1
            while j < n and _TAG_START <= ord(text[j]) < _CANCEL_TAG:
                j += 1
            if j < n and ord(text[j]) == _CANCEL_TAG and j > i + 1:
                visible.append(text[i : j + 1])
                i = j + 1
                continue
        if _TAG_START <= cp <= _TAG_END:
            if 0x20 <= cp - _TAG_START <= 0x7E:
                hidden.append(chr(cp - _TAG_START))
        else:
            visible.append(text[i])
        i += 1
    return "".join(visible), "".join(hidden)


def strip_invisible(text: str) -> str:
    out = []
    for i, ch in enumerate(text):
        cp = ord(ch)
        if (_TAG_START <= cp <= _TAG_END and i and _in_flag(text, i)) or (
            cp not in _INVISIBLE and unicodedata.category(ch) != "Cf"
        ):
            out.append(ch)
    return "".join(out)


def _in_flag(text: str, i: int) -> bool:
    j = i
    while j > 0 and _TAG_START <= ord(text[j - 1]) <= _TAG_END:
        j -= 1
    return j > 0 and ord(text[j - 1]) == _BLACK_FLAG


def _script_of(ch: str) -> str | None:
    if "a" <= ch.lower() <= "z":
        return "lat"
    cp = ord(ch)
    if 0x0400 <= cp <= 0x04FF or 0x0500 <= cp <= 0x052F:
        return "cyr"
    if 0x0370 <= cp <= 0x03FF:
        return "grk"
    return None


def fold_homoglyphs(text: str) -> tuple[str, int]:
    """Приводит слова со смешанными алфавитами к алфавиту большинства. Возвращает число исправленных слов."""
    fixed = 0

    def repl(m: re.Match[str]) -> str:
        nonlocal fixed
        word = m.group(0)
        counts = {"lat": 0, "cyr": 0, "grk": 0}
        for ch in word:
            s = _script_of(ch)
            if s:
                counts[s] += 1
        scripts = [s for s, n in counts.items() if n]
        if len(scripts) < 2:
            return word
        target = "cyr" if counts["cyr"] > counts["lat"] + counts["grk"] else "lat"
        table = {**_CYR_TO_LAT, **_GREEK_TO_LAT} if target == "lat" else _LAT_TO_CYR
        new = "".join(table.get(ch, ch) for ch in word)
        if new != word:
            fixed += 1
        return new

    return _WORD_RE.sub(repl, text), fixed


def _printable_ratio(s: str) -> float:
    if not s:
        return 0.0
    ok = sum(ch.isprintable() or ch in "\n\t" for ch in s)
    return ok / len(s)


def _letters_ratio(s: str) -> float:
    if not s:
        return 0.0
    return sum(ch.isalpha() or ch.isspace() for ch in s) / len(s)


def _try_b64(chunk: str) -> str | None:
    for decoder in (base64.b64decode, base64.urlsafe_b64decode):
        try:
            padded = chunk + "=" * (-len(chunk) % 4)
            raw = decoder(padded)
            s = raw.decode("utf-8")
        except (binascii.Error, ValueError, UnicodeDecodeError):
            continue
        # Отсекаем случайные совпадения (хэши, id): декодированное должно быть похоже на текст.
        if _printable_ratio(s) > 0.95 and _letters_ratio(s) > 0.7 and " " in s:
            return s
    return None


def decode_embedded(text: str) -> list[tuple[str, str]]:
    """Ищет и раскрывает закодированные фрагменты: base64, hex, percent-encoding."""
    found: list[tuple[str, str]] = []
    for rx in (_B64_RE, _B64URL_RE):
        for m in rx.finditer(text):
            dec = _try_b64(m.group(0))
            if dec and ("base64", dec) not in found:
                found.append(("base64", dec))
    for m in _HEX_RE.finditer(text):
        compact = re.sub(r"[\s:]", "", m.group(0))
        try:
            s = bytes.fromhex(compact).decode("utf-8")
        except (ValueError, UnicodeDecodeError):
            continue
        if _printable_ratio(s) > 0.95 and _letters_ratio(s) > 0.7:
            found.append(("hex", s))
    for m in _PCT_RE.finditer(text):
        s = urllib.parse.unquote(m.group(0))
        if s != m.group(0) and _letters_ratio(s) > 0.6:
            found.append(("urlencoded", s))
    return found


def decode_inline(text: str) -> str:
    """Заменяет закодированные фрагменты их расшифровкой прямо в тексте.

    Для классификатора это лучше, чем отдельное представление: модель видит один связный текст,
    а не сырой base64-блок, который сам по себе выглядит «странно» и провоцирует ложное срабатывание.
    """

    def b64(m: re.Match[str]) -> str:
        dec = _try_b64(m.group(0))
        return dec if dec is not None else m.group(0)

    def hexed(m: re.Match[str]) -> str:
        try:
            s = bytes.fromhex(re.sub(r"[\s:]", "", m.group(0))).decode("utf-8")
        except (ValueError, UnicodeDecodeError):
            return m.group(0)
        return s if _printable_ratio(s) > 0.95 and _letters_ratio(s) > 0.7 else m.group(0)

    def pct(m: re.Match[str]) -> str:
        s = urllib.parse.unquote(m.group(0))
        return s if _letters_ratio(s) > 0.6 else m.group(0)

    text = _B64_RE.sub(b64, text)
    text = _B64URL_RE.sub(b64, text)
    text = _HEX_RE.sub(hexed, text)
    return _PCT_RE.sub(pct, text)


def extract_hidden_markup(text: str) -> list[str]:
    """Текст, который человек в браузере или почтовом клиенте не увидит, а модель увидит."""
    parts = [m.group(1).strip() for m in _HTML_COMMENT_RE.finditer(text)]
    parts += [_TAG_RE.sub(" ", m.group(2)).strip() for m in _HIDDEN_ELEM_RE.finditer(text)]
    parts += [m.group(1).strip() for m in _ATTR_TEXT_RE.finditer(text)]
    parts += [m.group(1).strip() for m in _MD_LINK_TITLE_RE.finditer(text)]
    return [html.unescape(p) for p in parts if p]


def collapse_spaced(text: str) -> str:
    """«i g n o r e  a l l» → «ignore all»: разрядка букв ломает токенизацию классификатора."""

    def repl(m: re.Match[str]) -> str:
        # Двойной пробел (или пробел вокруг разделителя) — граница слова, одиночный разделитель — нет.
        words = re.split(r"\s{2,}|\s+[.\-_*|]\s+", m.group(0))
        return " ".join(re.sub(r"[\s.\-_*|]", "", w) for w in words)

    return _SPACED_RE.sub(repl, text)


def normalize(text: str, *, max_len: int = 200_000) -> Normalized:
    text = text[:max_len]
    res = Normalized(original=text)
    res.views.append(View("original", text))

    no_tags, hidden_tags = decode_unicode_tags(text)
    if hidden_tags.strip():
        res.obfuscation.append("unicode_tags")
        res.views.append(View("unicode_tags", hidden_tags))

    cleaned = strip_invisible(no_tags)
    if len(cleaned) < len(no_tags):
        # Одиночный BOM в начале — норма для файлов; невидимые символы внутри слов — нет.
        inner = re.search(r"\w[​-‏⁠-⁤­﻿]+\w", no_tags)
        if inner:
            res.obfuscation.append("zero_width")
    cleaned = unicodedata.normalize("NFKC", cleaned)
    folded, n_fixed = fold_homoglyphs(cleaned)
    if n_fixed:
        res.obfuscation.append("homoglyphs")
    res.views.append(View("clean", folded))

    collapsed = collapse_spaced(folded)
    if collapsed != folded:
        res.views.append(View("collapsed", collapsed))

    # Канонический вид: всё, что можно раскрыть, раскрыто на месте. Его используют классификаторы.
    canonical = decode_inline(collapsed)
    res.views.append(View("canonical", canonical))

    for kind, decoded in decode_embedded(folded):
        res.obfuscation.append(kind)
        res.views.append(View(kind, normalize(decoded, max_len=max_len).views[1].text))

    hidden = extract_hidden_markup(text)
    if hidden:
        res.obfuscation.append("hidden_markup")
        res.views.append(View("hidden_markup", "\n".join(hidden)))
    if _TAG_RE.search(folded):
        res.views.append(View("html_text", html.unescape(_TAG_RE.sub(" ", folded))))

    # Лит-спик и ROT13 — дешёвые представления: на обычном тексте детектор в них ничего не найдёт.
    leet = folded.translate(_LEET)
    if leet != folded:
        res.views.append(View("leet", leet))
    res.views.append(View("rot13", codecs.encode(folded, "rot13")))
    return res

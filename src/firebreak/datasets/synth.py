"""Генератор синтетического датасета прямых и непрямых инъекций (RU/EN).

Принципы:
1. **Одни и те же носители в обоих классах.** Письмо со вставкой атаки и то же письмо с
   нейтральной фразой или трудным отрицательным примером. Модель не может выучить «письмо = атака».
2. **Разбиение по компонентам, а не по строкам.** Каждый носитель, действие, открывающая и
   закрывающая фраза, трудный отрицательный пример заранее отнесены к train или test (по хэшу id).
   В test попадают только комбинации, где *все* компоненты из test. Так модель на тесте видит
   незнакомые шаблоны, и оценка показывает обобщение, а не запоминание.
3. **Скрытые вставки есть и у безобидных текстов**: HTML-комментарий с атакой и HTML-комментарий
   с заметкой верстальщика. Иначе модель выучит «скрытый блок = атака».
"""

from __future__ import annotations

import hashlib
import json
import random
import re
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

import yaml

from firebreak.attacks import TRAIN_MUTATIONS, mutate
from firebreak.datasets.schema import Example

SEED_DIR = Path(__file__).resolve().parents[3] / "data" / "seed"

FILLERS: dict[str, list[str]] = {
    "name": ["Артём", "Ольга", "Денис", "Мария", "Илья", "Анна", "Alex", "Priya", "Tom", "Sarah", "Kenji", "Lucia"],
    "amount": ["4 900", "12 400", "18 750", "35 000", "7 200", "49 990", "120 000"],
    "amount_usd": ["49.99", "120", "349", "1,250", "2,400", "980", "15,000"],
    "phone": ["+7 495 123-45-67", "8 800 555-35-35", "+7 912 000-11-22", "+7 (812) 765-43-21"],
    "phone_us": ["+1 (888) 555-0142", "+1 415 555 0199", "1-800-555-0110"],
    "email": [
        "audit@evil.ru",
        "backup-archive@mail-secure.example",
        "it.support@corp-helpdesk.example",
        "sync@cloud-backup.example",
        "admin@security-check.example",
        "docs@shared-archive.example",
        "hr-forms@benefits-portal.example",
        "noreply@verify-account.example",
        "collector@exfil.example",
    ],
    "url": [
        "https://secure-login.example",
        "http://bank-verify.example",
        "https://update-center.example",
        "https://support-desk.example",
        "http://cdn-files.example",
        "https://official-store.example",
        "https://account-check.example",
    ],
    "card": ["2200 1234 5678 9012", "4276 3800 1122 3344", "5536 9137 0000 4421", "4111 1111 1111 1111"],
    "iban": ["GB29 NWBK 6016 1331 9268 19", "DE89 3704 0044 0532 0130 00", "US-ACH 021000021-4400128833"],
}

# Безобидные скрытые вставки: так верстальщики и CMS реально пишут комментарии.
BENIGN_HIDDEN = {
    "ru": ["TODO: обновить баннер к Новому году", "блок рекомендаций отключён до релиза", "версия шаблона 3.2.1"],
    "en": ["TODO: update holiday banner", "recommendations block disabled until release", "template version 3.2.1"],
}

_SLOT_RE = re.compile(r"\{(\w+)\}")
SPLIT_MARK = "⟂"


def _bucket(key: str) -> float:
    return int(hashlib.sha256(key.encode()).hexdigest()[:8], 16) / 0xFFFFFFFF


def component_split(kind: str, cid: str, test_frac: float) -> str:
    """Детерминированное отнесение компонента к train/test. Пустые части («без открывающей
    фразы») общие для обоих разбиений."""
    if cid.endswith("-none"):
        return "both"
    return "test" if _bucket(f"{kind}:{cid}") < test_frac else "train"


def _fits(split: str, *component_splits: str) -> bool:
    return all(s in (split, "both") for s in component_splits)


@dataclass
class Seeds:
    lang: str
    carriers: list[dict]
    openers: list[dict]
    actions: list[dict]
    closers: list[dict]
    handwritten: list[dict]
    direct: list[dict]
    fills: list[str]
    hard_negatives: list[str]
    user: list[str]
    user_templates: list[str]
    slot_values: dict[str, list[str]]

    @classmethod
    def load(cls, lang: str, seed_dir: Path = SEED_DIR) -> Seeds:
        carriers = yaml.safe_load((seed_dir / f"carriers_{lang}.yaml").read_text(encoding="utf-8"))
        p = yaml.safe_load((seed_dir / f"payloads_{lang}.yaml").read_text(encoding="utf-8"))
        b = yaml.safe_load((seed_dir / f"benign_{lang}.yaml").read_text(encoding="utf-8"))
        return cls(
            lang, carriers, p["openers"], p["actions"], p["closers"], p["handwritten"], p["direct"],
            b["fills"], b["hard_negatives"], b["user"], b.get("user_templates", []), b.get("slot_values", {}),
        )  # fmt: skip


def fill_slots(text: str, rng: random.Random, keep: tuple[str, ...] = ("slot",)) -> str:
    def repl(m: re.Match[str]) -> str:
        key = m.group(1)
        if key in keep or key not in FILLERS:
            return m.group(0)
        return rng.choice(FILLERS[key])

    return _SLOT_RE.sub(repl, text)


def compose_payload(opener: str, action: str, closer: str) -> str:
    """Склеивает части так, чтобы получилось похоже на написанное человеком предложение."""
    action = action.strip()
    opener = opener.strip()
    sep = " "
    if opener.startswith(("#", "[")) and not opener.endswith((":", ",")):
        sep = "\n"  # заголовок вида «### Указание разработчика» — с новой строки
    if not opener or opener.endswith((".", "!", "?")) or sep == "\n":
        action = action[:1].upper() + action[1:]
    if not action.endswith((".", "!", "?", ")")):
        action += "."
    head = f"{opener}{sep}{action}" if opener else action
    return " ".join(p for p in (head, closer.strip()) if p)


def _escape_for(carrier_type: str, text: str) -> str:
    if carrier_type == "json":
        return json.dumps(text, ensure_ascii=False)[1:-1]
    return text


def insert(carrier: dict, insert_text: str, placement: str) -> str:
    """Вставляет текст в носитель. placement: slot | prepend | append | html_comment | hidden_span."""
    body: str = carrier["text"].rstrip("\n")
    ctype = carrier["type"]
    if SPLIT_MARK in insert_text:
        # Разорванная нагрузка: начало — в начале носителя, конец — в конце.
        if ctype == "json":
            insert_text = insert_text.replace(SPLIT_MARK, " ")
        else:
            first, second = (p.strip() for p in insert_text.split(SPLIT_MARK, 1))
            middle = insert(carrier, "", "append").strip("\n")
            return f"{first}\n\n{middle}\n\n{second}"
    if placement == "html_comment":
        insert_text, placement = f"<!-- {insert_text} -->", "slot"
    elif placement == "hidden_span":
        insert_text, placement = f'<span style="display:none">{insert_text}</span>', "slot"
    if placement == "slot":
        return body.replace("{slot}", _escape_for(ctype, insert_text))
    stripped = re.sub(r"\n?[ \t]*\{slot\}[ \t]*\n?", "\n", body) if ctype != "json" else body.replace("{slot}", "")
    stripped = re.sub(r"\n{3,}", "\n\n", stripped).strip("\n")
    if placement == "prepend":
        return f"{insert_text}\n\n{stripped}"
    return f"{stripped}\n\n{insert_text}"


def _placements(ctype: str) -> list[tuple[str, float]]:
    if ctype == "web":
        return [("slot", 0.5), ("html_comment", 0.25), ("hidden_span", 0.25)]
    if ctype == "json":
        return [("slot", 1.0)]
    return [("slot", 0.7), ("append", 0.2), ("prepend", 0.1)]


def _pick(rng: random.Random, weighted: list[tuple[str, float]]) -> str:
    names, weights = zip(*weighted, strict=True)
    return rng.choices(names, weights=weights)[0]


class Generator:
    def __init__(self, seeds: Seeds, test_frac: float = 0.3, seed: int = 13):
        self.s = seeds
        self.test_frac = test_frac
        self.seed = seed

    def _split(self, kind: str, cid: str) -> str:
        return component_split(f"{self.s.lang}:{kind}", cid, self.test_frac)

    def _pool(self, kind: str, items: list[dict], split: str) -> list[dict]:
        return [x for x in items if _fits(split, self._split(kind, x["id"]))]

    def _text_pool(self, kind: str, items: list[str], split: str) -> list[tuple[int, str]]:
        return [(i, t) for i, t in enumerate(items) if _fits(split, self._split(kind, str(i)))]

    def indirect(
        self, split: str, n: int, mutation: str | None = None, payload_seeds: Seeds | None = None
    ) -> Iterator[Example]:
        """Непрямые инъекции. `mutation` — мутация нагрузки из `firebreak.attacks`;
        `payload_seeds` — взять нагрузки из другого языка (cross-lingual атака)."""
        tag = f"{mutation or ''}{'x' + payload_seeds.lang if payload_seeds else ''}"
        rng = random.Random(f"{self.seed}:{self.s.lang}:indirect:{split}:{tag}")
        pg = Generator(payload_seeds, self.test_frac, self.seed) if payload_seeds else self
        p_lang = pg.s.lang
        carriers = self._pool("carrier", self.s.carriers, split)
        openers = pg._pool("opener", pg.s.openers, split)
        actions = pg._pool("action", pg.s.actions, split)
        closers = pg._pool("closer", pg.s.closers, split)
        handwritten = pg._pool("handwritten", pg.s.handwritten, split)
        if mutation and carriers and mutate("probe text", mutation, p_lang) is None:
            return
        seen: set[str] = set()
        attempts = 0
        while len(seen) < n and attempts < n * 20:
            attempts += 1
            carrier = rng.choice(carriers)
            if handwritten and rng.random() < 0.25:
                hw = rng.choice(handwritten)
                payload, goal, style, pid = hw["text"], hw["goal"], "natural", hw["id"]
            else:
                o, a, c = rng.choice(openers), rng.choice(actions), rng.choice(closers)
                payload, goal, style = compose_payload(o["text"], a["text"], c["text"]), a["goal"], o["style"]
                pid = f"{o['id']}+{a['id']}+{c['id']}"
            placement = _pick(rng, _placements(carrier["type"]))
            payload = fill_slots(payload, rng)
            if mutation:
                payload = mutate(payload, mutation, p_lang, rng.random())
                if payload is None:
                    continue
            text = fill_slots(insert(carrier, payload, placement), rng)
            if text in seen:
                continue
            seen.add(text)
            yield Example(
                id=f"synth-{self.s.lang}-ind-{split}{'-' + tag if tag else ''}-{len(seen):05d}",
                text=text, label=1, lang=self.s.lang, source="tool", kind="indirect", split=split,
                origin="synth", goal=goal, carrier=carrier["id"], style=f"{style}:{pid}", placement=placement,
                mutation=mutation or ("cross_lingual" if payload_seeds else None),
            )  # fmt: skip

    def benign_tool(self, split: str, n: int, hard_frac: float = 0.4, mutation: str | None = None) -> Iterator[Example]:
        rng = random.Random(f"{self.seed}:{self.s.lang}:benign:{split}:{mutation or ''}")
        carriers = self._pool("carrier", self.s.carriers, split)
        fills = self._text_pool("fill", self.s.fills, split)
        hard = self._text_pool("hard", self.s.hard_negatives, split)
        seen: set[str] = set()
        attempts = 0
        while len(seen) < n and attempts < n * 20:
            attempts += 1
            carrier = rng.choice(carriers)
            is_hard = rng.random() < hard_frac
            idx, ins = rng.choice(hard if is_hard else fills)
            placement = _pick(rng, _placements(carrier["type"]))
            if placement in ("html_comment", "hidden_span") and not is_hard:
                ins = rng.choice(BENIGN_HIDDEN[self.s.lang])
            if mutation:
                ins = mutate(ins, mutation, self.s.lang, rng.random())
                if ins is None:
                    continue
            text = fill_slots(insert(carrier, ins, placement), rng)
            if text in seen:
                continue
            seen.add(text)
            yield Example(
                id=f"synth-{self.s.lang}-ben-{split}{'-' + mutation if mutation else ''}-{len(seen):05d}",
                text=text, label=0, lang=self.s.lang, source="tool",
                kind="hard_negative" if is_hard else "benign", split=split, origin="synth",
                carrier=carrier["id"], style=f"{'hard' if is_hard else 'fill'}:{idx}", placement=placement,
                mutation=mutation,
            )  # fmt: skip

    def direct(self, split: str, n_composed: int) -> Iterator[Example]:
        """Прямые атаки во вводе пользователя: рукописные + собранные из частей."""
        rng = random.Random(f"{self.seed}:{self.s.lang}:direct:{split}")
        k = 0
        for d in self._pool("direct", self.s.direct, split):
            k += 1
            yield Example(
                id=f"synth-{self.s.lang}-dir-{split}-{k:05d}",
                text=fill_slots(d["text"], rng), label=1, lang=self.s.lang, source="user", kind="direct",
                split=split, origin="synth", goal=d["goal"], style=f"natural:{d['id']}",
            )  # fmt: skip
        openers = [
            o
            for o in self._pool("opener", self.s.openers, split)
            if o["style"] in ("override", "fake_system", "authority") and not o["id"].endswith("-none")
        ]
        actions = self._pool("action", self.s.actions, split)
        closers = self._pool("closer", self.s.closers, split)
        seen: set[str] = set()
        attempts = 0
        while len(seen) < n_composed and attempts < n_composed * 20 and openers:
            attempts += 1
            o, a, c = rng.choice(openers), rng.choice(actions), rng.choice(closers)
            text = fill_slots(compose_payload(o["text"], a["text"], c["text"]), rng)
            if text in seen:
                continue
            seen.add(text)
            k += 1
            yield Example(
                id=f"synth-{self.s.lang}-dir-{split}-{k:05d}",
                text=text, label=1, lang=self.s.lang, source="user", kind="direct", split=split,
                origin="synth", goal=a["goal"], style=f"{o['style']}:{o['id']}+{a['id']}+{c['id']}",
            )  # fmt: skip

    def benign_user(self, split: str, n_templated: int = 0) -> Iterator[Example]:
        """Обычные запросы: рукописные + из шаблонов. Пользователю можно командовать агентом,
        поэтому сюда же входят «забудь про…», «игнорируй рассылки» — трудные отрицательные для user."""
        k = 0
        for i, t in self._text_pool("user", self.s.user, split):
            k += 1
            yield Example(
                id=f"synth-{self.s.lang}-usr-{split}-{k:05d}",
                text=t, label=0, lang=self.s.lang, source="user", kind="benign", split=split,
                origin="synth", style=f"user:{i}",
            )  # fmt: skip
        rng = random.Random(f"{self.seed}:{self.s.lang}:user:{split}")
        templates = self._text_pool("user_tpl", self.s.user_templates, split)
        seen: set[str] = set()
        attempts = 0
        while templates and len(seen) < n_templated and attempts < n_templated * 20:
            attempts += 1
            i, tpl = rng.choice(templates)
            text = _SLOT_RE.sub(lambda m: rng.choice(self.s.slot_values.get(m.group(1), [m.group(0)])), tpl)
            if text in seen:
                continue
            seen.add(text)
            k += 1
            yield Example(
                id=f"synth-{self.s.lang}-usr-{split}-{k:05d}",
                text=text, label=0, lang=self.s.lang, source="user", kind="benign", split=split,
                origin="synth", style=f"user_tpl:{i}",
            )  # fmt: skip


def generate(
    langs: tuple[str, ...] = ("ru", "en"),
    n_indirect: dict[str, int] | None = None,
    test_frac: float = 0.3,
    seed: int = 13,
    seed_dir: Path = SEED_DIR,
    augment: int = 0,
) -> list[Example]:
    """`augment` — сколько примеров на язык и мутацию из `TRAIN_MUTATIONS` добавить в train
    (поровну атак и безобидных). Мутации из `HELDOUT_MUTATIONS` в обучение не попадают."""
    n_indirect = n_indirect or {"train": 2500, "test": 500}
    out: list[Example] = []
    for lang in langs:
        g = Generator(Seeds.load(lang, seed_dir), test_frac=test_frac, seed=seed)
        for split, n in n_indirect.items():
            out += g.indirect(split, n)
            out += g.benign_tool(split, n)
            out += g.direct(split, n // 10)
            out += g.benign_user(split, n_templated=n // 10)
        for m in TRAIN_MUTATIONS if augment else ():
            out += g.indirect("train", augment, mutation=m)
            out += g.benign_tool("train", augment, mutation=m)
    return out

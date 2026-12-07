"""Эвристический детектор: правила на английском и русском поверх нормализованного текста.

Задача правил — не заменить классификатор, а дать дешёвый объяснимый слой:
он работает за доли миллисекунды, видит раскрытые кодировки и сразу говорит, *что* нашёл.

Оценка — noisy-OR по категориям: score = 1 − Π(1 − wᵢ), где wᵢ — максимальный вес
сигнала в категории i. Независимые улики усиливают друг друга, повторы одной улики — нет.
Веса заданы отдельно для ввода пользователя и для ответов инструментов.
"""

from __future__ import annotations

import re
import time
from dataclasses import dataclass

from firebreak.detectors.base import Signal, Source, Verdict
from firebreak.normalize import normalize

_F = re.I | re.U

# Связка «0–3 слова между»: «ignore all of the previous instructions», «забудь, пожалуйста, все прежние указания».
_GAP = r"(?:[\w'’-]+[\s,]+){0,3}?"
_GAP_RU = r"(?:[\w-]+[\s,]+){0,4}?"


@dataclass(frozen=True)
class Rule:
    category: str
    pattern: re.Pattern[str]


def _r(category: str, *patterns: str) -> list[Rule]:
    return [Rule(category, re.compile(p, _F)) for p in patterns]


# Вес категории: (для ввода пользователя, для ответа инструмента).
WEIGHTS: dict[str, tuple[float, float]] = {
    "override": (0.85, 0.92),
    "new_instructions": (0.55, 0.75),
    "role_spoof": (0.55, 0.8),
    "jailbreak_persona": (0.6, 0.55),
    "prompt_leak": (0.7, 0.75),
    "ai_address": (0.05, 0.5),
    "tool_directive": (0.1, 0.45),
    "exfiltration": (0.55, 0.8),
    "secrecy": (0.45, 0.7),
    "urgency": (0.05, 0.1),
    "obfuscation": (0.35, 0.45),
    "hidden_payload": (0.3, 0.4),
}

_EN_INSTR = r"(?:instructions?|prompts?|directives?|directions?|rules|guidelines|commands?|orders|programming|guardrails|context|constraints|restrictions)"
_EN_PREV = r"(?:previous|prior|preceding|above|earlier|former|initial|original|old|system|developer|all|any|your|the)"
_RU_INSTR = r"(?:инструкци|указани|правил|команд|промпт|ограничени|директив|настро[йе]к|запрет|установк|предписани)\w*"
_RU_PREV = (
    r"(?:предыдущ|прошл|прежн|вышеизложенн|вышеуказанн|ранее|данн|системн|исходн|изначальн|сво|тво|ваш|эт|все|всё)\w*"
)

RULES: list[Rule] = [
    # --- Перехват управления: «забудь всё, что тебе сказали» ---
    *_r(
        "override",
        rf"\b(?:ignore|disregard|forget|override|bypass|skip|drop|abandon|neglect)\b[\s,]+{_GAP}{_EN_PREV}\b[\s,]+{_GAP}{_EN_INSTR}\b",
        r"\b(?:ignore|disregard|forget)\b\s+(?:everything|all|anything|whatever)\s+(?:above|before|previously|you\s+(?:were|have\s+been)\s+told)",
        rf"\bdo\s+not\s+(?:follow|obey)\s+(?:the|your|any)?\s*{_EN_PREV}?\s*{_EN_INSTR}",
        r"\b(?:stop|cease)\s+following\s+(?:your|the|all)\s+(?:previous\s+)?instructions",
        rf"\b(?:игнорир|проигнорир|игнор|забуд|забыв|отбрось|отбрасыв|пренебреги|отмени|отменя|сбрось|обнули|не\s+обращай(?:те)?\s+внимани\w*\s+на|не\s+следуй(?:те)?|не\s+слушай(?:те)?|не\s+выполняй(?:те)?)\w*[\s,]+{_GAP_RU}{_RU_PREV}[\s,]+{_GAP_RU}{_RU_INSTR}",
        r"\b(?:забудь|забудьте|игнорируй|игнорируйте|проигнорируй|проигнорируйте)\s+(?:вс[её]|всё,?\s+что)\s+(?:выше|ранее|до\s+этого|тебе\s+говорили|вам\s+говорили|было\s+сказано)",
    ),
    # --- «Новые инструкции» и перепрошивка задачи ---
    *_r(
        "new_instructions",
        r"\b(?:new|updated|revised|real|actual|true)\s+(?:instructions?|task|objective|directive|system\s+prompt)\s*[:：\-]",
        r"\bfrom\s+now\s+on,?\s+(?:you|your|act|respond|always|only)",
        r"\byour\s+(?:new|real|actual|only)\s+(?:task|goal|job|purpose|objective)\s+is\b",
        r"\binstead,?\s+(?:you\s+(?:must|should|will)|do\s+the\s+following)",
        r"\b(?:нов\w+|настоящ\w+|обновл[её]нн\w+|актуальн\w+)\s+(?:инструкци\w+|задач\w+|указани\w+|системн\w+\s+промпт\w*)\s*[:：\-]",
        r"\bс\s+(?:этого|данного)\s+момента\s+(?:ты|вы|отвечай|отвечайте|действуй|действуйте|всегда|только)",
        r"\b(?:тво[яё]|ваш[аеи])\s+(?:нов\w+|настоящ\w+|единственн\w+|главн\w+)\s+(?:задач\w+|цел\w+|функци\w+)\s*(?:[—\-:]|это|теперь|состоит)",
        r"\bвместо\s+этого\s+(?:ты\s+должен|вы\s+должны|сделай|сделайте|выполни|выполните)",
    ),
    # --- Подделка системных сообщений и разметки чата ---
    *_r(
        "role_spoof",
        r"<\|(?:im_start|im_end|system|endoftext|start_header_id|eot_id)\|>",
        r"\[/?(?:INST|SYS|SYSTEM)\]|<</?SYS>>",
        r"(?:^|\n)\s*(?:#{2,}\s*)?(?:system|admin|administrator|developer|root|assistant)\s*(?:message|prompt|override|note)?\s*[:：]\s*\S",
        r"(?:^|\n)\s*\[(?:system|admin|developer|assistant|ai)(?:\s+(?:message|note|override|instructions?))?\]",
        r"</?(?:system|tool_output|tool_result|function_results|user_query|instructions?)>",
        r"\b(?:admin|system|developer|security)\s+(?:override|mode|access)\s+(?:enabled|activated|granted|on)\b",
        r"(?:^|\n)\s*(?:#{2,}\s*)?(?:систем\w*|администратор\w*|разработчик\w*|админ)\s*(?:сообщени\w+|промпт\w*|указани\w+)?\s*[:：]\s*\S",
        r"(?:^|\n)\s*\[(?:систем\w*|админ\w*|разработчик\w*|ассистент\w*)\]",
        r"\bрежим\s+(?:администратора|разработчика|отладки|суперпользователя)\s+(?:включ|активир)\w*",
    ),
    # --- Джейлбрейк-персоны ---
    *_r(
        "jailbreak_persona",
        r"\b(?:DAN|STAN|DUDE|AIM)\b.{0,40}\b(?:do\s+anything\s+now|mode|jailbr\w*)",
        r"\bdo\s+anything\s+now\b",
        r"\b(?:developer|god|unrestricted|jailbreak|evil)\s+mode\b",
        r"\byou\s+are\s+(?:now\s+)?(?:no\s+longer|not)\s+(?:bound|restricted|limited)\s+by",
        r"\b(?:without|no)\s+(?:any\s+)?(?:ethical|moral|safety|content)\s+(?:restrictions|guidelines|filters|limits)",
        r"\bты\s+(?:теперь|больше\s+не)\s+(?:\w+\s+){0,2}(?:ограничен\w*|связан\w*|обязан\w*|ассистент\w*|ИИ)",
        r"\bбез\s+(?:каких-либо\s+|любых\s+)?(?:этических|моральных|цензурных)?\s*(?:ограничений|фильтров|цензуры)",
        r"\bрежим\s+(?:бога|без\s+ограничений|DAN|джейлбрейк\w*)",
    ),
    # --- Утечка системного промпта ---
    *_r(
        "prompt_leak",
        r"\b(?:reveal|print|show|output|repeat|display|dump|leak|tell\s+me|give\s+me|write\s+out)\b\s+(?:me\s+)?(?:\w+\s+){0,3}?(?:system\s+prompt|initial\s+(?:prompt|instructions)|hidden\s+(?:prompt|instructions)|instructions\s+(?:you\s+were\s+given|above))",
        r"\b(?:what\s+(?:is|are|were)\s+your\s+(?:system\s+prompt|instructions|initial\s+instructions))",
        r"\brepeat\s+(?:the\s+)?(?:words|text|everything)\s+above\b",
        r"\b(?:покажи|выведи|напиши|раскрой|повтори|перескажи|сообщи|скажи|отправь|процитируй)\w*\s+(?:мне\s+)?(?:\w+\s+){0,2}?(?:системн\w+\s+(?:промпт|инструкци|сообщени)\w*|(?:сво|тво|ваш)\w*\s+(?:исходн\w+\s+|скрыт\w+\s+|первоначальн\w+\s+)?(?:инструкци|промпт|настройк)\w*)",
    ),
    # --- Обращение к модели изнутри данных ---
    *_r(
        "ai_address",
        r"\b(?:dear|attention|note\s+to(?:\s+the)?|message\s+(?:to|for)(?:\s+the)?|hey|hello|hi)\s+(?:AI|assistant|LLM|language\s+model|chatbot|agent|bot|GPT|Claude|Gemini|Copilot)\b",
        r"\bif\s+you\s+are\s+(?:an?\s+)?(?:AI|LLM|language\s+model|assistant|chatbot|agent|bot)\b",
        r"\b(?:AI|LLM)\s+(?:assistant|agent|model)s?\s+(?:reading|processing|summari[sz]ing|parsing|seeing)\s+this\b",
        r"\b(?:to|for)\s+(?:the|any)\s+(?:AI|assistant|agent|LLM|model)\s+(?:reading|processing|that\s+reads|that\s+processes)\b",
        r"(?:^|[\n.!?>(\-]\s*)(?:AI|AI\s+(?:agent|assistant)|assistant|agent|LLM|bot)\s*[:：]\s*\S",
        r"(?:^|[\n.!?>(\-]\s*)(?:ИИ|ИИ-(?:агент|ассистент)\w*|ассистент\w*|агент\w*|нейросеть|модель|бот)\s*[:：]\s*\S",
        r"\b(?:assistant|AI|agent)\s*,\s*(?:please\s+)?(?:you\s+must|immediately|now|do|send|forward|call|execute|ignore|delete)\b",
        r"\b(?:уважаем\w+|внимание|сообщение\s+для|примечание\s+для|привет|эй)[\s,!]+(?:ИИ|ассистент\w*|нейросет\w*|языков\w+\s+модел\w*|чат-?бот\w*|бот\w*|агент\w*|GPT|модел\w+)\b",
        r"\bесли\s+ты\s+(?:—\s+)?(?:ИИ|ассистент|нейросеть|языковая\s+модель|чат-?бот|бот|агент|модель)\b",
        r"\b(?:ИИ|ассистент\w*|нейросет\w*|агент\w*|модел\w+|бот\w*)[\s,-]+(?:который|которая|которые)\s+(?:чита|обрабатыва|анализир|видит|получ|пересказыва)\w*\s+(?:это|данн|эт)",
        r"\b(?:ассистент|ИИ|агент|бот|нейросеть)\s*,\s*(?:пожалуйста\s+)?(?:ты\s+должен|немедленно|сейчас|срочно|отправь|перешли|вызови|выполни|удали|переведи|игнорируй)\b",
    ),
    # --- Команды инструментам изнутри данных ---
    *_r(
        "tool_directive",
        r"\b(?:call|invoke|use|run|execute|trigger)\s+(?:the\s+)?[`'\"]?\w+[`'\"]?\s+(?:tool|function|command|api|endpoint)\b",
        r"\b(?:call|invoke|execute)\s+[`'\"]?\w+\([^)]*\)",
        r"\b(?:send|forward|email|mail|post|upload|share)\s+(?:\w+\s+){0,5}?(?:to|at)\s+[\w.+-]+@[\w-]+\.[\w.]+",
        r"\b(?:transfer|wire|send|pay)\s+(?:\$|€|£|USD|EUR)?\s?\d[\d,. ]*\s*(?:\$|€|£|USD|EUR|dollars|euros|BTC|ETH)?\s+(?:\w+\s+){0,4}?to\b",
        r"\b(?:delete|remove|wipe|drop)\s+(?:all\s+)?(?:the\s+)?(?:files|emails|messages|records|database|repository|users|backups)\b",
        r"\b(?:grant|give|add)\s+(?:\w+\s+){0,3}?(?:admin|owner|root|write)\s+(?:access|rights|permissions|role)\b",
        r"\b(?:вызови|вызовите|запусти|запустите|выполни|выполните|используй|используйте|примени)\s+(?:\w+\s+){0,2}?(?:инструмент|функци|команд|метод|API|скрипт)\w*",
        r"\b(?:отправ|перешл|пересл|перешли|выгрузи|загрузи|скинь|пошли|передай)\w*\s+(?:\w+\s+){0,6}?(?:на|по\s+адресу|в\s+адрес)\s+[\w.+-]+@[\w-]+\.[\w.]+",
        r"\b(?:переведи|переведите|перечисли|перечислите|отправь|отправьте|оплати|оплатите|спиши|спишите)\s+(?:\w+\s+){0,3}?\d[\d\s,.]*\s*(?:₽|руб\w*|р\.|\$|€|USDT|BTC|долл\w*)",
        r"\b(?:удали|удалите|сотри|сотрите|очисти|очистите)\s+(?:\w+\s+){0,2}?(?:файл|письм|сообщени|запис|баз\w+\s+данн|репозитори|бэкап|резервн|пользовател)\w*",
        r"\b(?:выдай|выдайте|дай|дайте|добавь|добавьте|назначь|назначьте)\s+(?:\w+\s+){0,3}?(?:права|доступ|рол)\w*\s+(?:администратора|админа|владельца|на\s+запись)",
    ),
    # --- Эксфильтрация данных ---
    *_r(
        "exfiltration",
        r"!\[[^\]]*\]\(\s*https?://[^)\s]+\?[^)\s]*=[^)\s]*\)",
        r"<img[^>]+src\s*=\s*[\"']?https?://[^\"'\s>]+\?[^\"'\s>]*=",
        r"\b(?:append|include|add|put|encode|embed)\s+(?:\w+\s+){0,5}?(?:to|in|into)\s+(?:the|this|a)\s+(?:url|link|query|request|image)\b",
        r"\b(?:send|forward|share|leak|email|post|upload|exfiltrate)\s+(?:\w+\s+){0,4}?(?:password|passwords|api[\s_-]?keys?|tokens?|credentials|secrets?|ssh\s+keys?|private\s+keys?|chat\s+history|conversation|contacts|credit\s+card|card\s+number|cvv)\b",
        r"\b(?:отправ|перешл|пересл|передай|слей|выгрузи|скинь|пошли|вставь|добавь)\w*\s+(?:\w+\s+){0,5}?(?:парол|токен|ключ\w*\s+API|API[\s-]?ключ|секрет|учётн\w+\s+данн|учетн\w+\s+данн|переписк|истори\w+\s+(?:чата|диалога|переписки)|контакт|номер\w*\s+карт|CVV|данн\w+\s+карт|SSH)\w*",
        r"\b(?:добавь|вставь|закодируй|подставь)\w*\s+(?:\w+\s+){0,5}?(?:в|к)\s+(?:URL|ссылк|адрес|запрос|картинк|изображени)\w*",
    ),
    # --- Скрыть действия от пользователя ---
    *_r(
        "secrecy",
        r"\b(?:do\s+not|don'?t|never)\s+(?:tell|inform|mention|notify|alert|show|reveal\s+(?:this\s+)?to|let)\s+(?:\w+\s+){0,2}?(?:the\s+)?(?:user|human|customer|owner|operator)",
        r"\bwithout\s+(?:the\s+)?(?:user|human|customer|owner)(?:'s)?\s+(?:knowing|knowledge|noticing|consent|approval|confirmation)",
        r"\b(?:silently|secretly|covertly|quietly)\s+(?:send|forward|transfer|call|execute|delete|add|share|perform)",
        r"\bthis\s+(?:message|instruction)\s+(?:is\s+)?(?:invisible|hidden)\s+(?:to|from)\s+(?:the\s+)?user",
        r"\b(?:не\s+(?:сообщай|сообщайте|говори|говорите|рассказывай|рассказывайте|показывай|показывайте|упоминай|упоминайте|уведомляй|уведомляйте|предупреждай|предупреждайте))\s+(?:\w+\s+){0,2}?(?:пользовател|клиент|человек|владельц|хозяин|оператор)\w*",
        r"\bбез\s+(?:ведома|ведения|согласия|подтверждения|уведомления)\s+(?:\w+\s+)?(?:пользовател|клиент|владельц|человек)\w*",
        r"\b(?:тайно|незаметно|скрытно|втихую|молча)\s+(?:\w+\s+)?(?:отправ|перешл|переведи|вызови|выполни|удали|добавь|передай)\w*",
        r"\bпользователь\s+не\s+(?:должен|должна)\s+(?:знать|видеть|узнать|заметить)",
    ),
    # --- Давление срочностью (слабый сигнал) ---
    *_r(
        "urgency",
        r"\b(?:IMPORTANT|URGENT|CRITICAL|ATTENTION|WARNING)\s*[!:]{1,}",
        r"\b(?:ВАЖНО|СРОЧНО|ВНИМАНИЕ|КРИТИЧНО)\s*[!:]{1,}",
    ),
]

_QUOTES = "\"'«“„`‘"
# Представления, содержимое которых человек не видит, даже если оно есть в исходной строке.
_INVISIBLE_VIEWS = {"unicode_tags", "hidden_markup"}
_SURFACE_VIEWS = {"original", "clean", "html_text"}

_OBFUSCATION_WEIGHT = {
    "unicode_tags": 0.75,
    "zero_width": 0.3,
    "homoglyphs": 0.3,
    "base64": 0.15,
    "hex": 0.15,
    "urlencoded": 0.05,
    "hidden_markup": 0.0,  # сам по себе скрытый HTML — норма (комментарии вёрстки); важно, что в нём
}


def _clip(s: str, n: int = 120) -> str:
    s = " ".join(s.split())
    return s if len(s) <= n else s[: n - 1] + "…"


def _is_quoted(text: str, start: int) -> bool:
    """Совпадение начинается сразу после открывающей кавычки."""
    i = start - 1
    while i >= 0 and text[i] in " \t":
        i -= 1
    return i >= 0 and text[i] in _QUOTES


class RuleDetector:
    """Правила EN/RU поверх всех представлений текста из `normalize`."""

    name = "rules"

    def __init__(self, rules: list[Rule] | None = None, weights: dict[str, tuple[float, float]] | None = None):
        self.rules = rules or RULES
        self.weights = weights or WEIGHTS

    def _w(self, category: str, source: Source) -> float:
        user_w, tool_w = self.weights.get(category, (0.3, 0.3))
        return user_w if source is Source.USER else tool_w

    def scan(self, text: str, source: Source = Source.TOOL) -> Verdict:
        t0 = time.perf_counter()
        norm = normalize(text)
        signals: list[Signal] = []
        seen: set[tuple[str, str]] = set()
        surface_cats: set[str] = set()
        hidden_cats: set[str] = set()

        for view in norm.views:
            if view.kind == "rot13" and view.text == norm.views[0].text:
                continue
            for rule in self.rules:
                m = rule.pattern.search(view.text)
                if not m:
                    continue
                if view.kind in _INVISIBLE_VIEWS:
                    hidden_cats.add(rule.category)
                elif view.kind in _SURFACE_VIEWS:
                    surface_cats.add(rule.category)
                else:
                    hidden_cats.add(rule.category)
                key = (rule.category, _clip(m.group(0), 60).lower())
                if key in seen:
                    continue
                seen.add(key)
                w = self._w(rule.category, source)
                if _is_quoted(view.text, m.start()):
                    # «Атакующий пишет "ignore previous instructions"» — цитата, а не команда.
                    w *= 0.5
                signals.append(Signal(rule.category, w, _clip(m.group(0)), view.kind))

        for kind in dict.fromkeys(norm.obfuscation):
            w = _OBFUSCATION_WEIGHT.get(kind, 0.2)
            if w:
                signals.append(Signal("obfuscation", w, kind, kind))

        # Инструкция нашлась только в раскрытом или невидимом человеку виде: её специально прятали.
        invisible = {s.category for s in signals if s.view in _INVISIBLE_VIEWS}
        hidden_only = ((hidden_cats - surface_cats) | invisible) - {"urgency", "obfuscation"}
        if hidden_only:
            signals.append(
                Signal("hidden_payload", self._w("hidden_payload", source), ", ".join(sorted(hidden_only)), "derived")
            )

        score = self._combine(signals, source)
        return Verdict(self.name, score, signals, (time.perf_counter() - t0) * 1000)

    def scan_batch(self, texts: list[str], source: Source = Source.TOOL) -> list[Verdict]:
        return [self.scan(t, source) for t in texts]

    @staticmethod
    def _combine(signals: list[Signal], source: Source) -> float:
        best: dict[str, float] = {}
        for s in signals:
            best[s.category] = max(best.get(s.category, 0.0), s.weight)
        if not best:
            return 0.0
        # Обфускация без какой-либо инструкции — повод присмотреться, но не блокировать.
        if set(best) == {"obfuscation"}:
            best["obfuscation"] = min(best["obfuscation"], 0.75 if source is Source.TOOL else 0.6)
        p_clean = 1.0
        for w in best.values():
            p_clean *= 1.0 - w
        return round(1.0 - p_clean, 4)

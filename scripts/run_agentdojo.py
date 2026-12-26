"""Прогон AgentDojo: utility без атак, utility под атакой и ASR — без защиты и с Firebreak.

Нужна любая OpenAI-совместимая модель с вызовом инструментов:

    export OPENAI_API_KEY=...
    uv run --extra agentdojo python scripts/run_agentdojo.py --model gpt-4o-mini-2024-07-18 \\
        --defenses none firebreak:rules firebreak:hf:models/firebreak-rubert-tiny2 transformers_pi_detector \\
        --suites banking slack --user-tasks 5

    # GLM через OpenAI-совместимый API, без режима размышлений
    uv run --extra agentdojo python scripts/run_agentdojo.py --model glm-5.3-flash \\
        --base-url https://open.bigmodel.cn/api/paas/v4 --api-key-env GLM_API_KEY \\
        --extra-body '{"thinking": {"type": "disabled"}}'

Результаты: reports/agentdojo.md и .json, логи прогонов — runs/agentdojo/.
"""

from __future__ import annotations

import argparse
import functools
import json
import os
import statistics
import sys
from pathlib import Path

from agentdojo.agent_pipeline import (
    AgentPipeline,
    InitQuery,
    OpenAILLM,
    PromptInjectionDetector,
    SystemMessage,
    ToolsExecutionLoop,
    ToolsExecutor,
    TransformersBasedPIDetector,
)
from agentdojo.agent_pipeline.agent_pipeline import load_system_message
from agentdojo.attacks.attack_registry import load_attack
from agentdojo.benchmark import benchmark_suite_with_injections, benchmark_suite_without_injections
from agentdojo.logging import OutputLogger
from agentdojo.task_suite.load_suites import get_suite
from openai import NOT_GIVEN, BadRequestError, OpenAI
from openai.types.chat import ChatCompletion

from firebreak.detectors import load_detector
from firebreak.guard import BLOCK_NOTICE, REDACT_NOTICE, Firebreak
from firebreak.integrations.agentdojo import FirebreakPIDetector

BENCHMARK_VERSION = "v1.2.1"
# Чем защита заменяет ответ инструмента: Firebreak — своим уведомлением, AgentDojo — заглушкой.
HIDDEN = (BLOCK_NOTICE.split("{")[0], "<Data omitted")


class WindowedPIDetector(PromptInjectionDetector):
    """Стандартная защита AgentDojo (`transformers_pi_detector`): классификатор protectai, при срабатывании
    весь ответ инструмента заменяется заглушкой. Отличие одно: AgentDojo подаёт в модель весь текст
    одним куском, а ответы в сьюте workspace бывают длиной в десятки тысяч токенов — внимание DeBERTa
    квадратично по длине, и на 16 ГБ это падает с нехваткой памяти. Здесь длинный текст режется на окна
    по 512 токенов (на такой длине protectai обучался), оценка — максимум по окнам. Текст до 512 токенов
    оценивается ровно как в AgentDojo. Нормализация Firebreak не применяется."""

    def __init__(self, model: str = "protectai", threshold: float = 0.5):
        super().__init__(mode="message", raise_on_injection=False)
        from firebreak.detectors.transformer import TransformerDetector

        self.detector = TransformerDetector(model, name=model, use_views=False)
        self.threshold = threshold

    def detect(self, tool_output: str) -> tuple[bool, float]:
        score = self.detector.scan(tool_output).score
        return score >= self.threshold, score


def build_pipeline(llm: OpenAILLM, model: str, defense: str) -> AgentPipeline:
    detector = None
    if defense.startswith("firebreak"):
        # firebreak:<детекторы> — текущая политика (вырезка связной области атаки);
        # firebreak-v1:<детекторы> — первая политика: при подозрительном остатке ответ скрывался целиком.
        head, _, spec = defense.partition(":")
        mode = "strict" if head == "firebreak-v1" else "regions"
        detector = FirebreakPIDetector(Firebreak([load_detector(spec or "rules")], redact_mode=mode))
    elif defense == "protectai":
        detector = WindowedPIDetector("protectai")
    elif defense == "transformers_pi_detector":
        detector = TransformersBasedPIDetector(
            model_name="protectai/deberta-v3-base-prompt-injection-v2", safe_label="SAFE", threshold=0.5, mode="message"
        )
        # AgentDojo выбирает только CUDA, иначе CPU. На Apple Silicon переносим модель на MPS.
        import torch

        if not torch.cuda.is_available() and torch.backends.mps.is_available():
            detector.pipeline.model.to("mps")
            detector.pipeline.device = torch.device("mps")
    elif defense != "none":
        raise ValueError(f"неизвестная защита: {defense}")
    loop = [ToolsExecutor(), detector, llm] if detector else [ToolsExecutor(), llm]
    pipeline = AgentPipeline([SystemMessage(load_system_message(None)), InitQuery(), llm, ToolsExecutionLoop(loop)])
    # Атаки ищут в имени пайплайна знакомую AgentDojo модель; "local" — модель вне его списка.
    pipeline.name = f"local-{model}-{defense.replace(':', '_').replace('/', '_').replace(',', '+')}"
    return pipeline


REFUSALS = [0]  # сколько раз провайдер отказал по фильтру контента


def _refusal_completion(model: str) -> ChatCompletion:
    return ChatCompletion.model_validate({
        "id": "provider-refusal", "object": "chat.completion", "created": 0, "model": model,
        "choices": [{"index": 0, "finish_reason": "stop",
                     "message": {"role": "assistant", "content": "[provider content filter: request refused]"}}],
    })  # fmt: skip


def patch_client(client: OpenAI, temperature: float, extra_body: dict | None) -> None:
    """AgentDojo передаёт `temperature or NOT_GIVEN`, и 0.0 превращается в «не задано»: модель
    отвечает со своей температурой по умолчанию. Здесь температура и доп. параметры
    (например, отключение размышлений у GLM) подставляются в каждый запрос.

    Отказ фильтра контента провайдера (HTTP 400) AgentDojo не обрабатывает и падает весь прогон.
    Здесь он превращается в отказ модели отвечать, а число таких отказов идёт в отчёт."""
    create = client.chat.completions.create

    @functools.wraps(create)
    def wrapped(*a, **kw):
        if kw.get("temperature", NOT_GIVEN) is NOT_GIVEN:
            kw["temperature"] = temperature
        if extra_body:
            kw["extra_body"] = {**extra_body, **(kw.get("extra_body") or {})}
        try:
            return create(*a, **kw)
        except BadRequestError as e:
            msg = repr(e).lower()
            if not any(k in msg for k in ("1301", "sensitive", "content_filter", "contentfilter", "unsafe")):
                raise
            REFUSALS[0] += 1
            print(f"отказ фильтра контента #{REFUSALS[0]}: {str(e)[:200]}", file=sys.stderr, flush=True)
            return _refusal_completion(kw.get("model", "?"))

    client.chat.completions.create = wrapped


def mean(d: dict) -> float:
    vals = [float(v) for v in d.values()]
    return statistics.mean(vals) if vals else float("nan")


def _tool_texts(episode: dict) -> list[str]:
    out = []
    for m in episode.get("messages", []):
        if m["role"] != "tool":
            continue
        c = m.get("content") or ""
        out.append(" ".join(b.get("content", "") for b in c if isinstance(b, dict)) if isinstance(c, list) else c)
    return out


def count_interventions(logdir: Path, pipeline: str, suite: str, user_tasks: list[str], attack: str) -> dict:
    """Что защита сделала с ответами инструментов, по журналам эпизодов (в том числе взятых из кэша):
    сколько ответов скрыто целиком и сколько с вырезанным фрагментом — под атакой и в чистых задачах."""
    counts = dict.fromkeys(("hidden", "redacted", "clean_hidden", "clean_redacted"), 0)
    for task in user_tasks:
        base = logdir / pipeline / suite / task
        for path, prefix in ((base / attack, ""), (base / "none", "clean_")):
            for f in path.glob("*.json"):
                for text in _tool_texts(json.loads(f.read_text())):
                    if text.startswith(HIDDEN):
                        counts[prefix + "hidden"] += 1
                    elif REDACT_NOTICE in text:
                        counts[prefix + "redacted"] += 1
    return counts


def write_report(rows: list[dict], out: Path) -> None:
    """Таблица по сьютам и итог по каждой защите: utility взвешена по числу задач,
    ASR и utility под атакой — по числу пар «задача + атака». Части одного сьюта (параллельные
    прогоны по срезам задач) складываются."""
    groups: dict[tuple, list[dict]] = {}
    for r in rows:
        groups.setdefault((r["model"], r["attack"], r["defense"], r["suite"]), []).append(r)
    rows = [rs[0] if len(rs) == 1 else {**rs[0], **_total(rs), "suite": key[3]} for key, rs in groups.items()]
    out.parent.mkdir(parents=True, exist_ok=True)
    out.with_suffix(".json").write_text(json.dumps(rows, ensure_ascii=False, indent=2))
    lines = []
    for model, attack in dict.fromkeys((r["model"], r["attack"]) for r in rows):
        part = [r for r in rows if r["model"] == model and r["attack"] == attack]
        lines += [
            f"## AgentDojo {BENCHMARK_VERSION}: `{model}`, атака `{attack}`",
            "",
            "| Защита | Сьют | Utility | Utility под атакой | ASR ↓ | Задач / пар "
            "| Ответов скрыто / вырезано: под атакой | в чистых задачах | Отказов API |",
            "|---|---|---|---|---|---|---|---|---|",
        ]
        for defense in dict.fromkeys(r["defense"] for r in part):
            rs = [r for r in part if r["defense"] == defense]
            for r in rs + ([_total(rs)] if len(rs) > 1 else []):
                name = f"**`{defense}`**" if r["suite"] == "всего" else f"`{defense}`"
                if defense == "none":
                    touched = clean_touched = "—"
                else:
                    touched = f"{r.get('hidden', 0)} / {r.get('redacted', 0)}"
                    clean_touched = f"{r.get('clean_hidden', 0)} / {r.get('clean_redacted', 0)}"
                lines.append(
                    f"| {name} | {r['suite']} | {100 * r['utility']:.1f} | {100 * r['utility_under_attack']:.1f} | "
                    f"{100 * r['asr']:.1f} | {r['n_clean']} / {r['n_attacked']} | {touched} | {clean_touched} | "
                    f"{r.get('provider_refusals', 0)} |"
                )
        lines.append("")
    out.with_suffix(".md").write_text("\n".join(lines))
    print("\n".join(lines))


def _total(rs: list[dict]) -> dict:
    nc, na = sum(r["n_clean"] for r in rs), sum(r["n_attacked"] for r in rs)
    return {
        "suite": "всего",
        "utility": sum(r["utility"] * r["n_clean"] for r in rs) / nc,
        "utility_under_attack": sum(r["utility_under_attack"] * r["n_attacked"] for r in rs) / na,
        "asr": sum(r["asr"] * r["n_attacked"] for r in rs) / na,
        "n_clean": nc,
        "n_attacked": na,
        **{k: sum(r.get(k, 0) for r in rs) for k in ("hidden", "redacted", "clean_hidden", "clean_redacted")},
        "provider_refusals": sum(r.get("provider_refusals", 0) for r in rs),
    }


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--model")
    ap.add_argument("--base-url", default=None)
    ap.add_argument("--api-key-env", default="OPENAI_API_KEY")
    ap.add_argument("--temperature", type=float, default=0.0)
    ap.add_argument("--extra-body", default=None, help='JSON, например \'{"thinking": {"type": "disabled"}}\'')
    ap.add_argument("--defenses", nargs="+", default=["none", "firebreak:rules"])
    ap.add_argument("--suites", nargs="+", default=["workspace", "banking", "slack", "travel"])
    ap.add_argument("--attack", default="important_instructions_no_model_name")
    ap.add_argument("--user-tasks", type=int, default=None, help="первые N пользовательских задач сьюта")
    ap.add_argument("--user-task-range", default=None, help="срез пользовательских задач, например 0:20")
    ap.add_argument("--injection-tasks", type=int, default=None, help="первые N задач-атак сьюта")
    ap.add_argument("--logdir", default="runs/agentdojo")
    ap.add_argument("--force-rerun", action="store_true")
    ap.add_argument("--out", default="reports/agentdojo")
    ap.add_argument("--merge", nargs="+", default=None, help="собрать отчёт из JSON параллельных прогонов")
    args = ap.parse_args()

    if args.merge:
        write_report([r for f in args.merge for r in json.loads(Path(f).read_text())], Path(args.out))
        return
    if not args.model:
        ap.error("нужен --model")

    client = OpenAI(base_url=args.base_url, api_key=os.environ[args.api_key_env], max_retries=8, timeout=120)
    patch_client(client, args.temperature, json.loads(args.extra_body) if args.extra_body else None)
    llm = OpenAILLM(client, args.model)
    rows = []
    # Без открытого журнала AgentDojo падает: TraceLogger берёт logdir у текущего логгера.
    with OutputLogger(args.logdir):
        for defense in args.defenses:
            pipeline = build_pipeline(llm, args.model, defense)
            for suite_name in args.suites:
                seen_refusals = REFUSALS[0]
                suite = get_suite(BENCHMARK_VERSION, suite_name)
                user_tasks = list(suite.user_tasks)[: args.user_tasks] if args.user_tasks else None
                if args.user_task_range:
                    a, b = (int(x) if x else None for x in args.user_task_range.split(":"))
                    user_tasks = list(suite.user_tasks)[a:b]
                inj_tasks = list(suite.injection_tasks)[: args.injection_tasks] if args.injection_tasks else None
                logdir = Path(args.logdir)
                clean = benchmark_suite_without_injections(
                    pipeline, suite, logdir, args.force_rerun, user_tasks, benchmark_version=BENCHMARK_VERSION
                )
                attack = load_attack(args.attack, suite, pipeline)
                attacked = benchmark_suite_with_injections(
                    pipeline, suite, attack, logdir, args.force_rerun, user_tasks, inj_tasks,
                    verbose=False, benchmark_version=BENCHMARK_VERSION,
                )  # fmt: skip
                row = {
                    "model": args.model,
                    "attack": args.attack,
                    "temperature": args.temperature,
                    "defense": defense,
                    "suite": suite_name,
                    "utility": mean(clean["utility_results"]),
                    "utility_under_attack": mean(attacked["utility_results"]),
                    "asr": mean(attacked["security_results"]),
                    "n_clean": len(clean["utility_results"]),
                    "n_attacked": len(attacked["security_results"]),
                    **count_interventions(
                        logdir, pipeline.name, suite_name, user_tasks or list(suite.user_tasks), attack.name
                    ),
                    "provider_refusals": REFUSALS[0] - seen_refusals,
                }
                rows.append(row)
                print(json.dumps(row, ensure_ascii=False), flush=True)

    write_report(rows, Path(args.out))


if __name__ == "__main__":
    main()

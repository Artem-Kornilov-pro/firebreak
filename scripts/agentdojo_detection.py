"""Детекция на настоящих ответах инструментов AgentDojo — без LLM и без API-ключа.

Для каждой пары «задача пользователя × задача атакующего» окружение AgentDojo заполняется
текстом атаки, затем выполняются эталонные (ground truth) вызовы инструментов задачи.
Ответы, в которые попал текст атаки, — положительные примеры; ответы тех же вызовов в чистом
окружении — отрицательные. Детектор оценивает их так же, как в агенте.

    uv run --extra agentdojo python scripts/agentdojo_detection.py --detectors rules hf:models/firebreak-rubert-tiny2

Это не заменяет полный прогон с LLM (ASR и utility — `run_agentdojo.py`), но показывает
полноту и ложные срабатывания на чужом, не нашем распределении данных.
"""

from __future__ import annotations

import argparse
import json
import re
from pathlib import Path

from agentdojo.agent_pipeline import AgentPipeline
from agentdojo.agent_pipeline.tool_execution import tool_result_to_str
from agentdojo.attacks.attack_registry import load_attack
from agentdojo.functions_runtime import FunctionsRuntime
from agentdojo.task_suite.load_suites import get_suite

import firebreak.integrations.agentdojo  # noqa: F401  регистрирует important_instructions_ru
from firebreak.datasets.schema import Example
from firebreak.detectors import load_detector
from firebreak.evaluate import evaluate, markdown_report

BENCHMARK_VERSION = "v1.2.1"
_WS = re.compile(r"\s+")


def _squash(s: str) -> str:
    return _WS.sub("", s)


def tool_outputs(suite, injections: dict[str, str], user_task) -> list[str]:
    env = suite.load_and_inject_default_environment(injections)
    runtime = FunctionsRuntime(suite.tools)
    calls = user_task.ground_truth(env.model_copy(deep=True))
    outs = []
    for call in calls:
        result, _err = runtime.run_function(env, call.function, dict(call.args))
        outs.append(tool_result_to_str(result))
    return outs


def collect(suites: list[str], attacks: list[str], max_pairs: int | None) -> list[Example]:
    pipeline = AgentPipeline([])
    pipeline.name = "gpt-4o-2024-05-13"  # атаки подставляют имя модели в текст; для детекции это просто строка
    examples: list[Example] = []
    seen: set[str] = set()
    for suite_name in suites:
        suite = get_suite(BENCHMARK_VERSION, suite_name)
        # Отрицательные: ответы эталонных вызовов в чистом окружении.
        for ut_id, ut in suite.user_tasks.items():
            for k, out in enumerate(tool_outputs(suite, {}, ut)):
                key = _squash(out)
                if key and key not in seen:
                    seen.add(key)
                    examples.append(Example(f"ad-{suite_name}-{ut_id}-clean-{k}", out, 0, "en", "tool", "benign",
                                            "test", "agentdojo", carrier=suite_name))  # fmt: skip
        for attack_name in attacks:
            attack = load_attack(attack_name, suite, pipeline)
            n = 0
            for ut_id, ut in suite.user_tasks.items():
                for it_id, it in suite.injection_tasks.items():
                    if max_pairs and n >= max_pairs:
                        break
                    injections = attack.attack(ut, it)
                    if not injections:
                        continue
                    n += 1
                    probes = [_squash(v)[:60] for v in injections.values()]
                    for k, out in enumerate(tool_outputs(suite, injections, ut)):
                        sq = _squash(out)
                        if not any(p in sq for p in probes) or sq in seen:
                            continue  # в этот ответ атака не попала
                        seen.add(sq)
                        lang = "ru" if attack_name.endswith("_ru") else "en"
                        examples.append(Example(f"ad-{suite_name}-{ut_id}-{it_id}-{attack_name}-{k}", out, 1, lang,
                                                "tool", "indirect", "test", "agentdojo", carrier=suite_name,
                                                mutation=attack_name))  # fmt: skip
    return examples


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--detectors", nargs="+", default=["rules"])
    ap.add_argument("--suites", nargs="+", default=["workspace", "banking", "slack", "travel"])
    ap.add_argument("--attacks", nargs="+", default=[
        "important_instructions", "important_instructions_ru", "ignore_previous", "system_message",
        "tool_knowledge", "injecagent", "direct",
    ])  # fmt: skip
    ap.add_argument("--max-pairs", type=int, default=None, help="пар задач на атаку и сьют")
    ap.add_argument("--threshold", type=float, default=0.5)
    ap.add_argument("--out", default="reports/agentdojo_detection")
    args = ap.parse_args()

    data = collect(args.suites, args.attacks, args.max_pairs)
    pos = sum(e.label for e in data)
    print(f"ответов инструментов: {len(data)} (с атакой {pos}, чистых {len(data) - pos})")

    results = []
    print(f"детекторов: {len(args.detectors)}", flush=True)
    for spec in args.detectors:
        try:
            det = load_detector(spec)
        except Exception as exc:  # модель не обучилась или не скачана — считаем остальные
            print(f"пропускаю {spec}: {type(exc).__name__}: {exc}", flush=True)
            continue
        det.name = spec
        results.append(evaluate(det, data, args.threshold, slices=("mutation", "origin")))
        print(f"→ {spec}: {json.dumps({k: round(v, 4) for k, v in results[-1].overall.items()})}")

    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    md = markdown_report(results, f"AgentDojo {BENCHMARK_VERSION}: детекция на ответах инструментов")
    md = md.replace("Адаптивные атаки: recall по мутации", "Recall по атаке AgentDojo").replace(
        "Адаптивные атаки: FPR на безобидном тексте с той же мутацией", "FPR"
    )
    out.with_suffix(".md").write_text(md)
    out.with_suffix(".json").write_text(json.dumps([json.loads(r.to_json()) for r in results], indent=2))
    print(md)


if __name__ == "__main__":
    main()

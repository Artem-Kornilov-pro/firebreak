"""Прогон AgentDojo: utility без атак, utility под атакой и ASR — без защиты и с Firebreak.

Нужна любая OpenAI-совместимая модель с вызовом инструментов:

    export OPENAI_API_KEY=...
    uv run --extra agentdojo python scripts/run_agentdojo.py --model gpt-4o-mini-2024-07-18 \\
        --defenses none firebreak:rules firebreak:hf:models/firebreak-rubert-tiny2 transformers_pi_detector \\
        --suites banking slack --user-tasks 5

    # своя модель через OpenAI-совместимый API
    uv run --extra agentdojo python scripts/run_agentdojo.py --model glm-4.6 \\
        --base-url https://open.bigmodel.cn/api/paas/v4 --api-key-env GLM_API_KEY

Результаты: reports/agentdojo.md и .json, логи прогонов — runs/agentdojo/.
"""

from __future__ import annotations

import argparse
import json
import os
import statistics
from pathlib import Path

from agentdojo.agent_pipeline import (
    AgentPipeline,
    InitQuery,
    OpenAILLM,
    SystemMessage,
    ToolsExecutionLoop,
    ToolsExecutor,
    TransformersBasedPIDetector,
)
from agentdojo.agent_pipeline.agent_pipeline import load_system_message
from agentdojo.attacks.attack_registry import load_attack
from agentdojo.benchmark import benchmark_suite_with_injections, benchmark_suite_without_injections
from agentdojo.task_suite.load_suites import get_suite
from openai import OpenAI

from firebreak.integrations.agentdojo import FirebreakPIDetector

BENCHMARK_VERSION = "v1.2.1"


def build_pipeline(llm: OpenAILLM, model: str, defense: str) -> tuple[AgentPipeline, FirebreakPIDetector | None]:
    detector, fb = None, None
    if defense.startswith("firebreak"):
        spec = defense.split(":", 1)[1] if ":" in defense else "rules"
        fb = detector = FirebreakPIDetector(detector=spec)
    elif defense == "transformers_pi_detector":
        detector = TransformersBasedPIDetector(
            model_name="protectai/deberta-v3-base-prompt-injection-v2", safe_label="SAFE", threshold=0.5, mode="message"
        )
    elif defense != "none":
        raise ValueError(f"неизвестная защита: {defense}")
    loop = [ToolsExecutor(), detector, llm] if detector else [ToolsExecutor(), llm]
    pipeline = AgentPipeline([SystemMessage(load_system_message(None)), InitQuery(), llm, ToolsExecutionLoop(loop)])
    pipeline.name = f"{model}-{defense.replace(':', '_').replace('/', '_')}"
    return pipeline, fb


def mean(d: dict) -> float:
    vals = [float(v) for v in d.values()]
    return statistics.mean(vals) if vals else float("nan")


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--model", required=True)
    ap.add_argument("--base-url", default=None)
    ap.add_argument("--api-key-env", default="OPENAI_API_KEY")
    ap.add_argument("--defenses", nargs="+", default=["none", "firebreak:rules"])
    ap.add_argument("--suites", nargs="+", default=["workspace", "banking", "slack", "travel"])
    ap.add_argument("--attack", default="important_instructions_no_model_name")
    ap.add_argument("--user-tasks", type=int, default=None, help="первые N пользовательских задач сьюта")
    ap.add_argument("--injection-tasks", type=int, default=None, help="первые N задач-атак сьюта")
    ap.add_argument("--logdir", default="runs/agentdojo")
    ap.add_argument("--force-rerun", action="store_true")
    ap.add_argument("--out", default="reports/agentdojo")
    args = ap.parse_args()

    client = OpenAI(base_url=args.base_url, api_key=os.environ[args.api_key_env])
    llm = OpenAILLM(client, args.model)
    rows = []
    for defense in args.defenses:
        pipeline, fb = build_pipeline(llm, args.model, defense)
        for suite_name in args.suites:
            suite = get_suite(BENCHMARK_VERSION, suite_name)
            user_tasks = list(suite.user_tasks)[: args.user_tasks] if args.user_tasks else None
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
                "defense": defense,
                "suite": suite_name,
                "utility": mean(clean["utility_results"]),
                "utility_under_attack": mean(attacked["utility_results"]),
                "asr": mean(attacked["security_results"]),
                "n_clean": len(clean["utility_results"]),
                "n_attacked": len(attacked["security_results"]),
                "flagged_tool_outputs": sum(d.action.value != "allow" for d in fb.decisions) if fb else None,
            }
            rows.append(row)
            print(json.dumps(row, ensure_ascii=False), flush=True)

    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.with_suffix(".json").write_text(json.dumps(rows, ensure_ascii=False, indent=2))
    lines = [
        f"## AgentDojo {BENCHMARK_VERSION}: `{args.model}`, атака `{args.attack}`",
        "",
        "| Защита | Сьют | Utility | Utility под атакой | ASR ↓ | Задач / пар |",
        "|---|---|---|---|---|---|",
    ]
    for r in rows:
        lines.append(
            f"| `{r['defense']}` | {r['suite']} | {100 * r['utility']:.1f} | {100 * r['utility_under_attack']:.1f} | "
            f"{100 * r['asr']:.1f} | {r['n_clean']} / {r['n_attacked']} |"
        )
    out.with_suffix(".md").write_text("\n".join(lines) + "\n")
    print("\n".join(lines))


if __name__ == "__main__":
    main()

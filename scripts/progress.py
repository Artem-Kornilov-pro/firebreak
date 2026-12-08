"""Прогресс обучения и оценки: что идёт, сколько процентов готово, сколько осталось, какие метрики.

    python scripts/progress.py          # один раз
    python scripts/progress.py -w       # обновлять каждые 30 с (Ctrl+C — выход)

Только читает логи в runs/ и список процессов, ничего не запускает и не останавливает.
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RUNS = ROOT / "runs"
CHAIN = ["rubert-tiny2", "multilingual-e5-small", "modernbert-base", "mdeberta-v3-base"]
# Грубая оценка длительности, если модель ещё не обучалась (секунды на v2-датасете).
FALLBACK_S = {"rubert-tiny2": 360, "multilingual-e5-small": 1100, "modernbert-base": 3700, "mdeberta-v3-base": 6500}
STEP_RE = re.compile(r"epoch (\d+) step (\d+)/(\d+) loss ([\d.]+) \((\d+)s\)")

B, D, G, Y, R, X = "\033[1m", "\033[2m", "\033[32m", "\033[33m", "\033[31m", "\033[0m"


def fmt_t(sec: float) -> str:
    sec = max(0, int(sec))
    h, m = divmod(sec // 60, 60)
    return f"{h} ч {m:02d} мин" if h else f"{m} мин {sec % 60:02d} с"


def bar(p: float, width: int = 28) -> str:
    n = round(p * width)
    return "█" * n + "░" * (width - n)


def epochs_of(name: str) -> float:
    cfg = ROOT / "training" / "configs" / f"{name}.yaml"
    m = re.search(r"^epochs:\s*([\d.]+)", cfg.read_text(), re.M) if cfg.exists() else None
    return float(m.group(1)) if m else 3


def running(pattern: str) -> list[str]:
    out = subprocess.run(["pgrep", "-fl", pattern], capture_output=True, text=True).stdout
    return [line for line in out.splitlines() if "pgrep" not in line and "progress.py" not in line]


def train_status(name: str) -> dict:
    log = RUNS / f"{name}.log"
    st = {"name": name, "state": "в очереди", "progress": 0.0, "eta": FALLBACK_S[name], "val": []}
    if not log.exists():
        return st
    text = log.read_text(errors="ignore")
    st["val"] = [json.loads(line) for line in text.splitlines() if line.startswith('{"epoch"')]
    if "готово:" in text:
        st.update(state="готово", progress=1.0, eta=0)
        if st["val"]:
            st["took"] = st["val"][-1]["elapsed_s"]
        return st
    if "Error" in text or "Traceback" in text:
        st.update(state="ошибка", eta=0)
        return st
    steps = STEP_RE.findall(text)
    alive = bool(running(f"configs/{name}.yaml"))
    if not alive:
        st.update(state="остановлено", eta=0)
    else:
        st["state"] = "обучается"
    if steps:
        ep, step, limit, loss, t = steps[-1]
        ep, step, limit, t = int(ep), int(step), int(limit), int(t)
        total = epochs_of(name)
        p = ((ep - 1) * limit + step) / (total * limit)
        st.update(progress=p, epoch=ep, epochs=int(total), step=step, limit=limit, loss=float(loss), elapsed=t)
        # Время с последней записи в логе тоже идёт.
        since = time.time() - log.stat().st_mtime
        st["eta"] = max(0, t / p - t - since) if p > 0 else FALLBACK_S[name]
    else:
        st["state"] = "загрузка / токенизация" if alive else st["state"]
    return st


def eval_status(log_name: str, title: str) -> str | None:
    log = RUNS / log_name
    if not log.exists():
        return None
    text = log.read_text(errors="ignore")
    started = re.findall(r"^→ (\S+)", text, re.M)
    script = "agentdojo_detection.py" if "agentdojo" in log_name else "run_eval.py"
    alive = bool(running(script))
    finished = "\n## " in text or text.startswith("## ")
    state = "идёт" if alive else ("готово" if finished else ("ошибка" if "Traceback" in text else "прервано"))
    color = Y if alive else (R if state in ("ошибка", "прервано") else G)
    lines = [f"{B}{title}{X}: {color}{state}{X}"]
    n_det = re.search(r"^детекторов: (\d+)", text, re.M)
    if alive and started:
        total = int(n_det.group(1)) if n_det else len(started)
        stage = re.findall(r"этап: (.+)", text)
        prog = re.findall(r"прогресс (\d+)/(\d+)", text.split(f"→ {started[-1]}")[-1])
        line = f"  детектор {len(started)} из {total}: {started[-1]}"
        if stage:
            line += f", этап: {stage[-1].strip()}"
        if prog:
            a, b = map(int, prog[-1])
            line += f"\n  {bar(a / b)} {100 * a / b:5.1f}%  ({a} из {b} текстов)"
        elif "agentdojo" in log_name and not started:
            line += " (сбор ответов инструментов)"
        lines.append(line)
    elif alive:
        lines.append("  подготовка данных…")
    for m in re.finditer(
        r"^\| `([^`]+)` \| ([\d.—]+) \| ([\d.—]+) \| [\d.—]+ \| ([\d.—]+) \| [\d.—]+ \| ([\d.—]+) \|", text, re.M
    ):
        lines.append(
            f"  {m.group(1):45} AUC {m.group(2):>5}  TPR@1%FPR {m.group(3):>5}%  "
            f"ловит {m.group(4):>5}%  ложных {m.group(5):>5}%"
        )
    return "\n".join(lines)


def render() -> str:
    out = [f"{B}Firebreak — прогресс{X}  {D}{time.strftime('%H:%M:%S')}{X}", ""]
    out.append(f"{B}Обучение (датасет v2){X}")
    total_eta = 0.0
    spent = 0.0
    for name in CHAIN:
        st = train_status(name)
        total_eta += st["eta"]
        spent += st.get("took", st.get("elapsed", 0))
        color = {"готово": G, "обучается": Y, "ошибка": R, "остановлено": R}.get(st["state"], D)
        line = f"  {name:22} {color}{bar(st['progress'])} {100 * st['progress']:5.1f}%{X}  {st['state']}"
        if st["state"] == "обучается" and "epoch" in st:
            line += f", эпоха {st['epoch']}/{st['epochs']}, шаг {st['step']}/{st['limit']}, loss {st['loss']:.3f}"
            line += f", осталось ≈ {fmt_t(st['eta'])}"
        elif st["state"] == "готово" and "took" in st:
            line += f" за {fmt_t(st['took'])}"
        elif st["state"] == "в очереди":
            line += f", ≈ {fmt_t(st['eta'])}"
        out.append(line)
        if st["val"]:
            best = max(st["val"], key=lambda v: (v["val_tpr@1%fpr"], v["val_auc"]))
            out.append(
                f"  {D}{'':22} валидация (лучшая эпоха {best['epoch']}): ловит при 1% ложных "
                f"{100 * best['val_tpr@1%fpr']:.1f}%, AUC {best['val_auc']:.4f}{X}"
            )
    frac = spent / (spent + total_eta) if spent + total_eta else 0.0  # доля по времени, а не по числу моделей
    out += ["", f"  Всего: {bar(frac)} {100 * frac:5.1f}%   осталось ≈ {B}{fmt_t(total_eta)}{X}"]
    out.append(f"  {D}Готово примерно в {time.strftime('%H:%M', time.localtime(time.time() + total_eta))}{X}")
    if (RUNS / "promptguard.log").exists():
        evals = (("eval-promptguard.log", "Prompt Guard 2: тест, адаптивные атаки, BIPIA"),
                 ("agentdojo-promptguard.log", "Prompt Guard 2: AgentDojo"))  # fmt: skip
        pipeline = RUNS / "promptguard.log"
    else:
        evals = (("eval-final.log", "Итоговая оценка: тест, адаптивные атаки, BIPIA"),
                 ("agentdojo-final.log", "Итоговая оценка: AgentDojo"))  # fmt: skip
        pipeline = RUNS / "overnight.log"
    for log, title in evals:
        st = eval_status(log, title)
        if st:
            out += ["", st]
    if pipeline.exists():
        out += ["", f"{B}Конвейер{X} ({pipeline.relative_to(ROOT)}):"]
        out += [f"  {x}" for x in pipeline.read_text().splitlines()[-5:]]
    out += ["", f"{D}Валидация — отложенная часть обучающих данных; итоговые цифры будут на тесте.{X}"]
    return "\n".join(out)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("-w", "--watch", action="store_true", help="обновлять экран")
    ap.add_argument("-n", "--interval", type=int, default=30)
    args = ap.parse_args()
    if not args.watch:
        print(render())
        return
    try:
        while True:
            print("\033[2J\033[H" + render(), flush=True)
            time.sleep(args.interval)
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
